"""Regression tests for 13 ACC Radar (MRR) issues #116, #124, #140, #141, #142, #143, #144, #145, #174, #178, #180, #183, #201, #202, #209, #211, #216, #218, #220."""

from __future__ import annotations

import contextlib
from pathlib import Path
import time
from typing import Any

import can
import pytest

from contitool.can import mrr as mrr_can_mod
from contitool.can.mrr import (
    MRR_NM_WAKE_DATA,
    MRR_NM_WAKE_ID,
    MrrCanLink,
    can_mrr_activate_swap,
    can_mrr_deactivate_cp,
    can_mrr_read_keys,
    can_mrr_read_memory,
    can_mrr_reset_cp_counter,
    can_mrr_restore_cp_stock,
    can_mrr_restore_swap_stock,
    can_mrr_status,
    can_mrr_swap_status,
)
from contitool.core.mrr import (
    MRR_FAST_CAN_ID,
    MRR_FLASH_STAGE_BUFFER,
    MRR_GEN2_3C00_COND_PATCHED,
    MRR_GEN2_3C00_COND_STOCK,
    MRR_GEN2_3C00_LEN_STOCK,
    MRR_GEN2_DRIVER_ADDRESS,
    MRR_GEN2_DRIVER_CONTROL,
    MRR_GEN2_FLASH_DRIVER_LOWER_PHYS,
    MRR_GEN2_FLASH_DRIVER_UPPER_PHYS,
    MRR_GEN2_FLASH_SECTOR_DRIVER_ADDR,
    MRR_GEN2_FLASH_STAGE_BUFFER,
    MRR_GEN2_MMU_R31_BASE,
    MRR_LOGIN_XCP_GATE,
    MRR_LOGIN_XCP_GATE_VW372,
    MRR_PROFILES,
    MRR_UDS_RX_ID,
    MRR_XCP_RX_ID,
    MRR_XCP_TX_ID,
    _VleBuilder,
    mrr_build_fast_read_ram_driver,
    mrr_build_fast_write_ram_driver,
    mrr_build_flash_sector_write_driver,
    mrr_build_gen2_3c00_len_stub,
    mrr_build_gen2_3c00_read_stub,
    mrr_build_tlb1_0b_descriptor,
    mrr_get_profile,
    mrr_support_info,
    mrr_xcp_compute_key,
)
from contitool.i18n import set_lang
from test_mrr import FakeMrrBus


def _enqueue_raw(bus: FakeMrrBus, arb_id: int, data: bytes) -> None:
    """Enqueue an exact-DLC CAN frame (1, 2, 6, or 8 bytes) without FakeMrrBus 0xAA padding."""
    raw = bytes(data)
    bus.rx_queue.append(
        can.Message(arbitration_id=arb_id, data=raw, dlc=len(raw), is_extended_id=bool(arb_id > 0x7FF))
    )


# ── Issues #140 & #142: 1-byte DISCONNECT ACK (`FF`) & XCP handshake desync ──
def test_mrr_issues_140_142_xcp_connect_ignores_1byte_disconnect_ack_and_unlocks() -> None:
    """#140/#142: Bosch MRR Gen 2 returns 1-byte `b'\\xff'` to DISCONNECT (`FE 00`), 6-byte GET_SEED, 2-byte UNLOCK."""

    class BoschGen2XcpBus(FakeMrrBus):
        def __init__(self) -> None:
            super().__init__(sw_profile="0682", xcp_gate_open=True)
            self.locked_mask = 0x05  # both 0x01 and 0x04 locked
            self.pending_res = 0
            self.seeds = {0x01: 0xFF9820CC, 0x04: 0xFF951A0A}
            self.unlock_calls: list[tuple[int, bytes]] = []

        def _on_xcp_frame(self, data: bytes) -> None:
            cmd = data[0]
            if cmd == 0xFE:  # DISCONNECT: drop/delay reply so it arrives right after CONNECT is sent
                self.xcp_connected = False
                self.locked_mask = 0x05
                return
            if cmd == 0xFF:  # CONNECT: inject late 1-byte DISCONNECT ACK right ahead of real 8-byte CONNECT DTO
                self.xcp_connected = True
                _enqueue_raw(self, MRR_XCP_RX_ID, b"\xff")
                _enqueue_raw(self, MRR_XCP_RX_ID, bytes.fromhex("ff05010800080101"))
                return
            if cmd == 0xF8:  # GET_SEED
                res = data[2]
                self.pending_res = res
                seed = self.seeds[res]
                # Real Bosch MRR Gen 2 returns DLC=6 `FF 04 <4B seed>`
                _enqueue_raw(self, MRR_XCP_RX_ID, b"\xff\x04" + seed.to_bytes(4, "big"))
                return
            if cmd == 0xF7:  # UNLOCK
                expected = mrr_xcp_compute_key(self.seeds[self.pending_res]).to_bytes(4, "little")
                self.unlock_calls.append((self.pending_res, bytes(data[2:6])))
                if data[2:6] == expected:
                    self.locked_mask &= ~self.pending_res
                    # Real Bosch MRR returns DLC=2 `FF <remaining_protection_mask>`
                    _enqueue_raw(self, MRR_XCP_RX_ID, bytes([0xFF, self.locked_mask]))
                else:
                    _enqueue_raw(self, MRR_XCP_RX_ID, b"\xfe\x25")
                return
            if cmd == 0xF4:  # SHORT_UPLOAD requires full unlock (otherwise ERR 0x25 like #140!)
                if self.locked_mask != 0:
                    _enqueue_raw(self, MRR_XCP_RX_ID, b"\xfe\x25")
                    return
            super()._on_xcp_frame(data)

    bus = BoschGen2XcpBus()
    with MrrCanLink("fake", bus=bus) as link:
        conn = link.xcp_connect_and_unlock()
        assert conn == bytes.fromhex("ff05010800080101")
        assert bus.locked_mask == 0x00
        assert [res for res, _ in bus.unlock_calls] == [0x01, 0x04]
        head = link.xcp_read_memory(0x00000000, 7)
        assert len(head) == 7


def test_mrr_issues_140_142_xcp_get_seed_and_unlock_discard_stale_frames() -> None:
    """GET_SEED must skip stale CONNECT/1-byte frames, and UNLOCK must skip stale 6-byte/8-byte GET_SEED frames."""

    class StaleHandshakeBus(FakeMrrBus):
        def __init__(self, *, fail_unlock_04: bool = False) -> None:
            super().__init__(sw_profile="0682", xcp_gate_open=True)
            self.fail_unlock_04 = fail_unlock_04
            self.pending_res = 0
            self.locked_mask = 0x05

        def _on_xcp_frame(self, data: bytes) -> None:
            cmd = data[0]
            if cmd == 0xF8:
                self.pending_res = data[2]
                # Inject stale 1-byte `FF` + stale 8-byte CONNECT reply ahead of real GET_SEED reply
                _enqueue_raw(self, MRR_XCP_RX_ID, b"\xff")
                _enqueue_raw(self, MRR_XCP_RX_ID, bytes.fromhex("ff05010800080101"))
                _enqueue_raw(self, MRR_XCP_RX_ID, b"\xff\x04" + self.xcp_seed.to_bytes(4, "big"))
                return
            if cmd == 0xF7:
                # Inject stale 6-byte seed AND stale 8-byte zero-padded seed ahead of real UNLOCK reply
                _enqueue_raw(self, MRR_XCP_RX_ID, b"\xff\x04\xff\x95\x1a\x0a")
                _enqueue_raw(self, MRR_XCP_RX_ID, b"\xff\x04\x12\x34\x56\x78\x00\x00")
                if self.fail_unlock_04 and self.pending_res == 0x04:
                    _enqueue_raw(self, MRR_XCP_RX_ID, b"\xfe\x25")
                    return
                self.locked_mask &= ~self.pending_res
                _enqueue_raw(self, MRR_XCP_RX_ID, bytes([0xFF, self.locked_mask]))
                return
            super()._on_xcp_frame(data)

    bus_ok = StaleHandshakeBus(fail_unlock_04=False)
    with MrrCanLink("fake", bus=bus_ok) as link_ok:
        link_ok.xcp_connect_and_unlock()
        assert bus_ok.locked_mask == 0x00

    # When ECU actually replies ERR 0x25 right behind a stale 6-byte seed, UNLOCK MUST surface ERR 0x25!
    bus_err = StaleHandshakeBus(fail_unlock_04=True)
    with MrrCanLink("fake", bus=bus_err) as link_err:
        with pytest.raises(RuntimeError, match="ERR 0x25"):
            link_err.xcp_connect_and_unlock()


def test_mrr_dpdu_effective_xcp_timeout_scales_on_real_dpdu_not_tests() -> None:
    """Real D-PDU buses get >= 1.5 s XCP timeout (surviving ~870 ms VAS6154A stalls like #143); test buses stay fast."""

    class _ProdDpduStub:
        __module__ = "contitool.can.dpdu"

        def send(self, msg: Any, timeout: float | None = None) -> None:
            return None

        def recv(self, timeout: float | None = None) -> None:
            return None

        def shutdown(self) -> None:
            return None

    _ProdDpduStub.__name__ = "DPduBus"

    with MrrCanLink("fake", interface="dpdu", bus=_ProdDpduStub()) as prod_link:
        assert prod_link._xcp_timeout(0.6) >= 1.5
        assert prod_link._xcp_timeout(2.0) == 2.0

    with MrrCanLink("fake", interface="dpdu", bus=FakeMrrBus(sw_profile="0682")) as test_link:
        assert test_link._xcp_timeout(0.6) == 0.6


# ── Issues #116, #141, #143, #144, #145: Bug A — Idempotent XCP retries ──────
def test_mrr_bug_a_xcp_read_memory_retries_on_dropped_and_short_frames() -> None:
    """#116/#141/#143/#144/#145: transient dropped SHORT_UPLOAD frames or stray short DTOs recover via safe retries."""

    class FlakyReadBus(FakeMrrBus):
        def __init__(self) -> None:
            super().__init__(sw_profile="0682", xcp_gate_open=True)
            self.drop_counts: dict[int, int] = {
                0x00801252: 2,  # drop first 2 requests at exact #144/#145 offset, succeed on 3rd
                0x001DF4D4: 1,  # drop 1st request at exact #143 offset
            }
            self.short_once: set[int] = {0x00801259}  # inject 1-byte stray `FF` once, succeed on retry
            self.seen_addrs: list[int] = []

        def _on_xcp_frame(self, data: bytes) -> None:
            if data[0] == 0xF4:
                addr = int.from_bytes(data[4:8], "big")
                self.seen_addrs.append(addr)
                if self.drop_counts.get(addr, 0) > 0:
                    self.drop_counts[addr] -= 1
                    return  # silently drop reply -> TimeoutError
                if addr in self.short_once:
                    self.short_once.remove(addr)
                    _enqueue_raw(self, MRR_XCP_RX_ID, b"\xff")
                    return
            super()._on_xcp_frame(data)

    bus = FlakyReadBus()
    expected_df = bytes(bus.dflash[0x1252 : 0x1252 + 21])
    expected_cf = bytes(bus.cflash[0x1DF4D4 : 0x1DF4D4 + 14])
    with MrrCanLink("fake", bus=bus) as link:
        link.xcp_connect_and_unlock()
        got_df = link.xcp_read_memory(0x00801252, 21, timeout=0.05, retries=3)
        assert got_df == expected_df
        assert bus.seen_addrs.count(0x00801252) == 3
        assert bus.seen_addrs.count(0x00801259) == 2

        got_cf = link.xcp_read_memory(0x001DF4D4, 14, timeout=0.05, retries=3)
        assert got_cf == expected_cf
        assert bus.seen_addrs.count(0x001DF4D4) == 2

        # Persistent drop beyond retry count MUST still raise TimeoutError
        bus.drop_counts[0x4007E000] = 5
        with pytest.raises(TimeoutError, match="4007e000"):
            link.xcp_read_memory(0x4007E000, 8, timeout=0.03, retries=2)
        assert bus.seen_addrs.count(0x4007E000) == 3


def test_mrr_bug_a_checksum_and_verify_region_retry_resyncs_mta() -> None:
    """verify_region_checksum & xcp_build_checksum reset MTA on timeout retry so post-incrementing MTA never drifts."""
    set_lang("en")

    class FlakyChecksumBus(FakeMrrBus):
        def __init__(self) -> None:
            super().__init__(sw_profile="0192", xcp_gate_open=True)
            self.drop_f3_at_mta: dict[int, int] = {0x00048400: 1}  # drop 2nd 1 KiB block once
            self.short_f3_at_mta: set[int] = {0x00048800}  # inject 1-byte stray `FF` on 3rd block once
            self.drop_f6_at_addr: dict[int, int] = {0x00048000: 1}  # drop initial SET_MTA once
            self.mta_sets: list[int] = []

        def _on_xcp_frame(self, data: bytes) -> None:
            if data[0] == 0xF6:
                addr = int.from_bytes(data[4:8], "big")
                self.mta_sets.append(addr)
                if self.drop_f6_at_addr.get(addr, 0) > 0:
                    self.drop_f6_at_addr[addr] -= 1
                    return
            if data[0] == 0xF3:
                if self.drop_f3_at_mta.get(self.xcp_mta, 0) > 0:
                    self.drop_f3_at_mta[self.xcp_mta] -= 1
                    # Simulate ECU having received F3 and post-incremented MTA while the reply frame was lost!
                    blk = int.from_bytes(data[4:8], "big")
                    self.xcp_mta = (self.xcp_mta + blk) & 0xFFFFFFFF
                    return
                if self.xcp_mta in self.short_f3_at_mta:
                    self.short_f3_at_mta.remove(self.xcp_mta)
                    blk = int.from_bytes(data[4:8], "big")
                    self.xcp_mta = (self.xcp_mta + blk) & 0xFFFFFFFF
                    _enqueue_raw(self, MRR_XCP_RX_ID, b"\xff")
                    return
            super()._on_xcp_frame(data)

    bus = FlakyChecksumBus()
    region = bytes(bus.cflash[0x00048000 : 0x00048C00])  # 3 KiB (3 blocks)
    with MrrCanLink("fake", bus=bus) as link:
        link.xcp_connect_and_unlock()
        # Must recover from dropped SET_MTA, dropped F3, AND stray 1-byte DTO on F3 (whose ECU MTA had already incremented!)
        link.verify_region_checksum(0x00048000, region, timeout=0.05, retries=3)
        assert 0x00048400 in bus.mta_sets  # MTA explicitly resynced to dropped block offset!
        assert 0x00048800 in bus.mta_sets  # MTA explicitly resynced after stray short DTO!

        # Genuine mismatch must still raise immediately without silently passing
        bad = bytearray(region)
        bad[0x400] ^= 0xFF
        with pytest.raises(RuntimeError, match="BUILD_CHECKSUM mismatch"):
            link.verify_region_checksum(0x00048000, bytes(bad), timeout=0.05, retries=3)


# ── Issues #116 & #141: Bug B — Eliminate redundant double sector read ───────
def test_mrr_bug_b_cp_and_swap_flash_eliminate_redundant_pre_sector_read(tmp_path: Path, monkeypatch) -> None:
    """#116/#141: live CP & SWaP flashing pass already-verified sectors via pre_read_sectors and never re-read `pre_*`."""
    read_calls: list[list[str]] = []
    real_fast = MrrCanLink.xcp_read_fast_regions

    def _spy_fast(self: MrrCanLink, regions: list[tuple[str, int, int]], **kw: Any):
        read_calls.append([name for name, _, _ in regions])
        return real_fast(self, regions, **kw)

    monkeypatch.setattr(MrrCanLink, "xcp_read_fast_regions", _spy_fast)

    # 1. Gen 2 (0682) CP disable: affected sectors read once (`sec_*`), NOT re-read (`pre_*`), then verified (`post_*`)
    bus_cp = FakeMrrBus(sw_profile="0682", xcp_gate_open=True)
    cp_dir = tmp_path / "cp_0682"
    res_cp = can_mrr_deactivate_cp("fake", bus=bus_cp, session_dir=cp_dir)
    assert res_cp["cp_patch_state"] == "cp_disabled"
    flat_cp = [name for batch in read_calls for name in batch]
    assert any(n.startswith("sec_") for n in flat_cp)
    assert not any(n.startswith("pre_") for n in flat_cp)
    assert any(n.startswith("post_") for n in flat_cp)
    for sec_addr, _ in MRR_PROFILES["0682"]["cp_affected_sectors"]:
        assert (cp_dir / f"backup_sector_0x{sec_addr:06X}.bin").is_file()

    # 2. Gen 2 (0771) SWaP activate: same single pre-read behavior
    read_calls.clear()
    bus_sw = FakeMrrBus(sw_profile="0771", xcp_gate_open=True)
    sw_dir = tmp_path / "swap_0771"
    res_sw = can_mrr_activate_swap("fake", bus=bus_sw, session_dir=sw_dir)
    assert res_sw["swap_patch_state"] == "swap_activated"
    flat_sw = [name for batch in read_calls for name in batch]
    assert any(n.startswith("sec_") for n in flat_sw)
    assert not any(n.startswith("pre_") for n in flat_sw)
    assert any(n.startswith("post_") for n in flat_sw)


def test_mrr_bug_b_direct_pre_read_sectors_verifies_unverified_and_skips_verified(tmp_path: Path, monkeypatch) -> None:
    """Direct xcp_flash_write_sectors(pre_read_sectors=...) still verifies unverified bytes, but skips redundant checks."""
    set_lang("en")
    prof = mrr_get_profile("0192")
    sec_addr, sec_size = prof["cp_affected_sectors"][0]
    bus = FakeMrrBus(sw_profile="0192", xcp_gate_open=True)
    orig_sec = bytes(bus.cflash[sec_addr : sec_addr + sec_size])
    target_sec = bytearray(orig_sec)
    target_sec[0x20] ^= 0xAA

    # 1. Corrupted UNVERIFIED pre_read_sectors must be caught by verify_region_checksum BEFORE backup/erase!
    corrupt_pre = bytearray(orig_sec)
    corrupt_pre[0] ^= 0xFF
    bad_bkp = tmp_path / "bad_pre"
    with MrrCanLink("fake", bus=bus) as link:
        link.xcp_connect_and_unlock()
        with pytest.raises(RuntimeError, match="BUILD_CHECKSUM mismatch"):
            link.xcp_flash_write_sectors(
                [(sec_addr, bytes(target_sec))],
                profile=prof,
                backup_dir=bad_bkp,
                pre_read_sectors={sec_addr: bytes(corrupt_pre)},
            )
    assert not (bad_bkp / f"backup_sector_0x{sec_addr:06X}.bin").exists()
    assert bytes(bus.cflash[sec_addr : sec_addr + sec_size]) == orig_sec

    # 2. Already-verified pre_read_sectors skips both `pre_*` read and redundant pre-checksum, but still runs post-checksum!
    vrc_calls: list[int] = []
    fast_names: list[str] = []
    real_vrc = MrrCanLink.verify_region_checksum
    real_fast = MrrCanLink.xcp_read_fast_regions

    def _spy_vrc(self: MrrCanLink, address: int, data: bytes, **kw: Any):
        vrc_calls.append(address)
        return real_vrc(self, address, data, **kw)

    def _spy_fast(self: MrrCanLink, regions: list[tuple[str, int, int]], **kw: Any):
        fast_names.extend(name for name, _, _ in regions)
        return real_fast(self, regions, **kw)

    monkeypatch.setattr(MrrCanLink, "verify_region_checksum", _spy_vrc)
    monkeypatch.setattr(MrrCanLink, "xcp_read_fast_regions", _spy_fast)

    good_bkp = tmp_path / "good_pre"
    with MrrCanLink("fake", bus=bus) as link:
        link.xcp_connect_and_unlock()
        link.verify_region_checksum(sec_addr, orig_sec)
        vrc_calls.clear()
        fast_names.clear()
        res = link.xcp_flash_write_sectors(
            [(sec_addr, bytes(target_sec))],
            profile=prof,
            backup_dir=good_bkp,
            pre_read_sectors={sec_addr: orig_sec},
        )
    assert res["sectors"][0]["erased_and_written"] is True
    assert res["sectors"][0]["verified"] is True
    assert (good_bkp / f"backup_sector_0x{sec_addr:06X}.bin").read_bytes() == orig_sec
    assert not any(n.startswith("pre_") for n in fast_names)
    assert any(n.startswith("post_") for n in fast_names)
    assert vrc_calls.count(sec_addr) == 1 and vrc_calls[-1] == sec_addr  # post-write verification ran freshly; pre-write was NOT repeated!


# ── Issue #124: Bug C — Post-bridge fallback wake/settle in _managed_mrr_session ──
def test_mrr_bug_c_post_bridge_fallback_wakes_slow_gateway_routing(monkeypatch) -> None:
    """#124: when J533 RAM bridge fails on ch2/ch0/ch1/ch5, native J533 fallback waits/retries wake before read_passport."""
    set_lang("en")
    probed_channels: list[int] = []

    class SilentBridgeBus:
        def send(self, msg: Any, timeout: float | None = None) -> None:
            return None

        def recv(self, timeout: float | None = None) -> None:
            return None

        def shutdown(self) -> None:
            return None

    class _FailBridge:
        def __init__(self, target_channel: int, **kw: Any) -> None:
            probed_channels.append(target_channel)
            self.bus = SilentBridgeBus()

        def __enter__(self) -> _FailBridge:
            return self

        def __exit__(self, *args: Any) -> None:
            return None

    class DelayedWakeGatewayBus(FakeMrrBus):
        def __init__(self) -> None:
            super().__init__(sw_profile="0196", xcp_gate_open=True)
            self.uds_drop_remaining = 2  # simulate J533 sub-bus router still waking for first 2 requests

        def _handle_uds(self, pdu: bytes) -> None:
            if self.uds_drop_remaining > 0:
                self.uds_drop_remaining -= 1
                return
            super()._handle_uds(pdu)

    native_bus = DelayedWakeGatewayBus()
    orig_link_init = MrrCanLink.__init__

    def _inject_native_bus(self: MrrCanLink, port: str, **kw: Any) -> None:
        if kw.get("via_gateway") and not kw.get("via_bridge") and kw.get("bus") is None:
            kw["bus"] = native_bus
        orig_link_init(self, port, **kw)

    monkeypatch.setattr(mrr_can_mod, "j533_can_bridge", lambda port, **kw: _FailBridge(**kw))
    monkeypatch.setattr(MrrCanLink, "__init__", _inject_native_bus)
    mrr_can_mod._DISCOVERED_MRR_BRIDGE_CHANNEL_BY_PORT.clear()

    res = can_mrr_read_keys(
        "test-port-124",
        interface="slcan",
        via_gateway=True,
        gateway_bridge=True,
        gateway_channel=2,
        bus=None,
    )
    assert probed_channels == [2, 0, 1, 4, 5]
    assert res["gateway_bridged"] is False
    assert res["passport"]["sw_version"] == "0196"
    assert res["ika_hex"] == native_bus.ika.hex()
    assert native_bus.uds_drop_remaining == 0


def test_mrr_bug_c_native_gateway_passport_timeout_message_bilingual() -> None:
    """Native gateway passport failure gives clear bilingual guidance mentioning J533 and KL15."""

    class SilentBus:
        def send(self, msg: Any, timeout: float | None = None) -> None:
            return None

        def recv(self, timeout: float | None = None) -> None:
            return None

        def shutdown(self) -> None:
            return None

    for lang, token in (("en", "KL15"), ("ru", "KL15")):
        set_lang(lang)
        link = MrrCanLink("fake", bus=SilentBus(), via_gateway=True, via_bridge=False)
        link.read_did = lambda did, *, timeout=1.5: (_ for _ in ()).throw(TimeoutError("no reply"))  # type: ignore[method-assign]
        with pytest.raises(RuntimeError, match=token):
            link.read_passport()


# ── Issue #141: Bug D — Block Code Flash write & 0x77E burst over native J533 routing ──
def test_mrr_bug_d_code_flash_writes_refused_without_bridge_and_fast_read_disabled(monkeypatch) -> None:
    """#141: Stock J533 routing does not forward 0x77E READY frames -> block CP/SWaP flashing immediately & disable 0x77E read."""

    class SilentBridgeBus:
        def send(self, msg: Any, timeout: float | None = None) -> None:
            return None

        def recv(self, timeout: float | None = None) -> None:
            return None

        def shutdown(self) -> None:
            return None

    class _FailBridge:
        def __init__(self, **kw: Any) -> None:
            self.bus = SilentBridgeBus()

        def __enter__(self) -> _FailBridge:
            return self

        def __exit__(self, *args: Any) -> None:
            return None

    monkeypatch.setattr(mrr_can_mod, "j533_can_bridge", lambda port, **kw: _FailBridge(**kw))
    monkeypatch.setattr(mrr_can_mod, "_probe_mrr_link_alive", lambda link: False)
    mrr_can_mod._DISCOVERED_MRR_BRIDGE_CHANNEL_BY_PORT.clear()

    # 1. All 4 Code Flash write workflows must fail fast in both EN and RU when J533 bridge fails (no 38-min read!)
    for lang, expected_tok in (("en", "0x77E"), ("ru", "0x77E")):
        set_lang(lang)
        for fn in (
            can_mrr_deactivate_cp,
            can_mrr_restore_cp_stock,
            can_mrr_activate_swap,
            can_mrr_restore_swap_stock,
        ):
            with pytest.raises(RuntimeError, match=expected_tok):
                fn(
                    "test-port-141",
                    interface="slcan",
                    via_gateway=True,
                    gateway_bridge=True,
                    gateway_channel=2,
                    bus=None,
                )

    # 2. Direct MrrCanLink.xcp_flash_write_sectors on native gateway link (via_gateway=True, via_bridge=False) also refuses
    set_lang("en")
    prof = mrr_get_profile("0192")
    sec_addr, sec_size = prof["cp_affected_sectors"][0]
    bus_gw = FakeMrrBus(sw_profile="0192", xcp_gate_open=True)
    orig_sec = bytes(bus_gw.cflash[sec_addr : sec_addr + sec_size])
    with MrrCanLink("fake", interface="slcan", bus=bus_gw, via_gateway=True, via_bridge=False) as link_gw:
        link_gw.xcp_connect_and_unlock()
        # 3. Gen 1 SLCAN over native J533 routing must NOT try 0x77E fast burst during reads!
        regs = link_gw.xcp_read_fast_regions([("probe", 0x00800000, 32)], profile=prof)
        assert len(regs[0][1]) == 32
        assert link_gw.last_read_used_fast is False

        with pytest.raises(RuntimeError, match="0x77E"):
            link_gw.xcp_flash_write_sectors([(sec_addr, orig_sec)], profile=prof)


def test_mrr_xcp_request_recycles_dpdu_tx_and_holds_during_sram_exec() -> None:
    """Long D-PDU XCP reads (#141/#143) must invoke bus.maybe_recycle_tx() so VCI TX CoP tables never overflow."""

    class RecycleTrackingMrrBus(FakeMrrBus):
        def __init__(self) -> None:
            super().__init__(sw_profile="0771", xcp_gate_open=True)
            self.recycle_checks = 0
            self.recycle_during_ptr48 = False

        def maybe_recycle_tx(self) -> None:
            self.recycle_checks += 1
            ptr = bytes(self.sram.get(0x40000748 + i, 0) for i in range(4))
            sent = bytes(self.sram.get(0x40068C08 + i, 0) for i in range(4))
            ptr48 = bytes(self.sram.get(0x40000048 + i, 0) for i in range(4))
            if ptr != b"\x00\x00\x00\x00" or sent != b"\x00\x00\x00\x00" or ptr48 != b"\x00\x00\x00\x00":
                self.recycle_during_ptr48 = True

    bus = RecycleTrackingMrrBus()
    with MrrCanLink("fake", interface="dpdu", bus=bus) as link:
        link.xcp_connect_and_unlock()
        before = bus.recycle_checks
        data = link.xcp_read_memory(0x00800000, 35)
        assert len(data) == 35
        assert bus.recycle_checks >= before + 5

        prof = mrr_get_profile("0771")
        link.xcp_configure_sram_exec(True, profile=prof)
        assert bus.recycle_during_ptr48 is False


def test_mrr_issue_116_gen2_0780_user_stack_layout_and_tlb1_flash_driver(tmp_path: Path) -> None:
    """#116: Gen 2 (MPC5675K 0682/X720/0771/0780) User Stack is 0x4007A000..0x4007BFFF and TLB1 entries are 0x12/0x13."""
    for sw in ("0682", "X720", "0771", "0780"):
        prof = mrr_get_profile(sw)
        assert prof["user_stack_canary_addr"] == 0x4007A000
        assert prof["flash_driver_addr"] == 0x4007C000
        assert prof["flash_driver_lower_phys"] == MRR_GEN2_FLASH_DRIVER_LOWER_PHYS == 0x40068000
        assert prof["flash_driver_upper_phys"] == MRR_GEN2_FLASH_DRIVER_UPPER_PHYS == 0x4006A000
        assert prof["ram_safe_end"] == 0x4007E000

    # Verify MPC5675K flash sector write driver maps virtual 0x4007C000/0x4007E000 to free physical pages.
    drv_5675k = mrr_build_flash_sector_write_driver(
        mcu="MPC5675K",
        sbc_last_tb_addr=0x40017C90,
        dto_buffer_addr=0x4001AA3C,
    )
    assert bytes.fromhex("7062e012") in drv_5675k
    assert bytes.fromhex("7062e013") in drv_5675k
    assert bytes.fromhex("7062e019") not in drv_5675k
    assert bytes.fromhex("7062e01a") not in drv_5675k
    assert bytes.fromhex("70d0c037") in drv_5675k  # MAS3 RPN = 0x40068000, perms = 0x37 during exec
    assert bytes.fromhex("70d4c037") in drv_5675k  # MAS3 RPN = 0x4006A000, perms = 0x37 during exec
    assert bytes.fromhex("70d8c00f") in drv_5675k  # MAS3 RPN = 0x4007C000, perms = 0x0F on restore
    assert bytes.fromhex("70bcc030") in drv_5675k  # MAS2 EPN = 0x4007E000, WIMGE = 0x30 on restore
    assert bytes.fromhex("70dcc00f") in drv_5675k  # MAS3 RPN = 0x4007E000, perms = 0x0F on restore

    class StackGuardMrr0780Bus(FakeMrrBus):
        def __init__(self) -> None:
            self.user_stack_writes: list[tuple[int, int]] = []
            super().__init__(sw_profile="0780", xcp_gate_open=True)
            # Populate real 0780 Os_InitUserStackAndData (0x00057E3C) user stack canary & guard in 0x4007A000..0x4007BFFF
            self._write_mem(0x4007A000, bytes.fromhex("5a5aa5a5a5a55a5a"))
            for guard_addr in range(0x4007A64C, 0x4007A66C, 4):
                self._write_mem(guard_addr, guard_addr.to_bytes(4, "big"))
            self._write_mem(0x4007BFFC, bytes.fromhex("feeecafe"))
            self.user_stack_writes.clear()

        def _write_mem(self, address: int, data: bytes) -> None:
            if max(address, 0x4007A000) < min(address + len(data), 0x4007C000):
                self.user_stack_writes.append((address, len(data)))
            super()._write_mem(address, data)

    bus = StackGuardMrr0780Bus()
    bus.user_stack_writes.clear()
    res = can_mrr_deactivate_cp("fake", bus=bus, session_dir=tmp_path / "cp_0780")
    assert res["cp_patch_state"] == "cp_disabled"
    assert bus.user_stack_writes == []
    assert res["flash_result"]["user_stack_canary_before"] == "5a5aa5a5a5a55a5a"
    assert res["flash_result"]["user_stack_canary_after"] == "5a5aa5a5a5a55a5a"


# ── Issues #174/#178/#201/#202/#209/#211: MPC5675K Gen 2 SRAM & TLB1[0x04] layout ──
@pytest.mark.parametrize("sw", ["0682", "X720", "0771", "0780"])
def test_mrr_issues_174_178_209_gen2_tlb1_04_sram_layout_and_safe_r31_hook(tmp_path: Path, sw: str) -> None:
    """#174/#178/#201/#202/#209/#211: MPC5675K Gen 2 uses unused TLB1[0x04] (0x40060000..0x40061FFF, 8 KiB, tsz=0x03),
    free SRAM 0x40060000/60100/60700/60800, and r31_base=0x40000700 (ptr=0x40000748, sentinel=0x40068C08 in unused
    TLB1[0x08]), leaving system stack (0x40000048), OS SRAM (0x40038000..0x40039FFF), and the live 40-element radar
    track array in TLB1[0x15] (0x40053410..0x4005FFFF across 0682/X720/0771/0780) completely untouched."""
    # 1. All 4 MPC5675K profiles must use TLB1[0x04] and Gen 2 free-SRAM addresses inside 0x40060000..0x40061FFF
    for g2_sw in ("0682", "X720", "0771", "0780"):
        p = mrr_get_profile(g2_sw)
        assert p["tlb1_sram_entry"] == 0x04
        assert p["driver_control_addr"] == MRR_GEN2_DRIVER_CONTROL == 0x40060000
        assert p["driver_address"] == MRR_GEN2_DRIVER_ADDRESS == 0x40060100
        assert p["flash_stage_buffer_addr"] == MRR_GEN2_FLASH_STAGE_BUFFER == 0x40060700
        assert p["flash_sector_driver_addr"] == MRR_GEN2_FLASH_SECTOR_DRIVER_ADDR == 0x40060800

    # Verify sentinel address math: (0x40060000 + 8 + ((0x40000700 * 20) & 0xFFFFFFFF)) & 0xFFFFFFFF == 0x40068C08
    expected_ptr_addr = MRR_GEN2_MMU_R31_BASE + 0x48
    expected_sentinel_addr = (
        MRR_GEN2_DRIVER_CONTROL + 8 + ((MRR_GEN2_MMU_R31_BASE * 20) & 0xFFFFFFFF)
    ) & 0xFFFFFFFF
    assert expected_ptr_addr == 0x40000748
    assert expected_sentinel_addr == 0x40068C08

    # 2. Verify Gen 2 TLB1[0x04] descriptor layout (exec and non-exec, plus custom r31_base)
    prof = mrr_get_profile(sw)
    desc_exec = mrr_build_tlb1_0b_descriptor(
        True,
        mmu_load_single_entry=int(prof["mmu_load_single_entry"]),
        tlb1_entry=0x04,
        driver_control_addr=MRR_GEN2_DRIVER_CONTROL,
    )
    assert len(desc_exec) == 0x68
    assert desc_exec[0x00:0x04] == b"\xff\x00\x00\x00"
    assert int.from_bytes(desc_exec[0x04:0x08], "big") == MRR_GEN2_MMU_R31_BASE == 0x40000700
    assert desc_exec[0x0C:0x10] == bytes([0x02, 0x04, 0x00, 0x03])  # tsz == 0x03 (8 KiB) matching stock TLB1[0x04]
    assert desc_exec[0x10:0x14] == bytes([0x30, 0x00, 0x00, 0x00])
    assert int.from_bytes(desc_exec[0x14:0x18], "big") == 0x00000037
    assert int.from_bytes(desc_exec[0x18:0x1C], "big") == 0x40060000  # EPN
    assert int.from_bytes(desc_exec[0x1C:0x20], "big") == 0x40060000  # RPN
    assert int.from_bytes(desc_exec[0x64:0x68], "big") == int(prof["mmu_load_single_entry"])

    desc_noexec = mrr_build_tlb1_0b_descriptor(
        False,
        mmu_load_single_entry=int(prof["mmu_load_single_entry"]),
        tlb1_entry=0x04,
        driver_control_addr=MRR_GEN2_DRIVER_CONTROL,
        r31_base=0x40000800,
    )
    assert int.from_bytes(desc_noexec[0x04:0x08], "big") == 0x40000800
    assert int.from_bytes(desc_noexec[0x14:0x18], "big") == 0x00000007

    # Legacy TLB1[0x15] / TLB1[0x14] entries still resolve to 0x40040000 / 0x40020000 with tsz == 0x07
    desc_15 = mrr_build_tlb1_0b_descriptor(True, tlb1_entry=0x15)
    assert desc_15[0x0C:0x10] == bytes([0x02, 0x15, 0x00, 0x07])
    assert int.from_bytes(desc_15[0x18:0x1C], "big") == 0x40040000
    desc_14 = mrr_build_tlb1_0b_descriptor(True, tlb1_entry=0x14)
    assert desc_14[0x0C:0x10] == bytes([0x02, 0x14, 0x00, 0x07])
    assert int.from_bytes(desc_14[0x18:0x1C], "big") == 0x40020000

    # 3. Verify Gen 2 parameterized drivers embed 0x40060000 / 0x40060060 / 0x40060700 / 0x40060804
    #    (never Gen 1 0x40039800 / 0x40058000 or old overlapping 0x40057000) and fit strictly inside TLB1[0x04]
    fr_g2 = mrr_build_fast_read_ram_driver(
        dto_buffer_addr=int(prof["xcp_dto_buffer"]),
        driver_control_addr=MRR_GEN2_DRIVER_CONTROL,
    )
    fw_g2 = mrr_build_fast_write_ram_driver(
        sbc_last_tb_addr=int(prof["sbc_last_tb_addr"]),
        dto_buffer_addr=int(prof["xcp_dto_buffer"]),
        driver_control_addr=MRR_GEN2_DRIVER_CONTROL,
    )
    fs_g2 = mrr_build_flash_sector_write_driver(
        mcu=prof["mcu"],
        sbc_last_tb_addr=int(prof["sbc_last_tb_addr"]),
        dto_buffer_addr=int(prof["xcp_dto_buffer"]),
        driver_control_addr=MRR_GEN2_DRIVER_CONTROL,
        sector_driver_addr=MRR_GEN2_FLASH_SECTOR_DRIVER_ADDR,
        stage_buffer_addr=MRR_GEN2_FLASH_STAGE_BUFFER,
    )
    assert MRR_GEN2_DRIVER_CONTROL + 0x70 <= MRR_GEN2_DRIVER_ADDRESS
    assert MRR_GEN2_DRIVER_ADDRESS + len(fw_g2) <= MRR_GEN2_FLASH_STAGE_BUFFER
    assert MRR_GEN2_FLASH_STAGE_BUFFER + 64 <= MRR_GEN2_FLASH_SECTOR_DRIVER_ADDR
    assert MRR_GEN2_FLASH_SECTOR_DRIVER_ADDR + len(fs_g2) <= 0x40062000

    b_wd = _VleBuilder()
    b_wd.li32(3, MRR_GEN2_DRIVER_CONTROL + 0x60)
    wd_ctrl_seq = b_wd.finish()
    b_cb = _VleBuilder()
    b_cb.li32(24, MRR_GEN2_FLASH_SECTOR_DRIVER_ADDR + 4)
    wd_cb_seq = b_cb.finish()
    b_stage_g2 = _VleBuilder()
    b_stage_g2.li32(6, MRR_GEN2_FLASH_STAGE_BUFFER)
    stage_g2_seq = b_stage_g2.finish()
    b_stage_g1 = _VleBuilder()
    b_stage_g1.li32(6, MRR_FLASH_STAGE_BUFFER)
    stage_g1_seq = b_stage_g1.finish()
    for drv in (fr_g2, fw_g2, fs_g2):
        assert bytes.fromhex("73e8e0061fff0000") in drv
        assert bytes.fromhex("73e8e0041fff9800") not in drv
        assert bytes.fromhex("73e8e0051fff7000") not in drv
    assert fw_g2.count(wd_ctrl_seq) == 2
    assert fs_g2.count(wd_ctrl_seq) == 2
    assert wd_cb_seq in fs_g2
    assert fs_g2.count(stage_g2_seq) == 3
    assert stage_g1_seq not in fs_g2

    # 4. Live CP flash on Gen 2 with guarded bus verifying forbidden areas are never written and hook words are restored
    orig_canary_48 = bytes.fromhex("a1b2c3d4")
    orig_ptr_748 = bytes.fromhex("11223344")
    orig_sentinel_68c08 = bytes.fromhex("55667788")
    orig_os_38000 = bytes.fromhex("cafebabedeadbeef")
    orig_os_39800 = bytes.fromhex("feedface12345678")
    orig_track_sentinel = bytes.fromhex("80000000")

    class GuardedGen2Bus(FakeMrrBus):
        def __init__(self) -> None:
            self.forbidden_writes: list[tuple[int, int]] = []
            self.mmu_dispatch_snapshots: list[tuple[bytes, bytes, bytes]] = []
            super().__init__(sw_profile=sw, xcp_gate_open=True)
            self._write_mem(0x40000048, orig_canary_48)
            self._write_mem(0x40038000, orig_os_38000)
            self._write_mem(0x40039800, orig_os_39800)
            self._write_mem(0x40000748, orig_ptr_748)
            self._write_mem(0x40068C08, orig_sentinel_68c08)
            # Live radar track-array sub-object sentinels from #211 (0682), #202/#209 (0771), #201 (0780) + old stage buf
            for track_addr in (0x40057430, 0x400574A8, 0x400574C8, 0x40058000):
                self._write_mem(track_addr, orig_track_sentinel)
            self.forbidden_writes.clear()

        def _write_mem(self, address: int, data: bytes) -> None:
            end = address + len(data)
            # System stack canary 0x40000000..0x40000664, live OS SRAM 0x40038000..0x40039FFF,
            # radar tracks 0x40053410..0x4005FFFF, and streamed writes to KS/NvM 0x4007C000..0x4007DFFF.
            if max(address, 0x40000000) < min(end, 0x40000664):
                self.forbidden_writes.append((address, len(data)))
            if max(address, 0x40038000) < min(end, 0x4003A000):
                self.forbidden_writes.append((address, len(data)))
            if max(address, 0x40053410) < min(end, 0x40060000):
                self.forbidden_writes.append((address, len(data)))
            if len(data) >= 64 and max(address, 0x4007C000) < min(end, 0x4007E000):
                self.forbidden_writes.append((address, len(data)))
            super()._write_mem(address, data)

        def _emulate_synch_dispatch(self) -> None:
            synch_slot = int(self.profile.get("xcp_synch_slot") or 0)
            target_fn = int.from_bytes(self._read_mem(synch_slot, 4), "big") if synch_slot else 0
            if target_fn == int(self.profile["mmu_dispatch_wrapper"]):
                self.mmu_dispatch_snapshots.append(
                    (
                        self._read_mem(0x40000748, 4),
                        self._read_mem(0x40068C08, 4),
                        self._read_mem(MRR_GEN2_DRIVER_CONTROL + 8, 0x68),
                    )
                )
            super()._emulate_synch_dispatch()

    bus = GuardedGen2Bus()
    res = can_mrr_deactivate_cp("fake", bus=bus, session_dir=tmp_path / f"cp_{sw}")
    assert res["cp_patch_state"] == "cp_disabled"
    assert bus.forbidden_writes == []
    assert bus._read_mem(0x40000048, 4) == orig_canary_48
    assert bus._read_mem(0x40038000, 8) == orig_os_38000
    assert bus._read_mem(0x40039800, 8) == orig_os_39800
    for track_addr in (0x40057430, 0x400574A8, 0x400574C8, 0x40058000):
        assert bus._read_mem(track_addr, 4) == orig_track_sentinel
    # Hook locations MUST have been actively written during every MMU enable & disable dispatch
    # (sec_* fast-read + orig_drv_* fast-read + flash write + post_* fast-read = 8 dispatches), then restored!
    assert len(bus.mmu_dispatch_snapshots) == 8
    for ptr_snap, sent_snap, desc_snap in bus.mmu_dispatch_snapshots:
        assert int.from_bytes(ptr_snap, "big") == MRR_GEN2_DRIVER_CONTROL + 0x14 == 0x40060014
        assert sent_snap == b"\xff\x00\x00\x00"
        assert desc_snap[0x0C:0x10] == bytes([0x02, 0x04, 0x00, 0x03])
        assert int.from_bytes(desc_snap[0x18:0x1C], "big") == 0x40060000
    assert bus._read_mem(0x40000748, 4) == orig_ptr_748
    assert bus._read_mem(0x40068C08, 4) == orig_sentinel_68c08
    assert all(sec["verify_mode"] == "full_readback" for sec in res["flash_result"]["sectors"])

    # Gen 2 fast-read now uses 0x77E burst over native SLCAN without touching forbidden SRAM,
    # while D-PDU & native-gateway links remain on standard SHORT_UPLOAD.
    with MrrCanLink("fake", interface="slcan", bus=bus, sw_profile=sw) as link:
        link.xcp_connect_and_unlock()
        regs = link.xcp_read_fast_regions([("dflash0", 0x00800000, 32)], profile=prof)
        assert regs[0][1] == bytes(bus.dflash[:32])
        assert link.last_read_used_fast is True
    assert bus.forbidden_writes == []
    assert bus._read_mem(0x40000748, 4) == orig_ptr_748
    assert bus._read_mem(0x40068C08, 4) == orig_sentinel_68c08

    with MrrCanLink("fake", interface="dpdu", bus=bus, sw_profile=sw) as link_dpdu:
        link_dpdu.xcp_connect_and_unlock()
        regs_d = link_dpdu.xcp_read_fast_regions([("dflash0", 0x00800000, 32)], profile=prof)
        assert regs_d[0][1] == bytes(bus.dflash[:32])
        assert link_dpdu.last_read_used_fast is False


def test_mrr_stream_ignores_spurious_ready_without_cleanup_desync(tmp_path: Path) -> None:
    """A malformed delayed READY must not abort the stream and turn cleanup XCP commands into payload."""

    class SpuriousReadyBus(FakeMrrBus):
        def __init__(self) -> None:
            super().__init__(sw_profile="0682", xcp_gate_open=True)
            self.ready_count = 0
            self.injected = False

        def _enqueue_frame(self, arb_id: int, data: bytes) -> None:
            super()._enqueue_frame(arb_id, data)
            if arb_id == MRR_FAST_CAN_ID:
                self.ready_count += 1
                if self.ready_count == 7:
                    self.injected = True
                    super()._enqueue_frame(
                        arb_id,
                        (0x4006022C).to_bytes(4, "big") + bytes(data[4:8]),
                    )

    bus = SpuriousReadyBus()
    prof = mrr_get_profile("0682")
    original_synch = bus._read_mem(int(prof["xcp_synch_slot"]), 4)
    res = can_mrr_deactivate_cp("fake", bus=bus, session_dir=tmp_path / "cp_spurious_ready")
    assert res["cp_patch_state"] == "cp_disabled"
    assert bus.injected is True
    assert bus._read_mem(int(prof["xcp_synch_slot"]), 4) == original_synch


def test_mrr_gen2_cp_reset_uses_auth_success_state_and_rejects_failure() -> None:
    """Gen 2 trigger=1 only waits; AuthSuccess must be selected explicitly with trigger=0."""
    bus = FakeMrrBus(sw_profile="0682", cp_counter=0x0020, xcp_gate_open=True)
    prof = mrr_get_profile("0682")
    trigger_addr = int(prof["sram_auth_success_trigger_addr"])
    state_addr = int(prof["sram_ks_state_addr"])
    bus._write_mem(trigger_addr, (1).to_bytes(4, "big"))
    assert bus.cp_counter == 0x0020

    res = can_mrr_reset_cp_counter("fake", bus=bus, reset_after=False)
    assert res["sram_counter_after"] == 0
    assert res["status_after"]["cp_counter"] == 0
    assert bus._read_mem(state_addr, 4) == b"\x00" * 4
    assert bus._read_mem(trigger_addr, 4) == (1).to_bytes(4, "big")

    class DelayedLink:
        def __init__(self) -> None:
            self.bus = type("FakeBus", (), {"__module__": "tests.fake"})()
            self.counter = 0x0020
            self.counter_reads = 0
            self.state = 0
            self.trigger = 0
            self.pending = False
            self.write_order: list[str] = []

        def xcp_write_ram(self, address: int, data: bytes, **_kw) -> bytes:
            if address == trigger_addr:
                self.write_order.append("trigger")
                self.trigger = int.from_bytes(data, "big")
            elif address == state_addr:
                self.write_order.append("state")
                self.state = int.from_bytes(data, "big")
            if self.state == int(prof["sram_ks_auth_success_fn"]) and self.trigger == 0:
                self.pending = True
            return data

        def xcp_read_memory(self, address: int, size: int) -> bytes:
            if address == int(prof["sram_cp_counter_addr"]):
                self.counter_reads += 1
                if self.pending and self.counter_reads >= 20:
                    self.counter = 0
                    self.pending = False
                return self.counter.to_bytes(2, "big")
            value = self.state if address == state_addr else self.trigger
            return value.to_bytes(4, "big")

    delayed = DelayedLink()
    assert mrr_can_mod._mrr_reset_cp_counter_via_ks(delayed, prof) == 0
    assert delayed.counter_reads >= 20
    assert delayed.write_order[:2] == ["state", "trigger"]

    class StubbornKsBus(FakeMrrBus):
        def _rebuild_dflash(self) -> None:
            self.cp_counter = 0x0020
            super()._rebuild_dflash()

    with pytest.raises(RuntimeError, match="03DE"):
        can_mrr_reset_cp_counter(
            "fake",
            bus=StubbornKsBus(sw_profile="0682", cp_counter=0x0020, xcp_gate_open=True),
            reset_after=False,
        )


# ── Issues #180 (2Q0907572M) & #183 (2Q0907572AC): Non-Bosch radar platform gate ──
@pytest.mark.parametrize(
    ("pn_bytes", "sw_bytes", "sys_bytes", "odx_bytes"),
    [
        (b"2Q0907572M ", b"0372", b"ACC BOSCH MQB", b"EV_ACCBOSCHVW376"),
        (b"2Q0907572AC", b"0396", b"ACC CONTI    ", b"EV_ACCMRRCONTIVW376"),
    ],
)
def test_mrr_issues_180_183_non_bosch_2q0_radar_blocked_cleanly_without_login_24085(
    monkeypatch,
    pn_bytes: bytes,
    sw_bytes: bytes,
    sys_bytes: bytes,
    odx_bytes: bytes,
) -> None:
    """#180/#183: 2Q0 radars fail cleanly with bilingual error on XCP/flash ops without trying Login 24085 or bridge scan,
    while UDS-only status and SWaP status reads continue to work."""
    pn_str = pn_bytes.decode("ascii").strip()

    class NonBosch2Q0Bus(FakeMrrBus):
        def __init__(self) -> None:
            super().__init__(sw_profile="0780", xcp_gate_open=False)
            self.uds_sids_seen: list[bytes] = []
            self.xcp_frames_seen: list[bytes] = []

        def _handle_uds(self, pdu: bytes) -> None:
            self.uds_sids_seen.append(bytes(pdu))
            if pdu[:3] == b"\x22\xf1\x87":
                self._enqueue_isotp(MRR_UDS_RX_ID, b"\x62\xf1\x87" + pn_bytes)
                return
            if pdu[:3] == b"\x22\xf1\x89":
                self._enqueue_isotp(MRR_UDS_RX_ID, b"\x62\xf1\x89" + sw_bytes)
                return
            if pdu[:3] == b"\x22\xf1\x91":
                self._enqueue_isotp(MRR_UDS_RX_ID, b"\x62\xf1\x91" + pn_bytes)
                return
            if pdu[:3] == b"\x22\xf1\x97":
                self._enqueue_isotp(MRR_UDS_RX_ID, b"\x62\xf1\x97" + sys_bytes)
                return
            if pdu[:3] == b"\x22\xf1\x9e":
                self._enqueue_isotp(MRR_UDS_RX_ID, b"\x62\xf1\x9e" + odx_bytes)
                return
            if pdu[:2] in (b"\x27\x03", b"\x27\x04"):
                self._enqueue_isotp(MRR_UDS_RX_ID, b"\x7f\x27\x35")
                return
            super()._handle_uds(pdu)

        def _on_xcp_frame(self, data: bytes) -> None:
            self.xcp_frames_seen.append(bytes(data))
            super()._on_xcp_frame(data)

    # 1. Direct CAN: all XCP/flash workflows fail cleanly in RU and EN without sending 27 03/04 (Login 24085) or XCP
    for lang, expected_tok in (("ru", "неподдерживаемой платформе"), ("en", "unsupported radar platform")):
        set_lang(lang)
        for fn, extra_kw in (
            (can_mrr_read_keys, {}),
            (can_mrr_read_keys, {"sw_profile": "0780"}),  # even with manual override!
            (can_mrr_read_memory, {"region": "dflash"}),
            (can_mrr_deactivate_cp, {}),
            (can_mrr_restore_cp_stock, {}),
            (can_mrr_activate_swap, {}),
            (can_mrr_restore_swap_stock, {}),
        ):
            bus = NonBosch2Q0Bus()
            with pytest.raises(RuntimeError, match=f"{pn_str}.*{expected_tok}"):
                fn("fake", bus=bus, **extra_kw)
            assert not any(p[:2] in (b"\x27\x03", b"\x27\x04") for p in bus.uds_sids_seen)
            assert not any(p[:3] == b"\x2e\x09\x02" for p in bus.uds_sids_seen)
            assert bus.xcp_frames_seen == []

    # 2. Gateway pre-check: aborts BEFORE j533_can_bridge is ever opened (0 bridge channel scans, 0 Login 24085)
    set_lang("en")
    gw_bus = NonBosch2Q0Bus()
    bridge_called: list[int] = []
    orig_link_init = MrrCanLink.__init__

    def _inject_2q0_native(self: MrrCanLink, port: str, **kw: Any) -> None:
        if kw.get("via_gateway") and not kw.get("via_bridge") and kw.get("bus") is None:
            kw["bus"] = gw_bus
        orig_link_init(self, port, **kw)

    def _forbid_bridge(port: str, **kw: Any) -> Any:
        bridge_called.append(int(kw.get("target_channel", -1)))
        raise AssertionError("j533_can_bridge must NOT be opened for a non-Bosch 2Q0 radar!")

    monkeypatch.setattr(mrr_can_mod, "j533_can_bridge", _forbid_bridge)
    monkeypatch.setattr(MrrCanLink, "__init__", _inject_2q0_native)
    with pytest.raises(RuntimeError, match=f"{pn_str}.*unsupported radar platform"):
        can_mrr_read_keys(
            "test-port-2q0",
            interface="slcan",
            via_gateway=True,
            gateway_bridge=True,
            gateway_channel=2,
            bus=None,
        )
    assert bridge_called == []
    assert not any(p[:2] in (b"\x27\x03", b"\x27\x04") for p in gw_bus.uds_sids_seen)
    assert gw_bus.xcp_frames_seen == []
    monkeypatch.undo()

    # 3. UDS-only status & SWaP status remain allowed (never blocked!)
    uds_bus = NonBosch2Q0Bus()
    st = can_mrr_status("fake", bus=uds_bus)
    assert st["passport"]["part_number"] == pn_str
    assert st["officially_supported"] is False
    assert st["support_warning_tone"] == "warn"

    sw_st = can_mrr_swap_status("fake", bus=uds_bus)
    assert sw_st["passport"]["part_number"] == pn_str
    assert "swap_uds" in sw_st


# ── Bosch MRR 5Q0 907 572 K (`EV_ACCMRRBoschVW372`) support classification ──
def test_mrr_5q0907572k_ev_accmrrboschvw372_recognized_as_bosch_mrr(tmp_path: Path) -> None:
    """5Q0 907 572 K reports ASAM/ODX `EV_ACCMRRBoschVW372` and must be classified as Bosch MRR (not alien platform)."""
    for ident_in in (
        {
            "part_number": "5Q0907572K",
            "sw_version": "0650",
            "system_name": "ACC BOSCHVIEW",
            "asam_odx": "EV_ACCMRRBoschVW372",
        },
        [
            {"did": "F187", "value": "5Q0907572K"},
            {"did": "F189", "value": "0650"},
            {"did": "F197", "value": "ACC BOSCHVIEW"},
            {"did": "F19E", "value": "EV_ACCMRRBoschVW372"},
        ],
        {
            "part_number": "",
            "sw_version": "0650",
            "system_name": "",
            "asam_odx": "EV_ACCMRRBoschVW372",
        },
    ):
        sup = mrr_support_info(ident_in)
        assert sup["bosch_family"] is True
        assert sup["verified"] is False
        assert sup["tone"] == "info"
        assert sup["warning"] is not None

    # Live read-only XCP memory dump must NOT be blocked by _require_bosch_mrr_platform
    class Bosch372Bus(FakeMrrBus):
        def _handle_uds(self, pdu: bytes) -> None:
            if pdu[:3] == b"\x22\xf1\x87":
                self._enqueue_isotp(MRR_UDS_RX_ID, b"\x62\xf1\x875Q0907572K ")
                return
            if pdu[:3] == b"\x22\xf1\x89":
                self._enqueue_isotp(MRR_UDS_RX_ID, b"\x62\xf1\x890650")
                return
            if pdu[:3] == b"\x22\xf1\x91":
                self._enqueue_isotp(MRR_UDS_RX_ID, b"\x62\xf1\x915Q0907572K ")
                return
            if pdu[:3] == b"\x22\xf1\x97":
                self._enqueue_isotp(MRR_UDS_RX_ID, b"\x62\xf1\x97ACC BOSCHVIEW")
                return
            if pdu[:3] == b"\x22\xf1\x9e":
                self._enqueue_isotp(MRR_UDS_RX_ID, b"\x62\xf1\x9eEV_ACCMRRBoschVW372")
                return
            super()._handle_uds(pdu)

    bus = Bosch372Bus(sw_profile="0771", xcp_gate_open=True)
    st = can_mrr_status("fake", bus=bus)
    assert st["support_warning_tone"] == "info"
    assert st["officially_supported"] is False

    rd = can_mrr_read_memory("fake", region="dflash", session_dir=tmp_path / "mrr_372", bus=bus)
    assert rd["passport"]["part_number"] == "5Q0907572K"
    assert rd["passport"]["asam_odx"] == "EV_ACCMRRBoschVW372"
    assert rd["regions"][0]["length"] == 65536


# ── Issue #202: SW 0771 XCP DOWNLOAD MTA-resync retries & xcp_r3_arg_state restore ──
def test_mrr_issue_202_xcp_write_ram_retries_with_mta_resync_and_restores_r3_arg_state() -> None:
    """#202: `xcp_write_ram_unchecked` retries dropped `0xF0` DOWNLOAD chunks with MTA re-sync (preventing +6 B drift),
    and `xcp_configure_sram_exec` saves/restores `xcp_r3_arg_state` immediately on both success and failure."""
    prof = mrr_get_profile("0771")
    drv_addr = int(prof["driver_address"])  # 0x40060100
    fail_addr = drv_addr + 0x3B4  # 0x400604B4
    tx_drop_addr = drv_addr + 0x3CC  # 0x400604CC
    sentinel_addr = 0x40068C08
    ram_end = int(prof["ram_safe_end"])
    r3_arg_state = int(prof["xcp_r3_arg_state"])  # 0x4001AA64
    fast_wr_drv = mrr_build_fast_write_ram_driver(
        sbc_last_tb_addr=int(prof["sbc_last_tb_addr"]),
        dto_buffer_addr=int(prof["xcp_dto_buffer"]),
        driver_control_addr=int(prof["driver_control_addr"]),
    )
    # Confirm exact #202 sequence (`780000c57f03`) is present inside fast_wr_drv (shifted +4 B by 0x40 stack frame fix)
    assert fast_wr_drv[0x3B8 : 0x3BE] == bytes.fromhex("780000c57f03")

    # 1. Verify Gen 2 0771 descriptor layout (`0x68` bytes, 0x000599DC at +0x64, leaves ctrl+0x70 untouched)
    desc = mrr_build_tlb1_0b_descriptor(
        True,
        mmu_load_single_entry=int(prof["mmu_load_single_entry"]),
        tlb1_entry=int(prof["tlb1_sram_entry"]),
        driver_control_addr=int(prof["driver_control_addr"]),
    )
    assert len(desc) == 0x68
    assert desc[0x0C:0x10] == bytes([0x02, 0x04, 0x00, 0x03])
    assert int.from_bytes(desc[0x64:0x68], "big") == 0x000599DC

    class FlakyDownloadAndHookBus(FakeMrrBus):
        def __init__(self) -> None:
            super().__init__(sw_profile="0771", xcp_gate_open=True)
            # Simulate lost DTO ACK AFTER ECU applied DOWNLOAD + post-incremented MTA at +0x3B4
            self.drop_dto_after_write: dict[int, int] = {fail_addr: 2}
            # Simulate lost TX frame BEFORE ECU received DOWNLOAD (MTA unchanged) at another 6-byte aligned offset
            self.drop_tx_before_write: dict[int, int] = {tx_drop_addr: 1}
            self.mta_sets: list[int] = []
            self.fail_synch_once = False
            self.seen_r3_during_synch: list[bytes] = []

        def _on_xcp_frame(self, data: bytes) -> None:
            cmd = data[0]
            if cmd == 0xF6:
                self.mta_sets.append(int.from_bytes(data[4:8], "big"))
            elif cmd == 0xF0:
                cur_mta = self.xcp_mta
                if self.drop_dto_after_write.get(cur_mta, 0) > 0:
                    self.drop_dto_after_write[cur_mta] -= 1
                    n = data[1]
                    self._write_mem(cur_mta, data[2 : 2 + n])
                    self.xcp_mta = (cur_mta + n) & 0xFFFFFFFF
                    return  # drop 0xFF DTO ACK after ECU already incremented MTA!
                if self.drop_tx_before_write.get(cur_mta, 0) > 0:
                    self.drop_tx_before_write[cur_mta] -= 1
                    return  # drop TX frame completely (MTA unchanged)
            elif cmd == 0xFC:
                self.seen_r3_during_synch.append(self._read_mem(r3_arg_state, 8))
                if self.fail_synch_once:
                    self.fail_synch_once = False
                    return  # simulate TimeoutError on FC 00
            super()._on_xcp_frame(data)

    bus = FlakyDownloadAndHookBus()
    orig_r3 = bytes.fromhex("1122334455667788")
    orig_ptr = bytes.fromhex("a1b2c3d4")
    orig_sent = bytes.fromhex("55667788")
    orig_after_desc = bytes.fromhex("deadbeef")
    bus._write_mem(r3_arg_state, orig_r3)
    bus._write_mem(MRR_GEN2_MMU_R31_BASE + 0x48, orig_ptr)
    bus._write_mem(sentinel_addr, orig_sent)
    bus._write_mem(MRR_GEN2_DRIVER_CONTROL + 0x70, orig_after_desc)

    with MrrCanLink("fake", bus=bus, sw_profile="0771") as link:
        link.xcp_connect_and_unlock()

        # 2. xcp_configure_sram_exec writes arg_state for FC 00 and restores it immediately on success
        link.xcp_configure_sram_exec(True, profile=prof)
        expected_arg_state = (0).to_bytes(4, "big") + (MRR_GEN2_DRIVER_CONTROL + 8).to_bytes(4, "big")
        assert bus.seen_r3_during_synch == [expected_arg_state]
        assert bus._read_mem(r3_arg_state, 8) == orig_r3
        assert bus._read_mem(MRR_GEN2_MMU_R31_BASE + 0x48, 4) == orig_ptr
        assert bus._read_mem(sentinel_addr, 4) == orig_sent
        assert bus._read_mem(MRR_GEN2_DRIVER_CONTROL + 0x70, 4) == orig_after_desc

        # 3. xcp_configure_sram_exec also restores r3_arg_state, ptr, and sentinel if FC 00 times out
        bus.fail_synch_once = True
        with pytest.raises(TimeoutError, match="fc00"):
            link.xcp_configure_sram_exec(True, profile=prof)
        assert bus._read_mem(r3_arg_state, 8) == orig_r3
        assert bus._read_mem(MRR_GEN2_MMU_R31_BASE + 0x48, 4) == orig_ptr
        assert bus._read_mem(sentinel_addr, 4) == orig_sent

        # 4. Full fast_wr_drv upload recovers from both dropped DTO ACK (post-incremented MTA) and dropped TX
        bus.mta_sets.clear()
        readback = link.xcp_write_ram(drv_addr, fast_wr_drv, ram_end=ram_end, timeout=0.05, retries=3)
        assert readback == fast_wr_drv
        assert bus._read_mem(drv_addr, len(fast_wr_drv)) == fast_wr_drv
        assert bus.mta_sets.count(fail_addr) == 2  # MTA explicitly resynced twice at +0x3B4!
        assert bus.mta_sets.count(tx_drop_addr) == 1  # MTA explicitly resynced once after dropped TX!

        # 5. Persistent drops exceeding retry budget still surface TimeoutError on exact failing frame
        bus.drop_tx_before_write[fail_addr] = 5
        with pytest.raises(TimeoutError, match="f006780000c57f03"):
            link.xcp_write_ram_unchecked(fail_addr, bytes.fromhex("780000c57f03"), ram_end=ram_end, timeout=0.03, retries=2)


def test_mrr_issue_218_vw372_xcp_gate_login_20976_and_nm_wake_pulse() -> None:
    """#218: EV_ACCMRRBoschVW372 (5Q0907572K SW 0402) uses UDS 27 03/04 Login 20976 (0x51F0) for XcpGate,
    while VW416/VW48X continues using 24085 (0x5E15); send_wake_pulse emits 0x1B000010 NM + 0x3C0."""
    assert MRR_LOGIN_XCP_GATE_VW372 == 20976 == 0x51F0
    assert MRR_LOGIN_XCP_GATE == 24085 == 0x5E15

    class Vw372LoginBus(FakeMrrBus):
        def __init__(self, *, asam_odx: bytes, expected_login: int) -> None:
            super().__init__(sw_profile="0771", xcp_gate_open=False)
            self.expected_login = expected_login
            self._custom_dids = {
                0xF187: b"5Q0907572K " if expected_login == 20976 else b"5Q0907572R ",
                0xF189: b"0402" if expected_login == 20976 else b"0771",
                0xF19E: asam_odx,
            }
            self.seen_sa_keys: list[int] = []
            self.wake_frames: list[tuple[int, bool, bytes]] = []
            self._seed = 0x11223344

        def send(self, msg: can.Message, timeout: float | None = None) -> None:
            if msg.arbitration_id in (MRR_NM_WAKE_ID, 0x3C0):
                self.wake_frames.append((msg.arbitration_id, bool(msg.is_extended_id), bytes(msg.data)))
                return
            super().send(msg, timeout=timeout)

        def _handle_uds(self, pdu: bytes) -> None:
            if len(pdu) == 3 and pdu[0] == 0x22:
                did = (pdu[1] << 8) | pdu[2]
                if did in self._custom_dids:
                    self._enqueue_isotp(MRR_UDS_RX_ID, bytes([0x62, pdu[1], pdu[2]]) + self._custom_dids[did])
                    return
            if pdu == b"\x27\x03":
                self._enqueue_isotp(MRR_UDS_RX_ID, b"\x67\x03" + self._seed.to_bytes(4, "big"))
                return
            if len(pdu) == 6 and pdu[:2] == b"\x27\x04":
                got_key = int.from_bytes(pdu[2:6], "big")
                self.seen_sa_keys.append(got_key)
                if got_key == ((self._seed + self.expected_login) & 0xFFFFFFFF):
                    self.sa_unlocked = True
                    self._enqueue_isotp(MRR_UDS_RX_ID, b"\x67\x04")
                else:
                    self._enqueue_isotp(MRR_UDS_RX_ID, b"\x7f\x27\x35")
                return
            super()._handle_uds(pdu)

    # 1. VW372 (5Q0907572K SW 0402): unlocks on FIRST attempt with Login 20976 (never sends 24085!)
    bus_372 = Vw372LoginBus(asam_odx=b"EV_ACCMRRBoschVW372", expected_login=20976)
    with MrrCanLink("fake", bus=bus_372) as link:
        pp = link.read_passport()
        assert pp["asam_odx"] == "EV_ACCMRRBoschVW372"
        gate = link.enable_xcp_gate_uds()
        assert gate["unlocked"] is True
        assert gate["addend"] == "0x51F0"
        assert gate["xcp_gate_enabled"] is True
        link.xcp_connect_and_unlock()
        link.send_wake_pulse()
    assert bus_372.seen_sa_keys == [(0x11223344 + 20976) & 0xFFFFFFFF]
    assert (MRR_NM_WAKE_ID, True, MRR_NM_WAKE_DATA) in bus_372.wake_frames
    assert any(arb == 0x3C0 and not ext for arb, ext, _ in bus_372.wake_frames)

    # 2. VW416 (5Q0907572R SW 0771): still uses Login 24085 on first attempt
    bus_416 = Vw372LoginBus(asam_odx=b"EV_ACCBOSCHVW416", expected_login=24085)
    with MrrCanLink("fake", bus=bus_416) as link:
        link.read_passport()
        gate_416 = link.enable_xcp_gate_uds()
        assert gate_416["unlocked"] is True
        assert gate_416["addend"] == "0x5E15"
    assert bus_416.seen_sa_keys == [(0x11223344 + 24085) & 0xFFFFFFFF]


@pytest.mark.parametrize("sw", ["0682", "X720", "0771", "0780"])
def test_mrr_gen2_swap_uds_3c00_addresses_and_legacy_3c01_cleanup(tmp_path: Path, sw: str) -> None:
    """Gen 2 SWaP uds_3c00 must target real DID 0x3C00 (max 0x14 bytes, NOT DID 0x3C01 max 0x180)
    and automatically heal radars whose DID 0x3C01 callbacks were patched by v2.3.0-rc14."""
    prof = mrr_get_profile(sw)
    uds_3c00 = prof["swap_config"]["uds_3c00"]
    # Real DID 0x3C00 ReadData ends with `e_li r11, 0x14; se_cmpli r0, 0x14; isel` (never `0x180` from DID 0x3C01)
    assert uds_3c00["data_stock"].endswith("7160001423307cab005e")
    assert "71600180" not in uds_3c00["data_stock"]

    bus = FakeMrrBus(sw_profile=sw, xcp_gate_open=True)
    legacy_3c01 = uds_3c00.get("legacy_3c01")
    if legacy_3c01:
        # Simulate a radar previously flashed with v2.3.0-rc14 where DID 0x3C01 got the old stubs
        c_pa = int(legacy_3c01["cond_pa"])
        l_pa = int(legacy_3c01["len_pa"])
        d_pa = int(legacy_3c01["data_pa"])
        bus.cflash[c_pa : c_pa + 8] = MRR_GEN2_3C00_COND_PATCHED
        bus.cflash[l_pa : l_pa + 10] = mrr_build_gen2_3c00_len_stub(8, 3, 4, 7)
        bus.cflash[d_pa : d_pa + 56] = mrr_build_gen2_3c00_read_stub(8, 3, 4, 7)

    res = can_mrr_activate_swap("fake", groups=(8, 3, 4, 7), bus=bus, session_dir=tmp_path / f"swap_{sw}")
    assert res["swap_patch_state"] == "swap_activated"
    assert res["swap_uds"]["active_fsids"] == ["10009008", "10009103", "10009204", "10009307"]

    if legacy_3c01:
        # DID 0x3C01 must be healed cleanly back to factory stock!
        c_pa = int(legacy_3c01["cond_pa"])
        l_pa = int(legacy_3c01["len_pa"])
        d_pa = int(legacy_3c01["data_pa"])
        assert bytes(bus.cflash[c_pa : c_pa + 8]) == MRR_GEN2_3C00_COND_STOCK
        assert bytes(bus.cflash[l_pa : l_pa + 10]) == MRR_GEN2_3C00_LEN_STOCK
        assert bytes(bus.cflash[d_pa : d_pa + 56]) == bytes.fromhex(str(legacy_3c01["data_stock"]))


def test_mrr_gen2_fast_read_first_chunk_fallback_and_cleanup_error_propagation(monkeypatch) -> None:
    """If 0x77E burst fails on chunk 0 while XCP stays alive, xcp_read_fast_regions cleanly restores SRAM,
    sets _fast_read_failed, warns, and completes via SHORT_UPLOAD; if cleanup fails too, it re-raises."""
    from contitool.progress import OperationReporter

    set_lang("en")
    prof = mrr_get_profile("0682")
    bus = FakeMrrBus(sw_profile="0682", xcp_gate_open=True)
    orig_synch = bus._read_mem(int(prof["xcp_synch_slot"]), 4)
    orig_ptr = bytes.fromhex("11223344")
    orig_sentinel = bytes.fromhex("55667788")
    bus._write_mem(0x40000748, orig_ptr)
    bus._write_mem(0x40068C08, orig_sentinel)

    warnings: list[str] = []

    class CaptureReporter(OperationReporter):
        def warning(self, message: str) -> None:
            warnings.append(message)

    def _fail_burst(self: MrrCanLink, payload: bytes, **kw: Any):
        raise TimeoutError("simulated 0x77E burst drop")

    monkeypatch.setattr(MrrCanLink, "xcp_request_with_burst", _fail_burst)
    with MrrCanLink("fake", interface="slcan", bus=bus, sw_profile="0682") as link:
        link.xcp_connect_and_unlock()
        regs = link.xcp_read_fast_regions(
            [("dflash0", 0x00800000, 64)],
            profile=prof,
            reporter=CaptureReporter(),
        )
        assert regs[0][1] == bytes(bus.dflash[:64])
        assert link.last_read_used_fast is False
        assert link._fast_read_failed is True
        assert any("SHORT_UPLOAD" in w for w in warnings)
        assert bus._read_mem(int(prof["xcp_synch_slot"]), 4) == orig_synch
        assert bus._read_mem(0x40000748, 4) == orig_ptr
        assert bus._read_mem(0x40068C08, 4) == orig_sentinel

        # Subsequent call on the same link skips burst immediately without re-warning
        warnings.clear()
        regs2 = link.xcp_read_fast_regions(
            [("dflash0", 0x00800000, 32)],
            profile=prof,
            reporter=CaptureReporter(),
        )
        assert regs2[0][1] == bytes(bus.dflash[:32])
        assert link.last_read_used_fast is False
        assert warnings == []

    # If SRAM cleanup ALSO fails (ECU died), must propagate error instead of masking with fallback
    bus_dead = FakeMrrBus(sw_profile="0682", xcp_gate_open=True)
    with MrrCanLink("fake", interface="slcan", bus=bus_dead, sw_profile="0682") as link_dead:
        link_dead.xcp_connect_and_unlock()
        real_write_ram = link_dead.xcp_write_ram
        fail_cleanup = {"armed": False}

        def _fail_burst_then_cleanup(payload: bytes, **kw: Any):
            fail_cleanup["armed"] = True
            raise TimeoutError("burst dead")

        def _guarded_write_ram(addr: int, data: bytes, **kw: Any):
            if fail_cleanup["armed"]:
                raise TimeoutError("ecu reset during cleanup")
            return real_write_ram(addr, data, **kw)

        link_dead.xcp_request_with_burst = _fail_burst_then_cleanup  # type: ignore[method-assign]
        link_dead.xcp_write_ram = _guarded_write_ram  # type: ignore[method-assign]
        with pytest.raises(TimeoutError, match="burst dead"):
            link_dead.xcp_read_fast_regions([("dflash0", 0x00800000, 64)], profile=prof)


def test_mrr_post_flash_checksum_verify_avoids_slow_readback_and_catches_corruption(
    tmp_path: Path, monkeypatch
) -> None:
    """When fast-read is unavailable (D-PDU / fallback), post-flash verification uses XCP BUILD_CHECKSUM +
    changed-byte SHORT_UPLOAD spot-readback (~seconds instead of ~12–40 min) and catches both checksum
    mismatches and ADD_44-colliding byte mutations."""
    from contitool.can.mrr import _mrr_changed_spot_spans

    set_lang("en")
    # 1. Unit-test _mrr_changed_spot_spans on unchanged, small patch diff, and full-sector diff
    base = bytes(range(256)) * 1024  # 256 KiB
    assert _mrr_changed_spot_spans(base, base) == [(0, 16), (len(base) - 16, len(base))]
    mut_small = bytearray(base)
    mut_small[0x12340:0x12344] = b"\xDE\xAD\xBE\xEF"
    mut_small[0x25000:0x2501E] = b"\x5A" * 30
    spans_small = _mrr_changed_spot_spans(base, bytes(mut_small))
    assert (0x12340, 0x12344) in spans_small
    assert (0x25000, 0x2501E) in spans_small
    assert sum(e - s for s, e in spans_small) < 128

    mut_full = bytes(b ^ 0xFF for b in base)
    spans_full = _mrr_changed_spot_spans(base, mut_full, max_bytes=2048)
    assert sum(e - s for s, e in spans_full) <= 2048
    assert spans_full[0][0] == 0
    assert spans_full[-1][1] == len(base)
    assert any(0x18000 <= s <= 0x28000 for s, _ in spans_full)  # evenly covers middle too

    # 2. Live D-PDU flash of a 32 KiB sector skips full `post_*` SHORT_UPLOAD readback and verifies via BUILD_CHECKSUM + spots
    prof = mrr_get_profile("0192")
    sec_addr, sec_size = prof["cp_affected_sectors"][0]  # 0x00048000, 32 KiB
    bus = FakeMrrBus(sw_profile="0192", xcp_gate_open=True)
    orig_sec = bytes(bus.cflash[sec_addr : sec_addr + sec_size])
    target_sec = bytearray(orig_sec)
    target_sec[0xE64 : 0xE64 + 30] = b"\x00" * 30

    short_upload_bytes_after_write = 0
    counting = {"on": False}
    real_read_mem = MrrCanLink.xcp_read_memory
    real_fast = MrrCanLink.xcp_read_fast_regions
    fast_batches: list[list[str]] = []

    def _spy_read_mem(self: MrrCanLink, address: int, length: int, **kw: Any) -> bytes:
        nonlocal short_upload_bytes_after_write
        if counting["on"] and sec_addr <= address < sec_addr + sec_size:
            short_upload_bytes_after_write += length
        return real_read_mem(self, address, length, **kw)

    def _spy_fast(self: MrrCanLink, regions: list[tuple[str, int, int]], **kw: Any):
        fast_batches.append([n for n, _, _ in regions])
        return real_fast(self, regions, **kw)

    monkeypatch.setattr(MrrCanLink, "xcp_read_memory", _spy_read_mem)
    monkeypatch.setattr(MrrCanLink, "xcp_read_fast_regions", _spy_fast)

    with MrrCanLink("fake", interface="dpdu", bus=bus) as link:
        link.xcp_connect_and_unlock()
        link.verify_region_checksum(sec_addr, orig_sec)
        counting["on"] = True
        res = link.xcp_flash_write_sectors(
            [(sec_addr, bytes(target_sec))],
            profile=prof,
            pre_read_sectors={sec_addr: orig_sec},
        )
    sec_rep = res["sectors"][0]
    assert sec_rep["erased_and_written"] is True
    assert sec_rep["verified"] is True
    assert sec_rep["verify_mode"] == "xcp_build_checksum"
    assert sec_rep["post_sha256"] is None
    assert sec_rep["spot_verified_bytes"] == 60  # 16 head + 28 non-zero FiM bytes + 16 tail
    assert short_upload_bytes_after_write == 60  # NEVER re-read 32,768 bytes!
    assert not any(n.startswith("post_") for batch in fast_batches for n in batch)
    monkeypatch.undo()

    # 3. Post-write BUILD_CHECKSUM mismatch reports post-write error (not "Code Flash erase aborted")
    class CorruptAfterFlashBus(FakeMrrBus):
        def __init__(self, mode: str) -> None:
            super().__init__(sw_profile="0192", xcp_gate_open=True)
            self._corrupt_mode = mode

        def _on_xcp_frame(self, data: bytes) -> None:
            super()._on_xcp_frame(data)
            if self._stream_state is None and self._corrupt_mode == "checksum":
                # After flash write completes, flip one byte in flashed sector before verification runs
                if bytes(self.cflash[sec_addr + 0xE64 : sec_addr + 0xE64 + 30]) == b"\x00" * 30:
                    self.cflash[sec_addr + 0x2000] ^= 0x01
                    self._corrupt_mode = "done"
            elif self._stream_state is None and self._corrupt_mode == "add44_collision":
                # Mutate two 32-bit words inside the patched range by (+1, -1) so ADD_44 BUILD_CHECKSUM collides!
                if bytes(self.cflash[sec_addr + 0xE64 : sec_addr + 0xE64 + 30]) == b"\x00" * 30:
                    w0 = int.from_bytes(self.cflash[sec_addr + 0xE64 : sec_addr + 0xE68], "big")
                    w1 = int.from_bytes(self.cflash[sec_addr + 0xE68 : sec_addr + 0xE6C], "big")
                    self.cflash[sec_addr + 0xE64 : sec_addr + 0xE68] = ((w0 + 1) & 0xFFFFFFFF).to_bytes(4, "big")
                    self.cflash[sec_addr + 0xE68 : sec_addr + 0xE6C] = ((w1 - 1) & 0xFFFFFFFF).to_bytes(4, "big")
                    self._corrupt_mode = "done"

    bus_bad_cs = CorruptAfterFlashBus("checksum")
    with MrrCanLink("fake", interface="dpdu", bus=bus_bad_cs) as link:
        link.xcp_connect_and_unlock()
        link.verify_region_checksum(sec_addr, orig_sec)
        with pytest.raises(RuntimeError, match="Post-write XCP BUILD_CHECKSUM mismatch") as exc_info:
            link.xcp_flash_write_sectors(
                [(sec_addr, bytes(target_sec))],
                profile=prof,
                pre_read_sectors={sec_addr: orig_sec},
            )
        assert "erase aborted" not in str(exc_info.value).lower()

    # 4. Even an engineered 32-bit ADD_44 checksum collision on patched bytes is caught by spot-readback!
    bus_collide = CorruptAfterFlashBus("add44_collision")
    with MrrCanLink("fake", interface="dpdu", bus=bus_collide) as link:
        link.xcp_connect_and_unlock()
        link.verify_region_checksum(sec_addr, orig_sec)
        with pytest.raises(RuntimeError, match="Flash readback verification failed"):
            link.xcp_flash_write_sectors(
                [(sec_addr, bytes(target_sec))],
                profile=prof,
                pre_read_sectors={sec_addr: orig_sec},
            )


def test_mrr_post_verify_switches_to_checksum_if_post_fast_read_fails_first_chunk(monkeypatch) -> None:
    """If 0x77E burst drops on chunk 0 specifically during post_* readback, xcp_flash_write_sectors catches
    _MrrFastReadUnavailable and finishes verification via BUILD_CHECKSUM + spot-readback instead of SHORT_UPLOAD."""
    set_lang("en")
    prof = mrr_get_profile("0192")
    sec_addr, sec_size = prof["cp_affected_sectors"][0]
    bus = FakeMrrBus(sw_profile="0192", xcp_gate_open=True)
    orig_sec = bytes(bus.cflash[sec_addr : sec_addr + sec_size])
    target_sec = bytearray(orig_sec)
    target_sec[0xE64 : 0xE64 + 30] = b"\x00" * 30

    real_fast = MrrCanLink.xcp_read_fast_regions
    real_burst = MrrCanLink.xcp_request_with_burst
    in_post = {"flag": False}

    def _spy_fast(self: MrrCanLink, regions: list[tuple[str, int, int]], **kw: Any):
        in_post["flag"] = any(name.startswith("post_") for name, _, _ in regions)
        try:
            return real_fast(self, regions, **kw)
        finally:
            in_post["flag"] = False

    def _fail_post_burst(self: MrrCanLink, payload: bytes, **kw: Any):
        if in_post["flag"]:
            raise TimeoutError("post burst dropped")
        return real_burst(self, payload, **kw)

    monkeypatch.setattr(MrrCanLink, "xcp_read_fast_regions", _spy_fast)
    monkeypatch.setattr(MrrCanLink, "xcp_request_with_burst", _fail_post_burst)

    with MrrCanLink("fake", interface="slcan", bus=bus) as link:
        link.xcp_connect_and_unlock()
        link.verify_region_checksum(sec_addr, orig_sec)
        res = link.xcp_flash_write_sectors(
            [(sec_addr, bytes(target_sec))],
            profile=prof,
            pre_read_sectors={sec_addr: orig_sec},
        )
        assert link._fast_read_failed is True
    assert res["sectors"][0]["verified"] is True
    assert res["sectors"][0]["verify_mode"] == "xcp_build_checksum"
    assert res["sectors"][0]["spot_verified_bytes"] == 60


def test_mrr_issue_225_fast_write_stack_frame_and_icache_disjoint_fast_read(tmp_path: Path) -> None:
    """#225 + RC15 review:
    1. mrr_build_fast_write_ram_driver uses a 0x40-byte stack frame and stores saved r6 at [r1+0x10],
       never [r1+0x04] (callee LR slot clobbered by bl sbc_wd_poll -> 0x4006022C on batch_retry!).
    2. fast_read_ram_driver runs at a disjoint address from fast_write_ram_driver (no L1 I-cache collision),
       and SRAM reads splice original pre-hook bytes back so SRAM dumps are never contaminated.
    3. _mrr_changed_spot_spans stays strictly <= max_bytes even for 2049..3780 B diffs.
    """
    from contitool.can.mrr import _mrr_changed_spot_spans
    from contitool.core.mrr import MRR_FAST_READ_DRIVER_ADDRESS, MRR_GEN2_FAST_READ_DRIVER_ADDR

    # 1. Verify fast_write_ram_driver stack frame & no [r1+0x04] clobber on both Gen 1 and Gen 2
    for sw in ("0192", "0682", "0780"):
        prof = mrr_get_profile(sw)
        ctrl = int(prof.get("driver_control_addr") or 0x40039800)
        fw = mrr_build_fast_write_ram_driver(
            sbc_last_tb_addr=int(prof["sbc_last_tb_addr"]),
            dto_buffer_addr=int(prof["xcp_dto_buffer"]),
            driver_control_addr=ctrl,
        )
        assert fw[:14] == bytes.fromhex("182106c000801b01092054010044")[:14]
        assert bytes.fromhex("54c10004") not in fw  # NEVER stw r6, 0x04(r1)!
        assert bytes.fromhex("50c10004") not in fw  # NEVER lwz r6, 0x04(r1)!
        assert bytes.fromhex("54c10010") in fw      # stw r6, 0x10(r1)
        assert bytes.fromhex("50c10010") in fw      # lwz r6, 0x10(r1)
        assert bytes.fromhex("500100441b0108200090182180400004") in fw

        # 2. Disjoint fast_read_driver_addr vs fast_write driver_address
        fr_addr = int(prof.get("fast_read_driver_addr") or MRR_FAST_READ_DRIVER_ADDRESS)
        fw_addr = int(prof.get("driver_address") or 0x40039900)
        fr = mrr_build_fast_read_ram_driver(dto_buffer_addr=int(prof["xcp_dto_buffer"]), driver_control_addr=ctrl)
        assert max(fr_addr, fw_addr) >= min(fr_addr + len(fr), fw_addr + len(fw))
        if prof["mcu"] == "MPC5675K":
            assert fr_addr == MRR_GEN2_FAST_READ_DRIVER_ADDR == 0x40061800
            assert fr_addr + len(fr) <= 0x40062000

    # 3. SRAM dump via xcp_read_fast_regions splices original pre-hook bytes (no driver/synch contamination)
    bus_g2 = FakeMrrBus(sw_profile="0682", xcp_gate_open=True)
    prof_0682 = mrr_get_profile("0682")
    orig_synch = bytes(bus_g2._read_mem(int(prof_0682["xcp_synch_slot"]), 4))
    orig_ctrl_head = b"\xAA\xBB\xCC\xDD" * 4
    orig_fr_head = b"\x11\x22\x33\x44" * 4
    bus_g2._write_mem(MRR_GEN2_DRIVER_CONTROL, orig_ctrl_head)
    bus_g2._write_mem(MRR_GEN2_FAST_READ_DRIVER_ADDR, orig_fr_head)
    with MrrCanLink("fake", interface="slcan", bus=bus_g2, sw_profile="0682") as link:
        link.xcp_connect_and_unlock()
        regs = link.xcp_read_fast_regions(
            [
                ("ctrl_slice", MRR_GEN2_DRIVER_CONTROL, 64),
                ("fr_slice", MRR_GEN2_FAST_READ_DRIVER_ADDR, 64),
                ("synch_slice", int(prof_0682["xcp_synch_slot"]) & ~3, 16),
            ],
            profile=prof_0682,
        )
        assert link.last_read_used_fast is True
    assert regs[0][1][:16] == orig_ctrl_head
    assert regs[1][1][:16] == orig_fr_head
    assert regs[2][1][:4] == orig_synch

    # 4. _mrr_changed_spot_spans never exceeds max_bytes on intermediate diffs (e.g. 3000 B)
    base = bytes(range(256)) * 64  # 16 KiB
    mut = bytearray(base)
    for i in range(0x1000, 0x1000 + 3000):
        mut[i] ^= 0xFF
    spans = _mrr_changed_spot_spans(base, bytes(mut), max_bytes=2048)
    assert sum(e - s for s, e in spans) <= 2048


def test_mrr_review_fixes_wake_crc_legacy_3c01_inspect_restore_stock_and_vw372(tmp_path: Path) -> None:
    """Verify RC15 review fixes:
    1. MrrCanLink.send_wake_pulse() sends valid CRC8H2F rolling 0x3C0 frames (74000300, c1010300, ...),
       and _probe_mrr_link_alive() re-raises immediately when bus.spent is True.
    2. Gen 2 mrr_inspect_swap_sites detects legacy_3c01 stubs (`partial`, `legacy_3c01_detected=True`),
       and both activate/restore heal legacy_3c01 while keeping canonical `total_points == 22`.
    3. can_mrr_restore_cp_stock succeeds on a bench radar even when DID 0x03DE > 0 after reboot.
    4. VW372 EV_ACCBoschVW372 uses Login 20976 via lazy 0xF19E fetch and never burns 10 4F on NRC 0x35.
    """
    import can as pycan
    from contitool.can.fpke import build_fpke_drive_frame
    from contitool.can.mrr import (
        _probe_mrr_link_alive,
        can_mrr_restore_cp_stock,
        can_mrr_restore_swap_stock,
    )
    from contitool.core.mrr import mrr_inspect_swap_sites

    # 1. Valid CRC8H2F rolling 0x3C0 on send_wake_pulse + bus.spent fast-fail on _probe_mrr_link_alive
    sent_3c0: list[bytes] = []

    class WakeCheckBus(FakeMrrBus):
        def send(self, msg: pycan.Message, timeout: float | None = None) -> None:
            if msg.arbitration_id == 0x3C0:
                sent_3c0.append(bytes(msg.data))
                return
            super().send(msg, timeout=timeout)

    wbus = WakeCheckBus(sw_profile="0682")
    with MrrCanLink("fake", bus=wbus) as link:
        link.send_wake_pulse()
        link.send_wake_pulse()
    assert sent_3c0 == [build_fpke_drive_frame(0x3C0, i, kl15=True) for i in range(4)]

    class SpentBus(FakeMrrBus):
        spent = True

        def send(self, msg: pycan.Message, timeout: float | None = None) -> None:
            raise pycan.CanOperationError("dead link")

    with MrrCanLink("fake", bus=SpentBus(sw_profile="0682")) as link_spent:
        with pytest.raises(pycan.CanOperationError):
            _probe_mrr_link_alive(link_spent)

    # 2. Gen 2 legacy_3c01 detection in mrr_inspect_swap_sites + canonical total_points == 22 on activate & restore
    prof = mrr_get_profile("0682")
    leg = prof["swap_config"]["uds_3c00"]["legacy_3c01"]
    bus_leg = FakeMrrBus(sw_profile="0682", xcp_gate_open=True)
    bus_leg.cflash[int(leg["cond_pa"]) : int(leg["cond_pa"]) + 8] = MRR_GEN2_3C00_COND_PATCHED
    bus_leg.cflash[int(leg["len_pa"]) : int(leg["len_pa"]) + 10] = mrr_build_gen2_3c00_len_stub(8, 3, 4, 7)
    bus_leg.cflash[int(leg["data_pa"]) : int(leg["data_pa"]) + 56] = mrr_build_gen2_3c00_read_stub(8, 3, 4, 7)
    insp = mrr_inspect_swap_sites(prof, lambda a, n: bytes(bus_leg.cflash[a : a + n]))
    assert insp["legacy_3c01_detected"] is True
    assert insp["swap_patch_state"] == "partial"

    res_act = can_mrr_activate_swap("fake", groups=(8, 3, 4, 7), bus=bus_leg, session_dir=tmp_path / "act_0682")
    assert res_act["cflash_swap"]["total_points"] == 22
    assert res_act["cflash_swap"]["patched_points"] == 22
    assert len(res_act["patch_manifest"]["legacy_healed"]) == 3

    # Also verify restore_swap_stock heals dirty legacy_3c01 back to stock
    bus_leg.cflash[int(leg["cond_pa"]) : int(leg["cond_pa"]) + 8] = MRR_GEN2_3C00_COND_PATCHED
    res_rst = can_mrr_restore_swap_stock("fake", bus=bus_leg, session_dir=tmp_path / "rst_0682")
    assert res_rst["swap_patch_state"] == "stock"
    assert res_rst["cflash_swap"]["total_points"] == 22
    assert bytes(bus_leg.cflash[int(leg["cond_pa"]) : int(leg["cond_pa"]) + 8]) == MRR_GEN2_3C00_COND_STOCK

    # 3. can_mrr_restore_cp_stock must NOT raise on a bench radar where CP counter increments on reboot
    class BenchStockCpBus(FakeMrrBus):
        def __init__(self) -> None:
            super().__init__(sw_profile="0682", xcp_gate_open=True)
            self.stock_cp_on_boot = False

        def _handle_uds(self, pdu: bytes) -> None:
            if pdu == b"\x11\x02" and self.stock_cp_on_boot:
                self.cp_counter = 0x001F  # simulates bench radar re-triggering stock CP on boot
            super()._handle_uds(pdu)

    bus_cp = BenchStockCpBus()
    res_deact = can_mrr_deactivate_cp("fake", bus=bus_cp, session_dir=tmp_path / "cp_off")
    assert res_deact["cp_patch_state"] == "cp_disabled"
    bus_cp.stock_cp_on_boot = True
    res_stock = can_mrr_restore_cp_stock("fake", bus=bus_cp, session_dir=tmp_path / "cp_stock")
    assert res_stock["cp_patch_state"] == "stock"
    assert res_stock["status_after"]["cp_counter"] == 0x001F

    # 4. EV_ACCBoschVW372 (lazy 0xF19E) uses Login 20976 and never falls through to 10 4F even with sw_profile="0192"
    class Vw372ShortPrefixBus(FakeMrrBus):
        def __init__(self) -> None:
            super().__init__(sw_profile="0192", xcp_gate_open=False)
            self.sessions: list[int] = []
            self.keys_tried: list[int] = []

        def _handle_uds(self, pdu: bytes) -> None:
            if pdu == b"\x22\xf1\x9e":
                self._enqueue_isotp(0x7C1, b"\x62\xf1\x9e" + b"EV_ACCBoschVW372")
                return
            if pdu[:1] == b"\x10" and len(pdu) == 2:
                self.sessions.append(pdu[1])
                self._enqueue_isotp(0x7C1, bytes([0x50, pdu[1], 0x00, 0x32, 0x01, 0xF4]))
                return
            if pdu == b"\x27\x03":
                self._enqueue_isotp(0x7C1, b"\x67\x03\x01\x02\x03\x04")
                return
            if pdu[:2] == b"\x27\x04":
                self.keys_tried.append(int.from_bytes(pdu[2:6], "big"))
                self._enqueue_isotp(0x7C1, b"\x7f\x27\x35")
                return
            super()._handle_uds(pdu)

    bus_372 = Vw372ShortPrefixBus()
    with MrrCanLink("fake", bus=bus_372, sw_profile="0192") as link_372:
        with pytest.raises(RuntimeError, match="NRC 0x35"):
            link_372.enable_xcp_gate_uds()
    assert bus_372.keys_tried == [(0x01020304 + 20976) & 0xFFFFFFFF]
    assert 0x4F not in bus_372.sessions


def test_mrr_xcp_flash_write_quiesces_aborted_sram_stream_before_cleanup() -> None:
    """Aborting mid-stream (primary upload or restore_flash_drv_sram cleanup) must passively wait for ECU 0xFF/0xFE DTO before SET_MTA cleanup."""
    prof = mrr_get_profile("0682")

    class LiveLikeAbortedBus(FakeMrrBus):
        __module__ = "can.interfaces.slcan"

        def __init__(self) -> None:
            super().__init__(sw_profile="0682", xcp_gate_open=True)
            self.saw_set_mta_while_driver_alive = False
            self.pending_driver_exit = False

        def send(self, msg: can.Message, timeout: float | None = None) -> None:
            arb = msg.arbitration_id
            data = bytes(msg.data)
            if arb == MRR_XCP_TX_ID and self.pending_driver_exit:
                if data[0] == 0xF6:
                    self.saw_set_mta_while_driver_alive = True
                self.pending_driver_exit = False
                self._enqueue_frame(MRR_XCP_RX_ID, b"\xff\x00\x03\x00\x00\x00\x00\x00")
                return
            super().send(msg, timeout=timeout)

        def recv(self, timeout: float | None = None):
            msg = super().recv(timeout=timeout)
            if msg is None and self.pending_driver_exit:
                self.pending_driver_exit = False
                return can.Message(
                    arbitration_id=MRR_XCP_RX_ID,
                    is_extended_id=True,
                    data=b"\xff\x00\x03\x00\x00\x00\x00\x00",
                )
            return msg

    class CapturingReporter:
        def __init__(self) -> None:
            self.warnings: list[str] = []

        def info(self, _msg: str) -> None:
            pass

        def warning(self, msg: str) -> None:
            self.warnings.append(msg)

        def error(self, _msg: str) -> None:
            pass

        def progress(self, *_args, **_kwargs) -> None:
            pass

        def step(self, *_args, **_kwargs) -> None:
            pass

        def check_cancelled(self) -> None:
            pass

        @contextlib.contextmanager
        def uninterruptible(self):
            yield

    # 1. Primary _stream_on_ready abort quiesces before restore_synch_pre (zero cleanup warnings)
    bus = LiveLikeAbortedBus()
    rep = CapturingReporter()
    with MrrCanLink("fake", interface="slcan", bus=bus, sw_profile="0682") as link:
        link.xcp_connect_and_unlock()
        orig_stream = link._stream_on_ready

        def failing_primary_stream(data, start_addr, **kwargs):
            link._stream_on_ready = orig_stream
            link._stream_left_ecu_active = True
            bus.pending_driver_exit = True
            raise RuntimeError("flash_drv_high READY mismatch test abort")

        link._stream_on_ready = failing_primary_stream  # type: ignore[method-assign]
        orig_sec = bytes(bus._read_mem(0x140000, 0x40000))
        new_sec = bytes([orig_sec[0] ^ 0xFF]) + orig_sec[1:]
        with pytest.raises(RuntimeError, match="READY mismatch test abort"):
            link.xcp_flash_write_sectors(
                [(0x140000, new_sec)],
                profile=prof,
                skip_unchanged=False,
                pre_read_sectors={0x140000: orig_sec},
                reporter=rep,
            )
    assert bus.saw_set_mta_while_driver_alive is False
    assert rep.warnings == []

    # 2. Nested abort inside restore_flash_drv_sram cleanup also quiesces before restore_synch_mid / disable_sram_exec
    bus2 = LiveLikeAbortedBus()
    rep2 = CapturingReporter()
    with MrrCanLink("fake", interface="slcan", bus=bus2, sw_profile="0682") as link2:
        link2.xcp_connect_and_unlock()
        orig_stream2 = link2._stream_on_ready

        def failing_nested_stream(data, start_addr, **kwargs):
            if kwargs.get("label") == "restore_drv_low":
                link2._stream_on_ready = orig_stream2
                link2._stream_left_ecu_active = True
                bus2.pending_driver_exit = True
                raise RuntimeError("restore_drv_low stream abort")
            if kwargs.get("label") == "flash_drv_high":
                link2._stream_left_ecu_active = True
                bus2.pending_driver_exit = True
                raise RuntimeError("primary stream abort")
            return orig_stream2(data, start_addr, **kwargs)

        link2._stream_on_ready = failing_nested_stream  # type: ignore[method-assign]
        orig_sec2 = bytes(bus2._read_mem(0x140000, 0x40000))
        new_sec2 = bytes([orig_sec2[0] ^ 0xFF]) + orig_sec2[1:]
        with pytest.raises(RuntimeError, match="primary stream abort"):
            link2.xcp_flash_write_sectors(
                [(0x140000, new_sec2)],
                profile=prof,
                skip_unchanged=False,
                pre_read_sectors={0x140000: orig_sec2},
                reporter=rep2,
            )
    assert bus2.saw_set_mta_while_driver_alive is False
    assert any("restore_flash_drv_sram" in w for w in rep2.warnings)

    # 3. Spent bus exits _quiesce_aborted_sram_stream immediately without stalling for 6s
    class SpentBus(FakeMrrBus):
        __module__ = "can.interfaces.slcan"

        def __init__(self) -> None:
            super().__init__(sw_profile="0682", xcp_gate_open=True)
            self.spent = True
            self.recv_calls = 0

        def recv(self, timeout: float | None = None):
            self.recv_calls += 1
            return None

    spent_bus = SpentBus()
    with MrrCanLink("fake", interface="slcan", bus=spent_bus, sw_profile="0682") as link3:
        link3._stream_left_ecu_active = True
        t0 = time.monotonic()
        link3._quiesce_aborted_sram_stream(timeout=6.0)
        assert time.monotonic() - t0 < 0.25
        assert spent_bus.recv_calls == 0


def test_mrr_fblv_recovery_catches_boot_loop_1002_window_and_handles_pending() -> None:
    """In recovery mode, FBLv polling catches a boot-looping/power-cycled radar on 0x757: 02 10 02 (incl. 7F 10 78 + dup 50 02)."""
    from contitool.can.mrr import _enter_mrr_fblv_recovery_session
    from contitool.core.mrr import MRR_UDS_TX_ID
    from contitool.core.mrr import MRR_UDS_TX_ID

    class BootLoopFblvBus(FakeMrrBus):
        def __init__(self, *, use_pending: bool = False) -> None:
            super().__init__(sw_profile="0682", xcp_gate_open=False)
            self.use_pending = use_pending
            self.attempts_1002 = 0
            self.saw_1001 = False

        def send(self, msg: can.Message, timeout: float | None = None) -> None:
            arb = msg.arbitration_id
            data = bytes(msg.data)
            if arb == MRR_UDS_TX_ID and len(data) >= 3 and data[1] == 0x10 and data[2] == 0x01:
                self.saw_1001 = True
            if arb == MRR_UDS_TX_ID and len(data) >= 3 and data[1] == 0x10 and data[2] == 0x02:
                self.attempts_1002 += 1
                # First 3 frames arrive before radar power-on / during crash loop -> dropped silently
                if self.attempts_1002 < 4:
                    return
                if self.use_pending:
                    self._enqueue_frame(MRR_UDS_RX_ID, b"\x03\x7f\x10\x78\x55\x55\x55\x55")
                    self._enqueue_frame(MRR_UDS_RX_ID, b"\x06\x50\x02\x00\x32\x01\xf4\x55")
                else:
                    # Simulate two pipelined 50 02 replies — recovery must drain the extra one cleanly
                    self._enqueue_frame(MRR_UDS_RX_ID, b"\x06\x50\x02\x00\x32\x01\xf4\x55")
                    self._enqueue_frame(MRR_UDS_RX_ID, b"\x06\x50\x02\x00\x32\x01\xf4\x55")
                return
            super().send(msg, timeout=timeout)

    for use_pending in (False, True):
        bus = BootLoopFblvBus(use_pending=use_pending)
        with MrrCanLink("fake", interface="slcan", bus=bus, sw_profile="0682") as link:
            resp = _enter_mrr_fblv_recovery_session(link, has_app_passport=False, timeout=2.0)
            assert resp[:2] == b"\x50\x02"
            assert bus.attempts_1002 == 4
            assert bus.saw_1001 is False
            # Queue must be clean (no leftover duplicate 50 02 polluting next 27 11)
            assert link.bus.recv(timeout=0.01) is None


def test_mrr_issues_236_238_244_dpdu_acked_sram_write_duplicate_ready_coalescing_and_pre_erase_verify(
    tmp_path: Path,
) -> None:
    """#236/#238/#244: D-PDU uploads SRAM flash drivers via ACKed DOWNLOAD + BUILD_CHECKSUM, _stream_on_ready
    coalesces buffered duplicate 0x77E READY frames and ignores stale FF 00 before batch 1, and xcp_flash_write_sectors
    verifies SRAM checksums BEFORE writing synch_slot (before any Flash sector erase)."""
    # 1. Verify extended 0x00A00000 wait_rx counter in both SRAM stream drivers
    b_cnt = _VleBuilder()
    b_cnt.li32(3, 0x00A00000)
    cnt_seq = b_cnt.finish()
    assert cnt_seq in mrr_build_fast_write_ram_driver()
    assert cnt_seq in mrr_build_flash_sector_write_driver()

    # 2. Duplicate 0x77E READY coalescing + stale initial FF 00 DTO ignored before batch 1
    class DupReadyAndStaleDtoBus(FakeMrrBus):
        def __init__(self) -> None:
            super().__init__(sw_profile="0682", xcp_gate_open=True)
            self.arm_dup_on_next_ready = False
            self._duplicating = False

        def _on_xcp_frame(self, data: bytes) -> None:
            if data[:2] == b"\xfc\x00" and not self.arm_dup_on_next_ready:
                synch_slot = int(self.profile["xcp_synch_slot"])
                fn = int.from_bytes(self._read_mem(synch_slot, 4), "big")
                if fn == int(self.profile["driver_address"]):
                    self.arm_dup_on_next_ready = True
                    # Inject a stale 2-byte FF 00 ACK BEFORE the first 0x77E READY
                    self._enqueue_frame(MRR_XCP_RX_ID, b"\xff\x00")
            super()._on_xcp_frame(data)

        def _enqueue_frame(self, arb_id: int, data: bytes) -> None:
            super()._enqueue_frame(arb_id, data)
            if self.arm_dup_on_next_ready and arb_id == MRR_FAST_CAN_ID and not self._duplicating:
                self._duplicating = True
                super()._enqueue_frame(MRR_FAST_CAN_ID, data)
                super()._enqueue_frame(MRR_FAST_CAN_ID, data)
                self._duplicating = False
                self.arm_dup_on_next_ready = False

    bus_dup = DupReadyAndStaleDtoBus()
    res_dup = can_mrr_deactivate_cp("fake", bus=bus_dup, session_dir=tmp_path / "cp_dup_ready")
    assert res_dup["cp_patch_state"] == "cp_disabled"

    # 3. On interface="dpdu", _write_fast_ram_raw uses ACKed DOWNLOAD + BUILD_CHECKSUM (never calls fast_write_ram_driver FC 00)
    class DpduGuardBus(FakeMrrBus):
        def __init__(self) -> None:
            super().__init__(sw_profile="0682", xcp_gate_open=True)
            self.fast_write_synch_calls = 0

        def _emulate_synch_dispatch(self) -> None:
            synch_slot = int(self.profile["xcp_synch_slot"])
            fn = int.from_bytes(self._read_mem(synch_slot, 4), "big")
            if fn == int(self.profile["driver_address"]):
                self.fast_write_synch_calls += 1
            super()._emulate_synch_dispatch()

    bus_dpdu = DpduGuardBus()
    res_dpdu = can_mrr_activate_swap(
        "fake",
        interface="dpdu",
        groups=(8, 3, 4, 7),
        bus=bus_dpdu,
        session_dir=tmp_path / "swap_dpdu",
    )
    assert res_dpdu["swap_patch_state"] == "swap_activated"
    assert bus_dpdu.fast_write_synch_calls == 0

    # 4. Pre-erase SRAM checksum mismatch aborts BEFORE synch_slot points to sector_drv_addr (zero Flash sector erase!)
    prof = mrr_get_profile("0682")
    sec_drv_addr = int(prof["flash_sector_driver_addr"])

    class CorruptSramBus(FakeMrrBus):
        def __init__(self) -> None:
            super().__init__(sw_profile="0682", xcp_gate_open=True)
            self.sector_drv_armed = False

        def _write_mem(self, address: int, data: bytes) -> None:
            if address == int(self.profile["xcp_synch_slot"]) and data == sec_drv_addr.to_bytes(4, "big"):
                self.sector_drv_armed = True
            super()._write_mem(address, data)
            if address == int(self.profile["flash_driver_upper_phys"]) and len(data) >= 64:
                # Simulate silent SRAM corruption during upload of flash_drv_high
                self.sram[address + 16] ^= 0xFF

    bus_corrupt = CorruptSramBus()
    orig_cflash = bytes(bus_corrupt.cflash)
    with pytest.raises(RuntimeError, match="BUILD_CHECKSUM"):
        can_mrr_activate_swap("fake", groups=(8, 3, 4, 7), bus=bus_corrupt, session_dir=tmp_path / "corrupt_sram")
    assert bus_corrupt.sector_drv_armed is False
    assert bytes(bus_corrupt.cflash) == orig_cflash


def test_mrr_issue_237_profile_0682_hashes_and_bench_dataset_mismatch_warning() -> None:
    """#237: 0682 profile carries verified stock/cp_disable SHA-256 hashes, and active DTC 0x201000 (B201200
    DATASET_MISMATCH) emits a bilingual diagnostic note explaining NvM 0x25 + Dem EnableCondition 0."""
    p0682 = mrr_get_profile("0682")
    assert p0682["stock_app_sha256"] == "bd4b03fa5e5f56951ddd92ac38f0febaf9b4c516e135f568ab3fd15bf1f39d8d"
    assert p0682["cp_disable_app_sha256"] == "dcb09206fb032af722c18d7c80b65e05c29ffda4a12c354ea0c139ae75391954"

    class Dtc201000Bus(FakeMrrBus):
        def _handle_uds(self, pdu: bytes) -> None:
            if pdu == b"\x19\x02\xff":
                # Active 0x201000 (B201200 DATASET_MISMATCH, status 0x09)
                self._enqueue_isotp(MRR_UDS_RX_ID, b"\x59\x02\xff\x20\x10\x00\x09")
                return
            super()._handle_uds(pdu)

    class _WarnCapture:
        def __init__(self) -> None:
            self.warnings: list[str] = []

        def info(self, _m: str) -> None:
            pass

        def warning(self, m: str) -> None:
            self.warnings.append(m)

        def step(self, *_a, **_k) -> None:
            pass

        def progress(self, *_a, **_k) -> None:
            pass

        def check_cancelled(self) -> None:
            pass

        @contextlib.contextmanager
        def uninterruptible(self):
            yield

    from contitool.i18n import get_lang

    orig_lang = get_lang()
    try:
        for lang, tok in (("ru", "B201200"), ("en", "B201200")):
            set_lang(lang)
            cap = _WarnCapture()
            bus = Dtc201000Bus(sw_profile="0682", cp_counter=0x0020, xcp_gate_open=True)
            res = can_mrr_reset_cp_counter("fake", bus=bus, reset_after=False, reporter=cap)  # type: ignore[arg-type]
            assert res["status_after"]["cp_counter"] == 0
            assert any(tok in w and "0x25" in w for w in cap.warnings)
    finally:
        set_lang(orig_lang)


def test_mrr_issues_242_246_nmh_wakeup_s3_hold_ch4_scan_and_vw372_0902_diagnostic(monkeypatch) -> None:
    """#242/#246: send_wake_pulse emits 0x17F00010 NMH_Gateway frames, precheck arms 10 03 + 3E 00, bridge scan
    includes ch4, and early VW372 rejecting 2E 09 02 with NRC 0x31 raises a clear bilingual RuntimeError."""
    from contitool.can.mrr import MRR_NMH_WAKE_DATA_0, MRR_NMH_WAKE_DATA_1, MRR_NMH_WAKE_ID

    # 1. send_wake_pulse includes 0x17F00010 (VW NMH_Gateway) + 0x1B000010 + 0x3C0
    class WakeCaptureBus(FakeMrrBus):
        def __init__(self) -> None:
            super().__init__(sw_profile="0771", xcp_gate_open=True)
            self.wakes: list[tuple[int, bool, bytes]] = []

        def send(self, msg: can.Message, timeout: float | None = None) -> None:
            if msg.arbitration_id in (MRR_NMH_WAKE_ID, MRR_NM_WAKE_ID, 0x3C0):
                self.wakes.append((msg.arbitration_id, bool(msg.is_extended_id), bytes(msg.data)))
                return
            super().send(msg, timeout=timeout)

    wbus = WakeCaptureBus()
    with MrrCanLink("fake", bus=wbus) as wlink:
        wlink.send_wake_pulse()
    assert (MRR_NMH_WAKE_ID, True, MRR_NMH_WAKE_DATA_0) in wbus.wakes
    assert (MRR_NMH_WAKE_ID, True, MRR_NMH_WAKE_DATA_1) in wbus.wakes
    assert (MRR_NM_WAKE_ID, True, MRR_NM_WAKE_DATA) in wbus.wakes

    # 2. _precheck_mrr_platform_before_bridge arms 10 03 + 3E 00 and _managed_mrr_session discovers radar on ch4!
    precheck_bus = FakeMrrBus(sw_profile="0771", xcp_gate_open=True)
    seen_precheck_uds: list[bytes] = []
    orig_handle = precheck_bus._handle_uds

    def _track_uds(pdu: bytes) -> None:
        seen_precheck_uds.append(bytes(pdu))
        orig_handle(pdu)

    precheck_bus._handle_uds = _track_uds  # type: ignore[method-assign]
    scanned_channels: list[int] = []
    orig_init = MrrCanLink.__init__

    def _inject_gw_link(self: MrrCanLink, port: str, **kw):
        if kw.get("via_gateway") and not kw.get("via_bridge") and kw.get("bus") is None:
            kw["bus"] = precheck_bus
        orig_init(self, port, **kw)

    @contextlib.contextmanager
    def _fake_bridge(_port: str, **kw):
        ch = int(kw["target_channel"])
        scanned_channels.append(ch)
        b = FakeMrrBus(sw_profile="0771", xcp_gate_open=True)
        yield type("B", (), {"bus": b, "target_channel": ch})()

    monkeypatch.setattr(MrrCanLink, "__init__", _inject_gw_link)
    monkeypatch.setattr(mrr_can_mod, "j533_can_bridge", _fake_bridge)
    monkeypatch.setattr(
        mrr_can_mod,
        "_probe_mrr_link_alive",
        lambda _lnk, attempts=3: scanned_channels[-1] == 4,
    )
    mrr_can_mod._DISCOVERED_MRR_BRIDGE_CHANNEL_BY_PORT.clear()
    with mrr_can_mod._managed_mrr_session(
        "port-246",
        interface="slcan",
        via_gateway=True,
        gateway_bridge=True,
        gateway_channel=2,
        needs_raw_extended_can=True,
    ) as (_lnk, bridged):
        assert bridged is True
    assert scanned_channels == [2, 0, 1, 4]
    assert b"\x10\x03" in seen_precheck_uds
    assert b"\x3e\x00" in seen_precheck_uds
    monkeypatch.undo()

    # 3. Early EV_ACCMRRBoschVW372 (5Q0907572D SW 0304) rejecting 2E 09 02 with NRC 0x31 tries 10 4F and gives clear error
    class EarlyVw372No0902Bus(FakeMrrBus):
        def __init__(self) -> None:
            super().__init__(sw_profile="0771", xcp_gate_open=False)
            self.saw_104f = False

        def _handle_uds(self, pdu: bytes) -> None:
            if pdu == b"\x22\xf1\x87":
                self._enqueue_isotp(MRR_UDS_RX_ID, b"\x62\xf1\x875Q0907572D ")
                return
            if pdu == b"\x22\xf1\x89":
                self._enqueue_isotp(MRR_UDS_RX_ID, b"\x62\xf1\x890304")
                return
            if pdu == b"\x22\xf1\x9e":
                self._enqueue_isotp(MRR_UDS_RX_ID, b"\x62\xf1\x9eEV_ACCMRRBoschVW372")
                return
            if pdu == b"\x10\x4f":
                self.saw_104f = True
                self._enqueue_isotp(MRR_UDS_RX_ID, b"\x50\x4f\x00\x32\x01\xf4")
                return
            if pdu == b"\x27\x03":
                self._enqueue_isotp(MRR_UDS_RX_ID, b"\x67\x03\x00\x00\x00\x00")
                return
            if pdu[:3] == b"\x2e\x09\x02":
                self._enqueue_isotp(MRR_UDS_RX_ID, b"\x7f\x2e\x31")
                return
            super()._handle_uds(pdu)

    from contitool.i18n import get_lang

    orig_lang = get_lang()
    try:
        for lang, tok in (("ru", "0x0902"), ("en", "0x0902")):
            set_lang(lang)
            ebus = EarlyVw372No0902Bus()
            with MrrCanLink("fake", bus=ebus) as elink:
                elink.read_passport()
                with pytest.raises(RuntimeError, match=tok):
                    elink.enable_xcp_gate_uds()
            assert ebus.saw_104f is True
    finally:
        set_lang(orig_lang)


def test_mrr_issue_243_fblv_recovery_via_native_gateway_warns_and_polls_cleanly(monkeypatch) -> None:
    """#243: FBLv recovery over native J533 gateway routing emits a gateway-latency warning on real buses."""
    from contitool.can.mrr import _enter_mrr_fblv_recovery_session
    from contitool.core.mrr import MRR_UDS_TX_ID

    class RealGatewayFblvBus(FakeMrrBus):
        __module__ = "can.interfaces.slcan"

        def __init__(self) -> None:
            super().__init__(sw_profile="0196", xcp_gate_open=False)
            self.polls = 0

        def send(self, msg: can.Message, timeout: float | None = None) -> None:
            data = bytes(msg.data)
            if msg.arbitration_id == MRR_UDS_TX_ID and len(data) >= 3 and data[1] == 0x10 and data[2] == 0x02:
                self.polls += 1
                if self.polls >= 2:
                    self._enqueue_frame(MRR_UDS_RX_ID, b"\x06\x50\x02\x00\x32\x01\xf4\x55")
                return
            super().send(msg, timeout=timeout)

    monkeypatch.setattr(mrr_can_mod.time, "sleep", lambda _s: None)
    warns: list[str] = []

    class _Rep:
        def info(self, _m: str) -> None:
            pass

        def warning(self, m: str) -> None:
            warns.append(m)

        def check_cancelled(self) -> None:
            pass

    gbus = RealGatewayFblvBus()
    with MrrCanLink("fake", interface="slcan", bus=gbus, via_gateway=True, via_bridge=False, sw_profile="0196") as glink:
        pdu = _enter_mrr_fblv_recovery_session(glink, has_app_passport=False, timeout=0.5, reporter=_Rep())  # type: ignore[arg-type]
        assert pdu[:2] == b"\x50\x02"
    assert any("Extended CAN" in w for w in warns)


def test_mrr_issue_263_gen2_3c00_stub_emits_0xff_and_upgrades_legacy_4f(tmp_path: Path) -> None:
    """#263: Gen 2 DID 0x3C00 stub emits 0xFF (`se_bmaski r0, 8`) so ODIS shows Configuration OK / Functions available,
    while earlier v2.3.0-rc15..rc20 0x4F (`se_li r0, 0x4F`) stubs are detected as `partial` (`legacy`) and upgrade/restore cleanly.
    """
    from contitool.can.mrr import can_mrr_activate_swap, can_mrr_read_keys, can_mrr_restore_swap_stock
    from contitool.core.mrr import (
        _MRR_GEN2_3C00_LEGACY_4F_SUFFIX,
        _mrr_decode_gen2_3c00_legacy_4f_stub,
        mrr_decode_gen2_3c00_read_stub,
        mrr_detect_profile,
        mrr_inspect_swap_sites,
    )

    stub_ff = mrr_build_gen2_3c00_read_stub(8, 3, 4, 7)
    assert len(stub_ff) == 56
    assert stub_ff[36:38] == bytes.fromhex("2c80")  # se_bmaski r0, 8 -> 0x000000FF
    assert mrr_decode_gen2_3c00_read_stub(stub_ff) == (8, 3, 4, 7)
    assert _mrr_decode_gen2_3c00_legacy_4f_stub(stub_ff) is None

    # Construct legacy rc15..rc20 0x4F stub (`4cf0`)
    stub_4f = stub_ff[:16] + _MRR_GEN2_3C00_LEGACY_4F_SUFFIX
    assert len(stub_4f) == 56
    assert stub_4f[36:38] == bytes.fromhex("4cf0")
    assert mrr_decode_gen2_3c00_read_stub(stub_4f) is None
    assert _mrr_decode_gen2_3c00_legacy_4f_stub(stub_4f) == (8, 3, 4, 7)

    # Fresh SWaP activation on 0682 reports 0xFF in UDS 22 3C 00 (all ODX bits 0x01..0x40 set)
    bus = FakeMrrBus(sw_profile="0682", cp_counter=0x0000, xcp_gate_open=True)
    res_new = can_mrr_activate_swap("fake", groups=(8, 3, 4, 7), bus=bus, session_dir=tmp_path / "new_0682")
    assert res_new["cflash_swap"]["swap_patch_state"] == "swap_activated"
    assert res_new["cflash_swap"]["patched_points"] == 22
    feats_new = res_new["swap_uds"]["features"]
    assert len(feats_new) == 4
    assert all(f["status"] == 0xFF and f["status_hex"] == "0xFF" and f["state"] == "active" for f in feats_new)

    # Simulate radar previously patched with rc15..rc20 (0x4F stub at data_pa)
    prof = mrr_get_profile("0682")
    d_pa = int(prof["swap_config"]["uds_3c00"]["data_pa"])
    bus.cflash[d_pa : d_pa + 56] = stub_4f

    # Profile auto-detection from binary image still matches verified 0682
    det = mrr_detect_profile(image_bytes=bytes(bus.cflash))
    assert det["verified"] is True and det["sw"] == "0682"

    insp_leg = mrr_inspect_swap_sites(prof, lambda a, n: bytes(bus.cflash[a : a + n]))
    assert insp_leg["swap_patch_state"] == "partial"
    assert insp_leg["patched_points"] == 21
    assert insp_leg["points"][-1]["state"] == "legacy"

    live_leg = can_mrr_read_keys("fake", bus=bus)
    assert live_leg["swap_patch_state"] == "partial"
    assert all(f["status"] == 0x4F for f in live_leg["swap_uds"]["features"])

    # 1-click upgrade rewrites DID 0x3C00 stub to 0xFF (and skips unchanged 0x060000 sector!)
    res_upg = can_mrr_activate_swap("fake", groups=(8, 3, 4, 7), bus=bus, session_dir=tmp_path / "upg_0682")
    assert res_upg["cflash_swap"]["swap_patch_state"] == "swap_activated"
    assert res_upg["cflash_swap"]["patched_points"] == 22
    assert all(f["status"] == 0xFF for f in res_upg["swap_uds"]["features"])

    # 1-click restore from legacy 0x4F stub also restores cleanly back to stock
    bus.cflash[d_pa : d_pa + 56] = stub_4f
    res_rst = can_mrr_restore_swap_stock("fake", bus=bus, session_dir=tmp_path / "rst_4f")
    assert res_rst["swap_patch_state"] == "stock"
    assert res_rst["cflash_swap"]["stock_points"] == 22


def test_mrr_gen2_sbc_last_tb_addresses_dpdu_raw_fast_read_and_mb31_deactivation() -> None:
    """Issue #309 + Report r2:
    1. All 4 Gen 2 MPC5675K profiles use the real SBC Window-Watchdog last_tb timestamp address (-0x70 before OS task timestamp).
    2. D-PDU RawMode buses (every_id_raw=True) are eligible for 0x77E fast_read, while standard D-PDU without every_id_raw falls back.
    3. fast_read masks all FlexCAN_A mailbox interrupts (IMASK1 = 0) and deactivates MB31.CS before writing MB31.ID.
    """
    expected_tb = {
        "0682": 0x40016EF8,
        "X720": 0x400176F0,
        "0771": 0x40017C78,
        "0780": 0x40017C90,
    }
    for sw, addr in expected_tb.items():
        assert mrr_get_profile(sw)["sbc_last_tb_addr"] == addr

    drv = mrr_build_fast_read_ram_driver(
        dto_buffer_addr=0x4001AA3C,
        driver_control_addr=MRR_GEN2_DRIVER_CONTROL,
    )
    # andc r0, r26, r26 -> IMASK1 = 0, followed by MB31.CS (0x270) before MB31.ID (0x274)
    imask_zero = ((31 << 26) | (26 << 21) | (0 << 16) | (26 << 11) | (60 << 1)).to_bytes(4, "big")
    cs_store = ((0x54 << 24) | (29 << 21) | (4 << 16) | 0x0270).to_bytes(4, "big")
    id_store = ((0x54 << 24) | (28 << 21) | (4 << 16) | 0x0274).to_bytes(4, "big")
    assert imask_zero in drv
    assert drv.index(cs_store) < drv.index(id_store)

    bus_raw = FakeMrrBus(sw_profile="0780", xcp_gate_open=True)
    bus_raw.every_id_raw = True  # type: ignore[attr-defined]
    with MrrCanLink("fake", interface="dpdu", bus=bus_raw, sw_profile="0780") as link_raw:
        link_raw.xcp_connect_and_unlock()
        prof = mrr_get_profile("0780")
        assert link_raw._fast_read_eligible(prof, [("app", 0x00030000, 512)]) is True
        res_chunks = link_raw.xcp_read_fast_regions([("app", 0x00030000, 512)], profile=prof)
        assert link_raw.last_read_used_fast is True
        assert res_chunks[0][2] == 3  # 512 B split into 192 + 192 + 128 B (<= 24 frames/call for Gen 2 16 ms SBC window)
        assert res_chunks[0][1] == bytes(bus_raw.cflash[0x00030000 : 0x00030000 + 512])

    # Non-RawMode D-PDU (every_id_raw=False / missing) stays on standard SHORT_UPLOAD
    bus_std = FakeMrrBus(sw_profile="0780", xcp_gate_open=True)
    with MrrCanLink("fake", interface="dpdu", bus=bus_std, sw_profile="0780") as link_std:
        link_std.xcp_connect_and_unlock()
        prof = mrr_get_profile("0780")
        assert link_std._fast_read_eligible(prof, [("app", 0x00030000, 64)]) is False
        res_std = link_std.xcp_read_fast_regions([("app", 0x00030000, 64)], profile=prof)
        assert link_std.last_read_used_fast is False
        assert res_std[0][1] == bytes(bus_std.cflash[0x00030000 : 0x00030000 + 64])

    # A can.CanOperationError (e.g. dpdu.FrameError) on chunk 0 falls back cleanly to SHORT_UPLOAD instead of crashing
    bus_err = FakeMrrBus(sw_profile="0780", xcp_gate_open=True)
    bus_err.every_id_raw = True  # type: ignore[attr-defined]
    with MrrCanLink("fake", interface="dpdu", bus=bus_err, sw_profile="0780") as link_err:
        link_err.xcp_connect_and_unlock()
        prof = mrr_get_profile("0780")
        link_err.xcp_request_with_burst = lambda *_a, **_kw: (_ for _ in ()).throw(can.CanOperationError("FrameError"))  # type: ignore[method-assign]
        res_fb = link_err.xcp_read_fast_regions([("app", 0x00030000, 64)], profile=prof)
        assert link_err._fast_read_failed is True
        assert link_err.last_read_used_fast is False
        assert res_fb[0][1] == bytes(bus_err.cflash[0x00030000 : 0x00030000 + 64])











