"""Regression tests for 13 ACC Radar (MRR) issues #116, #124, #140, #141, #142, #143, #144, #145, #174, #178, #180, #183, #201, #202, #209, #211."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import can
import pytest

from contitool.can import mrr as mrr_can_mod
from contitool.can.mrr import (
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
    MRR_GEN2_3C00_LEN_STOCK,
    MRR_GEN2_DRIVER_ADDRESS,
    MRR_GEN2_DRIVER_CONTROL,
    MRR_GEN2_FLASH_DRIVER_LOWER_PHYS,
    MRR_GEN2_FLASH_DRIVER_UPPER_PHYS,
    MRR_GEN2_FLASH_SECTOR_DRIVER_ADDR,
    MRR_GEN2_FLASH_STAGE_BUFFER,
    MRR_GEN2_MMU_R31_BASE,
    MRR_PROFILES,
    MRR_UDS_RX_ID,
    MRR_XCP_RX_ID,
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
    assert vrc_calls == [sec_addr]  # post-write verification ran freshly; pre-write was NOT repeated!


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
    assert probed_channels == [2, 0, 1, 5]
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
        sbc_last_tb_addr=0x40017D00,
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
    # Hook locations MUST have been actively written during both MMU enable & disable dispatches, then restored!
    assert len(bus.mmu_dispatch_snapshots) == 2
    for ptr_snap, sent_snap, desc_snap in bus.mmu_dispatch_snapshots:
        assert int.from_bytes(ptr_snap, "big") == MRR_GEN2_DRIVER_CONTROL + 0x14 == 0x40060014
        assert sent_snap == b"\xff\x00\x00\x00"
        assert desc_snap[0x0C:0x10] == bytes([0x02, 0x04, 0x00, 0x03])
        assert int.from_bytes(desc_snap[0x18:0x1C], "big") == 0x40060000
    assert bus._read_mem(0x40000748, 4) == orig_ptr_748
    assert bus._read_mem(0x40068C08, 4) == orig_sentinel_68c08

    # Gen 2 fast-read remains disabled on xcp_read_fast_regions
    with MrrCanLink("fake", interface="slcan", bus=bus, sw_profile=sw) as link:
        link.xcp_connect_and_unlock()
        regs = link.xcp_read_fast_regions([("dflash0", 0x00800000, 32)], profile=prof)
        assert len(regs[0][1]) == 32
        assert link.last_read_used_fast is False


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


def test_mrr_gen2_uds3c00_callback_layout_and_legacy_migration(tmp_path: Path) -> None:
    """0682/X720/0771 use the 0x14-capped 3C00 callbacks; older bad stubs are reverted during migration."""
    expected = {
        "0682": (0x12C450, 0x12C4B0, 0x12C4DE),
        "X720": (0x13C5F4, 0x13C654, 0x13C682),
        "0771": (0x141124, 0x141184, 0x1411B2),
        "0780": (0x141470, 0x1414D0, 0x141434),
    }
    for sw, (data_pa, len_pa, cond_pa) in expected.items():
        uds = mrr_get_profile(sw)["swap_config"]["uds_3c00"]
        assert (int(uds["data_pa"]), int(uds["len_pa"]), int(uds["cond_pa"])) == (data_pa, len_pa, cond_pa)
        bus = FakeMrrBus(sw_profile=sw, xcp_gate_open=True)
        res = can_mrr_activate_swap("fake", bus=bus, groups=(6, 0, 3, 0), session_dir=tmp_path / f"swap_{sw}")
        assert res["cflash_swap"]["active_fsids"] == ["10009006", "10009203"]
        assert res["swap_uds"]["active_fsids"] == ["10009006", "10009203"]

    bus = FakeMrrBus(sw_profile="0682", xcp_gate_open=True)
    prof = mrr_get_profile("0682")
    legacy = prof["swap_config"]["legacy_uds_3c00"]
    bus._write_mem(int(legacy["data_pa"]), mrr_build_gen2_3c00_read_stub(6, 0, 3, 0))
    bus._write_mem(int(legacy["len_pa"]), mrr_build_gen2_3c00_len_stub(6, 0, 3, 0))
    res = can_mrr_activate_swap("fake", bus=bus, groups=(6, 0, 3, 0), session_dir=tmp_path / "swap_legacy")
    assert res["cflash_swap"]["total_points"] == 24
    assert res["swap_uds"]["active_fsids"] == ["10009006", "10009203"]
    assert bus._read_mem(int(legacy["data_pa"]), 56) == bytes.fromhex(str(legacy["data_stock"]))
    assert bus._read_mem(int(legacy["len_pa"]), 10) == MRR_GEN2_3C00_LEN_STOCK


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
    # Confirm exact #202 offset inside fast_wr_drv (+0x3B4) carries `780000c57f03`
    assert fast_wr_drv[0x3B4 : 0x3BA] == bytes.fromhex("780000c57f03")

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



