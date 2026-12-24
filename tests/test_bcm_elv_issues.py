"""Regression tests for 09 BCM (#112, #118, #123, #126, #131, #152, #70, #215) and 2B ELV (#127, #129, #195) GitHub issues."""

from __future__ import annotations

from collections import deque
from pathlib import Path
from typing import Any

import can
import pytest

from contitool.can.bcm import (
    BcmCanLink,
    _enter_bcm_diagnostic_session,
    _request_bcm_cp_challenge,
    bcm_unit_folder_name,
    can_bcm_adapt_ffb,
    can_bcm_read_all,
    can_bcm_read_gfa,
    can_bcm_read_keys,
    can_bcm_status,
    can_bcm_write_keys,
)
from contitool.can.elv import ElvCanLink, can_elv_read_dflash
from contitool.can.transport import UdsNegativeResponse
from contitool.core.bcm import (
    BCM_PROFILES,
    BCM_UDS_RX_ID,
    BCM_UDS_TX_ID,
    BCM_WFS_RX_ID,
    BCM_XCP_RX_ID,
    BCM_XCP_TX_ID,
    bcm_build_job3_injection_stages,
    bcm_detect_profile,
    bcm_get_profile,
    bcm_support_info,
)
from contitool.core.elv import (
    ELV_DEV_MEM_RX_ID,
    ELV_DEV_MEM_TX_ID,
    ELV_DFLASH_BASE_ADDR,
    ELV_DFLASH_COMPACT_SIZE,
    elv_detect_profile,
)
from contitool.i18n import set_lang
from test_bcm import FakeBcmBus
from test_elv import FakeElvBus, make_synth_elv_dflash


# ────────────────────────────── #118: _send_frame AttributeError & Gateway Wake ──────────────────────────────


def test_issue_118_bcm_via_gateway_wake_uses_send_frame_and_recovers() -> None:
    """#118: `_enter_bcm_diagnostic_session` on `via_gateway=True` must call `link.send_frame(0x710, ...)` (not `_send_frame`)."""

    class SleepingGatewayBcmBus(FakeBcmBus):
        def __init__(self) -> None:
            super().__init__(profile_id="dd_0273", freq_code=0x01)
            self.woken = False
            self.gw_wake_frames: list[can.Message] = []
            self.komfort_wake_ids: list[int] = []

        def send(self, msg: can.Message, timeout: float | None = None) -> None:
            if msg.arbitration_id == 0x710:
                self.gw_wake_frames.append(msg)
                self.woken = True
                return
            if msg.arbitration_id in (0x1B000010, 0x17F00010, 0x3C0):
                self.komfort_wake_ids.append(msg.arbitration_id)
                return
            if msg.arbitration_id == BCM_UDS_TX_ID and not self.woken:
                # Ignore first UDS attempt until J533 0x710 wake frame arrives
                return
            super().send(msg, timeout=timeout)

    bus = SleepingGatewayBcmBus()
    with BcmCanLink("fake", interface="slcan", bus=bus, via_gateway=True) as link:
        ok = _enter_bcm_diagnostic_session(link, 0x03, timeout=0.05)

    assert ok is True
    assert len(bus.gw_wake_frames) == 1
    wake_msg = bus.gw_wake_frames[0]
    assert wake_msg.arbitration_id == 0x710
    assert wake_msg.is_extended_id is False
    assert bytes(wake_msg.data) == b"\x02\x10\x03\xaa\xaa\xaa\xaa\xaa"
    assert 0x1B000010 in bus.komfort_wake_ids
    assert 0x17F00010 in bus.komfort_wake_ids
    assert 0x3C0 in bus.komfort_wake_ids

    # End-to-end `can_bcm_status(..., via_gateway=True)` recovers cleanly without AttributeError
    bus2 = SleepingGatewayBcmBus()
    st = can_bcm_status("fake", interface="slcan", via_gateway=True, bus=bus2)
    assert st["profile"]["id"] == "dd_0273"
    assert len(bus2.gw_wake_frames) == 1


# ────────────────────────────── #123: 22 02 F9 -> 7F 22 21 busyRepeatRequest ──────────────────────────────


def test_issue_123_write_keys_retries_transient_02f9_busy_and_0x22_without_hard_reset() -> None:
    """#123: transient `7F 22 21` / `7F 22 22` on `22 02 F9` retries safely with `10 01 -> 10 03` and no mid-write `11 01`."""
    init_ika = bytes.fromhex("112233445566778899aabbccddeeff01")
    init_gfa = bytes.fromhex("a0a1a2a3a4a5a6a7a8a9aaabacadaeaf")
    new_ika = bytes.fromhex("0123456789abcdef0123456789abcdef")
    new_gfa = bytes.fromhex("fedcba9876543210fedcba9876543210")

    class TransientBusy02F9Bus(FakeBcmBus):
        def __init__(self, nrcs: list[int | None]) -> None:
            super().__init__(profile_id="dd_0273", ika=init_ika, gfa=init_gfa, freq_code=0x03)
            self._nrcs = deque(nrcs)
            self.uds_history: list[bytes] = []
            self.hard_resets_before_00bd = 0
            self._saw_00be = False
            self._saw_00bd = False

        def _handle_uds(self, pdu: bytes) -> None:
            self.uds_history.append(bytes(pdu))
            if pdu == b"\x11\x01" and not self._saw_00bd:
                self.hard_resets_before_00bd += 1
            if pdu[:3] == b"\x2e\x00\xbe":
                self._saw_00be = True
            elif pdu[:3] == b"\x2e\x00\xbd":
                self._saw_00bd = True
            if pdu == b"\x22\x02\xf9" and self._nrcs:
                nrc = self._nrcs.popleft()
                if nrc is not None:
                    self._enqueue_isotp(BCM_UDS_RX_ID, bytes([0x7F, 0x22, nrc]))
                    return
            super()._handle_uds(pdu)

    # 2x NRC 0x21 before 2E 00BE -> OK; 1x NRC 0x21 + 1x NRC 0x22 before 2E 00BD -> OK
    bus = TransientBusy02F9Bus([0x21, 0x21, None, 0x21, 0x22, None])
    res = can_bcm_write_keys(
        "fake",
        current_ika=init_ika,
        new_ika=new_ika,
        new_gfa=new_gfa,
        interface="slcan",
        bus=bus,
    )

    assert res["ika_written"] is True
    assert res["gfa_written"] is True
    assert bus.ika == new_ika
    assert bus.gfa == new_gfa
    assert bus.hard_resets_before_00bd == 0
    # Verify safe 10 01 -> 10 03 session toggle occurred during retries
    assert b"\x10\x01" in bus.uds_history
    assert bus.uds_history.count(b"\x22\x02\xf9") >= 6


@pytest.mark.parametrize("lang,expected_tokens", [
    ("ru", ("7F 22 21", "busyRepeatRequest", "22 02 F9", "11 01")),
    ("en", ("7F 22 21", "busyRepeatRequest", "22 02 F9", "11 01")),
])
def test_issue_123_persistent_02f9_busy_raises_clear_bilingual_error(lang: str, expected_tokens: tuple[str, ...]) -> None:
    """#123: persistent `7F 22 21` across all 5 attempts raises a clear bilingual `RuntimeError` with recovery advice."""
    set_lang(lang)

    class AlwaysBusy02F9Bus(FakeBcmBus):
        def __init__(self) -> None:
            super().__init__(profile_id="dd_0273", freq_code=0x03)
            self.f9_calls = 0
            self.hard_resets = 0

        def _handle_uds(self, pdu: bytes) -> None:
            if pdu == b"\x11\x01":
                self.hard_resets += 1
            if pdu == b"\x22\x02\xf9":
                self.f9_calls += 1
                self._enqueue_isotp(BCM_UDS_RX_ID, b"\x7f\x22\x21")
                return
            super()._handle_uds(pdu)

    bus = AlwaysBusy02F9Bus()
    with pytest.raises(RuntimeError) as exc_info:
        can_bcm_write_keys(
            "fake",
            current_ika=bus.ika,
            new_gfa="fedcba9876543210fedcba9876543210",
            interface="slcan",
            bus=bus,
        )

    msg = str(exc_info.value)
    for tok in expected_tokens:
        assert tok in msg
    assert bus.f9_calls == 5
    assert bus.hard_resets == 0


def test_issue_123_partial_write_02f9_busy_preserves_new_ika_warning_and_never_resets() -> None:
    """If `2E 00BE` already committed `new_ika` and `22 02 F9` before `2E 00BD` stays busy, surface `new_ika` and never `11 01`."""
    set_lang("en")
    init_ika = bytes.fromhex("112233445566778899aabbccddeeff01")
    new_ika = bytes.fromhex("0123456789abcdef0123456789abcdef")
    new_gfa = bytes.fromhex("fedcba9876543210fedcba9876543210")

    class BusyAfter00BeBus(FakeBcmBus):
        def __init__(self) -> None:
            super().__init__(profile_id="dd_0273", ika=init_ika, freq_code=0x03)
            self.ika_committed = False
            self.hard_resets = 0

        def _handle_uds(self, pdu: bytes) -> None:
            if pdu == b"\x11\x01":
                self.hard_resets += 1
            if pdu[:3] == b"\x2e\x00\xbe":
                super()._handle_uds(pdu)
                self.ika_committed = True
                return
            if pdu == b"\x22\x02\xf9" and self.ika_committed:
                self._enqueue_isotp(BCM_UDS_RX_ID, b"\x7f\x22\x21")
                return
            super()._handle_uds(pdu)

    bus = BusyAfter00BeBus()
    with pytest.raises(RuntimeError) as exc_info:
        can_bcm_write_keys(
            "fake",
            current_ika=init_ika,
            new_ika=new_ika,
            new_gfa=new_gfa,
            interface="slcan",
            bus=bus,
        )

    msg = str(exc_info.value)
    assert new_ika.hex().upper() in msg
    assert "7F 22 21" in msg
    assert bus.hard_resets == 0


def test_issue_123_non_retryable_nrc_on_02f9_fails_immediately() -> None:
    """Non-transient NRCs like `7F 22 31` (`requestOutOfRange`) must not be retried."""

    class Nrc31Bus(FakeBcmBus):
        def __init__(self) -> None:
            super().__init__(profile_id="dd_0273")
            self.f9_calls = 0

        def _handle_uds(self, pdu: bytes) -> None:
            if pdu == b"\x22\x02\xf9":
                self.f9_calls += 1
                self._enqueue_isotp(BCM_UDS_RX_ID, b"\x7f\x22\x31")
                return
            super()._handle_uds(pdu)

    bus = Nrc31Bus()
    with BcmCanLink("fake", interface="slcan", bus=bus) as link:
        with pytest.raises(UdsNegativeResponse) as exc_info:
            _request_bcm_cp_challenge(link, timeout=0.5)
    assert exc_info.value.nrc == 0x31
    assert bus.f9_calls == 1


# ────────────────────────────── #152 & #70: Bridge Wake, Reachability, XCP Retry, Profiles ──────────────────────────────


def test_issue_152_and_70_bcm_profiles_and_xcp_connect_wake_retry() -> None:
    """#152: `5Q0937084EC SW 0511` maps to `ea_0511` (`0x1BFC7600/01`) and `xcp_connect` retries after wake burst.
    #70: `5Q0937087AS SW 0245` (`EV_BodyContrModul1UDSBosc`) is recognized as Bosch (`non_continental=True`)."""
    ec_passport = {
        "part_number": "5Q0937084EC",
        "sw_version": "0511",
        "hw_version": "H44",
        "asam_odx": "EV_BCMMQB",
    }
    ec_prof = bcm_detect_profile(ec_passport)
    assert ec_prof["id"] == "ea_0511"
    assert ec_prof["matched"] is True
    assert ec_prof["xcp_tx_id"] == BCM_XCP_TX_ID
    assert ec_prof["xcp_rx_id"] == BCM_XCP_RX_ID
    assert bcm_support_info(ec_passport)["verified"] is True

    bosch_70 = {
        "part_number": "5Q0937087AS",
        "sw_version": "0245",
        "system_name": "BCM PQ37BOSCH",
        "asam_odx": "EV_BodyContrModul1UDSBosc",
        "fazit": "TST-00001.01.20********",
    }
    sup_70 = bcm_support_info(bosch_70)
    assert sup_70["non_continental"] is True
    assert sup_70["verified"] is False

    # xcp_connect wakes & succeeds on round 2 if round 1 dropped right after wake/bridge switch
    class WakeOnSecondXcpBus(FakeBcmBus):
        def __init__(self) -> None:
            super().__init__(profile_id="ea_0511")
            self.xcp_attempts = 0
            self.wake_frames = 0

        def send(self, msg: can.Message, timeout: float | None = None) -> None:
            if msg.arbitration_id in (0x17F00010, 0x3C0):
                self.wake_frames += 1
                return
            if msg.arbitration_id == BCM_XCP_TX_ID and bytes(msg.data)[0] == 0xFF:
                self.xcp_attempts += 1
                if self.xcp_attempts == 1:
                    return  # drop first XCP CONNECT before wake retry
            super().send(msg, timeout=timeout)

    bus = WakeOnSecondXcpBus()
    with BcmCanLink("fake", interface="slcan", bus=bus) as link:
        resp = link.xcp_connect(profile=ec_prof, timeout=0.05)
    assert resp[0] == 0xFF
    assert bus.xcp_attempts == 2
    assert bus.wake_frames >= 2


def test_issue_152_bridge_sends_multi_wake_and_fails_fast_when_bcm_silent_on_bridge(monkeypatch) -> None:
    """#152: if `09 BCM` answers precheck via J533 routing but is silent over bridge `ch0`, fail fast with clear UDS bridge error."""
    set_lang("en")
    pre_bus = FakeBcmBus(profile_id="ea_0511")

    class SilentBridgeBus(FakeBcmBus):
        def __init__(self) -> None:
            super().__init__(profile_id="ea_0511")
            self.wake_nm_count = 0
            self.xcp_tx_count = 0

        def send(self, msg: can.Message, timeout: float | None = None) -> None:
            if msg.arbitration_id == 0x17F00010:
                self.wake_nm_count += 1
                return
            if msg.arbitration_id in (BCM_XCP_TX_ID, 0x1BFC6C00):
                self.xcp_tx_count += 1
                return
            # Silent on 0x70E -> 0x778 over bridge ch0
            return

    silent_bridge_bus = SilentBridgeBus()

    class DummyBridge:
        def __init__(self, *a: Any, **kw: Any) -> None:
            self.bus = silent_bridge_bus

        def __enter__(self) -> DummyBridge:
            return self

        def __exit__(self, *a: Any) -> None:
            pass

    monkeypatch.setattr("contitool.can.bridge.j533_can_bridge", lambda *a, **kw: DummyBridge(*a, **kw))
    # Speed up timeout for unit test while preserving real retry logic
    monkeypatch.setattr(
        "contitool.can.bcm._enter_bcm_diagnostic_session",
        lambda link, session_id=0x03, *, timeout=1.5: False if link.bus is silent_bridge_bus else True,
    )

    with pytest.raises(RuntimeError) as exc_info:
        can_bcm_read_keys(
            "fake",
            interface="slcan",
            via_gateway=True,
            gateway_bridge=True,
            gateway_channel=0,
            bus=pre_bus,
        )

    msg = str(exc_info.value)
    assert "0x70E" in msg and "ch0" in msg
    assert silent_bridge_bus.wake_nm_count == 3
    assert silent_bridge_bus.xcp_tx_count == 0  # failed fast before touching XCP

    # Same fast-fail guard in can_bcm_read_gfa
    silent_bridge_bus.wake_nm_count = 0
    with pytest.raises(RuntimeError, match="ch0"):
        can_bcm_read_gfa(
            "fake",
            interface="slcan",
            via_gateway=True,
            gateway_bridge=True,
            gateway_channel=0,
            bus=pre_bus,
        )
    assert silent_bridge_bus.wake_nm_count == 3
    assert silent_bridge_bus.xcp_tx_count == 0


# ────────────────────────────── #127 & #129: 2B ELV All-Zero Fast-Fail Probe ──────────────────────────────


@pytest.mark.parametrize(
    "part_number,sw_version,lang",
    [
        ("5Q0905861A", "0120", "ru"),
        ("5Q0905861A", "0120", "en"),
        ("2Q0905861A", "0021", "ru"),
        ("2Q0905861A", "0021", "en"),
    ],
)
def test_issues_127_129_elv_all_zero_dev_read_fails_fast_after_8_frames(
    part_number: str,
    sw_version: str,
    lang: str,
    tmp_path: Path,
) -> None:
    """#127 (`5Q0905861A SW 0120`) & #129 (`2Q0905861A SW 0021`): abort after probing Pool 0 + Pool 1 (8 frames, not 4096)."""
    set_lang(lang)

    # Profile check already warns for both unsupported units
    prof = elv_detect_profile({"part_number": part_number, "sw_version": sw_version})
    assert prof["verified"] is False
    assert prof["warning"] and part_number in prof["warning"] and sw_version in prof["warning"]

    class AllZeroElvBus(FakeElvBus):
        def __init__(self) -> None:
            super().__init__(make_synth_elv_dflash(active_pool=1, format_64k=False))
            self.parsed["identity"]["part_number"] = part_number
            self.parsed["identity"]["sw_version"] = sw_version
            self.dev_read_addrs: list[int] = []

        def send(self, msg: can.Message, timeout: float | None = None) -> None:
            if msg.arbitration_id == ELV_DEV_MEM_TX_ID and len(msg.data) == 8 and bytes(msg.data[5:8]) == b"42B":
                addr = int.from_bytes(msg.data[0:4], "little")
                self.dev_read_addrs.append(addr)
                self._enqueue(ELV_DEV_MEM_RX_ID, b"\x00" * 8)
                return
            super().send(msg, timeout=timeout)

    bus = AllZeroElvBus()
    with pytest.raises(RuntimeError) as exc_info:
        can_elv_read_dflash("fake", out_dir=tmp_path, bus=bus)

    # Probed Pool 0 (4 frames: 0xFCFF8000..0xFCFF8018) + Pool 1 (4 frames: 0xFCFFC000..0xFCFFC018) = 8 frames total!
    assert len(bus.dev_read_addrs) == 8
    assert bus.dev_read_addrs[:4] == [ELV_DFLASH_BASE_ADDR + off for off in range(0, 32, 8)]
    assert bus.dev_read_addrs[4:] == [ELV_DFLASH_BASE_ADDR + 0x4000 + off for off in range(0, 32, 8)]

    err = str(exc_info.value)
    assert part_number in err and sw_version in err
    assert "0x1BFD8A0B" in err and "42B" in err
    assert "0xFCFF8000" in err and "0xFCFFC000" in err
    assert "3Q0 905 861" in err


@pytest.mark.parametrize("active_pool,zero_pool0_header", [(0, False), (1, False), (1, True)])
def test_issues_127_129_valid_elv_pools_not_blocked_by_zero_probe(
    active_pool: int,
    zero_pool0_header: bool,
    tmp_path: Path,
) -> None:
    """Valid Marquardt 3Q0 905 861 dumps (Pool 0 active, Pool 1 active, or synthetic zeroed inactive Pool 0) read cleanly."""
    raw = bytearray(make_synth_elv_dflash(active_pool=active_pool, format_64k=False))
    if zero_pool0_header:
        raw[0:32] = b"\x00" * 32
    bus = FakeElvBus(bytes(raw))

    rd = can_elv_read_dflash("fake", out_dir=tmp_path / f"p{active_pool}_{zero_pool0_header}", bus=bus)
    assert rd["dflash_bytes"] == bytes(raw)
    assert rd["dflash_parsed"]["all_crc_ok"] is True
    assert rd["dflash_parsed"]["active_pool"] == active_pool

    dev_frames = [m for m in bus.sent_frames if m.arbitration_id == ELV_DEV_MEM_TX_ID]
    assert len(dev_frames) == ELV_DFLASH_COMPACT_SIZE // 8
    assert len({bytes(m.data) for m in dev_frames}) == len(dev_frames)


# ────────────────────────────── #126 (SW 0137) & #131 (SW 0112): 09 BCM Firmware Profiles ──────────────────────────────


def test_issues_126_and_131_bcm_profiles_s_0112_and_ac_0137_static_layout() -> None:
    """#131 (`5Q0937084S SW 0112`) & #126 (`5Q0937085AC SW 0137`): verify extracted SRAM addresses and profile detection."""
    s_prof = BCM_PROFILES["s_0112"]
    assert s_prof["xcp_tx_id"] == BCM_XCP_TX_ID
    assert s_prof["xcp_rx_id"] == BCM_XCP_RX_ID
    assert s_prof["r13"] == 0x40008004
    assert s_prof["gfa_aes_buf"] == 0x40006586
    assert s_prof["last_round_key_addr"] == 0x400066E8
    assert s_prof["last_round_key_addr"] - s_prof["gfa_aes_buf"] == 0x162
    assert s_prof["gfa_working_addr"] == 0x4000C46C
    assert s_prof["ika_working_addr"] == 0x4000C48C
    assert s_prof["common_key_addr"] == 0x4000C49C
    assert s_prof["ffb_key_addr"] == 0x400078AE
    assert s_prof["ffb_nvm_key_addr"] == 0x400078AE
    assert s_prof["ffb_serials_addr"] == 0x400078BE
    assert s_prof["ffb_counters_addr"] == 0x400078DA
    assert s_prof["ffb_syncs_addr"] == 0x400078F6
    assert s_prof["ffb_freq_addr"] == 0x40009018
    assert s_prof["wfs_rx_desc"] == 0x40007918
    assert s_prof["wfs_rx_buf"] == 0x40007955
    assert s_prof["selected_queue_addr"] == 0x40007AC0
    assert s_prof["queue_base_addr"] == 0x40007AC4
    assert s_prof["current_queue_addr"] == 0x40007B0C
    assert s_prof["job_state_base_addr"] == 0x40007B10
    assert s_prof["job3_state_addr"] == 0x40007B43
    assert s_prof["queue_slots"] == 9
    assert s_prof["queue_base_addr"] + s_prof["queue_slots"] * 8 == s_prof["current_queue_addr"]

    ac_prof = BCM_PROFILES["ac_0137"]
    assert ac_prof["xcp_tx_id"] == BCM_XCP_TX_ID
    assert ac_prof["xcp_rx_id"] == BCM_XCP_RX_ID
    assert ac_prof["r13"] == 0x40008004
    assert ac_prof["gfa_aes_buf"] == 0x40006DFE
    assert ac_prof["last_round_key_addr"] == 0x40006F60
    assert ac_prof["last_round_key_addr"] - ac_prof["gfa_aes_buf"] == 0x162
    assert ac_prof["gfa_working_addr"] == 0x4000E4D8
    assert ac_prof["ika_working_addr"] == 0x4000E4F8
    assert ac_prof["common_key_addr"] == 0x4000E508
    assert ac_prof["ffb_key_addr"] == 0x400084E8
    assert ac_prof["ffb_nvm_key_addr"] == 0x400084E8
    assert ac_prof["ffb_serials_addr"] == 0x400084F8
    assert ac_prof["ffb_counters_addr"] == 0x40008514
    assert ac_prof["ffb_syncs_addr"] == 0x40008530
    assert ac_prof["ffb_freq_addr"] == 0x40009D68
    assert ac_prof["wfs_rx_desc"] == 0x4000C1B4
    assert ac_prof["wfs_rx_buf"] == 0x400085A1
    assert ac_prof["selected_queue_addr"] == 0x40008798
    assert ac_prof["queue_base_addr"] == 0x4000879C
    assert ac_prof["current_queue_addr"] == 0x400087DC
    assert ac_prof["job_state_base_addr"] == 0x400087E0
    assert ac_prof["job3_state_addr"] == 0x40008813
    assert ac_prof["queue_slots"] == 8
    assert ac_prof["queue_base_addr"] + ac_prof["queue_slots"] * 8 == ac_prof["current_queue_addr"]

    for alias in ("s", "aa", "0112", "s_0112", "5Q0937084S", "5Q0937084N", "5Q0937084J", "5Q0937084E", "5Q0937084AA"):
        assert bcm_get_profile(alias)["id"] == "s_0112"
    for alias in (
        "ac",
        "0137",
        "ac_0137",
        "5Q0937085AC",
        "5Q0937085BD",
        "5Q0937085F",
        "5Q0937085J",
        "5Q0937085M",
        "5Q0937085Q",
    ):
        assert bcm_get_profile(alias)["id"] == "ac_0137"

    # Detection by SW version and part_number fallback
    for pn in ("5Q0937084S", "5Q0937084N", "5Q0937084J", "5Q0937084E"):
        det = bcm_detect_profile({"part_number": pn, "sw_version": "0112", "asam_odx": "EV_BCMCONTI"})
        assert det["id"] == "s_0112" and det["matched"] is True
        assert bcm_detect_profile({"part_number": pn, "sw_version": ""})["id"] == "s_0112"
        sup = bcm_support_info({"part_number": pn, "sw_version": "0112", "asam_odx": "EV_BCMCONTI"})
        assert sup["verified"] is True and sup["non_continental"] is False and sup["warning"] is None

    for pn in ("5Q0937085AC", "5Q0937085BD", "5Q0937085F", "5Q0937085J", "5Q0937085M", "5Q0937085Q"):
        det = bcm_detect_profile({"part_number": pn, "sw_version": "0137", "asam_odx": "EV_BCMCONTI"})
        assert det["id"] == "ac_0137" and det["matched"] is True
        assert bcm_detect_profile({"part_number": pn, "sw_version": ""})["id"] == "ac_0137"
        sup = bcm_support_info({"part_number": pn, "sw_version": "0137", "asam_odx": "EV_BCMCONTI"})
        assert sup["verified"] is True and sup["non_continental"] is False and sup["warning"] is None

    # 5Q0937085T ships with both SW 0137 (matched by SW) and SW 0124 (#139 — must NOT silently match ac_0137)
    det_t_0137 = bcm_detect_profile({"part_number": "5Q0937085T", "sw_version": "0137", "asam_odx": "EV_BCMCONTI"})
    assert det_t_0137["id"] == "ac_0137" and det_t_0137["matched"] is True
    det_t_0124 = bcm_detect_profile({"part_number": "5Q0937085T", "sw_version": "0124", "asam_odx": "EV_BCMCONTI"})
    assert det_t_0124["matched"] is False
    assert bcm_support_info({"part_number": "5Q0937085T", "sw_version": "0124"})["verified"] is False
    assert bcm_detect_profile({"part_number": "5Q0937085T", "sw_version": ""})["matched"] is False

    # Unsupported SW warning lists 0112 and 0137 in both RU and EN
    for lang in ("ru", "en"):
        set_lang(lang)
        unv = bcm_support_info({"part_number": "5Q0937084CP", "sw_version": "0299"})
        assert unv["verified"] is False
        assert unv["warning"] and "0112" in unv["warning"] and "0137" in unv["warning"]

    # send_komfort_wake_burst must be a strict no-op while hardware UDS (_hw_uds=True) is active
    bus_hw = FakeBcmBus(profile_id="ac_0137")
    sent_raw: list[int] = []
    orig_send = bus_hw.send

    def _track_send(msg: can.Message, timeout: float | None = None) -> None:
        sent_raw.append(msg.arbitration_id)
        orig_send(msg, timeout=timeout)

    bus_hw.send = _track_send  # type: ignore[method-assign]
    with BcmCanLink("fake", interface="slcan", bus=bus_hw) as link_hw:
        link_hw._hw_uds = True
        link_hw.send_komfort_wake_burst(repeat=3)
    assert sent_raw == []


@pytest.mark.parametrize(
    "profile_id,part_number,sw_version,sys_name",
    [
        ("s_0112", b"5Q0937084S ", b"0112", b"BCM MQBAB M  "),
        ("ac_0137", b"5Q0937085AC", b"0137", b"BCM MQBAB HNA"),
    ],
)
def test_issues_126_and_131_end_to_end_key_extraction_and_ffb_preservation(
    profile_id: str,
    part_number: bytes,
    sw_version: bytes,
    sys_name: bytes,
    tmp_path: Path,
) -> None:
    """#131 (`s_0112`, 9 queue slots) & #126 (`ac_0137`, 8 queue slots): end-to-end status, GFA, and IKA+GFA read."""

    class EarlyContiBcmBus(FakeBcmBus):
        def _handle_uds(self, pdu: bytes) -> None:
            if pdu in (b"\x22\xf1\x87", b"\x22\xf1\x91"):
                self._enqueue_isotp(BCM_UDS_RX_ID, bytes([0x62, pdu[1], pdu[2]]) + part_number)
                return
            if pdu == b"\x22\xf1\x89":
                self._enqueue_isotp(BCM_UDS_RX_ID, b"\x62\xf1\x89" + sw_version)
                return
            if pdu == b"\x22\xf1\x97":
                self._enqueue_isotp(BCM_UDS_RX_ID, b"\x62\xf1\x97" + sys_name)
                return
            if pdu == b"\x22\xf1\x9e":
                self._enqueue_isotp(BCM_UDS_RX_ID, b"\x62\xf1\x9eEV_BCMCONTI")
                return
            super()._handle_uds(pdu)

    orig_ika = bytes.fromhex("112233445566778899aabbccddeeff01")
    orig_gfa = bytes.fromhex("a0a1a2a3a4a5a6a7a8a9aaabacadaeaf")
    orig_k_ffb = bytes.fromhex("cafebabefeedface0123456789abcdef")

    bus = EarlyContiBcmBus(profile_id=profile_id, ika=orig_ika, gfa=orig_gfa, freq_code=0x03)
    bus.k_ffb = orig_k_ffb
    bus.ffb_serials[1] = bytes.fromhex("532B3512")
    bus.ffb_counters[1] = (1428).to_bytes(4, "big")
    bus.ffb_learned_mask = 1 << 1
    bus.ffb_synced_mask = 1 << 1
    bus._sync_ffb_ram_mirror()

    # Check Stage-1 and Stage-2 Job 3 injection sizes
    prof = BCM_PROFILES[profile_id]
    st1, st2 = bcm_build_job3_injection_stages(prof)
    assert len(st1) == (prof["job3_state_addr"] - prof["wfs_rx_buf"]) + 1
    assert len(st2) == (prof["queue_base_addr"] - prof["wfs_rx_buf"]) + 8

    st = can_bcm_status("fake", interface="slcan", bus=bus)
    assert st["profile"]["id"] == profile_id
    assert st["profile"]["matched"] is True
    assert st["passport"]["part_number"] == part_number.decode().strip()
    assert st["passport"]["sw_version"] == sw_version.decode().strip()
    assert st["passport"]["asam_odx"] == "EV_BCMCONTI"

    gfa_res = can_bcm_read_gfa("fake", interface="slcan", bus=bus)
    assert gfa_res["gfa_working_hex"] == orig_gfa.hex()
    assert bus.k_ffb == orig_k_ffb
    assert bus.ffb_serials[1] == bytes.fromhex("532B3512")

    keys_res = can_bcm_read_keys("fake", interface="slcan", output_dir=tmp_path / profile_id, bus=bus)
    assert keys_res["ika_hex"] == orig_ika.hex()
    assert keys_res["gfa_working_hex"] == orig_gfa.hex()
    assert bus.k_ffb == orig_k_ffb
    assert bus.ffb_serials[1] == bytes.fromhex("532B3512")
    assert bus.ffb_counters[1] == (1428).to_bytes(4, "big")


# ────────────────────────────── #195: Bench ELV NM Wake, D-PDU RawMode Gating & 29-Bit Fallback ──────────────────────────────


def test_issue_195_can_send_direct_wake_allows_unproven_dpdu_rawmode() -> None:
    """#195: `_can_send_direct_wake` must allow raw wake frames on unproven D-PDU RawMode (`h_tx != 0`),
    while rejecting `uds_only`, `nonraw`, `spent`, closed `h_tx`, and injected test buses."""
    from types import SimpleNamespace

    from contitool.can.workflows import _can_send_direct_wake

    def _link_with(**attrs: Any) -> Any:
        return SimpleNamespace(bus=SimpleNamespace(**attrs))

    unproven_raw = _link_with(
        h_tx=0x20010142,
        _raw_prime_unproven=True,
        every_id_raw=False,
        spent=False,
        nonraw=None,
        uds_only=False,
    )
    assert _can_send_direct_wake(unproven_raw, "dpdu", bus=None) is True

    empty_nonraw_dict = _link_with(
        h_tx=0x20010142,
        _raw_prime_unproven=True,
        every_id_raw=False,
        spent=False,
        nonraw={},
        uds_only=False,
    )
    assert _can_send_direct_wake(empty_nonraw_dict, "dpdu", bus=None) is True

    assert _can_send_direct_wake(unproven_raw, "dpdu", bus=unproven_raw.bus) is False
    assert (
        _can_send_direct_wake(
            _link_with(h_tx=0x20010142, every_id_raw=False, spent=False, nonraw=None, uds_only=True),
            "dpdu",
            bus=None,
        )
        is False
    )
    assert (
        _can_send_direct_wake(
            _link_with(h_tx=0x20010142, every_id_raw=False, spent=False, nonraw={0x710: 1}, uds_only=False),
            "dpdu",
            bus=None,
        )
        is False
    )
    assert (
        _can_send_direct_wake(
            _link_with(h_tx=0x20010142, every_id_raw=False, spent=True, nonraw=None, uds_only=False),
            "dpdu",
            bus=None,
        )
        is False
    )
    assert (
        _can_send_direct_wake(
            _link_with(h_tx=0, every_id_raw=False, spent=False, nonraw=None, uds_only=False),
            "dpdu",
            bus=None,
        )
        is False
    )


def test_issue_195_elv_nm_wake_waits_for_live_nm_frame_and_probes_successfully(monkeypatch: pytest.MonkeyPatch) -> None:
    """#195: `_send_elv_nm_wake` waits for live `0x1B000031` NM_ELV (~85 ms) + settle instead of returning at 45 ms,
    enabling `_probe_elv_uds_with_wake` to succeed on `0x731 -> 0x79B` over unproven D-PDU RawMode."""
    from contitool.can import transport, workflows
    from contitool.can.transport import J533CanLink
    from contitool.core.elv import ELV_NM_OWN_ID, ELV_NM_WAKE_ID, ELV_NM_WAKE_PAYLOAD, ELV_UDS_RX_ID, ELV_UDS_TX_ID
    from contitool.progress import OperationReporter

    clock = [100.0]

    def _fake_monotonic() -> float:
        return clock[0]

    def _fake_sleep(secs: float) -> None:
        clock[0] += max(0.0, float(secs))

    monkeypatch.setattr(workflows.time, "monotonic", _fake_monotonic)
    monkeypatch.setattr(workflows.time, "sleep", _fake_sleep)
    monkeypatch.setattr(transport.time, "monotonic", _fake_monotonic)
    monkeypatch.setattr(transport.time, "sleep", _fake_sleep)

    class SleepingDpduElvBus:
        h_tx = 0x20010142
        _raw_prime_unproven = True
        every_id_raw = False
        spent = False
        nonraw: dict[int, int] = {}
        uds_only = False

        def __init__(self, *, wake_delay: float | None = 0.085) -> None:
            self.wake_delay = wake_delay
            self.first_wake_at: float | None = None
            self.nm_emitted_at: float | None = None
            self.awake = False
            self.sent: list[tuple[float, int, bool, bytes]] = []
            self.rx: deque[can.Message] = deque()

        def send(self, msg: can.Message, timeout: float | None = None) -> None:
            raw = bytes(msg.data)
            self.sent.append((clock[0], msg.arbitration_id, bool(msg.is_extended_id), raw))
            if msg.arbitration_id == ELV_NM_WAKE_ID and msg.is_extended_id:
                if self.first_wake_at is None:
                    self.first_wake_at = clock[0]
            elif msg.arbitration_id == ELV_UDS_TX_ID and self.awake and raw[:3] == b"\x02\x10\x03":
                self.rx.append(
                    can.Message(
                        arbitration_id=ELV_UDS_RX_ID,
                        data=bytes.fromhex("065003003201F455"),
                        is_extended_id=False,
                    )
                )

        def recv(self, timeout: float | None = None) -> can.Message | None:
            if self.rx:
                return self.rx.popleft()
            if timeout and timeout > 0:
                clock[0] += float(timeout)
            if (
                self.wake_delay is not None
                and self.first_wake_at is not None
                and self.nm_emitted_at is None
                and clock[0] >= self.first_wake_at + self.wake_delay
            ):
                self.nm_emitted_at = clock[0]
                self.awake = True
                return can.Message(
                    arbitration_id=ELV_NM_OWN_ID,
                    data=bytes.fromhex("3140ffffffffffff"),
                    is_extended_id=True,
                )
            return None

        def shutdown(self) -> None:
            pass

    # 1. Direct `_send_elv_nm_wake` waits for 0x1B000031 at 85 ms + 30 ms settle and returns early (< 260 ms)
    bus_wake = SleepingDpduElvBus(wake_delay=0.085)
    t0 = clock[0]
    with J533CanLink("VAS6154", interface="dpdu", bus=bus_wake) as link:
        saw_live = workflows._send_elv_nm_wake(link)
    elapsed = clock[0] - t0
    wake_frames = [s for s in bus_wake.sent if s[1] == ELV_NM_WAKE_ID]
    assert saw_live is True
    assert len(wake_frames) >= 2
    assert all(ext and data == ELV_NM_WAKE_PAYLOAD for _, _, ext, data in wake_frames)
    assert bus_wake.nm_emitted_at is not None
    assert elapsed >= 0.085 + 0.03 - 1e-6
    assert elapsed < 0.26

    # 2. Full `_probe_elv_uds_with_wake` wakes unproven D-PDU RawMode ELV and succeeds on 0x731 -> 0x79B
    bus_probe = SleepingDpduElvBus(wake_delay=0.085)
    logs: list[str] = []
    rep = OperationReporter(on_log=lambda ev: logs.append(ev.message))
    with J533CanLink("VAS6154", interface="dpdu", bus=bus_probe) as link:
        ok, fbl = workflows._probe_elv_uds_with_wake(link, bus=None, interface="dpdu", reporter=rep)
        assert (ok, fbl) == (True, False)
        assert link.UDS_TX_ID == ELV_UDS_TX_ID
        assert link.UDS_RX_ID == ELV_UDS_RX_ID
    assert bus_probe.nm_emitted_at is not None
    tx_731_times = [ts for ts, arb, _, _ in bus_probe.sent if arb == ELV_UDS_TX_ID]
    assert len(tx_731_times) == 2
    assert tx_731_times[1] >= bus_probe.nm_emitted_at + 0.03 - 1e-6
    assert any("0x1B000010" in line for line in logs)

    # 3. Silent bus (no ELV connected) exits cleanly after max_wait having sent at least 3 wake frames
    bus_silent = SleepingDpduElvBus(wake_delay=None)
    t_silent = clock[0]
    with J533CanLink("VAS6154", interface="dpdu", bus=bus_silent) as link:
        saw_silent = workflows._send_elv_nm_wake(link)
    assert saw_silent is False
    assert clock[0] - t_silent >= 0.26 - 1e-6
    assert sum(1 for _, arb, _, _ in bus_silent.sent if arb == ELV_NM_WAKE_ID) >= 3


def test_issue_195_elv_probe_falls_back_to_29bit_uds_after_wake(monkeypatch: pytest.MonkeyPatch) -> None:
    """#195: when 11-bit `0x731` gets no answer after NM wake, `_probe_elv_uds_with_wake` falls back to
    29-bit `0x17FC0231 -> 0x17FE0231`, keeps `link.UDS_TX_ID`/`UDS_RX_ID` on the responding pair, and reads DIDs."""
    from contitool.can import transport, workflows
    from contitool.can.ecus import _read_ident_dids
    from contitool.can.transport import J533CanLink
    from contitool.core.elv import (
        ELV_NM_OWN_ID,
        ELV_NM_WAKE_ID,
        ELV_UDS_EXT_RX_ID,
        ELV_UDS_EXT_TX_ID,
        ELV_UDS_RX_ID,
        ELV_UDS_TX_ID,
    )
    from contitool.progress import OperationReporter

    clock = [200.0]

    def _fake_monotonic() -> float:
        return clock[0]

    def _fake_sleep(secs: float) -> None:
        clock[0] += max(0.0, float(secs))

    monkeypatch.setattr(workflows.time, "monotonic", _fake_monotonic)
    monkeypatch.setattr(workflows.time, "sleep", _fake_sleep)
    monkeypatch.setattr(transport.time, "monotonic", _fake_monotonic)
    monkeypatch.setattr(transport.time, "sleep", _fake_sleep)

    class Ext29OnlyElvBus:
        h_tx = 0x20010142
        _raw_prime_unproven = True
        every_id_raw = False
        spent = False
        nonraw: dict[int, int] = {}
        uds_only = False

        def __init__(self, *, answer_29bit: bool = True) -> None:
            self.answer_29bit = answer_29bit
            self.first_wake_at: float | None = None
            self.awake = False
            self.sent: list[tuple[int, bool, bytes]] = []
            self.rx: deque[can.Message] = deque()

        def _enqueue_isotp_ext(self, payload: bytes) -> None:
            if len(payload) <= 7:
                self.rx.append(
                    can.Message(
                        arbitration_id=ELV_UDS_EXT_RX_ID,
                        data=bytes([len(payload)]) + payload.ljust(7, b"\x55"),
                        is_extended_id=True,
                    )
                )
                return
            self.rx.append(
                can.Message(
                    arbitration_id=ELV_UDS_EXT_RX_ID,
                    data=bytes([0x10 | (len(payload) >> 8), len(payload) & 0xFF]) + payload[:6],
                    is_extended_id=True,
                )
            )
            for seq, off in enumerate(range(6, len(payload), 7), start=1):
                self.rx.append(
                    can.Message(
                        arbitration_id=ELV_UDS_EXT_RX_ID,
                        data=bytes([0x20 | (seq & 0x0F)]) + payload[off : off + 7].ljust(7, b"\x55"),
                        is_extended_id=True,
                    )
                )

        def send(self, msg: can.Message, timeout: float | None = None) -> None:
            raw = bytes(msg.data)
            self.sent.append((msg.arbitration_id, bool(msg.is_extended_id), raw))
            if msg.arbitration_id == ELV_NM_WAKE_ID and msg.is_extended_id:
                if self.first_wake_at is None:
                    self.first_wake_at = clock[0]
                return
            if not (self.answer_29bit and self.awake and msg.arbitration_id == ELV_UDS_EXT_TX_ID and msg.is_extended_id):
                return
            if not raw or (raw[0] >> 4) != 0:
                return
            req = raw[1 : 1 + (raw[0] & 0x0F)]
            if req == b"\x10\x03":
                self._enqueue_isotp_ext(b"\x50\x03\x00\x32\x01\xf4")
            elif req == b"\x22\xf1\x87":
                self._enqueue_isotp_ext(b"\x62\xf1\x873Q0905861  ")
            elif req[:1] == b"\x22":
                self._enqueue_isotp_ext(b"\x7f\x22\x31")

        def recv(self, timeout: float | None = None) -> can.Message | None:
            if self.rx:
                return self.rx.popleft()
            if timeout and timeout > 0:
                clock[0] += float(timeout)
            if self.first_wake_at is not None and not self.awake and clock[0] >= self.first_wake_at + 0.085:
                self.awake = True
                return can.Message(
                    arbitration_id=ELV_NM_OWN_ID,
                    data=bytes.fromhex("3140ffffffffffff"),
                    is_extended_id=True,
                )
            return None

        def shutdown(self) -> None:
            pass

    # 1. 29-bit fallback succeeds and `_read_ident_dids` immediately reads passport on 0x17FC0231 -> 0x17FE0231
    bus_ext = Ext29OnlyElvBus(answer_29bit=True)
    with J533CanLink("VAS6154", interface="dpdu", bus=bus_ext) as link:
        ok, fbl = workflows._probe_elv_uds_with_wake(link, bus=None, interface="dpdu", reporter=OperationReporter())
        assert (ok, fbl) == (True, False)
        assert link.UDS_TX_ID == ELV_UDS_EXT_TX_ID
        assert link.UDS_RX_ID == ELV_UDS_EXT_RX_ID
        ident = _read_ident_dids(link)
    assert any(item["did"] == "F187" and item["value"] == "3Q0905861" for item in ident)
    assert any(arb == ELV_UDS_EXT_TX_ID and ext for arb, ext, _ in bus_ext.sent)

    # 2. If neither 11-bit nor 29-bit answers, default 11-bit UDS IDs are restored
    bus_dead = Ext29OnlyElvBus(answer_29bit=False)
    with J533CanLink("VAS6154", interface="dpdu", bus=bus_dead) as link:
        ok_dead, fbl_dead = workflows._probe_elv_uds_with_wake(
            link, bus=None, interface="dpdu", reporter=OperationReporter()
        )
        assert (ok_dead, fbl_dead) == (False, False)
        assert link.UDS_TX_ID == ELV_UDS_TX_ID
        assert link.UDS_RX_ID == ELV_UDS_RX_ID


# ────────────────────────────── 09 BCM WFS 7F 80 02 35 (GFA Mismatch Auto-Recovery & GUI CP Guard) ──────────────────────────────


def test_bcm_wfs_80_02_nrc35_auto_recovers_via_xcp_gfa_fallback() -> None:
    """When provided GFA mismatches 09 BCM's stored GFA (causing 7F 80 02 35 NRC 0x35 invalidKey),
    `can_bcm_adapt_ffb` auto-reads the actual BCM GFA over XCP and retries 80 01 + 80 02."""
    actual_bcm_gfa = bytes.fromhex("a0a1a2a3a4a5a6a7a8a9aaabacadaeaf")
    wrong_cluster_gfa = bytes.fromhex("0102030405060708090a0b0c0d0e0f10")
    k_ffb = bytes.fromhex("112233445566778899aabbccddeeff00")

    bus = FakeBcmBus(profile_id="ea_0511", gfa=actual_bcm_gfa, freq_code=0x03)
    res = can_bcm_adapt_ffb(
        "fake",
        gfa=wrong_cluster_gfa,
        k_ffb=k_ffb,
        keys=[{"serial_id": "532B3512", "rolling_counter": 100}],
        interface="slcan",
        bus=bus,
    )
    assert res["gfa_source"] == "bcm_xcp_fallback"
    assert res["gfa_hex"] == actual_bcm_gfa.hex()
    assert res["k_ffb_hex"] == k_ffb.hex()
    assert bus.k_ffb == k_ffb
    assert bus.ffb_serials[1] == bytes.fromhex("532B3512")
    assert bus.ffb_counters[1] == (100).to_bytes(4, "big")


@pytest.mark.parametrize(
    "lang,expected_tokens",
    [
        ("ru", ("7F 80 02 35", "NRC 0x35", "GFA", "2E 00BD")),
        ("en", ("7F 80 02 35", "NRC 0x35", "GFA", "2E 00BD")),
    ],
)
def test_bcm_wfs_80_02_nrc35_raises_clear_bilingual_error_when_fallback_unavailable(
    lang: str,
    expected_tokens: tuple[str, ...],
) -> None:
    """When XCP fallback is impossible (unverified profile, silent XCP, or XCP GFA matches provided),
    `can_bcm_adapt_ffb` raises a clear bilingual RuntimeError explaining the 7F 80 02 35 GFA mismatch."""
    set_lang(lang)
    actual_bcm_gfa = bytes.fromhex("a0a1a2a3a4a5a6a7a8a9aaabacadaeaf")
    wrong_cluster_gfa = bytes.fromhex("0102030405060708090a0b0c0d0e0f10")
    k_ffb = bytes.fromhex("112233445566778899aabbccddeeff00")

    # 1. Unverified BCM SW profile -> cannot XCP fallback -> direct clear error
    class UnverifiedBcmBus(FakeBcmBus):
        def _handle_uds(self, pdu: bytes) -> None:
            if pdu == b"\x22\xf1\x87":
                self._enqueue_isotp(BCM_UDS_RX_ID, b"\x62\xf1\x875Q0937084ZZ ")
                return
            if pdu == b"\x22\xf1\x89":
                self._enqueue_isotp(BCM_UDS_RX_ID, b"\x62\xf1\x899999")
                return
            super()._handle_uds(pdu)

    bus_unv = UnverifiedBcmBus(profile_id="ea_0511", gfa=actual_bcm_gfa, freq_code=0x03)
    with pytest.raises(RuntimeError) as exc_unv:
        can_bcm_adapt_ffb(
            "fake",
            gfa=wrong_cluster_gfa,
            k_ffb=k_ffb,
            keys=[{"serial_id": "532B3512", "rolling_counter": 100}],
            interface="slcan",
            bus=bus_unv,
        )
    msg_unv = str(exc_unv.value)
    for tok in expected_tokens:
        assert tok in msg_unv

    # 2. Verified profile where XCP fails during fallback -> clear error with XCP detail
    class SilentXcpBcmBus(FakeBcmBus):
        def send(self, msg: can.Message, timeout: float | None = None) -> None:
            if msg.arbitration_id == BCM_XCP_TX_ID:
                self._enqueue_frame(BCM_XCP_RX_ID, b"\xfe\x25\x00\x00\x00\x00\x00\x00")
                return
            super().send(msg, timeout=timeout)

    bus_noxcp = SilentXcpBcmBus(profile_id="ea_0511", gfa=actual_bcm_gfa, freq_code=0x03)
    with pytest.raises(RuntimeError) as exc_noxcp:
        can_bcm_adapt_ffb(
            "fake",
            gfa=wrong_cluster_gfa,
            k_ffb=k_ffb,
            keys=[{"serial_id": "532B3512", "rolling_counter": 100}],
            interface="slcan",
            bus=bus_noxcp,
        )
    msg_noxcp = str(exc_noxcp.value)
    for tok in expected_tokens:
        assert tok in msg_noxcp

    # 3. Verified profile where BCM always rejects 80 02 with NRC 0x35 even after XCP GFA fallback
    class AlwaysNrc35BcmBus(FakeBcmBus):
        def _handle_wfs(self, pdu: bytes) -> None:
            if pdu[:2] == b"\x80\x02":
                self._enqueue_isotp(BCM_WFS_RX_ID, b"\x7f\x80\x02\x35")
                return
            super()._handle_wfs(pdu)

    bus_always35 = AlwaysNrc35BcmBus(profile_id="ea_0511", gfa=actual_bcm_gfa, freq_code=0x03)
    with pytest.raises(RuntimeError) as exc_retry35:
        can_bcm_adapt_ffb(
            "fake",
            gfa=wrong_cluster_gfa,
            k_ffb=k_ffb,
            keys=[{"serial_id": "532B3512", "rolling_counter": 100}],
            interface="slcan",
            bus=bus_always35,
        )
    msg_retry35 = str(exc_retry35.value)
    for tok in expected_tokens:
        assert tok in msg_retry35


def test_gui_bcm_screen_skips_cluster_gfa_prefill_when_cp_active() -> None:
    """GUI BcmScreen must NOT prefill cluster 17 GFA into the 09 BCM GFA field when cp_active is True,
    while still prefilling it when cp_active is False."""
    from contitool.gui.app import create_window

    set_lang("en")
    app, win = create_window()
    try:
        cluster_gfa = "0102030405060708090A0B0C0D0E0F10"
        cluster_kc = "1112131415161718191A1B1C1D1E1F20"
        cluster_kffb = "2122232425262728292A2B2C2D2E2F30"
        cluster_mat = {
            "gfa_hex": cluster_gfa,
            "kc_hex": cluster_kc,
            "k_ffb_hex": cluster_kffb,
            "active_transponders": [{"slot_number": 1, "display_id": "532B3512", "rolling_counter": 42}],
        }

        bus = FakeBcmBus(profile_id="ea_0511", freq_code=0x03)
        st = can_bcm_status("fake", interface="slcan", bus=bus)

        # 1. With cp_active=True: cluster GFA must NOT be copied into ed_ffb_gfa / _draft_ffb_gfa
        st_cp = dict(st, status=dict(st["status"], cp_active=True))
        win.bcm_screen.open_from_discovered(None)
        win.bcm_screen._on_status_read(st_cp)
        win.bcm_screen._apply_cluster_material_to_drafts(cluster_mat)
        win.bcm_screen.select("ffb")
        app.processEvents()
        assert win.bcm_screen._draft_ffb_gfa is None
        assert win.bcm_screen.ed_ffb_gfa.text() == ""
        assert win.bcm_screen.ed_ffb_kc.text().upper() == cluster_kc
        assert win.bcm_screen.ed_ffb_kffb.text().upper() == cluster_kffb

        # 2. With cp_active=False: cluster GFA IS prefilled normally
        st_ok = dict(st, status=dict(st["status"], cp_active=False))
        win.bcm_screen._on_status_read(st_ok)
        win.bcm_screen._apply_cluster_material_to_drafts(cluster_mat)
        win.bcm_screen.select("ffb")
        app.processEvents()
        assert win.bcm_screen._draft_ffb_gfa == cluster_gfa
        assert win.bcm_screen.ed_ffb_gfa.text().upper() == cluster_gfa

        # 3. If cp_active=True arrives AFTER cluster GFA was prefilled, stale cluster GFA is cleared
        win.bcm_screen._on_status_read(st_cp)
        win.bcm_screen.select("ffb")
        app.processEvents()
        assert win.bcm_screen._draft_ffb_gfa is None
        assert win.bcm_screen.ed_ffb_gfa.text() == ""
    finally:
        win.close()


def test_issue_215_bcm_automatic_session_report_logging_with_full_k_ffb_and_key_ids(tmp_path: Path) -> None:
    """#215: BCM readouts automatically create `bcm_report.txt` + `bcm_report.json` under `<out_root>/<PN>_<FAZIT>/dumps/...`
    containing full unmasked IKA, GFA, whole-length K_ffb (32 hex), and all FFB KeyIDs + counters while console logs remain masked."""
    import json

    from contitool.gui.app import create_window
    from contitool.progress import OperationReporter

    set_lang("en")
    orig_ika = bytes.fromhex("112233445566778899aabbccddeeff01")
    orig_gfa = bytes.fromhex("a0a1a2a3a4a5a6a7a8a9aaabacadaeaf")
    orig_k_ffb = bytes.fromhex("cafebabefeedface0123456789abcdef")

    class FazitBcmBus(FakeBcmBus):
        def _handle_uds(self, pdu: bytes) -> None:
            if pdu == b"\x22\xf1\x7c":
                self._enqueue_isotp(BCM_UDS_RX_ID, b"\x62\xf1\x7cTST-BCM01.02.2600000001")
                return
            super()._handle_uds(pdu)

    bus = FazitBcmBus(profile_id="ea_0511", ika=orig_ika, gfa=orig_gfa, freq_code=0x03)
    bus.k_ffb = orig_k_ffb
    bus.ffb_serials[1] = bytes.fromhex("532B3512")
    bus.ffb_counters[1] = (1428).to_bytes(4, "big")
    bus.ffb_serials[2] = bytes.fromhex("A1B2C3D4")
    bus.ffb_counters[2] = (77).to_bytes(4, "big")
    bus.ffb_learned_mask = (1 << 1) | (1 << 2)
    bus.ffb_synced_mask = (1 << 1) | (1 << 2)
    bus._sync_ffb_ram_mirror()

    expected_unit = bcm_unit_folder_name(
        {"part_number": "5Q0937084EA", "fazit": "TST-BCM01.02.2600000001"}
    )
    assert expected_unit == "5Q0937084EA_TST-BCM01.02.2600000001"

    # 1. can_bcm_read_all writes bcm_report.txt + bcm_report.json under <PN>_<FAZIT>/dumps/
    res_all = can_bcm_read_all("fake", interface="slcan", bus=bus, out_root=tmp_path)
    all_txt = Path(res_all["report_txt_path"])
    all_json = Path(res_all["report_json_path"])
    assert all_txt.is_file() and all_json.is_file()
    assert expected_unit in all_txt.parts and "dumps" in all_txt.parts
    txt_all_body = all_txt.read_text(encoding="utf-8")
    assert "5Q0937084EA" in txt_all_body
    assert "TST-BCM01.02.2600000001" in txt_all_body
    assert "532B3512" in txt_all_body and "1428" in txt_all_body
    assert "A1B2C3D4" in txt_all_body and "77" in txt_all_body

    # 2. can_bcm_read_gfa writes full unmasked GFA + K_ffb + KeyIDs + pre-wipe bcm_ffb_backup.json
    gfa_logs: list[str] = []
    rep_gfa = OperationReporter(on_log=lambda ev: gfa_logs.append(ev.message))
    res_gfa = can_bcm_read_gfa("fake", interface="slcan", bus=bus, out_root=tmp_path, reporter=rep_gfa)
    gfa_txt = Path(res_gfa["report_txt_path"])
    gfa_dir = Path(res_gfa["session_dir"])
    assert gfa_txt.is_file()
    assert (gfa_dir / "bcm_ffb_backup.json").is_file()
    gfa_txt_body = gfa_txt.read_text(encoding="utf-8")
    assert orig_gfa.hex().upper() in gfa_txt_body
    assert orig_k_ffb.hex().upper() in gfa_txt_body
    assert "532B3512" in gfa_txt_body
    # Console logs remain masked
    assert all(orig_k_ffb.hex().upper() not in line.upper() for line in gfa_logs)

    # 3. can_bcm_read_keys writes full unmasked IKA + GFA + K_ffb (32 hex) + KeyIDs + bcm_keys.json + bcm_ffb_backup.json
    key_logs: list[str] = []
    rep_keys = OperationReporter(on_log=lambda ev: key_logs.append(ev.message))
    res_keys = can_bcm_read_keys("fake", interface="slcan", bus=bus, out_root=tmp_path, reporter=rep_keys)
    keys_dir = Path(res_keys["session_dir"])
    keys_txt = Path(res_keys["report_txt_path"])
    keys_json = Path(res_keys["report_json_path"])
    assert keys_txt.is_file() and keys_json.is_file()
    assert (keys_dir / "bcm_keys.json").is_file()
    assert (keys_dir / "bcm_ffb_backup.json").is_file()
    assert expected_unit in keys_dir.parts and "dumps" in keys_dir.parts
    keys_txt_body = keys_txt.read_text(encoding="utf-8")
    assert orig_ika.hex().upper() in keys_txt_body
    assert orig_gfa.hex().upper() in keys_txt_body
    assert orig_k_ffb.hex().upper() in keys_txt_body
    assert "532B3512" in keys_txt_body and "A1B2C3D4" in keys_txt_body
    parsed_json = json.loads(keys_json.read_text(encoding="utf-8"))
    assert parsed_json["ika_hex"] == orig_ika.hex()
    assert parsed_json["gfa_working_hex"] == orig_gfa.hex()
    assert parsed_json["k_ffb_hex"] == orig_k_ffb.hex()
    assert all(orig_ika.hex().upper() not in line.upper() for line in key_logs)
    assert all(orig_k_ffb.hex().upper() not in line.upper() for line in key_logs)

    # 4. GUI BcmScreen shows full-length K_ffb on CP keys page and emits report note
    app, win = create_window()
    try:
        notes: list[str] = []
        win.bcm_screen.note.connect(notes.append)
        win.bcm_screen.open_from_discovered(None, auto_read=False)
        win.bcm_screen._on_keys_read(res_keys)
        win.bcm_screen.select("cp_keys")
        app.processEvents()
        assert win.bcm_screen._k_ffb_hex == orig_k_ffb.hex()
        assert win.bcm_screen.ed_read_kffb.text().upper() == orig_k_ffb.hex().upper()
        assert any("bcm_report.txt" in n for n in notes)
    finally:
        win.close()

    # 5. RC15 review checks: real CP Status / 0x0440 / LE / Sync / Status lines in bcm_report.txt
    assert "CP Status       : OK (inactive)" in keys_txt_body
    from contitool.can.bcm import format_bcm_report_text

    assert "CP Status       : ACTIVE (SAFE CP) (0x03DE=31)" in format_bcm_report_text(
        {"status": {"cp_active_fault": True, "cp_mismatch_counter": 31}}
    )
    assert "0x0440=" in keys_txt_body
    assert "KeyID=532B3512 (LE=12352B53)" in keys_txt_body
    assert "Sync=0x00" in keys_txt_body
    assert "Status=learned,synced" in keys_txt_body

    # 6. CRITICAL privacy check: Problem Report ZIP (dumps=None) must NEVER sweep bcm_report.*
    #    and mask_ids() must redact active_ika_hex / new_gfa_hex / pdu_80_01_hex / parenthesized IKA!
    import zipfile
    from contitool import report as report_mod

    zpath = report_mod.build_report_zip(
        tmp_path / "problem_report.zip",
        report_mod.Failure(
            title="bcm_keys",
            message=f"WARNING: new IKA ({orig_ika.hex().upper()}) failed",
            started=0.0,
        ),
        {"os": "test"},
        f'active_ika_hex: "{orig_ika.hex()}"\nK_ffb={orig_k_ffb.hex().upper()}\n',
        tmp_path,
        driver_dirs=[],
        dumps=None,
    )
    with zipfile.ZipFile(zpath) as zf:
        names = [Path(n).name for n in zf.namelist()]
        assert "bcm_report.txt" not in names
        assert "bcm_report.json" not in names
        assert "bcm_keys.json" not in names
        assert "bcm_ffb_backup.json" not in names
        all_zip_text = "\n".join(zf.read(n).decode("utf-8", errors="ignore") for n in zf.namelist())
        assert orig_ika.hex().lower() not in all_zip_text.lower()
        assert orig_gfa.hex().lower() not in all_zip_text.lower()
        assert orig_k_ffb.hex().lower() not in all_zip_text.lower()

    masked_json = report_mod.mask_ids(
        json.dumps({
            "active_ika_hex": orig_ika.hex(),
            "new_gfa_hex": orig_gfa.hex(),
            "pdu_80_01_hex": "8001" + orig_k_ffb.hex(),
            "pdu_80_02_hex": "8002" + orig_gfa.hex(),
        })
    )
    assert orig_ika.hex() not in masked_json
    assert orig_gfa.hex() not in masked_json
    assert orig_k_ffb.hex() not in masked_json

    # 7. Path sanitization (../ and Win32 reserved device names like CON.1)
    assert ".." not in bcm_unit_folder_name({}, {"id": "../../etc/passwd"})
    assert bcm_unit_folder_name({"part_number": "CON.1", "fazit": ""}).startswith("bcm_")

    # 8. OSError resilience: can_bcm_read_keys must NOT lose extracted keys if disk save fails,
    #    and save_bcm_session_report must not attach phantom report paths on write failure.
    from contitool.can import bcm as bcm_can_mod

    read_only_file = tmp_path / "not_a_dir"
    read_only_file.write_text("blocker", encoding="utf-8")
    warn_msgs: list[str] = []
    rep_err = OperationReporter(on_log=lambda ev: warn_msgs.append(ev.message) if ev.level == "warning" else None)
    res_io = can_bcm_read_keys("fake", interface="slcan", bus=bus, session_dir=read_only_file, reporter=rep_err)
    assert res_io["ika_hex"] == orig_ika.hex()
    assert res_io["k_ffb_hex"] == orig_k_ffb.hex()
    assert "report_txt_path" not in res_io
    assert "output_path" not in res_io
    assert warn_msgs

    # 9. Partial can_bcm_write_keys failure after 2E 00BE commits new_ika saves bcm_write_keys_partial report
    new_ika = bytes.fromhex("fedcba98765432100123456789abcdef")
    new_gfa = bytes.fromhex("5566778899aabbccddeeff0011223344")

    class FailGfaAfterIkaBus(FazitBcmBus):
        def _handle_uds(self, pdu: bytes) -> None:
            if pdu[:3] == b"\x2e\x00\xbd":
                self._enqueue_isotp(BCM_UDS_RX_ID, b"\x7f\x2e\x22")
                return
            super()._handle_uds(pdu)

    bus_partial = FailGfaAfterIkaBus(profile_id="ea_0511", ika=orig_ika, gfa=orig_gfa, freq_code=0x03)
    partial_root = tmp_path / "partial_write"
    with pytest.raises(RuntimeError, match=new_ika.hex().upper()):
        bcm_can_mod.can_bcm_write_keys(
            "fake",
            current_ika=orig_ika,
            new_ika=new_ika,
            new_gfa=new_gfa,
            interface="slcan",
            bus=bus_partial,
            out_root=partial_root,
        )
    partial_reports = list(partial_root.rglob("bcm_report.txt"))
    assert len(partial_reports) == 1
    partial_txt = partial_reports[0].read_text(encoding="utf-8")
    assert "write_keys_partial" in partial_txt
    assert new_ika.hex().upper() in partial_txt


def test_virgin_bcm_5q0937084aa_0112_read_keys_handles_wfs_8001_nrc35_cleanly(tmp_path: Path) -> None:
    """Virgin 09 BCM (`5Q0937084AA` SW `0112` / `#376` `5Q0937084DD` SW `0273`, `GFA = 00*16`, `ika_virgin = True`):
    - `WFS 80 01` rejects immediately with `7F 80 01 35` (`NRC 0x35`) without running Crypto Job 3.
    - `can_bcm_read_keys` NEVER fabricates `03020304050607080807060504030201` (`BCM_CP_AES_CHECK_PT`) as a Virgin IKA:
      it returns `ika_hex == ""`, `ika_virgin == "true"`, `gfa_virgin == "true"`, and leaves `bus.ika` untouched.
    - `can_bcm_write_keys` rejects `BCM_CP_AES_CHECK_PT`, blocks `2E 00BD` (`Write GFA`) alone on a Virgin BCM, reports
      `7F 2E 35` clearly if the wrong Virgin IKA is entered, and personalizes `00BE -> 00BD` cleanly with the true Virgin IKA.
    - `BcmScreen` shows a Virgin Shadow Flash placeholder, never prefills `03020304...0201`, provides `btn_fill_vag_virgin_ika`
      (`439312A4EF501D705328A64C28C72372`), and makes `Write IKA + GFA (00BE -> 00BD)` the primary button."""
    from contitool.core.bcm import (
        BCM_CONTINENTAL_VIRGIN_IKA,
        BCM_CP_AES_CHECK_PT,
        BCM_XCP_RX_ID,
        BCM_XCP_TX_ID,
    )
    from contitool.gui.app import create_window

    class VirginGen1BcmBus(FakeBcmBus):
        def __init__(self) -> None:
            super().__init__(
                profile_id="s_0112",
                ika=BCM_CONTINENTAL_VIRGIN_IKA,
                gfa=b"\x00" * 16,
                freq_code=0x03,
            )
            self.ika_virgin = True
            self.cp_mismatch = 34
            self._xcp_mta = 0

        def send(self, msg: can.Message, timeout: float | None = None) -> None:  # noqa: ARG002
            # Real MPC5607B XCP memory-protection guard rejects direct SHORT_UPLOAD/UPLOAD of `ika_working_addr`
            data = bytes(msg.data)
            if msg.arbitration_id == BCM_XCP_TX_ID and len(data) >= 8 and data[0] == 0xF4:
                addr = int.from_bytes(data[4:8], "big")
                ika_addr = int(self.profile["ika_working_addr"])
                if ika_addr <= addr < ika_addr + 16:
                    self._enqueue_frame(BCM_XCP_RX_ID, b"\xfe\x22")
                    return
            super().send(msg, timeout=timeout)

        def _handle_uds(self, pdu: bytes) -> None:
            # Real BCM firmware (`FUN_000BF998`): `2E 00BD` (GFA) while `ika_virgin` is True rejects with `7F 2E 22`
            if pdu[:3] == b"\x2e\x00\xbd" and self.ika_virgin:
                self._enqueue_isotp(BCM_UDS_RX_ID, b"\x7f\x2e\x22")
                return
            if pdu[:3] == b"\x2e\x00\xbe":
                super()._handle_uds(pdu)
                if self.ika != BCM_CONTINENTAL_VIRGIN_IKA:
                    self.ika_virgin = False
                return
            super()._handle_uds(pdu)

        def _handle_wfs(self, pdu: bytes) -> None:
            if len(pdu) >= 2 and pdu[0] == 0x80 and pdu[1] == 0x01:
                if self.gfa in (b"\x00" * 16, b"\xff" * 16):
                    # Exact Virgin BCM firmware behavior: WFS 80 01 returns 7F 80 01 35 without running Job 3
                    self._enqueue_isotp(BCM_WFS_RX_ID, b"\x7f\x80\x01\x35")
                    return
            super()._handle_wfs(pdu)

    set_lang("ru")
    vbus = VirginGen1BcmBus()
    res_keys = can_bcm_read_keys("fake", interface="slcan", bus=vbus, out_root=tmp_path)
    assert res_keys["ika_hex"] == ""
    assert res_keys["ika_virgin"] == "true"
    assert res_keys["gfa_virgin"] == "true"
    assert res_keys["gfa_working_hex"] == ""
    assert res_keys["gfa_raw_hex"] == "00" * 16
    assert vbus.ika == BCM_CONTINENTAL_VIRGIN_IKA  # NvM IKA untouched!

    with pytest.raises(RuntimeError) as exc_gfa:
        can_bcm_read_gfa("fake", interface="slcan", bus=vbus, out_root=tmp_path)
    assert "VIRGIN" in str(exc_gfa.value).upper() or "00BD" in str(exc_gfa.value).upper()
    assert "Crypto Job 3" not in str(exc_gfa.value)

    # 1. Refuses internal AES plaintext constant 03020304050607080807060504030201
    with pytest.raises(ValueError, match="03020304050607080807060504030201"):
        can_bcm_write_keys(
            "fake",
            current_ika=BCM_CP_AES_CHECK_PT,
            new_ika="aabbccddeeff00112233445566778899",
            new_gfa="c156cc32d507de22fa23e0b667ab9336",
            interface="slcan",
            bus=vbus,
            out_root=tmp_path,
        )

    # 2. Blocks GFA-only (2E 00BD without 2E 00BE) on a Virgin BCM before hitting raw UDS 7F 2E 22
    with pytest.raises(RuntimeError, match="00BE"):
        can_bcm_write_keys(
            "fake",
            current_ika=BCM_CONTINENTAL_VIRGIN_IKA,
            new_gfa="c156cc32d507de22fa23e0b667ab9336",
            interface="slcan",
            bus=vbus,
            out_root=tmp_path,
        )

    # 3. Reports wrong Virgin IKA on 2E 00BE (NRC 0x35) clearly
    with pytest.raises(RuntimeError, match="0x35"):
        can_bcm_write_keys(
            "fake",
            current_ika="11111111111111111111111111111111",
            new_ika="aabbccddeeff00112233445566778899",
            new_gfa="c156cc32d507de22fa23e0b667ab9336",
            interface="slcan",
            bus=vbus,
            out_root=tmp_path,
        )

    app, win = create_window()
    try:
        win.bcm_screen.open_from_discovered(None)
        scr = win.bcm_screen
        scr._on_keys_read(res_keys)
        app.processEvents()
        assert scr.ed_read_ika.text() == ""
        assert "VIRGIN" in scr.ed_read_ika.placeholderText().upper()
        assert scr.ed_write_cur_ika.text() == ""
        assert "03020304" not in scr.ed_write_cur_ika.text()
        assert scr.ed_read_gfa.text() == ""
        assert "VIRGIN" in scr.ed_read_gfa.placeholderText().upper() or "00BD" in scr.ed_read_gfa.placeholderText().upper()
        assert scr.ed_write_new_gfa.text() == ""
        assert scr.btn_write_both.objectName() == "PrimaryBtn"
        assert scr.btn_write_gfa.objectName() != "PrimaryBtn"

        # Clicking "Virgin IKA" fills Continental 09 BCM Virgin IKA 439312A4EF501D705328A64C28C72372
        scr.btn_fill_vag_virgin_ika.click()
        app.processEvents()
        assert scr.ed_write_cur_ika.text() == BCM_CONTINENTAL_VIRGIN_IKA.hex().upper()
    finally:
        win.close()

    # 4. Writing BOTH 00BE + 00BD with BCM_CONTINENTAL_VIRGIN_IKA personalizes the Virgin BCM cleanly
    target_ika = bytes.fromhex("aabbccddeeff00112233445566778899")
    target_gfa = bytes.fromhex("c156cc32d507de22fa23e0b667ab9336")
    w_res = can_bcm_write_keys(
        "fake",
        current_ika=BCM_CONTINENTAL_VIRGIN_IKA,
        new_ika=target_ika,
        new_gfa=target_gfa,
        interface="slcan",
        bus=vbus,
        out_root=tmp_path,
    )
    assert w_res["ika_written"] is True
    assert w_res["gfa_written"] is True
    assert vbus.ika == target_ika
    assert vbus.gfa == target_gfa


# ────────────────────────────── #399 / #387 / #379 / #380 / #382: BCM ReadySleep (NMH >= 2) Dcm deadlock ──────────────────────────────


def test_issue_399_bcm_read_all_never_deadlocks_dcm_in_readysleep_and_write_keys_recovers(tmp_path: Path) -> None:
    """#399/#387/#379/#380/#382: MPC5607B BCM firmware gates FUN_000C24B6() on Vector NMH < 2 (FUN_000BC35A).

    When KL15 is OFF on a bench (NMH ReadySleep == 2), polling async DIDs 0x02E0 / 0x02F9 leaves Dcm
    permanently stuck in E_PENDING (7F xx 78), breaking NvM, DTCs, and every subsequent operation.
    Verify:
      1. Passive `can_bcm_read_all` / `can_bcm_status` never sends `22 02E0` or `22 02F9` and completes cleanly.
      2. `can_bcm_write_keys` on Virgin BCM with KL15 OFF (both direct Komfort CAN via `0x3C0` and
         `via_gateway=True` via `22 1992`) sends a pre-write `11 01` HardReset to enter active NMH (`0`)
         and writes both `2E 00BE` + `2E 00BD` without deadlocking Dcm.
      3. `_request_bcm_cp_challenge` sends `0x1B000010` on direct Komfort CAN timeout and raises a clear
         bilingual KL15 / Vector NMH error if `22 02F9` remains stuck.
    """
    from contitool.can.bcm import BCM_KOMFORT_WAKE_FRAMES, BCM_STATUS_DIDS
    from contitool.core.bcm import BCM_CONTINENTAL_VIRGIN_IKA

    assert 0x02E0 not in BCM_STATUS_DIDS
    assert 0x02F9 not in BCM_STATUS_DIDS
    assert any(arb_id == 0x1B000010 for arb_id, _ in BCM_KOMFORT_WAKE_FRAMES)

    class ReadySleepDeadlockBcmBus(FakeBcmBus):
        """Models real MPC5607B BCM firmware: Dcm deadlocks on 22 02E0 / 22 02F9 while nmh_state >= 2."""

        def __init__(self, *, kl15_on: bool = False, emit_3c0: bool = False) -> None:
            super().__init__(
                profile_id="dd_0273",
                ika=BCM_CONTINENTAL_VIRGIN_IKA,
                gfa=b"\xff" * 16,
                freq_code=0x03,
            )
            self.ika_virgin = True
            self.kl15_on = kl15_on
            self.emit_3c0 = emit_3c0
            self.nmh_state = 1 if kl15_on else 2  # 2 = ReadySleep (FUN_0007562E >= 2)
            self.dcm_deadlocked = False
            self.uds_history: list[bytes] = []
            self.hard_resets_before_write = 0
            self._saw_write = False
            self.wake_ids: list[int] = []

        def send(self, msg: can.Message, timeout: float | None = None) -> None:
            if msg.arbitration_id in (0x1B000010, 0x17F00010, 0x3C0):
                self.wake_ids.append(msg.arbitration_id)
                if msg.arbitration_id == 0x1B000010 and self.nmh_state >= 3:
                    # Vector NMH wakes PrepareBusSleep(3) / BusSleep(4) -> RepeatMessage(0)
                    self.nmh_state = 0
                    self.dcm_deadlocked = False
                return
            super().send(msg, timeout=timeout)

        def _handle_uds(self, pdu: bytes) -> None:
            self.uds_history.append(bytes(pdu))
            if self.dcm_deadlocked:
                # Real Dcm_MainFunction emits 7F <sid> 78 every 4990 ms and queues/ignores all requests!
                self._enqueue_isotp(BCM_UDS_RX_ID, bytes([0x7F, pdu[0], 0x78]))
                return
            if pdu == b"\x22\x19\x92":
                self._enqueue_isotp(
                    BCM_UDS_RX_ID,
                    b"\x62\x19\x92" + bytes([0x01 if self.kl15_on else 0x00]) + bytes(15),
                )
                return
            if pdu in (b"\x22\x02\xe0", b"\x22\x02\xf9") and self.nmh_state >= 2:
                self.dcm_deadlocked = True
                self._enqueue_isotp(BCM_UDS_RX_ID, b"\x7f\x22\x78")
                return
            if pdu == b"\x11\x01":
                if not self._saw_write:
                    self.hard_resets_before_write += 1
                # UDS 11 01 boots BCM into RepeatMessage (state 0 < 2) for 4.0 s!
                self.nmh_state = 0
                super()._handle_uds(pdu)
                return
            if pdu[:3] in (b"\x2e\x00\xbe", b"\x2e\x00\xbd"):
                self._saw_write = True
            super()._handle_uds(pdu)
            # After passport 0x0600 on direct Komfort CAN, queue BCM's periodic 0x3C0 Klemmen_Status_01 frame
            if self.emit_3c0 and pdu == b"\x22\x06\x00":
                kl_byte = 0x03 if self.kl15_on else 0x00
                self.rx_queue.append(
                    can.Message(arbitration_id=0x3C0, data=bytes([0x66, 0x00, kl_byte, 0x00]), is_extended_id=False)
                )

    # 1. Passive `can_bcm_read_all` in ReadySleep (KL15 OFF) completes cleanly and never deadlocks Dcm
    bus_read = ReadySleepDeadlockBcmBus(kl15_on=False, emit_3c0=True)
    res_read = can_bcm_read_all("fake", interface="slcan", bus=bus_read, out_root=tmp_path)
    assert bus_read.dcm_deadlocked is False
    assert b"\x22\x02\xe0" not in bus_read.uds_history
    assert b"\x22\x02\xf9" not in bus_read.uds_history
    assert res_read["passport"]["part_number"]
    assert res_read["status"]["ika_virgin"] is True
    assert not res_read.get("dtc_error")
    assert isinstance(res_read.get("dtcs"), list)

    # 2. Direct Komfort CAN: Virgin BCM in ReadySleep (0x3C0 KL15=0) triggers 1 pre-write 11 01 and writes IKA + GFA!
    target_ika = bytes.fromhex("aabbccddeeff00112233445566778899")
    target_gfa = bytes.fromhex("c156cc32d507de22fa23e0b667ab9336")
    w_direct = can_bcm_write_keys(
        "fake",
        current_ika=BCM_CONTINENTAL_VIRGIN_IKA,
        new_ika=target_ika,
        new_gfa=target_gfa,
        interface="slcan",
        bus=bus_read,
        out_root=tmp_path,
    )
    assert w_direct["ika_written"] is True
    assert w_direct["gfa_written"] is True
    assert bus_read.hard_resets_before_write == 1
    assert bus_read.dcm_deadlocked is False
    assert bus_read.ika == target_ika
    assert bus_read.gfa == target_gfa

    # 3. Via J533 Gateway: Virgin BCM with KL15 OFF (22 1992 bit 0 == 0) triggers 1 pre-write 11 01 and succeeds!
    bus_gw = ReadySleepDeadlockBcmBus(kl15_on=False, emit_3c0=False)
    w_gw = can_bcm_write_keys(
        "fake",
        current_ika=BCM_CONTINENTAL_VIRGIN_IKA,
        new_ika=target_ika,
        new_gfa=target_gfa,
        interface="slcan",
        via_gateway=True,
        bus=bus_gw,
        out_root=tmp_path,
    )
    assert w_gw["ika_written"] is True
    assert w_gw["gfa_written"] is True
    assert bus_gw.hard_resets_before_write == 1
    assert bus_gw.dcm_deadlocked is False

    # 4. With KL15 ON, ZERO pre-write 11 01 reset is sent (no unnecessary disruption on normal bench/car)
    bus_kl15 = ReadySleepDeadlockBcmBus(kl15_on=True, emit_3c0=True)
    w_kl15 = can_bcm_write_keys(
        "fake",
        current_ika=BCM_CONTINENTAL_VIRGIN_IKA,
        new_ika=target_ika,
        new_gfa=target_gfa,
        interface="slcan",
        bus=bus_kl15,
        out_root=tmp_path,
    )
    assert w_kl15["ika_written"] is True
    assert bus_kl15.hard_resets_before_write == 0

    # 5. `_request_bcm_cp_challenge` wakes PrepareBusSleep(3) via 0x1B000010 on timeout, and raises clear KL15 error if still stuck
    bus_sleep = ReadySleepDeadlockBcmBus(kl15_on=False)
    bus_sleep.nmh_state = 3  # PrepareBusSleep -> first 22 02F9 hangs until 0x1B000010 wakes NMH -> state 0
    with BcmCanLink("fake", interface="slcan", bus=bus_sleep) as link:
        ch = _request_bcm_cp_challenge(link, timeout=0.05)
    assert ch.startswith(b"\x62\x02\xf9")
    assert 0x1B000010 in bus_sleep.wake_ids

    for lang, token in (("en", "KL15"), ("ru", "KL15")):
        set_lang(lang)
        bus_stuck = ReadySleepDeadlockBcmBus(kl15_on=False)
        bus_stuck.nmh_state = 2  # stays trapped in ReadySleep even after 0x1B000010
        with BcmCanLink("fake", interface="slcan", bus=bus_stuck) as link:
            with pytest.raises(RuntimeError) as exc_info:
                _request_bcm_cp_challenge(link, timeout=0.05)
        assert token in str(exc_info.value)
        assert "02F9" in str(exc_info.value)







