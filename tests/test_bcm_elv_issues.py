"""Regression tests for 09 BCM (#112, #118, #123, #126, #131, #152, #70) and 2B ELV (#127, #129) GitHub issues."""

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
            if msg.arbitration_id in (0x17F00010, 0x3C0):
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
    expected_frames = (ELV_DFLASH_COMPACT_SIZE // 8) + (4 if zero_pool0_header else 0)
    assert len(dev_frames) == expected_frames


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
    assert s_prof["ika_working_addr"] == 0x4000C47C
    assert s_prof["common_key_addr"] == 0x4000C48C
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
    assert ac_prof["ika_working_addr"] == 0x4000E4E8
    assert ac_prof["common_key_addr"] == 0x4000E4F8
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

    for alias in ("s", "0112", "s_0112", "5Q0937084S", "5Q0937084N", "5Q0937084J", "5Q0937084E"):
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
        unv = bcm_support_info({"part_number": "5Q0937084CP", "sw_version": "0253"})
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

