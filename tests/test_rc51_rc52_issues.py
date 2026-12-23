"""Regression tests for v2.3.0-rc51 / rc52 issues (#414, #415, #416, #417, #418, #419, #420, #421, #424)
and FPK_E cluster profile detection without blind 83A fallbacks.
"""

from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path
from typing import Any

import can
import pytest

from contitool.i18n import set_lang

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")


@pytest.fixture(autouse=True)
def _clean_dpdu_process_state():
    from contitool.can import dpdu

    dpdu.close_session()
    dpdu._prime_modules.clear()
    yield
    dpdu.close_session()
    dpdu._prime_modules.clear()


def test_issue_414_fpke_3v0920790d_sw4197_profile_and_read(tmp_path: Path) -> None:
    """Issue #414: `3V0920790D SW 4197` matches profile `4197` (`saved_return=0xFEDC90A4`, `caller_return=0x0009C96C`)."""
    from contitool.can.fpke import (
        FPKE_PROFILES,
        can_fpke_full_read,
        close_active_fpke_link,
        fpke_detect_sw_profile,
        fpke_try_detect_sw_profile,
        verify_fpke_self_tests,
    )
    from contitool.core.fpke import fpke_support_info
    from test_fpke import FakeFpkeBus

    verify_fpke_self_tests()
    prof = FPKE_PROFILES["4197"]
    assert prof["saved_return"] == 0xFEDC90A4
    assert prof["caller_return"] == 0x0009C96C
    assert prof["caller_r29"] == 0xFEDFCC8C

    assert fpke_try_detect_sw_profile(f189="4197", f187="3V0920790D") == "4197"
    assert fpke_detect_sw_profile(f189="4197", f187="3V0920790D") == "4197"
    assert fpke_try_detect_sw_profile(f189="", f187="3V0920790D") == "4197"
    assert fpke_support_info(f187="3V0920790D", f189="4197")["verified"] is True

    close_active_fpke_link()
    bus = FakeFpkeBus(sw_profile="4197")
    res = can_fpke_full_read(
        "fake",
        session_dir=tmp_path / "fpke_3v0_4197",
        frame_delay=0.0,
        wake_seconds=0.0,
        blank_check_dflash=True,
        keep_open=False,
        bus=bus,
    )
    close_active_fpke_link()
    assert res["sw_profile"] == "4197"
    assert res["officially_supported"] is True
    assert res["idauth"]["accepted"] is True
    assert (tmp_path / "fpke_3v0_4197" / "Dflash.bin").stat().st_size == 64 * 1024


def test_issues_417_419_fpke_0640_0620_avoid_0xfedf3e00_march_word_and_use_alt_stack_addr(tmp_path: Path) -> None:
    """Issues #417 & #419: `17A920890 SW 0640` and `17A920790 SW 0620` avoid both `0xFEDF3A00..3A21` and
    cyclic march-test word `0xFEDF3E00`, and resolve `0xFEDC83A4` directly via `alt_saved_returns`."""
    from contitool.can.fpke import (
        FPKE_PROFILES,
        FpkeCanLink,
        _refine_link_profile_from_stack,
        can_fpke_full_read,
        close_active_fpke_link,
    )
    from test_fpke import FakeFpkeBus

    prof = FPKE_PROFILES["0640"]
    assert prof["applet_entry"] == 0xFEDF3A80
    assert prof["marker_addr"] == 0xFEDF3D80
    assert prof["saved_mpua3_addr"] == 0xFEDF3D90
    assert 0xFEDC83A4 in prof["alt_saved_returns"]
    assert prof["saved_mpua3_addr"] + 0x20 <= 0xFEDF3E00

    class _MarchAndAltStack17ABus(FakeFpkeBus):
        def __init__(self) -> None:
            super().__init__(sw_profile="0640")
            self.ident_map[0xF187] = b"17A920890   "
            self.ident_map[0xF191] = b"17A920890   "
            self.ident_map[0xF189] = b"0640"
            # Move saved_return from 5F0's 0xFEDC3378 to 17A's 0xFEDC83A4 (as captured in #417 & #419 traces)
            self.prof = {**self.prof, "saved_return": 0xFEDC83A4}
            self.ram.pop(0xFEDC3378, None)
            self.ram[0xFEDC83A4] = int(prof["caller_return"]).to_bytes(4, "little")
            self._march_toggle = False
            self.reads_0x23: list[int] = []

        def _handle_uds(self, req: bytes) -> None:
            # Flip cyclic RAM march word at 0xFEDF3E00 between 03324152 and c33c5aa5 on every UDS request
            self._march_toggle = not self._march_toggle
            self.ram[0xFEDF3E00] = bytes.fromhex("c33c5aa5" if self._march_toggle else "03324152")
            self.ram[0xFEDF3A00] = bytes([int(self._march_toggle)]) * 0x22
            if req and req[0] == 0x23 and len(req) >= 10:
                self.reads_0x23.append(int.from_bytes(req[2:6], "big"))
            super()._handle_uds(req)

    bus = _MarchAndAltStack17ABus()
    bus.vendor_level = 8
    with FpkeCanLink("fake", bus=bus, sw_profile="0640") as link:
        resolved = _refine_link_profile_from_stack(link, force=True)
        assert resolved["saved_return"] == 0xFEDC83A4
        # Found in 2 direct probes (0xFEDC3378, 0xFEDC83A4) without a 40 KB stack scan
        assert len(bus.reads_0x23) <= 3

    close_active_fpke_link()
    bus2 = _MarchAndAltStack17ABus()
    res = can_fpke_full_read(
        "fake",
        session_dir=tmp_path / "fpke_17a_march",
        frame_delay=0.0,
        wake_seconds=0.0,
        read_uflash=True,
        read_bflash=True,
        blank_check_dflash=True,
        keep_open=False,
        bus=bus2,
    )
    close_active_fpke_link()
    assert res["sw_profile"] == "0640"
    assert res["idauth"]["accepted"] is True
    assert (tmp_path / "fpke_17a_march" / "ExtraArea.bin").is_file()


def test_fpke_profile_detection_eliminates_blind_83a_fallbacks(tmp_path: Path) -> None:
    """Verify FPK_E profile detection handles missing/partial DIDs and placeholder GUI ident without stamping `83a`."""
    from contitool.can.fpke import (
        can_fpke_full_read,
        close_active_fpke_link,
        fpke_detect_sw_profile,
        fpke_infer_backup_sw_profile,
        fpke_try_detect_sw_profile,
    )
    from test_fpke import FakeFpkeBus

    # Placeholder or empty DIDs return None in fpke_try_detect_sw_profile
    assert fpke_try_detect_sw_profile(None) is None
    assert fpke_try_detect_sw_profile([]) is None
    assert fpke_try_detect_sw_profile([{"did": "F187", "value": ""}]) is None
    assert fpke_try_detect_sw_profile([{"did": "F187", "value": "17"}]) is None

    # 05xx / 06xx work regardless of missing or non-listed PN prefixes (never fall through to 83a)
    assert fpke_detect_sw_profile(f189="0520", f187="") == "0510"
    assert fpke_detect_sw_profile(f189="0510", f187="3V0920790") == "0510"
    assert fpke_detect_sw_profile(f189="0610", f187="") == "0640"
    assert fpke_detect_sw_profile(f189="0640", f187="3G0920791") == "0640"

    # Brand-aware 41xx and PN-only fallbacks
    assert fpke_detect_sw_profile(f189="4190", f187="82A920700") == "4320"
    assert fpke_detect_sw_profile(f189="4195", f187="3V0920790D") == "4193"
    assert fpke_detect_sw_profile(f189="", f187="3V0920790A") == "1703"
    assert fpke_detect_sw_profile(f189="", f187="575920790A") == "1703"
    assert fpke_detect_sw_profile(f189="", f187="", f191="5NA920790B") == "1703"

    # Backup inference with blank ident in fpke_report.json must not falsely return "83a"
    blank_rep = tmp_path / "blank_backup"
    blank_rep.mkdir()
    (blank_rep / "fpke_report.json").write_text(
        json.dumps({"ident": [{"did": "F187", "value": ""}, {"did": "F189", "value": ""}]}),
        encoding="utf-8",
    )
    (blank_rep / "Dflash.bin").write_bytes(b"\xff" * (64 * 1024))
    assert fpke_infer_backup_sw_profile(blank_rep / "Dflash.bin") is None

    # Placeholder GUI ident `[{"did": "F187", "value": "17"}]` on an already-Level-8 SW 1703 cluster
    # must probe live DIDs/stack and run as "1703", NOT "83a"!
    close_active_fpke_link()
    bus = FakeFpkeBus(sw_profile="1703")
    bus.vendor_level = 8
    res = can_fpke_full_read(
        "fake",
        session_dir=tmp_path / "fpke_placeholder_ident_1703",
        ident=[{"did": "F187", "value": "17"}],
        frame_delay=0.0,
        wake_seconds=0.0,
        keep_open=False,
        bus=bus,
    )
    close_active_fpke_link()
    assert res["sw_profile"] == "1703"


def test_issues_418_420_j533_bridge_burst_enforces_tail_gap_and_4320_cross_fallback() -> None:
    """Issues #418 & #420: J533 bridge `BURST` enforces >= 1.2 ms tail gap on final frames,
    and `4320` cross-retries `4193` on `7F 23 33`."""
    from contitool.can.fpke import FpkeCanLink, fpke_establish_level8
    from contitool.can.hw_applets import (
        J533_BRIDGE_BURST_DATA,
        J533_BRIDGE_BURST_GAP_LOOPS,
        J533_BRIDGE_BURST_ID,
        J533_BRIDGE_BURST_OK,
        J533_BRIDGE_BURST_TAIL_GAP_LOOPS,
        J533_BRIDGE_END_ID,
        J533_BRIDGE_STOP_DATA,
        J533_BRIDGE_STOP_ID,
        build_j533_can_bridge_applet,
    )
    from contitool.can.payloads import build_loader_packet
    from test_can_full_write import SimulatedRh850WithRscan0, _run_bridge
    from test_fpke import FakeFpkeBus

    assert J533_BRIDGE_BURST_GAP_LOOPS >= 4500
    assert J533_BRIDGE_BURST_TAIL_GAP_LOOPS >= 16_800

    # Verify worst-case 1022-frame burst applet still fits cleanly in J533 RAM loader packet
    frames_6 = [(0x1BFCA2ED, bytes([i]) * 8) for i in range(6)]
    applet_fast = build_j533_can_bridge_applet(0, burst_frames=frames_6, burst_gap_loops=2, burst_tail_gap_loops=2)
    applet_tail = build_j533_can_bridge_applet(0, burst_frames=frames_6, burst_gap_loops=2, burst_tail_gap_loops=250)
    build_loader_packet(applet_tail)

    from contitool.core.constants import CFLASH_SIZE, DFLASH_SIZE, UFLASH_SIZE

    synth_cf = b"\xff" * CFLASH_SIZE
    synth_uf = b"\xff" * UFLASH_SIZE
    synth_df = b"\xff" * DFLASH_SIZE
    mcu_fast = SimulatedRh850WithRscan0(
        synth_cf,
        synth_uf,
        synth_df,
        from_diag=[(J533_BRIDGE_BURST_ID, J533_BRIDGE_BURST_DATA), (J533_BRIDGE_STOP_ID, J533_BRIDGE_STOP_DATA)],
    )
    _run_bridge(mcu_fast, applet_fast)
    assert (J533_BRIDGE_END_ID, J533_BRIDGE_BURST_OK) in mcu_fast.tx[3]
    assert len(mcu_fast.tx[0]) == 6

    mcu_tail = SimulatedRh850WithRscan0(
        synth_cf,
        synth_uf,
        synth_df,
        from_diag=[(J533_BRIDGE_BURST_ID, J533_BRIDGE_BURST_DATA), (J533_BRIDGE_STOP_ID, J533_BRIDGE_STOP_DATA)],
    )
    _run_bridge(mcu_tail, applet_tail)
    assert (J533_BRIDGE_END_ID, J533_BRIDGE_BURST_OK) in mcu_tail.tx[3]
    assert len(mcu_tail.tx[0]) == 6

    # VW 17A920790B SW 4310 initially routed to "4320" automatically cross-retries "4193" when hardware uses 4193 layout
    class _Vw4310On4193HardwareBus(FakeFpkeBus):
        def __init__(self) -> None:
            super().__init__(sw_profile="4193")
            self.ident_map[0xF187] = b"17A920790B "
            self.ident_map[0xF191] = b"17A920790B "
            self.ident_map[0xF189] = b"4310"

    with FpkeCanLink("fake", bus=_Vw4310On4193HardwareBus()) as link:
        info = fpke_establish_level8(link, frame_delay=0.0, wake_seconds=0.0, post_exploit_sleep=0.0)
        assert info["sw_profile"] == "4193"
        assert link.level8_active is True


def test_issue_424_dpdu_open_session_waits_out_concurrent_worker_release(monkeypatch: pytest.MonkeyPatch) -> None:
    """Issue #424: `dpdu.open_session()` waits briefly for a finishing worker thread's `release_session()`
    instead of failing in <10 ms with 'busy', while still rejecting same-thread re-entrant claims immediately."""
    from contitool.can import dpdu
    from test_dpdu import FakePduApi

    set_lang("en")
    api = FakePduApi()
    real_dpdu_bus = dpdu.DPduBus
    monkeypatch.setattr(dpdu, "DPduBus", lambda channel, bitrate: real_dpdu_bus(channel, bitrate, dll=api))
    dpdu.close_session()
    try:
        bus = dpdu.open_session("VW_D_PDU_API_OE")
        # Same-thread re-entrant open still fails immediately without blocking
        t0 = time.monotonic()
        with pytest.raises(can.CanError, match="busy"):
            dpdu.open_session("VW_D_PDU_API_OE")
        assert time.monotonic() - t0 < 0.2

        # Cross-thread handoff: worker thread holds claim briefly (80 ms) then calls release_session()
        ready_evt = threading.Event()
        done_holder: dict[str, Any] = {}

        def _worker_holding_then_releasing() -> None:
            bus._claimed_by = threading.get_ident()
            ready_evt.set()
            time.sleep(0.08)
            dpdu.release_session(bus)

        t = threading.Thread(target=_worker_holding_then_releasing, daemon=True)
        t.start()
        ready_evt.wait(timeout=1.0)

        reclaimed = dpdu.open_session("VW_D_PDU_API_OE")
        t.join(timeout=1.0)
        assert reclaimed is bus
        assert reclaimed.claimed is True
        done_holder["ok"] = True
        dpdu.release_session(reclaimed)
    finally:
        dpdu.close_session()
    assert done_holder.get("ok") is True


def test_issue_415_mrr_recovery_auto_stil_ignores_stray_non_uds_rx_frames(monkeypatch: pytest.MonkeyPatch) -> None:
    """Issue #415: stray background CAN frames on non-UDS arbitration IDs must not block `gs_usb` STIL auto-fallback
    when `0x7C1` (`UDS_RX_ID`) stays completely silent."""
    from contitool.can import mrr
    from contitool.core.mrr import MrrFrfBlock, MrrFrfImage

    dummy_blk = MrrFrfBlock(
        name="DB_99ERASEROUTI",
        block_id=0x99,
        data_format=0xA0,
        uncompressed_size=16,
        stream=b"\x00" * 16,
        data=b"\x00" * 16,
        signature=b"\x11" * 128,
        crc32=0,
        sha256="00" * 32,
        rsa_valid=True,
        crc_valid=True,
    )
    fake_img = MrrFrfImage(
        name="FL_5Q0907572R_0771_S.odx",
        kind="ODX",
        part_number="5Q0907572R",
        sw_version="0771",
        generation=2,
        mcu="MPC5675K",
        family="EV_ACCBOSCHVW416",
        fds_project_id="",
        layers=(),
        sa2="",
        alfid="44",
        driver=dummy_blk,
        app=dummy_blk,
        profile_sw="0771",
        is_engineering=False,
    )

    stil_called: list[str] = []
    seen_timeouts: list[float] = []

    class _FakeStrayTrafficLink:
        UDS_TX_ID = 0x757
        UDS_RX_ID = 0x7C1
        via_gateway = False
        via_bridge = False
        interface = "gs_usb"
        rx_frames = 0
        bus = object()

        def read_did(self, *_a: Any, **_k: Any) -> bytes:
            # Stray CAN traffic arrived while probing, yet 0x7C1 timed out
            self.rx_frames += 3
            raise TimeoutError("no 0x7C1 reply")

        def read_passport(self) -> dict[str, Any]:
            raise TimeoutError("no passport")

        def request_uds(self, req: bytes, expected_sid: int | None = None, **_k: Any) -> bytes:
            if req == b"\x27\x11":
                raise RuntimeError("reached-fblv-security-access-after-auto-stil")
            return bytes([expected_sid or 0x50, 0x02])

    @property
    def _unused(_self: Any) -> None:
        return None

    from contextlib import contextmanager

    @contextmanager
    def _fake_managed_session(*_a: Any, **_k: Any):
        yield _FakeStrayTrafficLink(), False

    def _fake_enter_fblv(link: Any, *, timeout: float = 30.0, **_k: Any) -> bytes:
        seen_timeouts.append(timeout)
        link._fblv_recovery_uds_rx_count = 0
        link.rx_frames += 3  # 3 unrelated background frames on other CAN IDs (#415)
        raise TimeoutError("0x7C1 stayed silent")

    def _fake_enter_stil(link: Any, *, part_number: str | None = None, **_k: Any) -> dict[str, Any]:
        stil_called.append(str(part_number))
        return {"stil_version": "5.6", "fblv_entered": True}

    monkeypatch.setattr(mrr, "_managed_mrr_session", _fake_managed_session)
    monkeypatch.setattr(mrr, "_supports_gs_usb_stil_wake", lambda _lnk: True)
    monkeypatch.setattr(mrr, "_enter_mrr_fblv_recovery_session", _fake_enter_fblv)
    monkeypatch.setattr(mrr, "_enter_mrr_fblv_via_stil_on_link", _fake_enter_stil)
    monkeypatch.setattr(mrr, "mrr_frf_compatibility", lambda *_a, **_k: ([], []))

    with pytest.raises(RuntimeError, match="reached-fblv-security-access-after-auto-stil"):
        mrr.can_mrr_flash_frf(
            "gs_usb:0",
            fake_img,
            recovery_mode=True,
            stil_recovery=False,
            interface="gs_usb",
        )

    assert seen_timeouts == [5.0]
    assert stil_called == ["5Q0907572R"]


def test_issue_416_unverified_5q0905861a_elv_reports_memory_access_unverified() -> None:
    """Issue #416: early `5Q0905861A SW 0120` (`EV_ELVMarquMQB`) must report `memory access unverified`
    instead of `full access (32 KB DFLASH)` during bus scan, while verified `3Q0905861 SW 0032` keeps full access."""
    from contitool.can.ecus import ECU_SPEC_BY_KIND, _build_slave_ecu

    set_lang("en")
    ident_5q0 = [
        {"did": "F187", "value": "5Q0905861A"},
        {"did": "F189", "value": "0120"},
        {"did": "F197", "value": "ELV-MQBA"},
        {"did": "F19E", "value": "EV_ELVMarquMQB"},
    ]
    ecu_5q0 = _build_slave_ecu(
        ECU_SPEC_BY_KIND["elv"],
        ident_5q0,
        via_gateway=False,
        gateway_bridge_capable=False,
        interface="slcan",
        bus_injected=False,
        in_fbl=False,
        bridge_adapter_ok=True,
    )
    assert ecu_5q0.officially_supported is False
    assert "memory access unverified" in ecu_5q0.access_summary
    assert "full access" not in ecu_5q0.access_summary
    assert ecu_5q0.support_warning and "5Q0 905 861" in ecu_5q0.support_warning

    ident_3q0 = [
        {"did": "F187", "value": "3Q0905861"},
        {"did": "F189", "value": "0032"},
        {"did": "F197", "value": "ELV-MQBB"},
        {"did": "F19E", "value": "EV_ELVMarquMQBB"},
    ]
    ecu_3q0 = _build_slave_ecu(
        ECU_SPEC_BY_KIND["elv"],
        ident_3q0,
        via_gateway=False,
        gateway_bridge_capable=False,
        interface="slcan",
        bus_injected=False,
        in_fbl=False,
        bridge_adapter_ok=True,
    )
    assert ecu_3q0.officially_supported is True
    assert "full access" in ecu_3q0.access_summary


def test_review_wildcard_bridge_requires_every_id_raw_and_direct_dpdu_upgrades_29bit_allowlist(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Wildcard `j533_can_bridge(..., target_rx_filter=None)` must refuse a primed VCI (`every_id_raw=False`),
    while `ensure_dpdu_rx_allowlist` upgrades direct-CAN 29-bit filters on multi-URID `VAS6154A`."""
    from contitool.can import can_identify, dpdu, fpke_try_detect_sw_profile as can_try_detect, workflows
    from contitool.can.bcm import BCM_BRIDGE_RX_FILTER
    from contitool.can.bridge import bridge_bus_ok, ensure_dpdu_rx_allowlist, j533_can_bridge
    from contitool.fpke import fpke_try_detect_sw_profile as top_try_detect
    from test_dpdu import MultiUridCan1PduApi

    assert can_try_detect is top_try_detect

    set_lang("en")
    monkeypatch.setattr(dpdu, "NONRAW_VERIFY_WAIT", 0.3)
    api = MultiUridCan1PduApi()
    bus = dpdu.DPduBus(dll=api)
    try:
        can_identify("", bus=bus)
        assert bus._raw_needs_prime is True
        assert bus.every_id_raw is False

        # 1. Wildcard bridge (`target_rx_filter=None`) cannot run on a non-promiscuous primed VCI.
        monkeypatch.setattr(dpdu, "open_session", lambda *_a, **_k: bus)
        monkeypatch.setattr(dpdu, "release_session", lambda *_a, **_k: None)
        loader_calls: list[int] = []
        monkeypatch.setattr(workflows, "enter_ram_loader", lambda *_a, **_k: loader_calls.append(1) or {})
        wildcard_bridge = j533_can_bridge("VAS6154", interface="dpdu", target_rx_filter=None)
        with pytest.raises(RuntimeError, match="arbitrary raw CAN"):
            wildcard_bridge.start()
        assert loader_calls == []

        # 2. Direct-CAN 29-bit slave helper upgrades allowlist with 29-bit BCM RX IDs.
        assert bridge_bus_ok("dpdu", bus, BCM_BRIDGE_RX_FILTER) is False
        ensure_dpdu_rx_allowlist("dpdu", bus, BCM_BRIDGE_RX_FILTER)
        assert bridge_bus_ok("dpdu", bus, BCM_BRIDGE_RX_FILTER) is True
    finally:
        bus.shutdown()


def test_review_dpdu_open_session_30s_idle_reprime_runs_outside_sessions_lock_and_recovers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """`open_session()` must execute 30s-idle `_reprime_with()` outside `_sessions` and reconnect if re-prime fails."""
    from contitool.can import can_identify, dpdu
    from test_dpdu import MultiUridCan1PduApi

    monkeypatch.setattr(dpdu, "NONRAW_VERIFY_WAIT", 0.3)
    real_dpdu_bus = dpdu.DPduBus
    created: list[Any] = []

    def _make_bus(channel: str, bitrate: int) -> Any:
        api = MultiUridCan1PduApi()
        b = real_dpdu_bus(channel, bitrate, dll=api)
        created.append(b)
        return b

    monkeypatch.setattr(dpdu, "DPduBus", _make_bus)
    dpdu.close_session()
    try:
        first = dpdu.open_session("VW_PDUAPI_27.2")
        can_identify("", bus=first)
        assert first._raw_needs_prime is True
        dpdu.release_session(first)

        # Simulate >=30s idle and assert `_sessions` is NOT locked by this thread during `prime_allowlist`.
        first._idle_since = time.monotonic() - 45.0
        lock_free_during_reprime: list[bool] = []
        orig_prime = first.prime_allowlist

        def _checked_prime(*a: Any, **k: Any) -> bool:
            acquired: list[bool] = []

            def _probe_lock() -> None:
                got = dpdu._sessions.acquire(timeout=0.1)
                if got:
                    dpdu._sessions.release()
                acquired.append(got)

            t = threading.Thread(target=_probe_lock, daemon=True)
            t.start()
            t.join(timeout=1.0)
            lock_free_during_reprime.extend(acquired)
            return orig_prime(*a, **k)

        monkeypatch.setattr(first, "prime_allowlist", _checked_prime)
        reused = dpdu.open_session("VW_PDUAPI_27.2")
        assert reused is first
        assert lock_free_during_reprime == [True]
        dpdu.release_session(reused)

        # If 30s-idle reprime fails, `open_session` retires `first` and opens a fresh `DPduBus`.
        first._idle_since = time.monotonic() - 45.0
        monkeypatch.setattr(first, "prime_allowlist", lambda *_a, **_k: False)
        fresh = dpdu.open_session("VW_PDUAPI_27.2")
        assert fresh is not first and len(created) == 2
        dpdu.release_session(fresh)
    finally:
        dpdu.close_session()


def test_issue_427_rotating_eel_pool_and_fg_noise_preserve_smart_write_and_tail_bcst(tmp_path: Path) -> None:
    """Issue #427 (`17A920790 SW 0620`):
    1. Ghost `0x55555555` floating-gate residue in erased active-VB gaps + live background `R_EEL_Handler` rotation
       between Step 2 CPU read and Step 3 Blank-Check must keep `can_fpke_write_dflash` in `smart_eel_append`
       with zero erases instead of overwriting rotated VBs.
    2. Full backup restore (`full_rewrite=True`) across a mid-Step-3 VB rotation refreshes rotated VBs coherently,
       erases modified VB headers (`0x2800`), and preserves factory-programmed `BCST=1` `0xFFFFFFFF` tail words
       in `0xE000..0xF7FF` (zero unnecessary tail erases).
    """
    import struct

    from contitool.can.fpke import FPKE_DFLASH_ADDR, FPKE_DFLASH_ICUS_OFFSET, can_fpke_write_dflash, close_active_fpke_link
    from contitool.core.fpke import (
        EEL_83A_IDS,
        EEL_MARK,
        analyze_fpke_dflash,
        apply_fpke_dflash_edits,
        eel_append_records,
        eel_cs24,
        eel_faci_word_mask,
        eel_parse_pool,
        fpke_eel_layout,
    )
    from test_fpke import FakeFpkeBus, _put_eel_record, build_synthetic_fpke_dflash

    base_mut = bytearray(build_synthetic_fpke_dflash())
    r45 = bytearray(b"\xff" * EEL_83A_IDS[0x45])
    r45[:2] = struct.pack("<H", len(r45))
    r45[2:6] = b"0620"
    r45[37:48] = b"17A920790  "
    _put_eel_record(base_mut, 3, 0, 0x7F0, 0x45, bytes(r45), active=True)
    # Set uniform EC=0x14D across active VBs 1..3 and prepared VB 4..5
    for v_act, prev_sep in ((1, 0x7FC), (2, 1 * 0x800 + 0x48), (3, 2 * 0x800 + 0x48)):
        struct.pack_into("<2I", base_mut, v_act * 0x800 + 0x10, eel_cs24(0x14D), eel_cs24(prev_sep))
    for v_prep in (4, 5):
        vb_off = v_prep * 0x800
        base_mut[vb_off : vb_off + 0x800] = b"\xff" * 0x800
        struct.pack_into("<I", base_mut, vb_off + 0x04, EEL_MARK)
        struct.pack_into("<I", base_mut, vb_off + 0x10, eel_cs24(0x14D))
    base_clean = bytes(base_mut)
    lay = fpke_eel_layout(None, base_clean)
    base_mask = bytearray(eel_faci_word_mask(lay, base_clean))
    # Factory-programmed `0xFFFFFFFF` (`BCST == 1`) across `0xE000..0xF7FF`
    for pos in range(0xE000, FPKE_DFLASH_ICUS_OFFSET, 4):
        base_mask[pos : pos + 4] = b"\xff\xff\xff\xff"

    edited_df = apply_fpke_dflash_edits(base_clean, odometer_km=50_000)

    class _RotatingEelFpkeBus(FakeFpkeBus):
        def __init__(self) -> None:
            super().__init__(sw_profile="0640")
            self.ram.pop(int(self.prof["saved_return"]), None)
            self.prof["saved_return"] = 0xFEDC83A4
            self.ram[0xFEDC83A4] = int(self.prof["caller_return"]).to_bytes(4, "little")
            self.vendor_level = 8
            self.ident_map[0xF187] = b"17A920790  "
            self.ident_map[0xF189] = b"0620"
            # Inject ghost 0x55555555 floating-gate residue right at `vb_base + sep` in erased cells (`BCST == 0`)
            blks_init, _ = eel_parse_pool(lay, base_clean, base_mask)
            noisy = bytearray(base_clean)
            for blk in blks_init:
                if blk["state"] == "active":
                    sep_off = blk["vb"] * 0x800 + int(blk["separator"])
                    struct.pack_into("<4I", noisy, sep_off, EEL_MARK, EEL_MARK, EEL_MARK, 0x4D006404)
            self.dflash = bytes(noisy)
            self.faci_mask = bytearray(base_mask)
            self.rotated = False

        def _rotate_once_after_full_cpu_read(self) -> None:
            if self.rotated:
                return
            self.rotated = True
            # Background R_EEL_Handler appends a large batch forcing rotation into VB 4 and prepares VB 0 with EC=0x14E!
            r64_bg = bytearray(b"\x11" * EEL_83A_IDS[0x64])
            r64_bg[:2] = struct.pack("<H", len(r64_bg))
            clean_now = bytearray(self.dflash)
            for p in range(0, 65536, 4):
                if not any(self.faci_mask[p : p + 4]):
                    clean_now[p : p + 4] = b"\xff\xff\xff\xff"
            rot_df = bytearray(eel_append_records(bytes(clean_now), {0x64: bytes(r64_bg)}))
            # Force VB 4 activation as well by filling VB 3 -> VB 4 via eel_append_records
            for _ in range(14):
                rot_df = bytearray(eel_append_records(bytes(rot_df), {0x64: bytes(r64_bg)}))
            # Also prepare VB 0 with incremented EC=0x14E (simulating R_EEL erasing/preparing an older VB)
            rot_df[0:0x800] = b"\xff" * 0x800
            struct.pack_into("<I", rot_df, 0x04, EEL_MARK)
            struct.pack_into("<I", rot_df, 0x10, eel_cs24(0x14E))
            new_m = eel_faci_word_mask(lay, bytes(rot_df))
            for pos in range(0xE000, FPKE_DFLASH_ICUS_OFFSET, 4):
                new_m[pos : pos + 4] = b"\xff\xff\xff\xff"
            self.dflash = bytes(rot_df)
            self.faci_mask = new_m

        def _read_region_slice(self, addr: int, size: int) -> bytes:
            out = super()._read_region_slice(addr, size)
            # Right as Step 2 finishes reading the last chunk of 0xFF200000..0xFF20FFFF, R_EEL rotates in background!
            if addr + size == FPKE_DFLASH_ADDR + 0x10000 and size <= 500:
                self._rotate_once_after_full_cpu_read()
            return out

    close_active_fpke_link()
    bus_smart = _RotatingEelFpkeBus()
    try:
        res_smart = can_fpke_write_dflash(
            "fake",
            edited_df,
            base_dflash=base_clean,
            session_dir=tmp_path / "smart_rot",
            frame_delay=0.0,
            wake_seconds=0.0,
            full_rewrite=False,
            keep_open=False,
            bus=bus_smart,
        )
        assert res_smart["ok"] is True
        assert res_smart["mode"] == "smart_eel_append"
        assert res_smart["blocks_erased"] == 0
        assert bus_smart.faci_erases == 0
        assert bus_smart.swresa_resets == 1
        assert analyze_fpke_dflash(bus_smart.dflash)["metadata"]["odometer_km"] == 50_000
        # All 0xE000..0xF7FF tail words kept `BCST == 1`
        assert all(bus_smart.faci_mask[0xE000:FPKE_DFLASH_ICUS_OFFSET])

        # Now test full backup restore (`full_rewrite=True`) under the same mid-read rotation!
        close_active_fpke_link()
        bus_full = _RotatingEelFpkeBus()
        res_full = can_fpke_write_dflash(
            "fake",
            base_clean,
            base_dflash=None,
            session_dir=tmp_path / "full_rot",
            frame_delay=0.0,
            wake_seconds=0.0,
            full_rewrite=True,
            keep_open=False,
            bus=bus_full,
        )
        assert res_full["ok"] is True
        assert res_full["mode"] == "full_blank_checked_diff"
        assert bus_full.swresa_resets == 1
        # Zero tail blocks in 0xE000..0xF7FF were erased to BCST=0!
        assert all(bus_full.faci_mask[0xE000:FPKE_DFLASH_ICUS_OFFSET])
        assert analyze_fpke_dflash(bus_full.dflash)["metadata"]["part_number"] == "17A920790"
    finally:
        close_active_fpke_link()


def test_issue_427_corrupted_did_echo_and_fd11_lv7_backup_recovery(tmp_path: Path) -> None:
    """Recover an already-corrupted FPK_E cluster (`F187/F189 = 3200C800…`, `F19E = 00`, silent `0x1BFCA2EC`
    or `27 04` `0x78` delay) via `FD11 Supplier Level 7` (`LV7`) without cycling 9 SW profiles."""
    import struct

    from contitool.can import can_identify
    from contitool.can.fpke import FPKE_ARM_ID, can_fpke_write_dflash, close_active_fpke_link
    from contitool.core.fpke import EEL_83A_IDS, analyze_fpke_dflash, build_fd11_proof
    from contitool.gui.connection import CanConnection
    from contitool.gui.dialogs.identified import EcuFoundDialog
    from PySide6.QtWidgets import QApplication
    from test_fpke import FakeFpkeBus, _put_eel_record, build_synthetic_fpke_dflash

    app = QApplication.instance() or QApplication([])
    assert app is not None

    backup_mut = bytearray(build_synthetic_fpke_dflash())
    r45 = bytearray(b"\xff" * EEL_83A_IDS[0x45])
    r45[:2] = struct.pack("<H", len(r45))
    r45[2:6] = b"0620"
    r45[37:48] = b"17A920790  "
    _put_eel_record(backup_mut, 3, 0, 0x7F0, 0x45, bytes(r45), active=True)
    backup_df = bytes(backup_mut)
    backup_info = analyze_fpke_dflash(backup_df)
    fd11_id_bytes = bytes.fromhex(backup_info["fd11_identifier"])
    fd11_l7_key = bytes.fromhex(
        next(it["hex"] for it in backup_info["items"] if it["key_id"] == "fd11_l7")
    )

    class _BrickedKombi0620Bus(FakeFpkeBus):
        def __init__(
            self,
            *,
            hang_2704_once: bool = False,
            fd11_state: str = "backup",
            require_reboot_after_format: bool = False,
        ) -> None:
            super().__init__(sw_profile="0640")
            self.ram.pop(int(self.prof["saved_return"]), None)
            self.prof["saved_return"] = 0xFEDC83A4
            self.ram[0xFEDC83A4] = int(self.prof["caller_return"]).to_bytes(4, "little")
            # Corrupted EEL pool at boot: DIDs return 50 03 UDS TX buffer echo `32 00 C8 00 ...` and `00`
            self.ident_map = {
                0xF187: bytes.fromhex("3200c80000000000000000"),
                0xF191: bytes.fromhex("3200c80000000000000000"),
                0xF189: bytes.fromhex("3200c800"),
                0xF1A3: bytes.fromhex("3200c8"),
                0xF197: b"KOMBI       ",
                0xF17C: b"KOMBI  20.20.20\x00\x00\x00\x00\x00\x00\x00\x00",
                0xF19E: b"\x00",
                0xF1A2: b"\x00\x00\x00\x00\x00\x00",
                0x0600: bytes.fromhex("0404000000000008000000000000000000000000"),
                0x0514: b"\x00",
            }
            # Simulate corrupted EEL pool (0x0000..0xDFFF) while keeping static tail (0xE000..0xFFFF) intact
            self.dflash = (b"\x55" * 0x5800) + (b"\xff" * (0xE000 - 0x5800)) + bytes(backup_df[0xE000:])
            self.faci_mask = bytearray((b"\xff" * 0x5800) + (b"\x00" * (0xE000 - 0x5800)) + (b"\xff" * 0x2000))
            self.hang_2704_once = hang_2704_once
            self.fd11_state = fd11_state
            self.require_reboot_after_format = require_reboot_after_format
            self.eel_wedged = True
            self.immo_mode = 1
            self.fd30_calls: list[bytes] = []
            self.fde3_calls = 0
            self.diag_session = 0x01
            self.ec_arm_frames = 0
            self.fd11_req_level = 0
            self.fd11_locked_c8 = False
            self.drop_session_once_at_9c4 = False
            self.eel_running_after_boot = False

        def send(self, msg: Any, timeout: float | None = None) -> None:
            if msg.is_extended_id and msg.arbitration_id == FPKE_ARM_ID:
                self.ec_arm_frames += 1
                return
            super().send(msg, timeout=timeout)

        def _handle_uds(self, req: bytes) -> None:
            from contitool.core.fpke import FPKE_VIRGIN_ROM_FD11_ID, FPKE_VIRGIN_ROM_SL7_KEY

            if req[:1] == b"\x10" and len(req) >= 2:
                self.diag_session = req[1]
            if req[:1] == b"\x11" and len(req) >= 2:
                if req[1] == 0x01:
                    self._push_uds_reply(b"\x7f\x11\x12")
                    return
                self.vendor_level = 0
                self.diag_session = 0x01
                self.fd11_locked_c8 = False
                if not self.eel_wedged:
                    self.require_reboot_after_format = False
                    self.immo_mode = 0
                    self.fd11_state = "rom_fallback"
                self._push_uds_reply(bytes([0x51, req[1]]))
                return
            if req[:2] == b"\x27\x03" and self.diag_session == 0x01:
                self._push_uds_reply(b"\x7f\x27\x7f")
                return
            if req[:2] == b"\x27\x04" and self.hang_2704_once:
                self.hang_2704_once = False
                self.diag_session = 0x01
                self._push_uds_reply(b"\x7f\x27\x78")
                return
            if req == b"\x2e\x05\x14\x01":
                self._push_uds_reply(b"\x6e\x05\x14")
                return
            if req == b"\x2e\xfd\xe3":
                self.fde3_calls += 1
                if self.vendor_level < 7 or self.diag_session != 0x60:
                    self._push_uds_reply(b"\x7f\x2e\x33")
                    return
                if self.eel_wedged or self.require_reboot_after_format:
                    self._push_uds_reply(b"\x7f\x2e\x72")
                    return
                self.immo_mode = 0
                self._push_uds_reply(b"\x6e\xfd\xe3")
                return
            if len(req) == 4 and req[:3] == b"\x2e\xfd\x30":
                self.fd30_calls.append(bytes(req))
                if self.vendor_level < 7 or self.diag_session != 0x60:
                    self._push_uds_reply(b"\x7f\x2e\x33")
                    return
                # R_EEL_CMD_FORMAT formats 0x0000..0xDFFF and leaves static tail 0xE000..0xFFFF untouched
                self.dflash = (b"\xff" * 0xE000) + bytes(self.dflash[0xE000:])
                self.faci_mask[:0xE000] = b"\x00" * 0xE000
                self.eel_wedged = False
                if req[3] != 0x42:
                    self.vendor_level = 0
                    self.diag_session = 0x01
                    self.require_reboot_after_format = False
                    self.immo_mode = 0
                    self.fd11_state = "rom_fallback"
                    if self.eel_running_after_boot:
                        # Real firmware boots onto formatted pool and immediately creates blank EEL 0x0063 (FF*15)
                        post_boot_df = bytearray(self.dflash)
                        r63_blank = bytearray(b"\xff" * EEL_83A_IDS[0x63])
                        r63_blank[:2] = struct.pack("<H", len(r63_blank))
                        _put_eel_record(post_boot_df, 0, 0, 0x7F0, 0x63, bytes(r63_blank), active=True)
                        self.dflash = bytes(post_boot_df)
                        self.faci_mask[:0x800] = b"\xff" * 0x800
                else:
                    self.eel_running_after_boot = False
                self._push_uds_reply(b"\x6e\xfd\x30")
                return
            if len(req) >= 4 and req[:3] == b"\x2e\xfd\x11":
                sub = req[3]
                live_id = (
                    b"\xff" * 15
                    if self.fd11_state == "wiped_ff"
                    else (FPKE_VIRGIN_ROM_FD11_ID if self.fd11_state == "rom_fallback" else fd11_id_bytes)
                )
                live_l7 = (
                    b"\xff" * 16
                    if self.fd11_state == "wiped_ff"
                    else (FPKE_VIRGIN_ROM_SL7_KEY if self.fd11_state == "rom_fallback" else fd11_l7_key)
                )
                if sub == 0x03:
                    self.fd11_req_level = req[28] if len(req) >= 29 else 6
                    c8 = b"\xff" * 8 if self.fd11_locked_c8 else bytes.fromhex("0102030405060708")
                    self._last_fd11_challenge = b"\x6e\xfd\x11" + c8 + live_id
                    self._push_uds_reply(self._last_fd11_challenge)
                    return
                if sub == 0x04:
                    if self.fd11_locked_c8:
                        self._push_uds_reply(b"\x7f\x2e\x35")
                        return
                    exp = build_fd11_proof(self._last_fd11_challenge, live_l7)
                    if self.fd11_req_level == 7 and req[4:] == exp:
                        self.vendor_level = 7
                        self._push_uds_reply(b"\x6e\xfd\x11")
                    else:
                        self._push_uds_reply(b"\x7f\x2e\x35")
                    return
                if sub == 0x01:
                    self._push_uds_reply(bytes([0x6E, 0xFD, 0x11, self.vendor_level or 1]))
                    return
            if req[:1] == b"\x23" and self.drop_session_once_at_9c4:
                r_addr = int.from_bytes(req[2:6], "big")
                if r_addr >= 0xFF2009C4:
                    self.drop_session_once_at_9c4 = False
                    self.diag_session = 0x01
                    self.vendor_level = 0
                    self._push_uds_reply(b"\x7f\x23\x7f")
                    return
            if req[:1] == b"\x3d":
                w_addr = int.from_bytes(req[2:6], "big")
                # Real RH850 MPU faults on non-mapped 0xFEBC0000..0xFEBFFFFF; WR_tbl requires level 8 while immo_mode != 0
                if 0xFEBC0000 <= w_addr <= 0xFEBFFFFF:
                    self.vendor_level = 0
                    self.diag_session = 0x01
                    return
                min_lvl = 6 if self.immo_mode == 0 else 8
                if self.vendor_level < min_lvl:
                    self._push_uds_reply(b"\x7f\x3d\x33")
                    return
                w_size = int.from_bytes(req[6:10], "big")
                w_data = req[10 : 10 + w_size]
                if w_addr == int(self.prof["level_address"]) and w_data == b"\x08":
                    self.vendor_level = 8
            super()._handle_uds(req)

    # 1. Identification strips `3200C8…` / `00` echoes (no NUL bytes, no false unsupported warning) and enables recovery dialog
    set_lang("ru")
    close_active_fpke_link()
    id_bus = _BrickedKombi0620Bus()
    id_res = can_identify("fake", target="fpke", bus=id_bus)
    assert id_res["responding"] is True
    assert id_res["ecu_kind"] == "fpke"
    assert id_res["officially_supported"] is True
    assert not id_res.get("support_warning")
    by_did = {it["did"]: it["value"] for it in id_res["ident"]}
    assert "F187" not in by_did and "F189" not in by_did and "F19E" not in by_did
    assert by_did["F197"] == "KOMBI"

    conn = CanConnection()
    conn.interface = "slcan"
    conn.port = "COM9"
    dlg = EcuFoundDialog(id_res, conn)
    assert dlg.btn_ok is not None
    dlg.btn_ok.click()
    assert dlg.restore_chosen is True

    # 2. Damaged/incomplete backup (passes `is_fpke_dflash` like a dump read from an already-wedged cluster,
    #    with corrupted VB header & missing EEL 0x68 / <8 records) is refused BEFORE `2E FD 30` formats live EEL
    close_active_fpke_link()
    damaged_bus = _BrickedKombi0620Bus(fd11_state="wiped_ff")
    damaged_mut = bytearray(backup_df)
    damaged_mut[0x1000:0x1018] = bytes.fromhex("79180224") * 6
    damaged_df = bytes(damaged_mut)
    with pytest.raises(RuntimeError, match="уже повреждён|already damaged"):
        can_fpke_write_dflash(
            "fake",
            damaged_df,
            session_dir=tmp_path / "refuse_damaged",
            frame_delay=0.0,
            wake_seconds=0.0,
            full_rewrite=True,
            keep_open=False,
            bus=damaged_bus,
        )
    assert damaged_bus.fd30_calls == []

    # 3. Backup restore recovers over FD11 Supplier Level 7 (`2E FD30` + `2E FDE3`, both in-session & post-reboot,
    #    including `base_dflash` / `full_rewrite=False` auto-upgrading to full 64 KiB restore)
    bak_path = tmp_path / "Dflash.bin"
    bak_path.write_bytes(backup_df)
    for idx_case, (hang_2704, fd11_state, need_reboot, use_base) in enumerate(
        (
            (False, "rom_fallback", False, False),
            (True, "wiped_ff", True, True),
            (False, "backup", False, False),
        )
    ):
        close_active_fpke_link()
        rec_bus = _BrickedKombi0620Bus(
            hang_2704_once=hang_2704,
            fd11_state=fd11_state,
            require_reboot_after_format=need_reboot,
        )
        out_sdir = tmp_path / f"unbrick_{idx_case}"
        rep = can_fpke_write_dflash(
            "fake",
            bak_path,
            base_dflash=backup_df if use_base else None,
            session_dir=out_sdir,
            frame_delay=0.0,
            wake_seconds=0.0,
            full_rewrite=not use_base,
            keep_open=False,
            bus=rec_bus,
        )
        assert rep["ok"] is True
        assert rep["exploit"]["method"] == "fd11_sl7_recovery"
        assert rep["exploit"]["eel_formatted"] is True
        assert rep["mode"] == "full_blank_checked_diff"
        assert (out_sdir / "Dflash_pre_recovery.bin").is_file()
        assert rep["sw_profile"] == "0640"
        assert rec_bus.ec_arm_frames <= 5
        assert rec_bus.swresa_resets == 1
        restored_info = analyze_fpke_dflash(rec_bus.dflash)
        assert restored_info["metadata"]["part_number"] == "17A920790"
        assert restored_info["pool"]["active_ids"] == backup_info["pool"]["active_ids"]

    # 4. Real-world `slcan` + QEMU edge cases (`C8 == FF*8` RAM lockout cleared via `11 02`, S3 session drop mid-read
    #    re-authenticating FD11 SL7, blank `FF*15` post-format EEL 0x0063 ignored, and `2E FD 30 42` freezing R_EEL)
    close_active_fpke_link()
    vitalik_bus = _BrickedKombi0620Bus(fd11_state="wiped_ff", require_reboot_after_format=True)
    vitalik_bus.fd11_locked_c8 = True
    vitalik_bus.drop_session_once_at_9c4 = True
    vitalik_bus.eel_running_after_boot = True
    rep_v = can_fpke_write_dflash(
        "fake",
        bak_path,
        session_dir=tmp_path / "unbrick_vitalik",
        frame_delay=0.0,
        wake_seconds=0.0,
        full_rewrite=True,
        keep_open=False,
        bus=vitalik_bus,
    )
    assert rep_v["ok"] is True
    assert vitalik_bus.fd30_calls == [b"\x2e\xfd\x30\x00", b"\x2e\xfd\x30\x42"]
    assert analyze_fpke_dflash(vitalik_bus.dflash)["metadata"]["part_number"] == "17A920790"


