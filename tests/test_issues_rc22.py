"""Regression tests for GitHub issue triage fixes (#169, #214, #217, #251, #255, #257, #258, #259, #260, #268, #270, #272)."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

import contitool.can.kombi as can_kombi_mod
from contitool.can import can_swap_status, workflows
from contitool.can.fpke import (
    FPKE_PROFILES,
    FpkeCanLink,
    fpke_detect_sw_profile,
    fpke_establish_level8,
    verify_fpke_self_tests,
)
from contitool.can.kombi import KOMBI_KNOWN_STAGING_ADDRS, _wait_fd11_timer_ready
from contitool.can.transport import LOADER_ERR_TIMEOUT, UdsNegativeResponse
from contitool.core.analyzer import split_cflash_or_app
from contitool.core.bcm import bcm_detect_profile, bcm_get_profile, bcm_support_info
from contitool.core.fpke import fpke_support_info
from contitool.core.frf import frf_ident_problems, read_frf
from contitool.core.kombi import get_kombi_sw_profile, is_kombi_ident, kombi_support_info
from contitool.i18n import set_lang


def test_issue_214_restore_dialog_skips_readonly_eeprom_and_opbt_without_keyerror(
    synth_cflash: bytes,
    synth_dflash: bytes,
    synth_uflash: bytes,
    tmp_path: Path,
) -> None:
    from contitool.gui.app import create_window
    from contitool.gui.dialogs.restore import RestoreDialog

    set_lang("en")
    _app, win = create_window()
    try:
        folder = tmp_path / "backup_all"
        folder.mkdir()
        (folder / "Cflash.bin").write_bytes(synth_cflash)
        (folder / "Dflash.bin").write_bytes(synth_dflash)
        (folder / "Uflash.bin").write_bytes(synth_uflash)
        (folder / "Eeprom.bin").write_bytes(b"\x5a" * 8192)
        (folder / "Opbt.bin").write_bytes(b"\xa5" * 32)

        dlg = RestoreDialog(win, str(folder))
        try:
            rejected = dlg.add_files(sorted(folder.iterdir()))
            assert "Eeprom.bin" in rejected
            assert "Opbt.bin" in rejected
            assert dlg.kinds == ["cflash", "dflash", "uflash"]
        finally:
            dlg.close()
    finally:
        win.close()


def test_issue_217_can_swap_status_retries_nrc_0x21_busy_repeat_request(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = {"3c00": 0}

    class _BusyThenReadyLink:
        def __init__(self, *_a: Any, **_kw: Any) -> None:
            pass

        def __enter__(self) -> _BusyThenReadyLink:
            return self

        def __exit__(self, *_a: Any) -> None:
            return None

        def request_uds(self, req: bytes, expected_sid: int | None = None, **_kw: Any) -> bytes:  # noqa: ARG002
            if req == b"\x10\x03":
                return b"\x50\x03\x00\x32\x01\xf4"
            if req == b"\x22\x3c\x00":
                calls["3c00"] += 1
                if calls["3c00"] <= 2:
                    raise UdsNegativeResponse(0x22, 0x21, b"\x7f\x22\x21")
                return b"\x62\x3c\x00" + bytes.fromhex("10000100ff100011004f")
            raise AssertionError(f"Unexpected UDS request: {req.hex()}")

    monkeypatch.setattr(workflows, "J533CanLink", _BusyThenReadyLink)
    monkeypatch.setattr(workflows.time, "sleep", lambda _s: None)
    res = can_swap_status("fake")
    assert calls["3c00"] == 3
    assert res["features"] == [
        {"fsid": 0x10000100, "status": 0xFF},
        {"fsid": 0x10001100, "status": 0x4F},
    ]


def test_issue_268_execute_faci_payloads_retries_loader_timeout_0300020001(monkeypatch: pytest.MonkeyPatch) -> None:
    sent_payloads: list[bytes] = []
    rx_frames = [
        SimpleNamespace(data=LOADER_ERR_TIMEOUT),
        SimpleNamespace(data=b"\x00\x00"),
    ]

    class _RetryingLoaderLink:
        LOADER_RX_ID = 0x6F1

        def send_loader_payload(self, payload: bytes, **_kw: Any) -> int:
            sent_payloads.append(payload)
            return len(payload)

        def receive_frame(self, identifier: int | None = None, timeout: float = 60.0) -> Any:  # noqa: ARG002
            return rx_frames.pop(0)

    monkeypatch.setattr(
        workflows,
        "read_memory_bytes",
        lambda _link, _addr, _sz: (1).to_bytes(4, "little") + (0).to_bytes(4, "little") + (0x01006000).to_bytes(4, "little"),
    )
    logs = workflows._execute_faci_payloads(
        _RetryingLoaderLink(),  # type: ignore[arg-type]
        [b"\x11\x22\x33\x44"],
        label="FACI Uflash Packet",
        status_words=3,
    )
    assert len(sent_payloads) == 2
    assert len(logs) == 1
    assert logs[0]["marker"] == 1
    assert logs[0]["fstatr"] == 0


def test_issue_270_frf_ident_problems_allows_override_for_cross_flashed_3q0_gateway(synth_cflash: bytes) -> None:
    from test_frf import _frf

    set_lang("en")
    app = bytes(split_cflash_or_app(synth_cflash)[1])
    frf = read_frf(_frf(app))
    # Cross-flashed 3Q0907530E (HW 524) running 3Q0907530AR SW 5504 -> soft warnings (overridable), not hard-blocked
    ecu_cross = {"F187": "3Q0907530AR", "F189": "5504", "F191": "3Q0907530E", "F1A3": "524"}
    hard, soft = frf_ident_problems(frf, ecu_cross)
    assert hard == []
    assert any("3Q0907530E" in s for s in soft)
    assert any("524" in s for s in soft)
    # Non-3Q0907530 hardware (e.g. MPC5604B 5Q0907530) remains strictly hard-blocked
    hard_5q0, _ = frf_ident_problems(frf, ecu_cross | {"F191": "5Q0907530"})
    assert any("5Q0907530" in s for s in hard_5q0) and any("524" in s for s in hard_5q0)


def test_issue_260_wait_fd11_timer_extends_for_live_600s_countdown(monkeypatch: pytest.MonkeyPatch) -> None:
    clock = {"t": 1000.0}

    def _fake_sleep(seconds: float, reporter: Any = None) -> None:  # noqa: ARG001
        clock["t"] += float(seconds)

    monkeypatch.setattr(can_kombi_mod.time, "monotonic", lambda: clock["t"])
    monkeypatch.setattr(can_kombi_mod, "_sleep_cancelable", _fake_sleep)

    class _TenMinuteTimerLink:
        def __init__(self) -> None:
            self.start = clock["t"]

        def request_uds(self, req: bytes, expected_first_byte: int | None = None, *, timeout: float = 2.0) -> bytes:  # noqa: ARG002
            assert req == b"\x2e\xfd\x11\x0e"
            rem_s = max(0.0, 540.0 - (clock["t"] - self.start))
            ticks = int(round(rem_s * 100.0))
            if ticks <= 0:
                return b"\x6e\xfd\x11\x00\x00\x00"
            return b"\x6e\xfd\x11\x01" + ticks.to_bytes(2, "big")

    link = _TenMinuteTimerLink()
    _wait_fd11_timer_ready(link, poll_interval_s=10.0)  # type: ignore[arg-type]
    assert clock["t"] - link.start >= 540.0


def test_issues_255_257_258_259_verified_kombi_units_and_5g1920895b_routing() -> None:
    ident_895 = [
        {"did": "F187", "value": "5G1920895B"},
        {"did": "F189", "value": "4191"},
        {"did": "F19E", "value": "EV_DashBoardVDDMQBAB"},
    ]
    assert is_kombi_ident(ident_895) is True
    assert kombi_support_info(ident_895)["verified"] is True
    assert get_kombi_sw_profile("4191", "5G1920895B")["ram_staging_addr"] == 0xFEDDC3E0

    for pn, sw in (
        ("5G1920958A", "6420"),
        ("5G1920840A", "6420"),
        ("5NA920850B", "0310"),
    ):
        assert kombi_support_info(f187=pn, f189=sw)["verified"] is True
    assert get_kombi_sw_profile("6420", "5G1920840A")["ram_staging_addr"] == 0xFEDD4AE8
    assert 0xFEDDC3E0 in KOMBI_KNOWN_STAGING_ADDRS
    assert 0xFEDD4AE8 in KOMBI_KNOWN_STAGING_ADDRS


def test_issues_251_272_169_fpke_4192_profile_sw_routing_and_bcm_0112() -> None:
    verify_fpke_self_tests()
    assert "4192" in FPKE_PROFILES
    p4192 = FPKE_PROFILES["4192"]
    assert p4192["saved_return"] == 0xFEDC3B78
    assert p4192["caller_return"] == 0x0009CB62
    assert fpke_detect_sw_profile(f189="4192", f187="83A920800B") == "4192"
    assert fpke_support_info(f189="4192", f187="83A920800B")["verified"] is True

    # #272 / #187 / #189 / #265: 4xxx / 5xxx / 6xxx SW revisions select matching generation profile instead of 1703
    assert fpke_detect_sw_profile(f189="4300", f187="565920790C") == "4320"
    assert fpke_detect_sw_profile(f189="4197", f187="3V0920790D") == "4193"
    assert fpke_detect_sw_profile(f189="5176", f187="3G0920320B") == "5400"
    assert fpke_detect_sw_profile(f189="6220", f187="3G0920320C") == "83a"

    # #272: 7F 23 33 on fpke_verify_level8_control produces a clear bilingual RuntimeError instead of raw UdsNegativeResponse
    from test_fpke import FakeFpkeBus

    class _Nrc33Bus(FakeFpkeBus):
        def _handle_uds(self, req: bytes) -> None:
            if req == b"\x22\xf1\x89":
                self._push_uds_reply(b"\x62\xf1\x894300")
                return
            if req == b"\x22\xf1\x87":
                self._push_uds_reply(b"\x62\xf1\x87565920790C")
                return
            if req[0] == 0x23:
                self._push_uds_reply(b"\x7f\x23\x33")
                return
            super()._handle_uds(req)

    set_lang("en")
    with FpkeCanLink("fake", bus=_Nrc33Bus()) as link:
        with pytest.raises(RuntimeError, match="565920790C.*7F 23 33"):
            fpke_establish_level8(link, frame_delay=0.0, wake_seconds=0.0, post_exploit_sleep=0.0)

    # #169: 5Q0937086AJ SW 0112 matches s_0112
    assert bcm_get_profile("5q0937086aj")["id"] == "s_0112"
    assert bcm_detect_profile(part_number="5Q0937086AJ", sw_version="0112")["id"] == "s_0112"
    assert bcm_support_info(part_number="5Q0937086AJ", sw_version="0112")["verified"] is True
