"""Passive response replay for immobilizer and DTC reads on both CAN panels."""

from __future__ import annotations

import time

import pytest
from PySide6.QtWidgets import QApplication

from contitool.can.fpke import fpke_run_procedure
from contitool.can.kombi import kombi_run_procedure
from contitool.gui.connection import CanConnection
from contitool.gui.screens.fpke import FpkeCanDialog, FpkeScreen
from contitool.gui.screens.kombi import KombiScreen
from contitool.gui.worker import OperationRunner
from contitool.i18n import set_lang, tr
from contitool.progress import OperationCancelledError, OperationReporter


class StatusReplay:
    via_gateway = False

    def __init__(self) -> None:
        self.requests: list[bytes] = []
        self.replies: dict[bytes, bytes | Exception | OperationCancelledError] = {
            b"\x10\x03": b"\x50\x03",
            b"\x22\x02\xed": b"\x62\x02\xed" + bytes([2, 1, 3, 1, 2, 0, 0, 0, 0, 0]),
            b"\x22\x02\xef": b"\x62\x02\xef" + bytes(6),
            b"\x22\x03\xde": b"\x62\x03\xde\x01\x02",
            b"\x22\x02\xe0": b"\x62\x02\xe0" + bytes(4),
            b"\x22\x02\xee": b"\x62\x02\xee" + bytes(10),
            b"\x22\x02\xe4": b"\x62\x02\xe4" + bytes(4),
            b"\x31\x01\x04\x3d\x00": b"\x71\x01\x04\x3d",
            b"\x31\x03\x04\x3d": b"\x71\x03\x04\x3d\x00",
        }

    def start_keepalive(self) -> None:
        pass

    def request_uds(self, req: bytes, expected_sid: int, *, timeout: float) -> bytes:
        self.requests.append(req)
        value = self.replies[req]
        if isinstance(value, (Exception, OperationCancelledError)):
            raise value
        return value


def _wait_for_read(app, runner):
    deadline = time.monotonic() + 4
    while runner.is_busy and time.monotonic() < deadline:
        app.processEvents()
        time.sleep(0.002)
    app.processEvents()
    assert not runner.is_busy


@pytest.fixture(params=[fpke_run_procedure, kombi_run_procedure])
def procedure(request):
    return request.param


def test_complete_status_keeps_read_order_and_distinguishes_lockouts(procedure):
    link = StatusReplay()
    link.replies[b"\x22\x02\xef"] = b"\x62\x02\xef" + bytes([0, 1, 0, 0, 0, 7])
    result = procedure(link, "immo_status")
    assert link.requests == list(link.replies)[:6]
    assert result["ok"] and result["learned_keys"] == 2 and result["cp_counter"] == 258
    assert result["remaining_keys"] == 0
    assert tr("can.fpke.lockout_timer_max_lock_min", max_lock=7) in result["summary"]
    assert tr("can.fpke.no_lockouts") not in result["summary"]


@pytest.mark.parametrize(
    ("did", "payload"),
    [
        ("02ED", b""),
        ("02ED", bytes([2, 1, 3, 1, 9, 0, 0, 0, 0, 0])),
        ("02ED", bytes([3, 1, 3, 1, 2, 1, 2, 0, 0, 0])),
        ("02EF", bytes(5)),
        ("03DE", bytes(1)),
        ("02E0", bytes(3)),
    ],
)
def test_invalid_required_field_cannot_become_zero_or_no_lockout(procedure, did, payload):
    link = StatusReplay()
    identifier = bytes.fromhex(did)
    link.replies[b"\x22" + identifier] = b"\x62" + identifier + payload
    with pytest.raises(RuntimeError, match=did):
        procedure(link, "immo_status")
    assert link.requests[-1] == b"\x22" + identifier


@pytest.mark.parametrize("language", ["ru", "en", "tr", "zh"])
@pytest.mark.parametrize("reply", [b"\x62\x02\xee\xbc\x00", TimeoutError("private content")])
def test_incomplete_optional_state_cannot_invent_partner_status(procedure, reply, language):
    assert set_lang(language) == language
    link = StatusReplay()
    link.replies[b"\x22\x02\xee"] = reply
    events = []
    result = procedure(link, "immo_status", reporter=OperationReporter(on_log=events.append))
    assert not result["ok"] and result["slaves_02ee"] is None
    assert result["learned_keys"] == 2 and "02EE" in result["summary"]
    assert tr("can.coil.unavailable", fields=", ".join(result["unavailable"])) in result["summary"]
    assert "can.coil." not in result["summary"] and "{" not in result["summary"]
    assert events[-1].level == "warning" and "private content" not in events[-1].message
    assert link.requests == list(link.replies)[:6]


def test_reader_distinguishes_valid_id_from_confirmed_empty_read(procedure):
    link = StatusReplay()
    result = procedure(link, "key_poll")
    assert result["ok"] and result["coil_key_id"] is None
    assert tr("can.fpke.key_reader_polled_no_transponder_detected") in result["summary"]
    assert link.requests == [b"\x10\x03", *list(link.replies)[6:]]
    link.requests.clear()
    link.replies[b"\x22\x02\xe4"] = bytes.fromhex("62 02 E4 01 02 03 04")
    result = procedure(link, "key_poll")
    assert result["ok"] and result["coil_key_id"] == "01020304"
    assert link.requests == [b"\x10\x03", b"\x22\x02\xe4"]


@pytest.mark.parametrize(
    ("failure", "reply"),
    [
        (b"\x22\x02\xe4", b"\x62\x02\xe4\x00"),
        (b"\x22\x02\xe4", b"\x62\x02\xe5\x11\x22\x33\x44"),
        (b"\x22\x02\xe4", TimeoutError("private content")),
        (b"\x31\x01\x04\x3d\x00", TimeoutError("private content")),
        (b"\x31\x03\x04\x3d", b"\x71\x01\x04\x3d\x00"),
        (b"\x31\x03\x04\x3d", b"\x71\x03\x04\x3d"),
        (b"\x31\x03\x04\x3d", TimeoutError("private content")),
    ],
)
def test_key_reader_failure_is_not_proof_of_no_transponder(procedure, failure, reply):
    link = StatusReplay()
    link.replies[failure] = reply
    events = []
    result = procedure(link, "key_poll", reporter=OperationReporter(on_log=events.append))
    assert not result["ok"] and result["coil_key_id"] is None
    assert tr("can.fpke.key_reader_polled_no_transponder_detected") not in result["summary"]
    assert events[-1].level == "warning" and "private content" not in events[-1].message
    expected = [b"\x10\x03", *list(link.replies)[6:]]
    if failure.startswith(b"\x31\x01"):
        expected.pop()
    assert link.requests == expected


def test_missing_id_and_reader_result_are_both_reported(procedure):
    link = StatusReplay()
    link.replies[b"\x22\x02\xe4"] = TimeoutError()
    link.replies[b"\x31\x01\x04\x3d\x00"] = b"\x71\x01\x04\x3d\x00"
    link.replies[b"\x31\x03\x04\x3d"] = TimeoutError()
    result = procedure(link, "key_poll")
    assert not result["ok"] and result["coil_key_id"] is None
    assert "02E4" in result["summary"] and "043D" in result["summary"]
    assert tr("can.fpke.key_reader_polled_no_transponder_detected") not in result["summary"]


@pytest.mark.parametrize("kombi", [False, True])
@pytest.mark.parametrize(
    ("proc", "bad_request", "tone"),
    [
        ("immo_status", b"\x22\x02\xee", "warn"),
        ("immo_status", b"\x22\x02\xef", "err"),
        ("key_poll", b"\x31\x03\x04\x3d", "warn"),
    ],
)
def test_partial_or_failed_read_replaces_previous_green_status(monkeypatch, kombi, proc, bad_request, tone):
    app = QApplication.instance() or QApplication([])
    runner = OperationRunner()
    link = StatusReplay()
    link.replies[bad_request] = b""
    updates = []
    dialog = FpkeCanDialog(
        CanConnection(), runner, kombi_mode=kombi, initial_msg="old", initial_tone="ok",
        status_sink=lambda msg, color: updates.append((msg, color)),
    )
    panel = dialog.panel
    monkeypatch.setattr(panel, "_prepare_link_params", lambda: (link, "fake", "sim", False))
    try:
        panel._run_proc(proc, proc)
        assert panel.lbl_status.property("tone") != "ok"
        _wait_for_read(app, runner)
        assert panel.lbl_status.text() != "old"
        assert panel.lbl_status.property("tone") == tone
        assert updates[-1] == (panel.lbl_status.text(), tone)
    finally:
        dialog.close()
        dialog.deleteLater()
        app.processEvents()


@pytest.mark.parametrize("screen_cls", [FpkeScreen, KombiScreen])
def test_dtc_read_distinguishes_timeout_empty_and_faults_on_the_current_document(monkeypatch, screen_cls):
    app = QApplication.instance() or QApplication([])
    runner = OperationRunner()
    screen = screen_cls(CanConnection(), runner)
    link = StatusReplay()
    request = bytes.fromhex("19 02 ff")
    try:
        screen.open_from_ident({"ident": [{"did": "F17C", "value": "SYNTH-A"}]})
        screen.select("can_ctrl")
        panel = screen._active_can_panel
        monkeypatch.setattr(panel, "_prepare_link_params", lambda: (link, "fake", "sim", False))
        screen._record_can_status("old", "ok")
        screen._record_can_dtcs([{"code": "old"}])
        for reply, count, tone in (
            (TimeoutError("timeout"), None, "err"),
            (bytes.fromhex("59 02 ff"), 0, "ok"),
            (bytes.fromhex("59 02 ff 10 20 30 09"), 1, "warn"),
            (TimeoutError(), None, "err"),
            (OperationCancelledError("cancelled"), None, "warn"),
        ):
            link.replies[request] = reply
            panel._run_proc("read_dtc", "DTC")
            assert screen.document.last_dtcs is None and panel._last_dtcs is None
            assert panel.btn_dtc_details.isHidden() and panel.lbl_status.property("tone") == "muted"
            _wait_for_read(app, runner)
            assert panel.lbl_status.property("tone") == screen.document.can_status_tone == tone
            assert panel.lbl_status.text() == screen.document.can_status_msg
            assert panel.lbl_status.text() and panel.lbl_status.text() != "old"
            assert panel._last_dtcs == screen.document.last_dtcs
            assert panel.btn_dtc_details.isHidden() == (not count)
            if count is None:
                assert panel._last_dtcs is None
            else:
                assert len(panel._last_dtcs) == count
        assert link.requests == [request] * 5
    finally:
        _wait_for_read(app, runner)
        screen.close()
        screen.deleteLater()
        app.processEvents()


@pytest.mark.parametrize("response", [{}, {"dtcs": None}, {"ok": False, "dtcs": []}, {"dtc_warning": "timeout", "dtcs": []}])
def test_unconfirmed_dtc_result_cannot_replace_unknown_with_empty(monkeypatch, response):
    app = QApplication.instance() or QApplication([])
    runner = OperationRunner()
    updates = []
    dialog = FpkeCanDialog(CanConnection(), runner, initial_dtcs=[], dtcs_sink=updates.append)
    panel = dialog.panel
    monkeypatch.setattr(panel, "_prepare_link_params", lambda: (StatusReplay(), "fake", "sim", False))
    monkeypatch.setattr("contitool.gui.cluster.can_panel.fpke_run_procedure", lambda *_a, **_kw: response)
    try:
        panel._run_proc("read_dtc", "DTC")
        _wait_for_read(app, runner)
        assert panel.lbl_status.property("tone") == "err"
        assert panel.lbl_status.text() == tr("can.ecus.incomplete_dtc_response")
        assert panel._last_dtcs is None and updates == [None]
    finally:
        dialog.close()
        dialog.deleteLater()
        app.processEvents()


@pytest.mark.parametrize("result", [TimeoutError("late"), bytes.fromhex("59 02 ff")])
def test_late_dtc_result_cannot_overwrite_another_document(monkeypatch, result):
    app = QApplication.instance() or QApplication([])
    runner = OperationRunner()
    screen = FpkeScreen(CanConnection(), runner)
    link = StatusReplay()
    link.replies[bytes.fromhex("19 02 ff")] = result
    try:
        screen.open_from_ident({"ident": [{"did": "F17C", "value": "SYNTH-A"}]})
        screen.select("can_ctrl")
        panel = screen._active_can_panel
        monkeypatch.setattr(panel, "_prepare_link_params", lambda: (link, "fake", "sim", False))
        panel._run_proc("read_dtc", "DTC")
        screen.open_from_ident({"ident": [{"did": "F17C", "value": "SYNTH-B"}]})
        screen._record_can_status("new", "info")
        screen._record_can_dtcs([{"code": "new"}])
        _wait_for_read(app, runner)
        assert screen.document.can_status_msg == "new"
        assert screen.document.last_dtcs == [{"code": "new"}]
    finally:
        _wait_for_read(app, runner)
        screen.close()
        screen.deleteLater()
        app.processEvents()
