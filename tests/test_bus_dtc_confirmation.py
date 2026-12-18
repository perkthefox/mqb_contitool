"""A scan only shows confirmed DTC results from the current adapter and request."""

from __future__ import annotations

import time
from unittest.mock import Mock

import pytest
from PySide6.QtWidgets import QApplication, QLabel

from contitool.can.ecus import BusScanResult, DiscoveredEcu
from contitool.gui.connection import CanConnection
from contitool.gui.diagnostics import ScanFaults
from contitool.gui.screens import bus
from contitool.gui.worker import OperationRunner
from contitool.i18n import tr


@pytest.fixture
def scan(monkeypatch):
    app = QApplication.instance() or QApplication([])
    conn = CanConnection()
    conn.interface, conn.port = "sim", "offline"
    screen = bus.BusScreen(conn, OperationRunner())
    ecu = DiscoveredEcu("kombi", "17", 1, 2, [])
    screen.set_scan_result(BusScanResult("direct", [ecu]))
    monkeypatch.setattr(bus, "ensure_ready", lambda *_: True)
    try:
        yield app, screen, ecu
    finally:
        screen.close()
        screen.deleteLater()
        app.processEvents()


def _readout(screen):
    return {label.text(): label.property("tone") for label in screen.details.currentWidget().findChildren(QLabel)}


def _finish(app, runner):
    limit = time.monotonic() + 4
    while runner.is_busy and time.monotonic() < limit:
        app.processEvents()
        time.sleep(0.002)
    assert not runner.is_busy
    app.processEvents()


@pytest.mark.parametrize("operation", ["read", "clear"])
def test_timeout_invalidates_only_this_ecu_and_next_read_can_confirm_it(scan, monkeypatch, operation):
    app, screen, ecu = scan
    screen._faults["09"] = ScanFaults(cleared=True)
    complete = {"dtcs": []}
    lost = TimeoutError("synthetic")
    read = Mock(side_effect=[complete, lost, complete] if operation == "read" else [complete, complete])
    monkeypatch.setattr(bus, "can_uds_read_dtc", read)
    monkeypatch.setattr(bus, "can_uds_clear_dtc", Mock(side_effect=lost))
    empty = tr("ui.bus.diag_addr_no_fault_codes", diag_addr=ecu.diag_addr)
    screen._read_ecu_dtcs(ecu)
    _finish(app, screen.runner)
    assert _readout(screen)[empty] == "ok"

    action = screen._read_ecu_dtcs if operation == "read" else screen._clear_ecu_dtcs
    action(ecu)
    was_green = empty in _readout(screen)
    _finish(app, screen.runner)
    assert screen.runner.last_failure.message == "synthetic"
    assert not was_green and empty not in _readout(screen)
    assert "17" not in screen._faults and screen._faults["09"].cleared
    screen._read_ecu_dtcs(ecu)
    _finish(app, screen.runner)
    assert _readout(screen)[empty] == "ok"


@pytest.mark.parametrize("bad", [{"dtcs": None}, {}, {"dtcs": [], "dtc_warning": "timeout"}, {"dtcs": [], "ok": False}])
def test_unconfirmed_reply_does_not_count_as_an_empty_list(scan, monkeypatch, bad):
    app, screen, ecu = scan
    monkeypatch.setattr(bus, "can_uds_read_dtc", Mock(return_value=bad))
    screen._read_ecu_dtcs(ecu)
    _finish(app, screen.runner)
    labels = _readout(screen)
    assert tr("ui.bus.diag_addr_no_fault_codes", diag_addr="17") not in labels
    assert labels["[17] " + tr("can.ecus.incomplete_dtc_response")] == "warn"


@pytest.mark.parametrize("event", ["rescan", "adapter", "retry"])
def test_queued_success_cannot_revive_a_superseded_scan_or_read(scan, monkeypatch, event):
    app, screen, ecu = scan
    callbacks = []
    monkeypatch.setattr(screen.runner, "run_task", lambda *_, on_success: callbacks.append(on_success))
    screen._read_ecu_dtcs(ecu)
    callbacks.pop()({"dtcs": []})
    if event == "rescan":
        screen.set_scan_result(screen.scan_result)
    elif event == "adapter":
        screen.conn.port = "other"
        screen.conn.changed.emit()
    else:
        screen._read_ecu_dtcs(ecu)
    app.processEvents()
    assert not screen._faults
    assert tr("ui.bus.diag_addr_no_fault_codes", diag_addr="17") not in _readout(screen)


def test_rejected_clear_does_not_confirm_clearing(scan, monkeypatch):
    app, screen, ecu = scan
    screen._faults["17"] = ScanFaults(cleared=True)
    monkeypatch.setattr(bus, "can_uds_clear_dtc", Mock(return_value={"ok": False}))
    screen._clear_ecu_dtcs(ecu)
    _finish(app, screen.runner)
    assert not screen._faults
    assert "[17] " + tr("ui.bus.dtcs_cleared") not in _readout(screen)


def test_confirmed_result_survives_refresh_but_not_an_adapter_change(scan, monkeypatch):
    app, screen, ecu = scan
    monkeypatch.setattr(bus, "can_uds_read_dtc", Mock(return_value={"dtcs": []}))
    screen._read_ecu_dtcs(ecu)
    _finish(app, screen.runner)
    screen.conn.changed.emit()
    assert screen._faults["17"].tone == "ok"
    screen.conn.interface = "other"
    screen.conn.changed.emit()
    assert not screen._faults
    assert tr("ui.bus.diag_addr_no_fault_codes", diag_addr="17") not in _readout(screen)
