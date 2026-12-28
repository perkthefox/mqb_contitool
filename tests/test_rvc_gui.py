"""Route of the 6C rear view camera: link check, backup, workspace. Driven without a CAN adapter."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from PySide6.QtCore import QEventLoop, QTimer
from PySide6.QtWidgets import QApplication, QFileDialog, QLabel, QMessageBox

from contitool.can.ecus import ECU_SPEC_BY_KIND, _build_slave_ecu, can_scan_bus
from contitool.can.rvc import RVC_REPORT
from contitool.core.dtc import describe_rvc
from contitool.core.dtc_rvc import RVC_DTCS
from contitool.gui import main_window
from contitool.gui.app import create_window
from contitool.gui.dialogs.identified import EcuFoundDialog
from contitool.gui.recent import summarize_recent_folder
from contitool.gui.screens import rvc as screen
from contitool.i18n import set_lang
from test_rvc import CameraBus

GOOD = {"calibrated": True, "b2010_stored": False, "raw": "05 64 00 00 00", "dtcs": []}
BAD = {"calibrated": False, "b2010_stored": True, "raw": "07 64 00 00 50", "dtcs": ["A01000:2F"]}
RESULT = {"alpha": 1.5, "beta": -0.5, "gamma": 0.25, "x_mm": 0.0, "y_mm": 0.0, "z_mm": 8.0, "pixel_error": 0.3}
BANKS = [{"valid": False, "calibrated": False}, {"valid": True, "calibrated": True, "number": 2, "dataset": "TEST0_00001A"}]


def _report(status: dict) -> dict:
    return {"camera": {"part": "5Q0980556B", "sw": "0231"}, "status": status, "result": RESULT, "banks": BANKS}


def _ecu(*, sw: str = "0231", part: str = "5Q0980556B", via_gateway: bool = True, bridge: bool = True):
    ident = [{"did": d, "value": v, "label_ru": d, "label_en": d} for d, v in (("F187", part), ("F189", sw), ("F17C", "TST-1"))]
    return _build_slave_ecu(
        ECU_SPEC_BY_KIND["rvc"], ident, via_gateway=via_gateway, gateway_bridge_capable=bridge, interface="slcan",
        bus_injected=False, in_fbl=False, bridge_adapter_ok=bridge,
    )  # fmt: skip


@pytest.fixture
def setup(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    set_lang("en")
    _app, win = create_window()
    win.conn.out_dir = tmp_path / "runs"
    calls: list[tuple] = []

    def calibrate(_port, folder, **kw):
        calls.append((folder, kw))
        (folder / RVC_REPORT).write_text(json.dumps(_report(GOOD)), encoding="utf-8")
        return _report(GOOD if kw.get("clear_fault") else BAD)

    for module in (main_window, screen):
        monkeypatch.setattr(module, "ensure_ready", lambda *_a: True)
        monkeypatch.setattr(module, "can_rvc_calibrate", calibrate)
    monkeypatch.setattr(main_window, "_remember_recent", lambda *_a: None)
    monkeypatch.setattr(screen, "_remember_recent", lambda *_a: None)
    monkeypatch.setattr(type(win.conn), "ready", property(lambda _s: True))
    monkeypatch.setattr(type(win.conn), "busy_reason", lambda _s: "")
    monkeypatch.setattr(QMessageBox, "question", lambda *_a: QMessageBox.StandardButton.Yes)
    yield win, calls, monkeypatch
    win.close()


def _finish(win) -> None:
    """Wait for the running operation, and for one that its result starts right after it."""
    loop = QEventLoop()

    def settle() -> None:
        if not win.runner.is_busy:
            loop.quit()

    win.runner.operation_finished.connect(lambda *_: QTimer.singleShot(50, settle))
    QTimer.singleShot(8000, loop.quit)
    loop.exec()
    assert not win.runner.is_busy


def _open(win, **kw) -> screen.RvcScreen:
    win._read_rvc_over_can(_ecu(**kw).to_ident_dict())
    _finish(win)
    return win.rvc_screen


def test_scan_finds_the_camera_and_shows_what_it_can_do() -> None:
    found = can_scan_bus("", target_kind="rvc", bus=CameraBus()).ecus[0]
    assert (found.kind, found.diag_addr, found.via_gateway) == ("rvc", "6C", False)
    assert found.can_read_memory and found.part_number == "5Q0980556B"
    behind = _ecu()
    assert behind.gateway_channel == 4 and behind.can_read_memory and behind.bridge_available
    assert not _ecu(bridge=False).can_read_memory


@pytest.mark.parametrize(("part", "sw"), [("5Q0980556B", "0230"), ("5Q0980566", "0231")])
def test_other_cameras_stay_read_only(part: str, sw: str) -> None:
    ecu = _ecu(part=part, sw=sw)
    assert not ecu.can_read_memory and part in str(ecu.support_warning) and not ecu.officially_supported


@pytest.mark.parametrize("part", ["5Q0907556B", "5Q0 907 556 C"])
def test_area_view_is_identified_and_nothing_else_is_offered(setup, part: str) -> None:
    from PySide6.QtWidgets import QPushButton

    win, calls, monkeypatch = setup
    ecu = _ecu(part=part, sw="0607")
    ecu.ident += [{"did": d, "value": v, "label_ru": d, "label_en": d} for d, v in (("F1A0", "V03935248QW"), ("F1A1", "0001"))]
    assert ecu.ident_only and not ecu.can_read_memory and ecu.capabilities == ("uds",) and not ecu.unsupported
    assert ecu.display_name == "Area View camera" and ecu.access_summary == "Identification only"
    dialog = EcuFoundDialog(ecu.to_ident_dict(), win.conn, win)
    assert dialog.btn_ok is None and not dialog.unsupported
    card = win.bus_screen._build_ecu_card(ecu)
    assert not card.findChildren(QPushButton) and "V03935248QW 0001" in [w.text() for w in card.findChildren(QLabel)]
    assert not _ecu().ident_only and not calls


def test_start_page_checks_the_link_then_saves_a_backup_then_opens(setup) -> None:
    win, calls, monkeypatch = setup
    shown = []

    class Scan:
        ecus = [_ecu()]

    monkeypatch.setattr(main_window, "can_scan_bus", lambda *_a, **kw: shown.append(kw["target_kind"]) or Scan)
    monkeypatch.setattr(main_window, "run_dialog", lambda dlg: shown.append(type(dlg)) or not calls)
    win.start_screen.vehicle._buttons["rvc"].click()
    win.start_screen.btn_read.click()
    _finish(win)
    if win.runner.is_busy or not win.rvc_screen.is_open:
        _finish(win)
    assert shown == ["rvc", EcuFoundDialog]
    folder, kw = calls[0]
    assert not {"angles", "restore", "clear_fault"} & set(kw), "opening must not write"
    assert kw["via_gateway"] and kw["gateway_channel"] == 4 and folder.parent.name == "dumps"
    assert win.stack.currentWidget() is win.rvc_screen and win.rvc_screen.folder == folder
    win.close_ecu()
    assert not win.rvc_screen.is_open and win.stack.currentWidget() is win.start_screen


def test_declined_link_check_reads_nothing(setup) -> None:
    win, calls, monkeypatch = setup
    monkeypatch.setattr(main_window, "run_dialog", lambda _dlg: False)
    win._confirm_read(_ecu().to_ident_dict())
    assert not calls and not win.runner.is_busy


def test_write_uses_the_same_route(setup) -> None:
    win, calls, _ = setup
    s = _open(win)
    assert s.angles == (0.0, 0.0, 0.0), "angles of a failed calibration must not be offered"
    s.cmb_model.setCurrentIndex(s.cmb_model.findData("superb"))
    assert s.angles == (0.56, -0.88, -0.19) and s.height_mm is None
    set_lang("ru")
    set_lang("en")
    assert s.angles == (0.56, -0.88, -0.19) and s.cmb_model.currentData() == "superb"
    s.btn_write.click()
    assert win.runner.is_busy and not s.btn_write.isEnabled()
    _finish(win)
    folder, kw = calls[1]
    assert kw["angles"] == (0.56, -0.88, -0.19) and kw["clear_fault"] and kw["via_gateway"] and kw["gateway_channel"] == 4
    assert folder.parent.name == "writes" and s.status["calibrated"] and s.folder == calls[0][0]


def test_fault_page_names_faults_and_leaves_out_untested_codes(setup) -> None:
    win, _calls, _ = setup
    s = _open(win)
    s.report["status"] = {**GOOD, "dtcs": ["93C313:10", "D12110:08", "D12113:09", "ABCDEF:09"]}
    s.select("dtc")
    s.refresh()
    texts = [label.text() for label in s.page_area.widget().findChildren(QLabel)]
    faults = [t for t in texts if t.startswith(("U1", "B"))]
    assert "U112100   ·   CAN message ESP_10 missing" in texts and "U112100   ·   CAN message Klemmen_Status_01 missing" in texts
    assert texts.index("U112100   ·   CAN message ESP_10 missing") < texts.index("U112100   ·   CAN message Klemmen_Status_01 missing")
    assert len(faults) == 3 and s.nav_rows["dtc"].pill.text() == "3"
    assert any("93C313" in t and "not faults" in t for t in texts)


def test_every_fault_text_exists_in_every_language() -> None:
    for lang in ("ru", "tr", "zh", "en"):
        set_lang(lang)
        for code, (_display, kind, signal) in RVC_DTCS.items():
            text = describe_rvc(code)[1]
            assert text and "dtc.rvc" not in text and "{" not in text and signal in text, (lang, kind)


def test_reading_another_unit_from_the_start_page_stays_there(setup) -> None:
    win, _calls, monkeypatch = setup
    _open(win)
    assert win.stack.currentWidget() is win.rvc_screen
    win.set_mode("home")
    shown = []

    class Scan:
        ecus = [_ecu()]

    monkeypatch.setattr(main_window, "can_scan_bus", lambda *_a, **_kw: Scan)
    monkeypatch.setattr(main_window, "run_dialog", lambda _dlg: shown.append(win.stack.currentWidget()) and False)
    win.start_screen.vehicle._buttons["fpke"].click()
    win.start_screen.btn_read.click()
    _finish(win)
    assert shown == [win.start_screen] and win.stack.currentWidget() is win.start_screen
    assert win.rvc_screen.is_open


def test_nothing_is_written_without_backup_or_confirmation(setup) -> None:
    win, calls, monkeypatch = setup
    monkeypatch.setattr(main_window, "can_rvc_status", lambda *_a, **_kw: {k: v for k, v in _report(BAD).items() if k != "banks"})
    s = _open(win, bridge=False)
    assert not calls and s.is_open and not s.btn_write.isEnabled()
    s.write_angles()
    s.clear_fault()
    assert not calls and not win.runner.is_busy
    s = _open(win)
    assert len(calls) == 1 and s.btn_write.isEnabled()
    monkeypatch.setattr(QMessageBox, "question", lambda *_a: QMessageBox.StandardButton.No)
    s.write_angles()
    s.clear_fault()
    assert len(calls) == 1 and not win.runner.is_busy


def test_saved_block_and_faults(setup, tmp_path: Path) -> None:
    win, calls, monkeypatch = setup
    s = _open(win, via_gateway=False)
    path = tmp_path / "camera_bank0.bin"
    path.write_bytes(b"block")
    monkeypatch.setattr(QFileDialog, "getOpenFileName", lambda *_a: (str(path), ""))
    s.select("block")
    s.also_clear = False
    s.btn_restore.click()
    _finish(win)
    assert calls[1][1]["restore"] == b"block" and not calls[1][1]["clear_fault"] and not calls[1][1]["via_gateway"]
    s.select("dtc")
    s.btn_clear.click()
    _finish(win)
    assert calls[2][1]["clear_fault"] and "angles" not in calls[2][1] and s.nav_rows["dtc"].pill.text() == "0"


@pytest.mark.parametrize(("status", "usable"), [(GOOD, True), (BAD, False)])
def test_angles_from_another_car_need_a_finished_calibration(setup, tmp_path: Path, status, usable) -> None:
    win, _calls, monkeypatch = setup
    s = _open(win)
    other = tmp_path / RVC_REPORT
    other.write_text(json.dumps(_report(status)), encoding="utf-8")
    monkeypatch.setattr(QFileDialog, "getOpenFileName", lambda *_a: (str(other), ""))
    warned = []
    monkeypatch.setattr(QMessageBox, "warning", lambda *_a: warned.append(1))
    s.use_other_camera()
    assert s.angles == ((1.5, -0.5, 0.25) if usable else (0.0, 0.0, 0.0)) and bool(warned) is not usable


def test_saved_folder_opens_read_only(setup, tmp_path: Path) -> None:
    win, calls, _ = setup
    folder = tmp_path / "5Q0980556B_TST-1" / "dumps" / "2026-12-25_10-00-00_camera_backup"
    folder.mkdir(parents=True)
    (folder / RVC_REPORT).write_text(json.dumps(_report(GOOD)), encoding="utf-8")
    (folder / "camera_bank0.bin").write_bytes(b"x")
    meta = summarize_recent_folder(folder)
    assert (meta["addr"], meta["tags"]) == ("6C", ["CAL"])
    win.open_folder(str(folder))
    s = win.rvc_screen
    assert win.stack.currentWidget() is s and s.angles == (1.5, -0.5, 0.25) and not s.btn_write.isEnabled()
    s.write_angles()
    assert not calls
    (folder / RVC_REPORT).write_text("[]", encoding="utf-8")
    warned = []
    setup[2].setattr(QMessageBox, "warning", lambda *_a: warned.append(1))
    win.open_folder(str(folder))
    assert warned


def test_map_label_of_the_camera_has_room() -> None:
    from contitool.gui.widgets.vehicle_map import _MARKERS

    # A label is about 72 px wide on Windows. The test font is much wider, so this checks the space and not the boxes.
    width, label = 572, 72  # 572: smallest window
    lower = sorted(pin.label_x * width for pin in _MARKERS.values() if not pin.top)
    assert all(b - a > label for a, b in zip(lower, lower[1:], strict=False))
    assert lower[0] > label / 2 and lower[-1] < width - label / 2


@pytest.mark.parametrize(("part", "sw", "bridge", "allowed"), [
    ("5Q0980556B", "0231", True, True), ("5Q0980556B", "0170", True, True), ("5Q0980566", "0300", True, True),
    ("5Q0980556B", "0231", False, False),
])  # fmt: skip
def test_full_dump_also_for_unknown_software(setup, part: str, sw: str, bridge: bool, allowed: bool) -> None:
    win, _calls, monkeypatch = setup
    monkeypatch.setattr(main_window, "can_rvc_status", lambda *_a, **_kw: {k: v for k, v in _report(BAD).items() if k != "banks"})
    dumps = []
    monkeypatch.setattr(screen, "can_rvc_dump", lambda _port, folder, **kw: dumps.append((folder, kw)) or {})
    s = _open(win, part=part, sw=sw, bridge=bridge)
    s.select("block")
    assert s.btn_dump.isEnabled() is allowed
    s.save_dump()
    if allowed:
        assert win.runner.is_busy and not s.btn_dump.isEnabled()
        _finish(win)
        assert dumps[0][0].parent.name == "dumps" and dumps[0][1]["via_gateway"] and s.btn_dump.isEnabled()
    assert len(dumps) == allowed


def test_dataset_page_opens_a_file_and_keeps_writing_off(setup, tmp_path) -> None:
    from test_rvc_dataset import NEW, OLD

    from contitool.core import rvc_dataset as ds

    win, _calls, monkeypatch = setup
    monkeypatch.delenv("CONTITOOL_RVC_DATASET_WRITE", raising=False)
    s = _open(win)
    s.select("dataset")
    monkeypatch.setattr(screen, "can_rvc_read_dataset", lambda *_a, **_kw: OLD)
    s.btn_dataset_read.click()
    _finish(win)
    assert s.dataset is OLD and s.btn_dataset_save.isEnabled()
    monkeypatch.setattr(screen.QFileDialog, "getExistingDirectory", lambda *_a: str(tmp_path / "saved"))
    s.btn_dataset_save.click()
    assert len(list((tmp_path / "saved").iterdir())) == 2
    path = tmp_path / "new.xml"
    path.write_bytes(ds.rvc_dataset_file(NEW))
    monkeypatch.setattr(screen.QFileDialog, "getOpenFileName", lambda *_a: (str(path), ""))
    s.open_dataset()
    assert s.dataset_file.image == NEW.image and not s.btn_dataset_write.isEnabled()
    monkeypatch.setenv("CONTITOOL_RVC_DATASET_WRITE", "1")
    s.refresh()
    assert s.btn_dataset_write.isEnabled()
    win.close_ecu()
    assert s.dataset is None and s.dataset_file is None


def test_plain_clear_button_needs_no_backup(setup) -> None:
    win, _calls, monkeypatch = setup
    s = _open(win)
    s.report["banks"] = []
    s.select("dtc")
    s.refresh()
    monkeypatch.setattr(screen, "can_rvc_clear_faults", lambda *_a, **_kw: {"status": {**GOOD, "dtcs": []}})
    assert s.btn_clear_plain.isEnabled() and not s.btn_clear.isEnabled()
    s.btn_clear_plain.click()
    _finish(win)
    assert s._faults() == []
