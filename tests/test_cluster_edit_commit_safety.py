"""Verify that a failed local save stops the GUI before any adapter is used."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from PySide6.QtWidgets import QApplication, QComboBox, QLineEdit, QPushButton, QSpinBox
from test_fpke import build_synthetic_fpke_dflash
from test_kombi import _build_synthetic_kombi_records

from contitool.core.kombi import build_kombi_eel_dflash
from contitool.gui import main_window
from contitool.gui.cluster.actions import files, kombi
from contitool.gui.connection import CanConnection
from contitool.gui.screens import fpke
from contitool.gui.screens.kombi import KombiScreen
from contitool.gui.worker import OperationRunner
from contitool.i18n import tr


@pytest.fixture(params=[KombiScreen, fpke.FpkeScreen], ids=["kombi", "fpke"])
def editor(request: pytest.FixtureRequest, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[fpke.FpkeScreen]:
    app = QApplication.instance() or QApplication([])
    monkeypatch.setattr(files, "_remember_recent", lambda *_: None)
    monkeypatch.setattr(kombi, "_remember_recent", lambda *_: None)
    monkeypatch.setattr(fpke, "get_active_fpke_link", lambda **_: None)
    screen = request.param(CanConnection(), OperationRunner())
    source = tmp_path / "Dflash.bin"
    if isinstance(screen, KombiScreen):
        source.write_bytes(build_kombi_eel_dflash(_build_synthetic_kombi_records()))
    else:
        source.write_bytes(build_synthetic_fpke_dflash())
    screen.open_from_files({"dflash": source})
    screen.show()
    app.processEvents()
    try:
        yield screen
    finally:
        screen.close()
        screen.deleteLater()
        app.processEvents()


def test_failed_save_stops_each_editor_before_write(editor: fpke.FpkeScreen) -> None:
    doc = editor.document
    original = doc.orig_dflash_path.read_bytes()
    # Return a synthetic metadata-only change instead of editing any key fields.
    candidate = editor._apply_dflash_edits(original, vin="TESTVIN0000000012")
    assert candidate != original
    with (
        patch.object(editor, "_apply_dflash_edits", return_value=candidate),
        patch.object(files, "atomic_write", side_effect=OSError("disk full")),
        patch.object(files.QMessageBox, "warning") as warn,
        patch.object(editor, "write_dflash_to_ecu") as write,
    ):
        for page in ("secrets", "keys", "cp"):
            editor.select(page)
            QApplication.processEvents()
            assert editor._key == page
            button = next(
                b for b in editor.findChildren(QPushButton)
                if b.isVisible() and b.text() == tr("common.write_ecu")
            )
            button.click()
            warn.assert_called_once()
            warn.reset_mock()
            write.assert_not_called()
    assert doc.working_dflash_bytes == original == doc.orig_dflash_path.read_bytes()
    assert not doc.is_dflash_modified


def test_failed_transfer_save_stops_before_write(editor: fpke.FpkeScreen) -> None:
    doc = editor.document
    original = doc.orig_dflash_path.read_bytes()
    candidate = editor._apply_dflash_edits(original, vin="TESTVIN0000000013")
    editor.transfer.donor_passport = {"immo": {"vin": "TESTVIN0000000013"}}
    editor.options.transfer_immo = True
    editor.options.transfer_keys = editor.options.transfer_odo = editor.options.transfer_cp = False
    summary = {"copied_sections": {"immo": True, "keys": False, "odometer": False, "cp": False}}
    with (
        patch.object(editor, "_transfer_donor", return_value=(candidate, summary)),
        patch.object(files, "atomic_write", side_effect=OSError("disk full")),
        patch.object(files.QMessageBox, "warning") as warn,
        patch.object(editor, "write_dflash_to_ecu") as write,
    ):
        editor.apply_and_write_donor_transfer()
        warn.assert_called_once()
        write.assert_not_called()
    assert doc.working_dflash_bytes == original == doc.orig_dflash_path.read_bytes()
    assert not doc.is_dflash_modified


def test_zero_allowed_count_is_preserved_in_form_and_submission(editor: fpke.FpkeScreen) -> None:
    editor.document.dflash_info["transponder_records"] = {"learned_keys": 0, "allowed_keys": 0, "key_ids": []}
    editor.select("keys")
    QApplication.processEvents()
    counts = [
        spin.value() for spin in editor.findChildren(QSpinBox)
        if spin.isVisible() and spin.minimum() == 0 and spin.maximum() == 8
    ]
    assert counts == [0, 0]
    with patch.object(editor, "_apply_dflash_edits", return_value=editor.document.working_dflash_bytes) as apply:
        assert editor._page_commit_fn(True) is True
    assert apply.call_args.kwargs["allowed_keys"] == 0


def test_unrecognized_mode_is_not_saved_as_normal(editor: fpke.FpkeScreen) -> None:
    config = editor.document.dflash_info["immo_config"]
    with patch.object(editor, "_apply_dflash_edits", return_value=editor.document.working_dflash_bytes) as apply:
        for value in (None, 6, 255, 0, 1, 5):
            config["immo_mode"] = value
            editor._render_page()
            combo = next(c for c in editor.page_area.widget().findChildren(QComboBox) if c.count() == 6)
            expected = value if value in (0, 1, 5) else None
            assert combo.currentData() == expected
            assert editor._page_commit_fn(True) is True
            assert apply.call_args.kwargs.get("immo_mode") == expected


def test_busy_and_connection_notifications_keep_current_edits(editor: fpke.FpkeScreen) -> None:
    def vin_field() -> QLineEdit:
        return next(
            edit for edit in editor.page_area.widget().findChildren(QLineEdit)
            if edit.placeholderText() == tr("ui.cluster.identity.17_chars_z_0_9")
        )

    field = vin_field()
    field.setText("TESTVIN0000000014")
    with patch.object(editor.runner, "_worker", object()):
        editor.runner.busy_changed.emit(True)
        assert not vin_field().isEnabled()
        assert editor._page_commit_fn(True) is False
    editor.runner.busy_changed.emit(False)
    editor.conn.changed.emit()
    assert vin_field().isEnabled() and vin_field().text() == "TESTVIN0000000014"
    editor.open_from_files({"dflash": editor.document.orig_dflash_path})
    assert vin_field().text() != "TESTVIN0000000014"


def test_old_form_cannot_edit_the_new_document(editor: fpke.FpkeScreen) -> None:
    for page in ("secrets", "keys", "cp"):
        editor.select(page)
        old_submit = editor._page_commit_fn
        editor.open_from_files({"dflash": editor.document.orig_dflash_path})
        with patch.object(editor, "_apply_dflash_edits") as apply:
            assert old_submit(True) is False
            apply.assert_not_called()


def test_opening_a_new_file_discards_previous_status_and_donor(editor: fpke.FpkeScreen, tmp_path: Path) -> None:
    editor.transfer.donor_path = tmp_path / "source.json"
    editor.transfer.donor_passport = {"immo": {}}
    editor._record_can_status("old", "ok")
    editor._record_can_dtcs([{"code": "old"}])
    with patch.object(fpke, "FpkeCanDialog") as dialog, patch.object(fpke, "run_dialog", return_value=0):
        editor.open_can_control_dialog()
    sinks = dialog.call_args.kwargs
    other = tmp_path / "other.bin"
    other.write_bytes(editor.document.orig_dflash_bytes)
    editor.open_from_files({"dflash": other})
    assert editor.transfer.donor_path is None and editor.transfer.donor_passport is None
    assert not editor.document.can_status_msg and not editor.document.last_dtcs
    sinks["status_sink"]("late", "ok")
    sinks["dtcs_sink"]([{"code": "late"}])
    assert not editor.document.can_status_msg and not editor.document.last_dtcs


def test_new_identity_detaches_old_dump_without_losing_saved_work(editor: fpke.FpkeScreen) -> None:
    original = editor.document.orig_dflash_path
    initial = original.read_bytes()
    changed = editor._apply_dflash_edits(initial, vin="TESTVIN0000000015")
    assert editor._commit_dflash_bytes(changed, "edit")
    work = editor.document.working_dflash_path
    editor.open_from_ident({"ident": [{"did": "F187", "value": "TEST-UNIT"}, {"did": "F190", "value": "TESTVIN0000000016"}]})
    assert editor.part_number == "TEST-UNIT"
    assert not editor.document.files and not editor.document.dflash_info
    assert editor._own_dflash_and_cflash() == (None, None)
    assert original.read_bytes() == initial and work.read_bytes() == changed
    editor.open_from_files({"dflash": original})
    assert editor.document.working_dflash_bytes == changed


def test_continuing_can_session_keeps_identity_and_current_status(editor: fpke.FpkeScreen) -> None:
    original = editor.document.orig_dflash_path
    ident = {"ident": [{"did": "F17C", "value": "TEST-UNIT-01"}], "via_gateway": True, "gateway_channel": 2}
    editor.open_from_ident(ident)
    editor._record_can_status("current", "info")
    editor._record_can_dtcs([{"code": "current"}])
    editor.open_from_files({"dflash": original}, source="can")
    assert editor.document.can_status_msg == "current" and editor.document.last_dtcs == [{"code": "current"}]
    assert editor.document.via_gateway and editor.document.gateway_channel == 2
    assert editor.document.ident_items == ident["ident"]
    editor.open_from_ident(ident)
    assert editor.document.working_dflash_bytes == original.read_bytes()


def test_fpke_partial_read_keeps_both_original_and_local_edits(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    app = QApplication.instance() or QApplication([])
    monkeypatch.setattr(files, "_remember_recent", lambda *_: None)
    monkeypatch.setattr(fpke, "get_active_fpke_link", lambda **_: None)
    screen = fpke.FpkeScreen(CanConnection(), OperationRunner())
    try:
        original = tmp_path / "Dflash.bin"
        initial = build_synthetic_fpke_dflash()
        original.write_bytes(initial)
        screen.open_from_files({"dflash": original}, source="can")
        edited = screen._apply_dflash_edits(initial, vin="TESTVIN0000000017")
        assert screen._commit_dflash_bytes(edited, "edit")
        work = screen.document.working_dflash_path
        # A partial read merges new paths with those that the UI is currently displaying.
        report = tmp_path / "other" / "report.json"
        report.parent.mkdir()
        report.write_text("{}", encoding="utf-8")
        paths = {**screen.document.files, "report": report}
        screen.open_from_files(paths, folder=report.parent, source="can")
        assert screen.document.orig_dflash_path == original
        assert original.read_bytes() == initial == screen.document.orig_dflash_bytes
        assert screen.document.working_dflash_path == work
        assert work.read_bytes() == edited == screen.document.working_dflash_bytes
        assert screen.is_dflash_modified
        assert paths["dflash"] == work
    finally:
        screen.close()
        screen.deleteLater()
        app.processEvents()


def test_placeholder_serial_is_not_evidence_of_the_same_cluster(editor: fpke.FpkeScreen) -> None:
    for placeholder in ("0" * 17, "-" * 17, "FF" * 17):
        ident = {"ident": [{"did": "F17C", "value": placeholder}]}
        editor.open_from_ident(ident)
        old = editor.document
        editor.open_from_ident(ident)
        assert editor.document is not old


@pytest.mark.parametrize("event", ["open_bus", "read_can"])
def test_another_cluster_on_the_same_port_cannot_inherit_the_donor_or_status(editor, event):
    win = main_window.MainWindow()
    kind = "kombi" if isinstance(editor, KombiScreen) else "fpke"
    screen = win.kombi_screen if kind == "kombi" else win.fpke_screen
    before = [{"did": "F187", "value": "SAME-PART"}, {"did": "F17C", "value": "TEST-UNIT-01"}]
    after = [{"did": "F187", "value": "SAME-PART"}, {"did": "F17C", "value": "TEST-UNIT-02"}]
    ident = {"ecu_kind": kind, "ident": after, "gateway_channel": 4, "via_gateway": True}
    try:
        original = editor.document.orig_dflash_path
        screen.open_from_ident({"ident": before})
        screen.open_from_files({"dflash": original}, source="can")
        previous = screen.document
        previous.can_status_msg = "old status"
        previous.last_dtcs = [{"code": "old"}]
        screen.transfer.donor_path = original
        assert previous.conflicts_with_scan(after)
        if event == "open_bus":
            ecu = SimpleNamespace(
                kind=kind, via_gateway=True, bridge_available=False, gateway_channel=4,
                ident=after, to_ident_dict=lambda: ident,
            )
            with patch.object(win, "switch_ecu_view"):
                getattr(win, f"_on_bus_open_{kind}_workspace")(ecu)
            assert screen.document.working_dflash_bytes is None
        else:
            with (
                patch.object(win, "_create_session_dir", return_value=original.parent),
                patch.object(win.runner, "run_task", side_effect=lambda *a, on_success: on_success({})),
                patch.object(main_window, f"detect_{kind}_files", return_value={"dflash": original}),
            ):
                getattr(win, f"_read_{kind}_over_can")(ident)
            assert screen.document.working_dflash_bytes == original.read_bytes()
        assert screen.document is not previous and screen.document.ident_items == after
        assert screen.document.gateway_channel == 4
        assert not screen.document.can_status_msg and screen.document.last_dtcs is None
        assert screen.transfer.donor_path is None
    finally:
        win.close()
        win.deleteLater()


def test_empty_ident_on_restore_detaches_open_dump_without_losing_saved_files(editor: fpke.FpkeScreen) -> None:
    win = main_window.MainWindow()
    kind = "kombi" if isinstance(editor, KombiScreen) else "fpke"
    screen = win.kombi_screen if kind == "kombi" else win.fpke_screen
    ident = {"ecu_kind": kind, "ident": []}
    ecu = SimpleNamespace(kind=kind, to_ident_dict=lambda: ident)
    try:
        original = editor.document.orig_dflash_path
        screen.open_from_files({"dflash": original})
        doc = screen.document
        changed = screen._apply_dflash_edits(doc.orig_dflash_bytes, vin="TESTVIN0000000018")
        assert screen._commit_dflash_bytes(changed, "edit")
        work_path = doc.working_dflash_path
        with (
            patch.object(screen, "restore_dflash_from_file") as restore,
            patch.object(main_window, "EcuFoundDialog", return_value=SimpleNamespace(unsupported=False, restore_chosen=True)),
            patch.object(main_window, "run_dialog", return_value=1),
        ):
            # Bricked / bootloader cluster (empty ident) must still allow recovery while preserving saved files on disk.
            win._on_bus_restore_ecu(ecu)
            win._confirm_read(ident)
            assert restore.call_count == 2
            assert screen.document is not doc
            assert original.read_bytes() == doc.orig_dflash_bytes
            assert work_path.read_bytes() == changed
    finally:
        win.close()
        win.deleteLater()
        QApplication.processEvents()
