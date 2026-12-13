"""Interaction contracts for the desktop shell. No adapters or user documents are used."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest
from PySide6.QtCore import QAbstractAnimation, QSettings, Qt
from PySide6.QtGui import QImage
from PySide6.QtTest import QTest

from contitool.can import FoundAdapter
from contitool.gui import connection, motion, theme
from contitool.gui.app import create_window
from contitool.gui.can_session import TraceRow
from contitool.gui.diagnostics import ScanFaults
from contitool.gui.dialogs.settings import SettingsDialog
from contitool.gui.widgets.page import TextResultDialog
from contitool.i18n import get_lang, set_lang, tr

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")


@pytest.fixture
def desktop(monkeypatch):
    old_language = get_lang()
    set_lang("en")
    app, win = create_window()
    prefs = QSettings()
    saved = {k: prefs.value(k) for k in (motion.SETTING, "terminal/filter", "log/detailed")}
    prefs.setValue(motion.SETTING, True)
    monkeypatch.setattr(motion, "reduced_motion", lambda: False)
    win.resize(940, 640)
    win.show()
    app.processEvents()
    yield app, win
    win.close()
    for key, value in saved.items():
        if value is None:
            prefs.remove(key)
        else:
            prefs.setValue(key, value)
    set_lang(old_language)


def _finish(animation: QAbstractAnimation) -> None:
    animation.setCurrentTime(animation.duration())


def test_vehicle_and_keyboard_select_the_same_target_without_accessing_the_bus(desktop) -> None:
    app, win = desktop
    start = win.start_screen
    calls = []
    start.scan_bus_requested.connect(calls.append)
    start.read_can_requested.connect(lambda: calls.append("read"))
    assert not QImage(str(theme.ASSETS / "vehicle.webp")).isNull()
    assert start.vehicle._vehicle.hasAlphaChannel()
    for code, marker in start.vehicle._buttons.items():
        QTest.mouseClick(marker, Qt.MouseButton.LeftButton)
        app.processEvents()
        assert start.selected_target_kind() == code
        assert start._target_cards[code].isChecked()
        assert start.btn_read.isVisible() and not start.btn_scan.isVisible()
        assert start.btn_restore.isVisible() == (code == "j533")
        QTest.mouseClick(start.vehicle._focus_label, Qt.MouseButton.LeftButton)
        assert start.selected_target_kind() == "all"
        assert start.btn_scan.isVisible()
    start._target_cards["all"].setFocus()
    QTest.keyClick(start._target_cards["all"], Qt.Key.Key_Down)
    assert start.selected_target_kind() == "j533"
    assert calls == [] and not win.runner.is_busy


def test_last_selection_wins_mid_transition_and_survives_language_and_resize(desktop) -> None:
    app, win = desktop
    start = win.start_screen
    start.set_target_kind("elv")
    slide = start.selection.animation
    assert slide.state() == QAbstractAnimation.State.Running
    # The moving outline must stay outside the address, even on the first frame.
    option = start._target_cards["elv"]
    assert slide.startValue().right() > option.x() + option.address.geometry().right()
    slide.setCurrentTime(60)
    # A distant address must never look selected on the way to the new one.
    assert start._target_cards["elv"].geometry().contains(start.selection.geometry())
    start.set_target_kind("fpke")
    assert start._target_cards["fpke"].geometry().contains(start.selection.geometry())
    _finish(slide)
    set_lang("ru")
    win.resize(1280, 800)
    app.processEvents()
    assert start.selection.geometry() == start._target_cards["fpke"].geometry()
    assert start.selected_target_kind() == "fpke"
    assert "Панель" in start._target_cards["fpke"].lbl_name.text()
    assert not start.btn_restore.isVisible()


@pytest.mark.parametrize("language", ["ru", "en"])
def test_narrow_picker_and_terminal_have_reachable_actions(desktop, language) -> None:
    app, win = desktop
    set_lang(language)
    start = win.start_screen
    for code, option in start._target_cards.items():
        start.set_target_kind(code)
        app.processEvents()
        assert start.scroll_area.horizontalScrollBar().maximum() == 0
        assert option.accessibleName() and option.lbl_name.width() >= option.lbl_name.minimumSizeHint().width()
        action = start.btn_scan if code == "all" else start.btn_read
        assert action.width() >= action.sizeHint().width()
    win.set_mode("terminal")
    terminal = win.terminal
    terminal.btn_mode_uds.setChecked(True)
    app.processEvents()
    assert terminal.minimumSizeHint().width() <= terminal.width()
    assert terminal.cmb_uds.width() >= 146
    assert terminal.btn_send.width() >= terminal.btn_send.sizeHint().width()
    assert not terminal.btn_send.isEnabled()


def test_terminal_differentiates_idle_filtered_and_paused(desktop) -> None:
    app, win = desktop
    win.set_mode("terminal")
    terminal = win.terminal
    win.conn.title, win.conn.port, win.conn.wiring_confirmed = "Test adapter", "COM5", True
    win.conn.changed.emit()
    assert "Select an adapter" not in terminal.empty_hint.text()
    assert "Connect" in terminal.empty_hint.text()
    terminal.ed_filter.setText("123")
    terminal.model.append([TraceRow(0, "rx", 0x321)])
    app.processEvents()
    assert terminal.empty_trace.isVisible()
    assert "matching" in terminal.empty_title.text()
    terminal.ed_filter.clear()
    app.processEvents()
    assert not terminal.empty_trace.isVisible()
    terminal._clear()
    terminal.btn_pause.click()
    assert "paused" in terminal.empty_title.text()
    assert terminal.btn_pause.text() == "Resume"


def test_reduced_motion_does_not_delay_or_change_navigation(desktop, monkeypatch) -> None:
    app, win = desktop
    monkeypatch.setattr(motion, "reduced_motion", lambda: True)
    start = win.start_screen
    start.set_target_kind("mrr")
    assert start.selection.animation.state() == QAbstractAnimation.State.Stopped
    assert start.selection.geometry() == start._target_cards["mrr"].geometry()
    assert start.vehicle.trace.state() == QAbstractAnimation.State.Stopped
    win._set_console_visible(True)
    app.processEvents()
    assert win.console.isVisible()
    win._set_console_visible(False)
    assert win.console.isHidden()
    settings = SettingsDialog(win)
    assert not settings.animations.isEnabled()
    settings.reject()


def test_independent_motion_setting_commits_only_on_save(desktop) -> None:
    _, win = desktop
    settings = SettingsDialog(win)
    settings.animations.setChecked(False)
    settings.reject()
    assert motion.enabled(win)
    settings = SettingsDialog(win)
    settings.animations.setChecked(False)
    settings.btn_save.click()
    assert not motion.enabled(win)


def test_log_reopens_without_losing_its_height_or_search(desktop) -> None:
    app, win = desktop
    panel = win.console
    panel.note("one two one")
    panel.btn_short.setChecked(True)
    panel.btn_toggle_log.click()
    slide = win._journal_slide._animation
    _finish(slide)
    app.processEvents()
    initial = win.splitter.sizes()[1]
    panel.btn_toggle_log.click()
    slide.setCurrentTime(60)
    panel.btn_toggle_log.click()
    _finish(slide)
    assert win.splitter.sizes()[1] == initial
    assert panel.isVisible() and panel.btn_toggle_log.isChecked() and win.act_log.isChecked()
    search = panel.find_bar
    search.trigger.click()
    QTest.keyClicks(search.query, "one")
    assert panel.txt_short.textCursor().selectedText() == "one"
    first = panel.txt_short.textCursor().position()
    search.next.click()
    assert panel.txt_short.textCursor().position() > first
    search.next.click()
    assert panel.txt_short.textCursor().position() == first
    panel.btn_full.click()
    assert panel.txt_full.textCursor().selectedText() == "one"
    QTest.keyClick(search.query, Qt.Key.Key_Escape)
    assert search.isHidden()


def test_report_search_wraps_in_both_directions(desktop) -> None:
    app, win = desktop
    dialog = TextResultDialog(win, "Report", "first\nsecond\nfirst")
    dialog.show()
    app.processEvents()
    search = dialog.find_bar
    search.open()
    search.query.setText("first")
    search.find_next(True)
    assert dialog.txt.textCursor().selectionStart() == 13
    search.next.click()
    assert dialog.txt.textCursor().selectionStart() == 0
    search.query.setText("unknown")
    search.next.click()
    assert search.result.text() == "No matches"
    dialog.reject()


def test_changing_manual_interface_discards_a_previous_check(desktop, monkeypatch) -> None:
    app, win = desktop
    monkeypatch.setattr(connection, "discover_adapters", lambda: [FoundAdapter("slcan", "COM1", "Test", "SLCAN")])
    dlg = connection.ConnectionDialog(win.conn, win)
    while dlg._scan is not None:
        assert dlg._scan.wait(3000)
        app.processEvents()
    dlg._toggle_manual(True)
    dlg.ed_port.setText("COM2")
    dlg._check_done("Test reply", "ok")
    dlg.cmb_iface.setCurrentIndex(dlg.cmb_iface.findData("j2534"))
    assert not dlg.lbl_check.text()
    assert dlg.selection()[0] == "j2534"
    assert not dlg.chk_120ohm.isVisibleTo(dlg)
    dlg.reject()


def test_return_to_open_document_preserves_page_and_collapsible_metadata(
    desktop, tmp_path: Path, synth_cflash, synth_dflash, synth_uflash
) -> None:
    app, win = desktop
    for name, blob in (("Cflash", synth_cflash), ("Dflash", synth_dflash), ("Uflash", synth_uflash)):
        (tmp_path / f"{name}.bin").write_bytes(blob)
    win.open_folder(str(tmp_path))
    screen = win.ecu_screen
    screen.select("zdc")
    screen.btn_details.click()
    _finish(screen.details.slide)
    app.processEvents()
    assert screen.details.isVisible() and screen.grid_id.count() > 0
    assert screen.page_area.horizontalScrollBar().maximum() == 0
    win.header.modes["home"].click()
    assert win.stack.currentWidget() is win.start_screen
    assert win.ws.is_open and not win.act_close.isEnabled()
    win.tab_ecu.click()
    assert win.stack.currentWidget() is screen
    assert screen._key == "zdc" and screen.details.isVisible()
    assert win.tab_ecu.isChecked() and win.act_close.isEnabled()


def test_active_section_remains_visible_with_log_open(desktop, monkeypatch, tmp_path, synth_cflash) -> None:
    app, win = desktop
    monkeypatch.setattr(motion, "reduced_motion", lambda: True)
    (tmp_path / "Cflash.bin").write_bytes(synth_cflash)
    win.open_folder(str(tmp_path))
    screen = win.ecu_screen
    screen.select("hw")
    win._set_console_visible(True)
    for _ in range(4):
        app.processEvents()
    selected = screen.nav.visualItemRect(screen.nav.currentItem())
    assert screen.nav.viewport().rect().contains(selected)
    assert not screen.ledger_title.isChecked()
    win._set_console_visible(False)
    app.processEvents()
    assert screen.ledger_title.isChecked()


def test_journal_never_pushes_workspace_controls_sideways(desktop, tmp_path, synth_dflash) -> None:
    app, win = desktop
    win.resize(1180, 840)
    (tmp_path / "Dflash.bin").write_bytes(synth_dflash)
    win.open_folder(str(tmp_path))
    screen = win.ecu_screen
    screen.select("zdc")
    app.processEvents()
    areas = (screen.nav, screen.page_area)
    widths = [area.viewport().width() for area in areas]
    assert all(widths)
    for visible in (True, False):
        win._set_console_visible(visible)
        slide = win._journal_slide._animation
        for position in (0, 33, 66, 100, slide.duration()):
            slide.setCurrentTime(position)
            app.processEvents()
            assert [area.viewport().width() for area in areas] == widths
            assert screen.nav_selection.geometry().right() < widths[0]


def test_scan_tree_switches_context_without_carrying_over_an_old_result(desktop) -> None:
    from test_gateway_bridge_and_bus_scan import FakeMultiEcuBus, can_scan_bus

    app, win = desktop
    bus = win.bus_screen
    result = can_scan_bus("fake", interface="slcan", bus=FakeMultiEcuBus(has_j533=True, has_fpke=True, has_bcm=True))
    bus.set_scan_result(result)
    win.switch_ecu_view("bus")
    bus.tree.nodes[1].click()
    assert bus._selected_address == "17" and bus.details.currentIndex() == 1
    bus._faults["17"] = ScanFaults(cleared=True)
    set_lang("ru")
    app.processEvents()
    assert bus.tree.nodes[1].isChecked() and bus.details.currentIndex() == 1
    assert bus._faults["17"].cleared
    bus.set_scan_result(result)
    assert not bus._faults
    assert bus._selected_address == "17" and not win.runner.is_busy


def test_scan_faults_retranslate_and_ignore_callbacks_for_a_different_scan(desktop, monkeypatch) -> None:
    from PySide6.QtWidgets import QLabel

    from contitool.can.ecus import BusScanResult, DiscoveredEcu
    from contitool.core import dtc
    from contitool.gui.screens import bus as bus_page

    app, win = desktop
    bus = win.bus_screen
    ecu = DiscoveredEcu("bcm", "09", 0x70E, 0x778, [])
    bus.set_scan_result(BusScanResult("direct", [ecu]))
    callbacks = []
    monkeypatch.setattr(bus_page, "ensure_ready", lambda *_: True)
    monkeypatch.setattr(win.runner, "run_task", lambda *_, on_success: callbacks.append(on_success))
    monkeypatch.setattr(bus, "_show_dtc_dialog", lambda *_: None)

    def shown(text):
        return any(text in label.text() for label in bus.details.currentWidget().findChildren(QLabel))

    code, (display, _, english) = next(iter(dtc.BCM_DTCS.items()))
    recorded = {"code_int": code, "display": display, "description": english}
    result = {"dtcs": [recorded], "active_count": 1, "stored_count": 0}
    bus._read_ecu_dtcs(ecu)
    callbacks.pop()(result)
    app.processEvents()
    for language in ("ru", "tr", "zh", "en"):
        set_lang(language)
        app.processEvents()
        assert shown(dtc.describe_bcm(code)[1])
        assert recorded["description"] == english
        assert bus._faults["09"].tone == "warn"

    bus._clear_ecu_dtcs(ecu)
    callbacks.pop()({"summary": "Fault codes cleared."})
    app.processEvents()
    set_lang("ru")
    app.processEvents()
    assert shown(tr("ui.bus.dtcs_cleared"))
    assert not bus._faults["09"].rows

    bus._read_ecu_dtcs(ecu)
    callbacks.pop()({"dtcs": []})
    app.processEvents()
    assert shown(tr("ui.bus.diag_addr_no_fault_codes", diag_addr="09"))

    # QTimer submits the result on the next event-loop turn, after another scan.
    for action, reply in ((bus._read_ecu_dtcs, result), (bus._clear_ecu_dtcs, {})):
        action(ecu)
        callbacks.pop()(reply)
        bus.set_scan_result(BusScanResult("direct", [ecu]))
        app.processEvents()
        assert not bus._faults
        assert shown(tr("ui.bus.fault_codes_have_not_been_read_ecu"))


def test_primary_and_semantic_colors_have_readable_contrast() -> None:
    # Linear sRGB, using the unrounded WCAG relative luminance ratio.
    def luminance(rgb: str) -> float:
        def linear(n: int) -> float:
            v = n / 255
            return v / 12.92 if v <= 0.04045 else ((v + 0.055) / 1.055) ** 2.4

        r, g, b = map(linear, bytes.fromhex(rgb[1:]))
        return 0.2126 * r + 0.7152 * g + 0.0722 * b

    def check(fg: str, bg: str, minimum: float = 4.5) -> None:
        dark, light = sorted((luminance(fg), luminance(bg)))
        assert (light + 0.05) / (dark + 0.05) >= minimum, (fg, bg)

    for surface in (
        theme.BG_INPUT,
        theme.BG_CHROME,
        theme.BG_WINDOW,
        theme.BG_SIDEBAR,
        theme.BG_SECTION,
        theme.BG_HEADER,
        theme.BG_CONTROL,
        theme.BG_HOVER,
        theme.BG_SELECTED,
    ):
        for color in (theme.TEXT, theme.TEXT_SECONDARY, theme.TEXT_MUTED, theme.ACCENT_TEXT, theme.INFO):
            check(color, surface)
        check(theme.FOCUS, surface, 3)
    for surface in (theme.ACCENT, theme.ACCENT_HOVER, theme.PRESSED):
        check(theme.ON_ACCENT, surface)
        check(theme.FOCUS, surface, 3)
    for color, surface in (
        (theme.OK, theme.OK_FILL),
        (theme.WARN, theme.WARN_FILL),
        (theme.ERR, theme.ERR_FILL),
        (theme.ERR, theme.ERR_HOVER),
        (theme.DISABLED, theme.BG_HEADER),
    ):
        check(color, surface)
    for color, surface in (
        (theme.CURRENT_BORDER, theme.BG_SELECTED),
        (theme.FIELD_EDGE, theme.BG_INPUT),
        (theme.ACTION_EDGE, theme.BG_SECTION),
        (theme.MAP_LINE, theme.MAP_GROUND),
        (theme.TRACE, theme.MAP_GROUND),
    ):
        check(color, surface, 3)


def test_settings_list_and_menus_keep_their_commands_after_a_language_change(
    desktop, tmp_path, synth_dflash, monkeypatch
) -> None:
    from contitool.gui.widgets.commands import CommandMenu
    from contitool.gui.widgets.setting_row import SettingRow

    app, win = desktop
    (tmp_path / "Dflash.bin").write_bytes(synth_dflash)
    win.ws.open_folder(tmp_path)
    screen = win.ecu_screen
    calls = []
    monkeypatch.setattr(screen, "_export_zdc", lambda: calls.append("export"))
    monkeypatch.setattr(screen, "_open_mke_editor", lambda: calls.append("settings"))
    screen.select("zdc")
    for language in ("ru", "en"):
        set_lang(language)
        app.processEvents()
        page = screen.page_area.widget()
        assert len(page.findChildren(SettingRow)) == 5
        choices = page.findChild(CommandMenu).menu().actions()
        assert screen.actions["zdc_export"] in choices
        assert screen.actions["zdc_import_odis"] in choices
        assert screen.actions["zdc_learn_mfl"] in choices
        assert screen.btn_restore in screen.action_menu.menu().actions()
        assert all(item.accessibleName() and item.isVisible() for item in page.findChildren(SettingRow))
        screen.actions["zdc_export"].trigger()
        QTest.mouseClick(screen.actions["zdc_mke"], Qt.MouseButton.LeftButton)
    assert calls == ["export", "settings"] * 2


@pytest.mark.parametrize(
    ("language", "destination", "preview"),
    [
        ("en", "working copy", "factory defaults"),
        ("ru", "копию дампа", "заводские значения"),
        ("tr", "çalışma kopyası", "fabrika ayarları"),
        ("zh", "工作副本", "出厂默认值"),
    ],
)
def test_editors_distinguish_factory_preview_from_saved_values(
    desktop, synth_dflash, language, destination, preview
) -> None:
    from PySide6.QtWidgets import QLabel

    from contitool.gui.dialogs.zdc import (
        BemEditorDialog,
        FpaEditorDialog,
        MkeEditorDialog,
        SsaEditorDialog,
    )
    from contitool.gui.widgets.page import Callout

    app, win = desktop
    set_lang(language)
    for editor in (FpaEditorDialog, BemEditorDialog, MkeEditorDialog, SsaEditorDialog):
        dlg = editor(synth_dflash, parent=win)
        dlg.show()
        app.processEvents()
        try:
            assert dlg._scroll.horizontalScrollBar().maximum() == 0
            assert dlg.btn_ok.isVisible() and dlg.btn_ok.width() >= dlg.btn_ok.minimumSizeHint().width()
            if isinstance(dlg, FpaEditorDialog):
                assert "&" not in dlg.tabs.tabText(1)
                assert any(destination in label.text() for label in dlg._footer.findChildren(QLabel))
                # Even an inactive tab can force the entire dialog to scroll horizontally.
                dlg.resize(740, 620)
                for index in range(dlg.tabs.count()):
                    dlg.tabs.setCurrentIndex(index)
                    app.processEvents()
                    assert dlg._scroll.horizontalScrollBar().maximum() == 0, (language, index)
            else:
                notices = [notice.label.text() for notice in dlg.findChildren(Callout)]
                assert any(preview in text and destination in text for text in notices)
        finally:
            dlg.reject()
            dlg.deleteLater()


def test_disclosures_keep_inputs_and_close_in_place(desktop) -> None:
    from PySide6.QtWidgets import QLineEdit

    from contitool.gui.widgets.page import Section

    app, _win = desktop
    section = Section()
    section.set_text("Optional")
    field = QLineEdit("unchanged")
    section.body.addWidget(field)
    changes = []
    section.make_collapsible(False, changes.append)
    section.resize(420, 160)
    section.show()
    app.processEvents()
    assert not field.isVisible()
    QTest.mouseClick(section._head_bar, Qt.MouseButton.LeftButton)
    slide = section.findChild(motion.Disclosure).slide
    _finish(slide)
    app.processEvents()
    assert field.isVisible()
    field.setText("my edit")
    QTest.keyClick(section.toggle, Qt.Key.Key_Space)
    _finish(slide)
    assert not field.isVisible()
    section.toggle.click()
    _finish(slide)
    assert field.text() == "my edit" and changes == [True, False, True]
    section.close()


def test_wrapped_confirmation_takes_keyboard_and_pointer_input(desktop) -> None:
    from contitool.gui.widgets.labels import WrapCheckBox

    app, _win = desktop
    text = "Я проверил параметры подключения перед продолжением работы с блоком."
    option = WrapCheckBox(text)
    option.resize(245, 100)
    option.show()
    try:
        app.processEvents()
        assert option.label.heightForWidth(option.label.width()) > option.label.fontMetrics().height()
        assert option.box.accessibleName() == text
        changes = []
        option.toggled.connect(changes.append)
        QTest.mouseClick(option.label, Qt.MouseButton.RightButton)
        assert not option.isChecked()
        QTest.mouseClick(option.label, Qt.MouseButton.LeftButton)
        assert option.isChecked()
        option.setFocus()
        assert option.focusProxy() is option.box
        QTest.keyClick(option.box, Qt.Key.Key_Space)
        assert not option.isChecked()
        option.setEnabled(False)
        QTest.mouseClick(option.label, Qt.MouseButton.LeftButton)
        assert changes == [True, False]
    finally:
        option.close()


def test_setup_explains_when_a_pending_operation_will_resume(desktop, monkeypatch) -> None:
    app, win = desktop
    monkeypatch.setattr(connection, "discover_adapters", list)
    win.conn.port = ""
    win.conn.interface = "slcan"
    seen = []

    def dismiss(dlg):
        while dlg._scan is not None:
            assert dlg._scan.wait(3000)
            app.processEvents()
        seen.append((dlg.btn_ok.text(), dlg.empty.isVisibleTo(dlg), dlg.btn_ok.isEnabled()))
        dlg.reject()

    monkeypatch.setattr(connection, "run_dialog", dismiss)
    assert not connection.ensure_ready(win.conn, win)
    assert seen == [("Save and continue", True, False)]


@pytest.fixture
def radar_workspace(desktop, monkeypatch, tmp_path):
    """Populate a previously hidden 2Q0 page entirely from a saved report."""
    app, win = desktop
    monkeypatch.setattr(motion, "reduced_motion", lambda: True)

    def unexpected_operation(*args, **kwargs):
        pytest.fail("Viewing a report or changing a form must not start a device operation")

    monkeypatch.setattr(win.runner, "run_task", unexpected_operation)
    screen = win.ars4b_screen
    rows = [
        {"code": f"TEST000{i}", "label": f"Sample feature {i}", "level": 1, "licensed": True}
        for i in range(4)
    ]
    report = {
        "passport": {"part_number": "2Q0907572AA", "sw_version": "0396"},
        "state": {
            "cp_active": False,
            "cp_counter": 0,
            "code_flash_patch": {"swap_patched": True, "swap_rows": rows},
        },
    }
    source = tmp_path / "report.json"
    source.write_text(json.dumps(report), encoding="utf-8")
    screen.open_offline(source)
    screen.select("cp_keys")
    win.switch_ecu_view("ars4b")
    app.processEvents()
    return app, screen, source


@pytest.mark.parametrize("language", ["ru", "en"])
def test_radar_overview_fits_without_editors_or_initial_nav_clipping(radar_workspace, language) -> None:
    from PySide6.QtWidgets import QCheckBox, QComboBox, QLabel

    from contitool.gui.screens.ars4b_overview import RadarOverview

    app, screen, _ = radar_workspace
    set_lang(language)
    app.processEvents()
    viewport = screen.nav.viewport().rect()
    assert viewport.contains(screen.nav_selection.geometry())
    assert screen.nav_selection.geometry() == screen.nav_rows["cp_keys"].geometry()
    assert not screen.ledger_title.isChecked()
    page = screen.page_area.widget()
    overview = page.findChild(RadarOverview)
    assert overview.isVisible()
    assert screen.page_area.horizontalScrollBar().maximum() == 0
    assert screen.page_area.verticalScrollBar().maximum() == 0
    assert not any(w.isVisible() for kind in (QComboBox, QCheckBox) for w in page.findChildren(kind))
    assert not any(btn.isVisible() for btn, *_ in screen._can_action_buttons)
    codes = [w.text() for w in overview.findChildren(QLabel) if w.isVisible() and w.text().startswith("TEST")]
    assert codes == [f"TEST000{i}" for i in range(4)]
    assert not overview.details._body_wrap.isVisible()
    overview.details.toggle.click()
    assert overview.details._body_wrap.isVisible()


def test_radar_settings_preserve_focus_and_disclosure_while_syncing(radar_workspace) -> None:
    app, screen, source = radar_workspace
    before = source.read_bytes()
    page = screen.page_area.widget()
    screen.cp_tabs.setFocus()
    QTest.keyClick(screen.cp_tabs, Qt.Key.Key_Right)
    app.processEvents()
    selector = screen.cmb_swap_preset
    assert selector.isVisible() and not screen._swap_group_combos[0].isVisible()
    selector.setFocus()
    selector.setCurrentIndex(selector.findData("custom"))
    app.processEvents()
    assert selector.hasFocus()
    assert all(c.isVisible() for c in screen._swap_group_combos)
    group = screen._swap_group_combos[-1]
    group.setFocus()
    app.processEvents()
    scroll = screen.page_area.verticalScrollBar().value()
    group.setCurrentIndex((group.currentIndex() + 1) % group.count())
    app.processEvents()
    assert group.hasFocus() and group.toolTip() == group.currentText()
    assert screen.page_area.widget() is page
    assert screen.page_area.verticalScrollBar().value() == scroll
    values = [c.currentData() for c in screen._swap_group_combos]
    screen.chk_swap_keep.click()
    assert all(not c.isEnabled() for c in [selector, *screen._swap_group_combos])
    screen.chk_swap_keep.click()
    assert all(c.isEnabled() for c in [selector, *screen._swap_group_combos])
    set_lang("ru")
    app.processEvents()
    assert screen._cp_view == "settings" and screen._group_toggle.isChecked()
    assert [c.currentData() for c in screen._swap_group_combos] == values
    screen.cp_tabs.setCurrentIndex(0)
    assert not screen.cmb_swap_preset.isVisible()
    assert source.read_bytes() == before


def test_radar_does_not_conflate_memory_and_firmware_or_carry_views_to_another_report(radar_workspace) -> None:
    from contitool.gui.screens.ars4b_overview import RadarOverview
    from contitool.gui.widgets.page import Callout

    app, screen, source = radar_workspace
    overview = screen.page_area.widget().findChild(RadarOverview)
    assert not overview.findChildren(Callout)
    overview.details.toggle.click()
    screen.cp_tabs.setCurrentIndex(1)
    report = json.loads(source.read_text(encoding="utf-8"))
    report["state"]["swap_table"] = [{"index": 0, "key": "100090", "level": 3, "licensed": True}]
    source.write_text(json.dumps(report), encoding="utf-8")
    screen.open_offline(source)
    screen.select("cp_keys")
    app.processEvents()
    overview = screen.page_area.widget().findChild(RadarOverview)
    assert overview.isVisible() and not overview.details.toggle.isChecked()
    assert any("differ" in notice.label.text() and notice.isVisible() for notice in overview.findChildren(Callout))
    assert screen.page_area.horizontalScrollBar().maximum() == 0


def test_radar_long_selection_fits_in_one_or_two_lines(radar_workspace) -> None:
    from PySide6.QtWidgets import QStyleOptionComboBox

    app, screen, _ = radar_workspace
    set_lang("ru")
    screen.cp_tabs.setCurrentIndex(1)
    selector = screen.cmb_swap_preset
    for width in (940, 1280, 940):
        screen.window().resize(width, 720)
        for _ in range(3):
            app.processEvents()
        option = QStyleOptionComboBox()
        selector.initStyleOption(option)
        field = selector._label_rect(option)
        for i in range(selector.count()):
            text = selector.itemText(i)
            assert selector.fontMetrics().boundingRect(field, selector._flags, text).height() <= field.height()
        assert screen.page_area.horizontalScrollBar().maximum() == 0


def test_radar_group_animation_includes_the_gap_above_the_footer(radar_workspace, monkeypatch) -> None:
    from PySide6.QtCore import QPoint
    from PySide6.QtWidgets import QPushButton

    from contitool.gui.widgets.page import Section

    app, screen, _ = radar_workspace
    screen.window().resize(1180, 840)
    screen.cp_tabs.setCurrentIndex(1)
    app.processEvents()
    monkeypatch.setattr(motion, "reduced_motion", lambda: False)
    page = screen.page_area.widget()
    panel = next(s for s in page.findChildren(Section) if s.isAncestorOf(screen.cmb_swap_preset))
    footer = panel.findChild(QPushButton, "PrimaryBtn")
    groups = panel.findChild(motion.Disclosure)
    slide = groups.slide

    def button_position() -> int:
        for _ in range(4):
            app.processEvents()
        return footer.mapTo(screen, QPoint()).y()

    closed = button_position()
    screen._group_toggle.click()
    slide.pause()
    slide.setCurrentTime(0)
    assert button_position() == closed
    slide.setCurrentTime(slide.duration() // 2)
    assert button_position() == closed + groups.height()
    _finish(slide)
    if slide.state() == QAbstractAnimation.State.Paused:
        slide.resume()
    opened = button_position()
    assert opened > closed and opened == closed + groups.height()
    screen._group_toggle.click()
    _finish(slide)
    assert button_position() == closed


def test_literal_ampersands_fit_native_button_and_field_captions(desktop) -> None:
    from PySide6.QtWidgets import QLabel, QLineEdit, QStyle, QStyleOptionButton

    from contitool.gui.widgets.fields import field_box
    from contitool.gui.widgets.page import button

    app, win = desktop
    text = "Reports & files…"
    control = button(text)
    control.setParent(win)
    control.resize(control.sizeHint())
    control.show()
    app.processEvents()
    option = QStyleOptionButton()
    control.initStyleOption(option)
    available = control.style().subElementRect(QStyle.SubElement.SE_PushButtonContents, option, control)
    assert option.text == "Reports && files…"
    assert control.text() == text
    assert available.width() >= control.fontMetrics().horizontalAdvance(text)
    field = QLineEdit()
    box, _ = field_box(text, field)
    label = box.findChild(QLabel, "GroupLabel")
    assert label.text() == "Reports && files…"
    assert label.buddy() is field and field.accessibleName() == text
