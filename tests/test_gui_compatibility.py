"""Public entry points used before the desktop redesign."""

from __future__ import annotations

import os

from contitool import i18n

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")


def test_translation_pairs_accept_the_original_keyword_arguments() -> None:
    original = i18n.get_lang()
    try:
        for code, expected in (("ru", "Пример"), ("en", "Example")):
            i18n.set_lang(code)
            assert i18n.tr(ru="Пример", en="Example") == expected
            assert i18n.tr("Пример", en="Example") == expected
            assert i18n.tr("Пример", "Example") == expected
            assert i18n.tr("ui.start.open_recent", folder="ABC").endswith("ABC")
    finally:
        i18n.set_lang(original)


def test_cluster_dump_lists_are_available_from_the_original_module() -> None:
    from contitool.gui.cluster import navigation
    from contitool.gui.screens import fpke

    assert fpke.REQUIRED_DUMPS is navigation.REQUIRED_DUMPS
    assert fpke.OPTIONAL_DUMPS is navigation.OPTIONAL_DUMPS
    assert [key for key, _ in fpke.REQUIRED_DUMPS] == ["dflash", "extra"]
    assert [key for key, _ in fpke.OPTIONAL_DUMPS] == ["cflash", "uflash", "bflash"]


def test_theme_still_produces_status_icons() -> None:
    from PySide6.QtCore import QSize
    from PySide6.QtWidgets import QApplication

    from contitool.gui import theme

    app = QApplication.instance() or QApplication([])
    assert isinstance(app, QApplication)
    icon = theme.dot_icon(theme.OK)
    assert icon.availableSizes() == [QSize(12, 12)]
    assert theme.dot_icon("#ff4455", size=8).availableSizes() == [QSize(16, 16)]


def test_reskin_keeps_native_widget_methods_and_screen_close_signals() -> None:
    from PySide6.QtGui import QAction

    from contitool.gui.app import create_window

    app, window = create_window()
    try:
        assert callable(window.start_screen.scroll)
        gateway = window.ecu_screen
        assert isinstance(gateway.actions, dict)
        action = QAction("Example", gateway)
        gateway.addAction(action)
        assert action in gateway.actions()
        for screen in window._screens.values():
            assert screen.metaObject().indexOfSignal("close_requested()") >= 0
    finally:
        window.close()
        app.processEvents()
