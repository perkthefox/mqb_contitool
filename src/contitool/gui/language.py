"""Persist the GUI preference and localize standard Qt controls alongside ContiTool."""

from __future__ import annotations

from collections.abc import Callable

from PySide6.QtCore import QLibraryInfo, QLocale, QSettings, QTranslator
from PySide6.QtWidgets import QApplication

from contitool.i18n import get_lang, set_lang, subscribe_lang_change

LANGUAGE_SETTING = "ui/language"


def save_ui_lang(lang: str) -> str:
    """Only explicit choices change the preference. CLI overrides are temporary."""
    chosen = set_lang(lang)
    QSettings().setValue(LANGUAGE_SETTING, chosen)
    return chosen


class QtTranslations:
    """Load standard buttons, file dialog labels and edit menus from Qt's own resources."""

    def __init__(self, app: QApplication) -> None:
        self.app = app
        self._translator = QTranslator(app)
        self._language = ""
        self._unsubscribe: Callable[[], None] | None = None

    def bind(self) -> None:
        """Attach exactly once, including when embedding or recreating a window."""
        if self._unsubscribe:
            self._unsubscribe()
        self._unsubscribe = subscribe_lang_change(self._switch)
        self._switch(get_lang())

    def _switch(self, code: str) -> None:
        if code == self._language:
            return
        self._language = code
        self.app.removeTranslator(self._translator)
        if code == "en":
            return
        directory = QLibraryInfo.path(QLibraryInfo.LibraryPath.TranslationsPath)
        if self._translator.load(QLocale(code), "qtbase", "_", directory):
            self.app.installTranslator(self._translator)
