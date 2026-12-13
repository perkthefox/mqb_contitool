"""Language picker for the main window and first-run dialog."""

from __future__ import annotations

from PySide6.QtCore import Signal
from PySide6.QtGui import QAction
from PySide6.QtWidgets import QButtonGroup, QHBoxLayout, QPushButton, QWidget

from contitool.gui.widgets.commands import CommandMenu
from contitool.gui.widgets.page import button
from contitool.i18n import available_languages, get_lang, tr
from contitool.localization.catalog import BASE_LANGUAGES


class LanguageSwitch(QWidget):
    """Two direct choices for a stock install, a single compact menu for extra packs."""

    picked = Signal(str)
    manage_requested = Signal()

    def __init__(self, *, allow_management: bool = False) -> None:
        super().__init__()
        self.buttons: dict[str, QPushButton] = {}
        self.language_actions: dict[str, QAction] = {}
        self._languages: dict[str, str] = {}
        self._allow_management = allow_management
        self.manage_action: QAction | None = None
        group = QButtonGroup(self)
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        for code, position in zip(BASE_LANGUAGES, ("left", "right"), strict=True):
            control = button(code.upper(), "SegBtn", slot=lambda c=code: self.picked.emit(c))
            control.setProperty("pos", position)
            control.setCheckable(True)
            group.addButton(control)
            layout.addWidget(control)
            self.buttons[code] = control

        self.selector = CommandMenu()
        self.selector.setAutoDefault(False)
        layout.addWidget(self.selector)
        self.sync()

    def sync(self) -> None:
        current = get_lang()
        languages = available_languages()
        use_menu = len(languages) > len(self.buttons)
        if self._languages != languages:
            self._languages = languages
            for code, control in self.buttons.items():
                control.setAccessibleName(languages[code])
                control.setToolTip(languages[code])
                control.setVisible(not use_menu)
            self.selector.setVisible(use_menu)
            self._rebuild_menu(languages if use_menu else {})

        if current in self.buttons:
            self.buttons[current].setChecked(True)
        if use_menu:
            for code, action in self.language_actions.items():
                action.setChecked(code == current)
            if self.manage_action:
                self.manage_action.setText(tr("ui.language.manage"))
            label = tr("ui.language.current", name=languages[current])
            self.selector.setText(current.upper())
            self.selector.setAccessibleName(label)
            self.selector.setToolTip(label)

    def _rebuild_menu(self, languages: dict[str, str]) -> None:
        menu = self.selector.menu()
        menu.clear()
        self.language_actions.clear()
        self.manage_action = None
        for code, name in languages.items():
            action = menu.addAction(name.replace("&", "&&"))
            action.setCheckable(True)
            action.triggered.connect(lambda _checked=False, c=code: self._choose(c))
            self.language_actions[code] = action
        if languages and self._allow_management:
            menu.addSeparator()
            self.manage_action = menu.addAction(tr("ui.language.manage"))
            self.manage_action.triggered.connect(lambda _checked=False: self.manage_requested.emit())

    def _choose(self, code: str) -> None:
        self.picked.emit(code)
        # Reactivating the current item toggles its QAction without a language change.
        self.sync()
