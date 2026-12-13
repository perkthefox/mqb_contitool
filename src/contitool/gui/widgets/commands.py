"""Native secondary-action menus. Items keep their own availability and tooltips."""

from __future__ import annotations

from collections.abc import Callable
from weakref import ref

from PySide6.QtCore import Qt
from PySide6.QtGui import QAction
from PySide6.QtWidgets import QMenu, QPushButton, QWidget

from contitool.gui import icons


class PageActions(dict[str, QPushButton | QAction]):
    """Preserve both the gateway's actions[key] lookup and Qt's widget.actions() API."""

    def __init__(self, owner: QWidget) -> None:
        super().__init__()
        self._owner = ref(owner)

    def __call__(self) -> list[QAction]:
        owner = self._owner()
        return QWidget.actions(owner) if owner is not None else []


class CommandMenu(QPushButton):
    """Use one accessible button for related, infrequent actions."""

    def __init__(self, title: str = "") -> None:
        super().__init__(title)
        self.setObjectName("CommandMenu")
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        menu = QMenu(self)
        menu.setToolTipsVisible(True)
        self.setMenu(menu)

    def add(
        self,
        symbol: str,
        slot: Callable[[], object],
        text: str = "",
        *,
        enabled: bool = True,
        tip: str = "",
    ) -> QAction:
        action = QAction(icons.icon(symbol), text, self.menu())
        action.setEnabled(enabled)
        if tip:
            action.setToolTip(tip)
        action.triggered.connect(lambda _checked=False: slot())
        self.menu().addAction(action)
        return action

    def separate(self) -> None:
        self.menu().addSeparator()
