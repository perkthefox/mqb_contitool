"""Native secondary-action menus. Items keep their own availability and tooltips."""

from __future__ import annotations

from collections.abc import Callable

from PySide6.QtCore import Qt
from PySide6.QtGui import QAction
from PySide6.QtWidgets import QMenu, QPushButton

from contitool.gui import icons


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
