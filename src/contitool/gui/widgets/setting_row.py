"""An entire settings row opens its editor, including when activated from the keyboard."""

from __future__ import annotations

from collections.abc import Callable

from PySide6.QtCore import QSize, Qt
from PySide6.QtWidgets import QHBoxLayout, QLabel, QPushButton, QSizePolicy, QVBoxLayout

from contitool.gui import icons, theme
from contitool.gui.widgets.page import hint, status_readout


class SettingRow(QPushButton):
    def __init__(
        self, title: str, description: str, symbol: str, status: str, tone: str, slot: Callable[[], object]
    ) -> None:
        super().__init__()
        self.setObjectName("SettingRow")
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setAccessibleName(title)
        self.setAccessibleDescription(f"{status}. {description}")
        self.clicked.connect(lambda _checked: slot())
        policy = QSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        policy.setHeightForWidth(True)
        self.setSizePolicy(policy)
        line = QHBoxLayout(self)
        self._row = line
        line.setContentsMargins(17, 12, 14, 12)
        line.setSpacing(14)
        icon = QLabel()
        icon.setPixmap(icons.pixmap(symbol, theme.TEXT_SECONDARY, 21))
        line.addWidget(icon)
        captions = QVBoxLayout()
        captions.setSpacing(4)
        label = QLabel(title)
        label.setObjectName("SettingName")
        label.setWordWrap(True)
        captions.addWidget(label)
        captions.addWidget(hint(description))
        line.addLayout(captions, 1)
        if status:
            line.addWidget(status_readout(status, tone), 0, Qt.AlignmentFlag.AlignVCenter)
        arrow = QLabel()
        arrow.setPixmap(icons.pixmap("next", theme.TEXT_MUTED, 16))
        line.addWidget(arrow)

    def minimumSizeHint(self) -> QSize:
        return self._row.minimumSize()

    def sizeHint(self) -> QSize:
        return self._row.sizeHint()

    def heightForWidth(self, width: int) -> int:
        return self._row.totalHeightForWidth(width)
