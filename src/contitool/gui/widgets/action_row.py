"""Wrapping command rows for long localized button labels."""

from __future__ import annotations

from PySide6.QtCore import QRect, QSize
from PySide6.QtWidgets import QLayout, QLayoutItem, QWidget


class ActionRow(QLayout):
    """Keep button order and natural widths. Optional secondary actions align right."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._items: list[QLayoutItem] = []
        self._split: int | None = None
        self.setSpacing(8)
        self.setContentsMargins(0, 0, 0, 0)

    def align_remaining_right(self) -> None:
        self._split = self.count()

    def addItem(self, item: QLayoutItem) -> None:
        self._items.append(item)

    def count(self) -> int:
        return len(self._items)

    def itemAt(self, index: int) -> QLayoutItem | None:
        return self._items[index] if 0 <= index < self.count() else None

    def takeAt(self, index: int) -> QLayoutItem | None:
        return self._items.pop(index) if 0 <= index < self.count() else None

    def hasHeightForWidth(self) -> bool:
        return True

    def heightForWidth(self, width: int) -> int:
        return self._arrange(QRect(0, 0, width, 0), apply=False)

    def minimumSize(self) -> QSize:
        size = QSize(0, 0)
        for item in self._items:
            if not item.isEmpty():
                size = size.expandedTo(item.minimumSize())
        return size.grownBy(self.contentsMargins())

    def sizeHint(self) -> QSize:
        return self.minimumSize()

    def setGeometry(self, rect: QRect) -> None:
        super().setGeometry(rect)
        self._arrange(rect, apply=True)

    def _arrange(self, rect: QRect, *, apply: bool) -> int:
        margins = self.contentsMargins()
        bounds = rect.marginsRemoved(margins)
        gap = self.spacing()
        x, y = 0, 0
        height = 0
        for i, item in enumerate(self._items):
            if item.isEmpty():
                continue
            size = item.sizeHint()
            if x and x + size.width() > bounds.width():
                x = 0
                y += height + gap
                height = 0
            if i == self._split:
                remaining = [other.sizeHint().width() for other in self._items[i:] if not other.isEmpty()]
                right = bounds.width() - sum(remaining) - gap * (len(remaining) - 1)
                if x and x > right:
                    x = 0
                    y += height + gap
                    height = 0
                elif x:
                    x = right
            if apply:
                item.setGeometry(QRect(bounds.x() + x, bounds.y() + y, size.width(), size.height()))
            x += size.width() + gap
            height = max(height, size.height())
        return margins.top() + y + height + margins.bottom()
