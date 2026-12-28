"""Scrolling moves the page and never changes a value, not even in the selected box."""

from __future__ import annotations

from PySide6.QtCore import QEvent, QObject
from PySide6.QtWidgets import QAbstractSpinBox, QApplication, QComboBox, QSlider

_WHEEL = QEvent.Type.Wheel
_VALUE_WIDGETS = (QAbstractSpinBox, QComboBox, QSlider)


class _ScrollGuard(QObject):
    def eventFilter(self, obj: QObject, event: QEvent) -> bool:
        if event.type() != _WHEEL or not isinstance(obj, _VALUE_WIDGETS):
            return False
        event.ignore()  # Qt then offers it to the parent, up to the page
        return True


_GUARD: _ScrollGuard | None = None


def install_scroll_guard(app: QApplication) -> None:
    """One rule for every box, slider and list in the program, also in dialogs and pages built later."""
    global _GUARD
    if _GUARD is None or _GUARD.parent() is not app:
        _GUARD = _ScrollGuard(app)
        app.installEventFilter(_GUARD)
