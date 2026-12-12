"""One in-place, wrapping text search for reports and both operation log views."""

from __future__ import annotations

from collections.abc import Callable

from PySide6.QtCore import Qt
from PySide6.QtGui import QAction, QKeySequence, QTextCursor, QTextDocument
from PySide6.QtWidgets import (
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QTextEdit,
    QWidget,
)

from contitool.gui.theme import set_tone
from contitool.gui.widgets.page import button
from contitool.i18n import tr


class FindBar(QWidget):
    def __init__(self, owner: QWidget, current: Callable[[], QPlainTextEdit | QTextEdit]) -> None:
        super().__init__(owner)
        self._current = current
        self.setObjectName("FindBar")
        layout = QHBoxLayout(self)
        layout.setContentsMargins(18, 5, 18, 5)
        layout.setSpacing(8)
        self.query = QLineEdit()
        self.query.setClearButtonEnabled(True)
        self.query.setMaximumWidth(360)
        self.query.returnPressed.connect(self.find_next)
        self.query.textEdited.connect(self.restart)
        self.result = QLabel()
        self.result.setObjectName("Hint")
        self.previous = button("", "IconBtn", slot=lambda: self.find_next(True), symbol="back")
        self.next = button("", "IconBtn", slot=self.find_next, symbol="next")
        self.close_btn = button("", "IconBtn", slot=self.dismiss, symbol="close")
        layout.addWidget(self.query, 1)
        layout.addWidget(self.previous)
        layout.addWidget(self.next)
        layout.addWidget(self.result)
        layout.addStretch(1)
        layout.addWidget(self.close_btn)
        self.trigger = button("", "IconBtn", slot=self.open, symbol="search")
        self._shortcut(owner, QKeySequence.StandardKey.Find, self.open)
        self._shortcut(self, QKeySequence.StandardKey.FindNext, self.find_next)
        self._shortcut(self, QKeySequence.StandardKey.FindPrevious, lambda: self.find_next(True))
        self._shortcut(self, "Shift+Return", lambda: self.find_next(True))
        self._shortcut(self, "Escape", self.dismiss)
        self.hide()
        self.retranslate_ui()

    @staticmethod
    def _shortcut(owner: QWidget, key: QKeySequence.StandardKey | str, callback: Callable[[], None]) -> None:
        action = QAction(owner)
        action.setShortcut(QKeySequence(key))
        action.setShortcutContext(Qt.ShortcutContext.WidgetWithChildrenShortcut)
        action.triggered.connect(lambda _checked: callback())
        owner.addAction(action)

    def retranslate_ui(self) -> None:
        self.query.setPlaceholderText(tr("Поиск по тексту", "Find text"))
        shortcut = QKeySequence(QKeySequence.StandardKey.Find).toString(QKeySequence.SequenceFormat.NativeText)
        for ctrl, name in (
            (self.trigger, tr("Найти", "Find") + f" ({shortcut})"),
            (self.previous, tr("Предыдущее совпадение", "Previous match")),
            (self.next, tr("Следующее совпадение", "Next match")),
            (self.close_btn, tr("Закрыть поиск", "Close search")),
        ):
            ctrl.setAccessibleName(name)
            ctrl.setToolTip(name)
            ctrl.setAutoDefault(False)
        if self.result.text():
            self.result.setText(tr("Нет совпадений", "No matches"))

    def open(self) -> None:
        self.show()
        self.query.setFocus()
        self.query.selectAll()

    def dismiss(self) -> None:
        self.hide()
        self._current().setFocus()

    def restart(self) -> None:
        if self.isHidden():
            return
        self.find_next(from_start=True)

    def find_next(self, backward: bool = False, *, from_start: bool = False) -> None:
        edit = self._current()
        cursor = edit.textCursor()
        query = self.query.text()
        self.result.clear()
        if not query:
            cursor.clearSelection()
            edit.setTextCursor(cursor)
            return
        flags = QTextDocument.FindFlag.FindBackward if backward else QTextDocument.FindFlag(0)
        edge = QTextCursor.MoveOperation.End if backward else QTextCursor.MoveOperation.Start
        if from_start:
            cursor.movePosition(edge)
        match = edit.document().find(query, cursor, flags)
        if match.isNull() and not from_start:
            cursor.movePosition(edge)
            match = edit.document().find(query, cursor, flags)
        if match.isNull():
            self.result.setText(tr("Нет совпадений", "No matches"))
            set_tone(self.result, "warn")
            return
        edit.setTextCursor(match)
        edit.ensureCursorVisible()
