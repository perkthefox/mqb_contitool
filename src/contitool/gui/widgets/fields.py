"""Reusable readouts and labelled form controls used across ECU families."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import QRect, Qt
from PySide6.QtGui import QPalette
from PySide6.QtWidgets import (
    QBoxLayout,
    QComboBox,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QSizePolicy,
    QStyle,
    QStyleOptionComboBox,
    QStylePainter,
    QVBoxLayout,
    QWidget,
)

from contitool.gui.theme import mono_font, set_tone
from contitool.gui.widgets.page import group_label, vdivider
from contitool.i18n import tr


def dump_size(path: Path) -> str:
    try:
        n = path.stat().st_size
    except OSError:
        return "—"
    if n >= 1024 * 1024 and n % (512 * 1024) == 0:
        return f"{n / (1024 * 1024):.1f} MB"
    if n >= 1024:
        return f"{n // 1024} KB"
    return f"{n} B"


def ledger_row(name: str, val: str, tone: str = "muted", tip: str = "") -> QWidget:
    w = QWidget()
    if tip:
        w.setToolTip(tip)
    lay = QHBoxLayout(w)
    lay.setContentsMargins(0, 0, 0, 0)
    lay.setSpacing(8)
    lbl_n = QLabel(name)
    lbl_n.setObjectName("Hint")
    if tone == "muted":
        set_tone(lbl_n, "muted")
    lbl_v = QLabel(val)
    lbl_v.setFont(mono_font(11))
    set_tone(lbl_v, tone if tone in ("warn", "err", "info", "ok") else "muted")
    lay.addWidget(lbl_n, 1)
    lay.addWidget(lbl_v, 0, Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
    return w


class FieldColumns(QWidget):
    """Keep edits and focus intact while folding a pair of form groups onto two lines."""

    def __init__(self, left: QWidget | QHBoxLayout, right: QWidget | QHBoxLayout, breakpoint: int = 740) -> None:
        super().__init__()
        self._breakpoint = breakpoint
        self._row = QBoxLayout(QBoxLayout.Direction.LeftToRight, self)
        self._row.setContentsMargins(0, 0, 0, 0)
        self._row.setSpacing(10)
        for group in (left, right):
            if isinstance(group, QWidget):
                self._row.addWidget(group, 1)
            else:
                self._row.addLayout(group, 1)

    def resizeEvent(self, event) -> None:
        super().resizeEvent(event)
        direction = (
            QBoxLayout.Direction.TopToBottom if self.width() < self._breakpoint else QBoxLayout.Direction.LeftToRight
        )
        if self._row.direction() != direction:
            self._row.setDirection(direction)


class WrappingComboBox(QComboBox):
    """Fit the longest caption without resizing the form when a different item is selected."""

    _flags = Qt.TextFlag.TextWordWrap | Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter

    def _label_rect(self, option: QStyleOptionComboBox) -> QRect:
        return self.style().subControlRect(
            QStyle.ComplexControl.CC_ComboBox, option, QStyle.SubControl.SC_ComboBoxEditField, self
        ).adjusted(3, 0, -3, 0)

    def resizeEvent(self, event) -> None:
        super().resizeEvent(event)
        if event.size().width() == event.oldSize().width():
            return
        option = QStyleOptionComboBox()
        self.initStyleOption(option)
        field = self._label_rect(option)
        if field.width() <= 0:
            return
        height = max(
            (self.fontMetrics().boundingRect(field, self._flags, self.itemText(i)).height() for i in range(self.count())),
            default=0,
        )
        self.setMinimumHeight(max(self.sizeHint().height(), height + self.height() - field.height()))

    def paintEvent(self, event) -> None:
        option = QStyleOptionComboBox()
        self.initStyleOption(option)
        field = self._label_rect(option)
        if self.fontMetrics().horizontalAdvance(option.currentText) <= field.width():
            super().paintEvent(event)
            return
        painter = QStylePainter(self)
        painter.drawComplexControl(QStyle.ComplexControl.CC_ComboBox, option)
        painter.drawItemText(
            field, self._flags, option.palette, self.isEnabled(), option.currentText, QPalette.ColorRole.ButtonText
        )
        painter.end()


def field_box(
    caption: str,
    control: QWidget,
    *,
    badge_text: str = "",
    badge_tone: str = "muted",
    trailing: tuple[QWidget, ...] = (),
    tip: str = "",
) -> tuple[QWidget, QLabel]:
    cell = QWidget()
    if tip:
        cell.setToolTip(tip)
    vlay = QVBoxLayout(cell)
    vlay.setContentsMargins(0, 0, 0, 0)
    vlay.setSpacing(5)

    top = QHBoxLayout()
    top.setContentsMargins(1, 0, 1, 0)
    top.setSpacing(6)
    # A buddy label treats an unescaped ampersand as a shortcut.
    lbl_cap = group_label(caption.replace(" & ", " && "))
    lbl_cap.setToolTip(caption)
    lbl_cap.setWordWrap(True)
    lbl_cap.setBuddy(control)
    if not control.accessibleName():
        control.setAccessibleName(caption)
    lbl_cap.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
    lbl_badge = QLabel(badge_text)
    lbl_badge.setFont(mono_font(11))
    set_tone(lbl_badge, badge_tone)
    if not badge_text:
        lbl_badge.hide()
    top.addWidget(lbl_cap, 1)
    top.addWidget(lbl_badge, 0)
    vlay.addLayout(top)

    if isinstance(control, QComboBox):
        control.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        control.setMinimumContentsLength(5)
        control.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Fixed)
    elif isinstance(control, QLineEdit):
        control.setMinimumWidth(0)
        control.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Fixed)
    elif isinstance(control, QLabel):
        control.setMinimumWidth(0)
        control.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)

    if trailing:
        in_row = QHBoxLayout()
        in_row.setContentsMargins(0, 0, 0, 0)
        in_row.setSpacing(6)
        in_row.addWidget(control, 1)
        for btn_w in trailing:
            if btn_w.objectName() == "IconBtn":
                label = tr(f"Скопировать значение поля «{caption}»", f"Copy {caption}")
                btn_w.setAccessibleName(label)
                btn_w.setToolTip(label)
            btn_w.setCursor(Qt.CursorShape.PointingHandCursor)
            in_row.addWidget(btn_w)
        vlay.addLayout(in_row)
    else:
        vlay.addWidget(control)
    return cell, lbl_badge


def metric_strip(items: list[tuple[str, str, str]]) -> QFrame:
    strip = QFrame()
    strip.setObjectName("MetaStrip")
    strip.setMinimumWidth(0)
    lay = QHBoxLayout(strip)
    lay.setContentsMargins(14, 9, 14, 9)
    lay.setSpacing(12)
    for idx, (cap, val, tone) in enumerate(items):
        if idx > 0:
            sep = vdivider()
            sep.setFixedHeight(28)
            lay.addWidget(sep, 0, Qt.AlignmentFlag.AlignVCenter)
        col = QVBoxLayout()
        col.setContentsMargins(0, 0, 0, 0)
        col.setSpacing(2)
        lk = group_label(cap)
        lk.setWordWrap(True)
        lk.setMinimumWidth(0)
        lk.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        lv = QLabel(val)
        lv.setFont(mono_font(12, bold=(tone in ("ok", "warn", "err"))))
        lv.setWordWrap(True)
        lv.setMinimumWidth(0)
        lv.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        if tone in ("ok", "warn", "err", "info", "muted"):
            set_tone(lv, tone)
        lv.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        col.addWidget(lk)
        col.addWidget(lv)
        lay.addLayout(col, 1)
    return strip
