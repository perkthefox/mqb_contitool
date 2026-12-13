"""Interruptible Qt transitions. Navigation and operation state change synchronously."""

from __future__ import annotations

from PySide6.QtCore import (
    QEasingCurve,
    QEvent,
    QPropertyAnimation,
    QSettings,
    Qt,
    QVariantAnimation,
)
from PySide6.QtGui import QColor, QPainter
from PySide6.QtWidgets import (
    QApplication,
    QFrame,
    QLayout,
    QSplitter,
    QStyle,
    QVBoxLayout,
    QWidget,
)

from contitool.gui import theme

SETTING = "ui/animations"


def reduced_motion() -> bool:
    # MotionPreference is newer than our oldest supported Qt. On older
    # platforms respect the widget style's animation setting instead.
    hints = QApplication.styleHints()
    accessibility = hints.accessibility() if hasattr(hints, "accessibility") else None
    if hasattr(accessibility, "motionPreference"):
        return accessibility.motionPreference() == Qt.MotionPreference.ReducedMotion
    return not QApplication.style().styleHint(QStyle.StyleHint.SH_Widget_Animate)


def enabled(widget: QWidget) -> bool:
    return widget.isVisible() and not reduced_motion() and bool(QSettings().value(SETTING, True, type=bool))


def transition(parent: QWidget, duration: int) -> QVariantAnimation:
    animation = QVariantAnimation(parent)
    animation.setEasingCurve(QEasingCurve.Type.OutCubic)
    animation.setDuration(duration)
    return animation


class Selection(QFrame):
    """Slide the background between real buttons without moving the hit targets."""

    def __init__(self, parent: QWidget) -> None:
        super().__init__(parent)
        self.setObjectName("Selection")
        self.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
        self.lower()
        self.hide()
        self._selected: QWidget | None = None
        self.animation = QPropertyAnimation(self, b"geometry", self)
        self.animation.setEasingCurve(QEasingCurve.Type.OutCubic)
        self.animation.setDuration(165)

    def follow(self, target: QWidget) -> None:
        if self._selected is target:
            return
        if self._selected is not None:
            self._selected.removeEventFilter(self)
        self._selected = target
        target.installEventFilter(self)
        self.animation.stop()
        if enabled(self):
            origin = self.geometry()
            destination = target.geometry()
            if abs(destination.y() - origin.y()) > destination.height() * 1.5:
                # A long slide would briefly highlight unrelated addresses.
                # Reveal the destination locally instead.
                # Keep the outline outside the address at every frame.
                origin = destination.adjusted(0, 0, -8, 0)
            self.animation.setStartValue(origin)
            self.animation.setEndValue(destination)
            self.animation.start()
        else:
            self.setGeometry(target.geometry())
            self.show()

    def eventFilter(self, obj, event: QEvent) -> bool:
        if obj is self._selected and event.type() in (QEvent.Type.Move, QEvent.Type.Resize, QEvent.Type.Show):
            self.animation.stop()
            self.setGeometry(obj.geometry())
        return False


class _Reveal(QWidget):
    """Fade a translucent surface off the new view without caching previous ECU data."""

    def __init__(self, view: QWidget) -> None:
        super().__init__(view)
        self.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
        self.animation = transition(self, 155)
        self.animation.setStartValue(108)
        self.animation.setEndValue(0)
        self.animation.valueChanged.connect(self._frame)
        self.animation.finished.connect(self.hide)

    def start(self) -> None:
        self.animation.stop()
        view = self.parentWidget()
        if view is None:
            return
        self.setGeometry(view.rect())
        self.raise_()
        self.show()
        self.animation.start()

    def _frame(self, _alpha: int) -> None:
        view = self.parentWidget()
        if view is None:
            self.animation.stop()
            self.hide()
            return
        self.setGeometry(view.rect())
        self.update()

    def paintEvent(self, event) -> None:
        color = QColor(theme.BG_WINDOW)
        color.setAlpha(self.animation.currentValue())
        painter = QPainter(self)
        painter.fillRect(self.rect(), color)
        painter.end()


def reveal(view: QWidget) -> None:
    if not enabled(view):
        return
    parent = view.parentWidget()
    while parent is not None:
        existing = parent.findChild(_Reveal, options=Qt.FindChildOption.FindDirectChildrenOnly)
        if existing is not None and existing.isVisible():
            return
        parent = parent.parentWidget()
    overlay = view.findChild(_Reveal, options=Qt.FindChildOption.FindDirectChildrenOnly)
    if overlay is None:
        overlay = _Reveal(view)
    overlay.start()


class JournalSlide:
    """Animate only the splitter handle. A manual resize remains the next open height."""

    def __init__(self, splitter: QSplitter, journal: QWidget) -> None:
        self._splitter = splitter
        self._journal = journal
        self._height = 185
        self._open = False
        self._animation = transition(splitter, 190)
        self._animation.valueChanged.connect(self._set_height)
        self._animation.finished.connect(self._finish)
        splitter.splitterMoved.connect(self._dragged)

    def _dragged(self, _pos: int, _index: int) -> None:
        self._animation.stop()
        self._height = max(120, self._splitter.sizes()[1])
        self._open = True
        self._journal.setMinimumHeight(120)

    def set_open(self, show: bool) -> None:
        if show == self._open:
            return
        self._open = show
        self._animation.stop()
        start = self._splitter.sizes()[1] if not self._journal.isHidden() else 0
        if not enabled(self._splitter):
            self._finish()
            return
        self._journal.setMinimumHeight(1)
        self._journal.show()
        self._animation.setStartValue(start)
        self._animation.setEndValue(self._height if show else 1)
        self._animation.setDuration(195 if show else 150)
        self._set_height(max(1, start))
        self._animation.start()

    def _set_height(self, height: int) -> None:
        total = self._splitter.height() - self._splitter.handleWidth()
        self._splitter.setSizes([max(1, total - height), height])

    def _finish(self) -> None:
        self._journal.setVisible(self._open)
        self._journal.setMinimumHeight(120)
        if self._open:
            self._set_height(self._height)


class Disclosure(QWidget):
    """Constrain height only while moving. Natural layout takes over on completion."""

    def __init__(self, *, expanded: bool = False) -> None:
        super().__init__()
        self.content = QWidget(self)
        clip = QVBoxLayout(self)
        clip.setSizeConstraint(QLayout.SizeConstraint.SetNoConstraint)
        clip.setContentsMargins(0, 0, 0, 0)
        clip.addWidget(self.content, 0, Qt.AlignmentFlag.AlignTop)
        self._expanded = expanded
        if not expanded:
            self.hide()
        self.slide = QPropertyAnimation(self, b"maximumHeight", self)
        self.slide.setEasingCurve(QEasingCurve.Type.OutCubic)
        self.slide.finished.connect(self._finish)

    def expand(self, show: bool) -> None:
        if self._expanded == show:
            return
        self.slide.stop()
        self._expanded = show
        parent = self.parentWidget()
        if parent is None or not enabled(parent):
            self._finish()
            return
        start = 0 if self.isHidden() else self.height()
        # The child retains its natural height throughout the transition.
        # Only the outer widget clips, so grid rows never compress into each other.
        content = self.content
        end = content.heightForWidth(parent.width()) if content.hasHeightForWidth() else content.sizeHint().height()
        content.setFixedHeight(max(0, end))
        self.setMaximumHeight(start)
        self.show()
        self.slide.setDuration(185 if show else 145)
        self.slide.setStartValue(start)
        self.slide.setEndValue(max(0, end) if show else 0)
        self.slide.start()

    def _finish(self) -> None:
        self.setVisible(self._expanded)
        self.content.setMinimumHeight(0)
        self.content.setMaximumHeight(16_777_215)  # QWIDGETSIZE_MAX
        self.setMaximumHeight(16_777_215)
