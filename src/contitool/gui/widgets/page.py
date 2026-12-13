"""Small shared building blocks: sections, status pills, callouts, dialog frame, and layout helpers."""

from __future__ import annotations

from collections.abc import Callable

from PySide6.QtCore import QEvent, Qt
from PySide6.QtGui import QGuiApplication, QMouseEvent, QShowEvent
from PySide6.QtWidgets import (
    QDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLayout,
    QPlainTextEdit,
    QPushButton,
    QScrollArea,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from contitool.gui import icons, motion, theme
from contitool.gui.theme import mono_font, set_tone
from contitool.gui.widgets.action_row import ActionRow
from contitool.i18n import tr


class CurrentStack(QStackedWidget):
    """Inactive documents must not reserve room for their optional panels."""

    def __init__(self) -> None:
        super().__init__()
        self.currentChanged.connect(self.updateGeometry)

    def minimumSizeHint(self):
        widget = self.currentWidget()
        return widget.minimumSizeHint() if widget is not None else super().minimumSizeHint()


class Section(QFrame):
    """Task group with a heading, body and optional command row."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("Section")
        self._outer = QVBoxLayout(self)
        self._outer.setContentsMargins(0, 0, 0, 0)
        self._outer.setSpacing(0)

        self._head_bar = QWidget()
        self.head = QHBoxLayout(self._head_bar)
        self.head.setContentsMargins(18, 13, 18, 4)
        self.head.setSpacing(10)
        self.lbl_title = QLabel()
        self.lbl_title.setObjectName("SectionTitle")
        self.lbl_title.setWordWrap(True)
        self.head.addWidget(self.lbl_title, 1, Qt.AlignmentFlag.AlignVCenter)
        self._outer.addWidget(self._head_bar)

        self._body_wrap = QWidget()
        self.body = QVBoxLayout(self._body_wrap)
        self.body.setContentsMargins(18, 4, 18, 15)
        self.body.setSpacing(9)

        self.lbl_desc = QLabel()
        self.lbl_desc.setObjectName("Hint")
        self.lbl_desc.setWordWrap(True)
        self.lbl_desc.setVisible(False)
        self.body.addWidget(self.lbl_desc)
        self._outer.addWidget(self._body_wrap, 1)

    def hide_head(self) -> None:
        """For sections whose heading is carried by their own content."""
        self._head_bar.setVisible(False)
        self.body.setContentsMargins(16, 12, 16, 12)

    def add_footer(self, *buttons: QWidget) -> ActionRow:
        """Append a clean action row inside the same card surface."""
        self.body.setContentsMargins(18, 4, 18, 8)
        foot = QWidget()
        lay = ActionRow(foot)
        lay.setContentsMargins(18, 6, 18, 14)
        lay.setSpacing(8)
        for b in buttons:
            lay.addWidget(b)
        lay.align_remaining_right()
        self._outer.addWidget(foot)
        return lay

    def make_collapsible(self, expanded: bool, on_change: Callable[[bool], None] | None = None) -> None:
        """Keep the heading and state visible, and fold the form together with its commands."""
        details = motion.Disclosure(expanded=expanded)
        stack = QVBoxLayout(details.content)
        stack.setContentsMargins(0, 0, 0, 0)
        stack.setSpacing(0)
        while self._outer.count() > 1:
            item = self._outer.takeAt(1)
            if item is None:
                break
            child = item.widget()
            if child is None:
                stack.addItem(item)
            else:
                stack.addWidget(child)
        self._outer.addWidget(details)
        self.head.setContentsMargins(16, 9, 12, 9)
        self._head_bar.setCursor(Qt.CursorShape.PointingHandCursor)
        self._head_bar.installEventFilter(self)
        self.toggle = button("", "DisclosureBtn")
        self.toggle.setCheckable(True)
        self.toggle.setChecked(expanded)
        self.head.addWidget(self.toggle, 0, Qt.AlignmentFlag.AlignVCenter)

        def label(opened: bool) -> None:
            action = tr("common.collapse") if opened else tr("common.expand")
            self.toggle.setText(action)
            self.toggle.setAccessibleName(f"{action} — {self.lbl_title.text()}")
            icons.decorate(self.toggle, "down" if opened else "next", size=15)

        label(expanded)
        self.toggle.toggled.connect(label)
        if on_change is not None:
            self.toggle.toggled.connect(on_change)
        self.toggle.toggled.connect(details.expand)

    def eventFilter(self, obj, event: QEvent) -> bool:
        if (
            obj is self._head_bar
            and isinstance(event, QMouseEvent)
            and event.type() == QEvent.Type.MouseButtonRelease
            and event.button() == Qt.MouseButton.LeftButton
            and obj.rect().contains(event.position().toPoint())
        ):
            self.toggle.click()
            return True
        return super().eventFilter(obj, event)

    def set_text(self, title: str, desc: str = "") -> None:
        self.lbl_title.setText(title)
        self.lbl_desc.setText(desc)
        self.lbl_desc.setVisible(bool(desc))


class Callout(QFrame):
    """A message with a shape as well as a semantic colour."""

    def __init__(self, tone: str = "info", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("Callout")
        lay = QHBoxLayout(self)
        lay.setContentsMargins(14, 11, 14, 11)
        lay.setSpacing(10)
        self.marker = QLabel()
        lay.addWidget(self.marker, 0, Qt.AlignmentFlag.AlignTop)
        self.label = QLabel()
        self.label.setWordWrap(True)
        self.label.setTextFormat(Qt.TextFormat.RichText)
        lay.addWidget(self.label, 1)
        self.set_tone(tone)

    def set_tone(self, tone: str) -> None:
        set_tone(self, tone)
        symbol = {"warn": "alert", "err": "alert", "ok": "check"}.get(tone, "info")
        self.marker.setPixmap(icons.pixmap(symbol, theme.TONES.get(tone, theme.INFO), 18))


def pill(text: str = "", tone: str = "muted") -> QLabel:
    """Borderless semantic status readout; change later with set_pill()."""
    lbl = QLabel()
    lbl.setObjectName("Pill")
    set_pill(lbl, text, tone)
    return lbl


def set_pill(lbl: QLabel, text: str, tone: str) -> None:
    lbl.setText(text)
    set_tone(lbl, tone)
    if lbl.parent() is not None or not text:
        lbl.setVisible(bool(text))


def status_readout(text: str = "", tone: str = "muted") -> QLabel:
    """Pure typographic status readout (zero LED dot, zero pill border)."""
    lbl = QLabel(text)
    lbl.setObjectName("StatusReadout")
    set_tone(lbl, tone)
    if not text:
        lbl.hide()
    return lbl


def group_label(text: str = "") -> QLabel:
    """Small uppercase caption separating groups of controls."""
    lbl = QLabel(text)
    lbl.setObjectName("GroupLabel")
    return lbl


def hint(text: str = "") -> QLabel:
    lbl = QLabel(text)
    lbl.setObjectName("Hint")
    lbl.setWordWrap(True)
    return lbl


def clear_layout(layout: QLayout) -> None:
    """Remove and destroy every widget in a layout. Taking an item out is not enough: the
    widget keeps its parent and stays painted on top of whatever replaces it."""
    while layout.count():
        item = layout.takeAt(0)
        if item is None:
            break
        w = item.widget()
        if w is not None:
            w.setParent(None)
            w.deleteLater()
        elif (nested := item.layout()) is not None:
            clear_layout(nested)


def divider() -> QFrame:
    line = QFrame()
    line.setObjectName("Divider")
    return line


def vdivider() -> QFrame:
    line = QFrame()
    line.setObjectName("VDivider")
    return line


class _CaptionButton(QPushButton):
    """Use literal ampersands for both native layout and paint, keeping plain captions for callers."""

    def __init__(self, caption: str) -> None:
        super().__init__(caption.replace(" & ", " && "))

    def setText(self, text: str) -> None:
        super().setText(text.replace(" & ", " && "))

    def text(self) -> str:
        return super().text().replace(" && ", " & ")


def button(text: str, kind: str = "", slot=None, *, symbol: str = "") -> QPushButton:
    """QPushButton with an optional style kind (PrimaryBtn / DangerBtn / GhostBtn) and click handler."""
    b = _CaptionButton(text) if " & " in text else QPushButton(text)
    if kind:
        b.setObjectName(kind)
    b.setCursor(Qt.CursorShape.PointingHandCursor)
    if symbol:
        icons.decorate(b, symbol)
    if slot is not None:
        b.clicked.connect(lambda _c=False: slot())
    return b


def copy_button(slot) -> QPushButton:
    """Compact copy command for a single field, with a keyboard and screen-reader label."""
    control = button("", "IconBtn", slot=slot, symbol="copy")
    label = tr("common.copy_value")
    control.setAccessibleName(label)
    control.setToolTip(label)
    return control


def row(*items: QWidget | QLayout | int, spacing: int = 8) -> QHBoxLayout:
    """Horizontal row; an int item inserts a stretch with that factor. Ends with a stretch unless one was given."""
    lay = QHBoxLayout()
    lay.setSpacing(spacing)
    for it in items:
        if isinstance(it, int):
            lay.addStretch(it)
        elif isinstance(it, QLayout):
            lay.addLayout(it)
        else:
            lay.addWidget(it)
    if not any(isinstance(it, int) for it in items):
        lay.addStretch(1)
    return lay


class Dialog(QDialog):
    """Modal dialog frame: title, optional subtitle, body, and a bottom button row (built per open, current language).

    The body scrolls and the dialog never grows past the screen it opens on: on a low-DPI or small screen a tall
    dialog used to run off the bottom together with its buttons, with no way to reach them. The button row sits
    outside the scrolling body, so it is always on screen. Subclasses keep adding to `self.body`."""

    def __init__(self, parent: QWidget | None, title: str, subtitle: str = "", width: int = 640) -> None:
        super().__init__(parent)
        self.setWindowTitle(title)
        self.setModal(True)
        self._min_width = width
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)
        self._heading = QFrame()
        self._heading.setObjectName("DialogHeading")
        heading = QVBoxLayout(self._heading)
        heading.setContentsMargins(24, 19, 24, 16)
        heading.setSpacing(6)
        self._lbl_title = QLabel(title)
        self._lbl_title.setObjectName("PageTitle")
        self._lbl_title.setWordWrap(True)
        self._title_row = QHBoxLayout()
        self._title_row.setSpacing(12)
        self._title_row.addWidget(self._lbl_title, 1, Qt.AlignmentFlag.AlignVCenter)
        heading.addLayout(self._title_row)
        if subtitle:
            heading.addWidget(hint(subtitle))
        outer.addWidget(self._heading)
        self._scroll = QScrollArea()
        self._scroll.setWidgetResizable(True)
        self._scroll.setFrameShape(QFrame.Shape.NoFrame)
        self._content = QWidget()
        self.body = QVBoxLayout(self._content)
        self.body.setContentsMargins(24, 18, 24, 20)
        self.body.setSpacing(12)
        self._scroll.setWidget(self._content)
        outer.addWidget(self._scroll, 1)
        self._footer = QWidget()
        self._footer.setObjectName("DialogFooter")
        self.buttons = QHBoxLayout(self._footer)
        self.buttons.setContentsMargins(24, 12, 24, 14)
        self.buttons.setSpacing(8)
        self._footer.setHidden(True)  # finish() shows it
        outer.addWidget(self._footer)

        self._btn_cancel: QPushButton | None = None
        self.resize(width, 10)

    def finish(self, *left: QWidget, ok: QPushButton | None = None, cancel_text: str = "") -> None:
        """Append the button row: `left` widgets, stretch, Cancel/Close, then the primary `ok` button."""
        for w in left:
            self.buttons.addWidget(w)
        self.buttons.addStretch(1)
        self._btn_cancel = button(cancel_text or tr("common.cancel"), slot=self.reject)
        self.buttons.addWidget(self._btn_cancel)
        if ok is not None:
            ok.setDefault(True)
            self.buttons.addWidget(ok)
        self._footer.setHidden(False)
        self.ensurePolished()  # style-sheet fonts first
        content = self._content.sizeHint().width() + self._scroll.verticalScrollBar().sizeHint().width()
        self.resize(max(content, self._footer.sizeHint().width(), self._min_width), self.height())
        self.fit_height()

    def fit_height(self) -> None:
        """Height for the current width, never taller than the screen — what does not fit scrolls. adjustSize()
        underestimates wrapped text and only sees the scroll area; call this again after showing or hiding a text."""
        self._fit_screen()
        width = self.width()
        h = (self.body.totalHeightForWidth(width) if self.body.hasHeightForWidth()
             else self._content.sizeHint().height())
        h += self._heading.heightForWidth(width)
        if not self._footer.isHidden():
            h += self._footer.sizeHint().height()
        self.resize(width, h + 4)
        self._fit_screen()

    def _fit_screen(self) -> None:
        """Shrink to the screen's free area (taskbar excluded), leaving room for the window frame and title bar."""
        scr = self.screen() or QGuiApplication.primaryScreen()
        if scr is None:
            return
        avail = scr.availableGeometry()
        if avail.width() < 640 or avail.height() < 480:
            return
        w, h = min(self.width(), avail.width() - 24), min(self.height(), avail.height() - 64)
        if (w, h) != (self.width(), self.height()):
            self.resize(w, h)

    def showEvent(self, event: QShowEvent) -> None:
        """Sizes set by a subclass (resize(940, 780)…) are checked against the screen here, and the window is moved
        fully onto it: centred over a parent near a screen edge it could open half outside."""
        super().showEvent(event)
        self._fit_screen()
        scr = self.screen() or QGuiApplication.primaryScreen()
        if scr is None:
            return
        avail, geo = scr.availableGeometry(), self.frameGeometry()
        if avail.width() < 640 or avail.height() < 480:
            return
        x = min(max(geo.x(), avail.x()), avail.x() + avail.width() - geo.width())
        y = min(max(geo.y(), avail.y()), avail.y() + avail.height() - geo.height())
        if (x, y) != (geo.x(), geo.y()):
            self.move(x, y)


def run_dialog(dlg: QDialog) -> int:
    """exec() and then free the dialog: a parented dialog otherwise lives (and follows language switches) forever.
    Deletion waits for the event loop, so the caller can still read the dialog's fields right after this returns."""
    try:
        return dlg.exec()
    finally:
        dlg.deleteLater()


class TextResultDialog(Dialog):
    """Read-only monospace result with a Copy button (signatures, certificates, reports)."""

    def __init__(
        self,
        parent: QWidget | None,
        title: str,
        text: str,
        subtitle: str = "",
        width: int = 760,
        actions: tuple[QPushButton, ...] = (),
    ) -> None:
        from contitool.gui.widgets.find_bar import FindBar

        super().__init__(parent, title, subtitle, width)
        self.txt = QPlainTextEdit(text)
        self.find_bar = FindBar(self, lambda: self.txt)
        self._title_row.addWidget(self.find_bar.trigger)
        self.body.addWidget(self.find_bar)
        self.txt.setReadOnly(True)
        self.txt.setFont(mono_font(12))
        self.txt.setMinimumHeight(320)
        self.body.addWidget(self.txt, 1)
        copy = button(tr("common.copy"), slot=lambda: QGuiApplication.clipboard().setText(text), symbol="copy")
        self.finish(copy, *actions, cancel_text=tr("common.close"))
        self.resize(width, 560)
