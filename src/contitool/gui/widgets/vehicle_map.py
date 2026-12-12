"""An address selector over a vehicle illustration, never a live connection indicator."""

from __future__ import annotations

from dataclasses import dataclass

from PySide6.QtCore import QEvent, QPointF, QRectF, Qt, Signal
from PySide6.QtGui import (
    QColor,
    QLinearGradient,
    QPainter,
    QPainterPath,
    QPen,
    QPixmap,
    QRadialGradient,
)
from PySide6.QtWidgets import QPushButton, QSizePolicy, QWidget

from contitool.gui import icons, motion, theme
from contitool.gui.targets import BY_CODE
from contitool.i18n import tr


@dataclass(frozen=True)
class _Marker:
    # The leader touches the illustration at (x, y). The label stays in a
    # margin so text can grow independently of the size of the vehicle.
    x: float
    y: float
    label_x: float
    top: bool
    short_name: str


_MARKERS = {
    "j533": _Marker(0.46, 0.48, 0.17, True, "J533"),
    "fpke": _Marker(0.49, 0.30, 0.49, True, "FPK_E / Kombi"),
    "bcm": _Marker(0.64, 0.70, 0.77, False, "BCM"),
    "mrr": _Marker(0.085, 0.69, 0.19, False, "ACC"),
    "elv": _Marker(0.55, 0.40, 0.83, True, "ELV"),
}


class VehicleMap(QWidget):
    """Use one coordinate transform for the image, its leaders and hit targets."""

    selected = Signal(str)
    previewed = Signal(str)

    def __init__(self) -> None:
        super().__init__()
        self.setMinimumSize(360, 232)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        self._vehicle = QPixmap(str(theme.ASSETS / "vehicle.webp"))
        self._mode = "all"
        self._hover = ""
        self.trace = motion.transition(self, 245)
        self.trace.setStartValue(0.0)
        self.trace.setEndValue(1.0)
        self.trace.valueChanged.connect(self._trace_frame)
        self.topology = QWidget(self)
        self._focus_label = QPushButton(self)
        self._focus_label.setCursor(Qt.CursorShape.PointingHandCursor)
        self._focus_label.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        self._focus_label.clicked.connect(lambda: self.selected.emit("all"))
        icons.decorate(self._focus_label, "close", size=13, color=theme.ACCENT_TEXT)
        self._focus_label.setObjectName("FocusAddress")
        self._focus_label.hide()
        self._buttons: dict[str, QPushButton] = {}
        for code, pin in _MARKERS.items():
            target = BY_CODE[code]
            b = QPushButton(f"{target.address}   {pin.short_name}", self.topology)
            b.setObjectName("MapAddress")
            b.setCursor(Qt.CursorShape.PointingHandCursor)
            # Keyboard users already have the full, labelled selection group.
            b.setFocusPolicy(Qt.FocusPolicy.NoFocus)
            b.clicked.connect(lambda _checked=False, key=code: self.selected.emit(key))
            b.installEventFilter(self)
            self._buttons[code] = b
        self.retranslate_ui()

    def retranslate_ui(self) -> None:
        self.setAccessibleName(tr("Схема выбора блоков MQB", "MQB ECU selector"))
        self.setToolTip(
            tr(
                "Нажмите на адрес, чтобы выбрать блок. Расположение меток условное.",
                "Select an address to choose an ECU. Positions are illustrative.",
            )
        )
        self._focus_label.setToolTip(tr("Вернуться ко всей шине", "Return to the full CAN bus"))
        for code, b in self._buttons.items():
            target = BY_CODE[code]
            b.setAccessibleName(f"{target.address} {target.title}")
            b.setToolTip(f"{target.title}  ·  {target.family}\n{target.protocol}")
            b.adjustSize()
        self._place_buttons()

    def eventFilter(self, obj, event: QEvent) -> bool:
        if event.type() in (QEvent.Type.Enter, QEvent.Type.Leave):
            key = next((k for k, b in self._buttons.items() if b is obj), "")
            self.preview(key if event.type() == QEvent.Type.Enter else "")
        return False

    def preview(self, code: str) -> None:
        if self._mode != "all" or code == self._hover:
            return
        if self._hover in self._buttons:
            theme.set_tone(self._buttons[self._hover], "")
        self._hover = code
        if code in self._buttons:
            theme.set_tone(self._buttons[code], "info")
        self.previewed.emit(code)
        self.update()

    def _trace_frame(self, _progress: float) -> None:
        self.update()

    def set_mode(self, code: str) -> None:
        changed = code != self._mode
        if changed:
            self.preview("")
        self._mode = code
        self.topology.setVisible(code == "all")
        self._focus_label.setVisible(code != "all")
        if code != "all":
            target = BY_CODE[code]
            self._focus_label.setText(f"{target.address}   {target.family}")
            self._focus_label.adjustSize()
        self._place_buttons()
        if changed:
            self.trace.stop()
            if motion.enabled(self):
                self.trace.start()
        self.update()

    def _place_buttons(self) -> None:
        self.topology.setGeometry(self.rect())
        for code, b in self._buttons.items():
            pin = _MARKERS[code]
            if code == self._mode:
                b = self._focus_label
            x = round(self.width() * pin.label_x - b.width() / 2)
            y = 12 if pin.top else self.height() - b.height() - 12
            b.move(x, y)

    def resizeEvent(self, event) -> None:
        super().resizeEvent(event)
        self._place_buttons()

    def paintEvent(self, event) -> None:
        w, h = self.width(), self.height()
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.setRenderHint(QPainter.RenderHint.SmoothPixmapTransform)
        # Recessed drafting surface. The grid fades out before reaching text.
        bg = QRadialGradient(QPointF(w * 0.5, h * 0.53), w * 0.56)
        bg.setColorAt(0, QColor(theme.MAP_GROUND))
        bg.setColorAt(1, QColor(theme.BG_SIDEBAR))
        surface = QPainterPath()
        surface.addRoundedRect(QRectF(-14, 0, w + 14, h + 14), 13, 13)
        p.setClipPath(surface)
        p.fillRect(self.rect(), bg)
        p.setPen(QPen(QColor(226, 225, 222, 29), 1.2))
        p.drawPoints([QPointF(x, y) for y in range(14, h, 18) for x in range(14, w, 18)])
        ratio = self._vehicle.width() / max(1, self._vehicle.height())
        car_width = min(w * 0.86, (h - 88) * ratio)
        car_height = car_width / max(0.1, ratio)
        rect = QRectF((w - car_width) / 2, (h - car_height) / 2, car_width, car_height)
        if not self._vehicle.isNull():
            shade = QRadialGradient(QPointF(0, 0), 1)
            shade.setColorAt(0, QColor(3, 3, 4, 176))
            shade.setColorAt(1, QColor(3, 3, 4, 0))
            p.save()
            p.translate(w / 2, rect.bottom() - car_height * 0.08)
            p.scale(car_width * 0.55, car_height * 0.17)
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(shade)
            p.drawEllipse(QPointF(0, 0), 1, 1)
            p.restore()
            p.drawPixmap(rect, self._vehicle, QRectF(self._vehicle.rect()))

        progress = self.trace.currentValue() if self.trace.state() != self.trace.State.Stopped else 1.0
        for code, btn in self._buttons.items():
            if self._mode != "all":
                if code != self._mode:
                    continue
                btn = self._focus_label
            pin = _MARKERS[code]
            x = rect.left() + pin.x * rect.width()
            y = rect.top() + pin.y * rect.height()
            top = btn.geometry().bottom() if pin.top else btn.y()
            start = QPointF(btn.geometry().center().x(), top)
            path = QPainterPath(start)
            bend_y = start.y() + (10 if pin.top else -10)
            path.lineTo(start.x(), bend_y)
            path.lineTo(start.x() + (x - start.x()) * progress, bend_y + (y - bend_y) * progress)
            strong = self._hover == code or self._mode == code
            color = QColor(theme.ACCENT_TEXT if strong else theme.TRACE)
            p.setPen(QPen(QColor(5, 6, 6, 180), 3.2))
            p.drawPath(path)
            ink = QLinearGradient(start, QPointF(x, y))
            ink.setColorAt(0, QColor(theme.MAP_LINE) if not strong else color)
            ink.setColorAt(1, color)
            p.setPen(QPen(ink, 1.8 if strong else 1.15))
            p.drawPath(path)
            if progress < 1:
                p.setPen(Qt.PenStyle.NoPen)
                p.setBrush(color)
                p.drawEllipse(path.currentPosition(), 2.5, 2.5)
            p.setBrush(QColor(theme.BG_INPUT))
            p.setPen(QPen(color, 1.5))
            p.drawEllipse(QPointF(x, y), 6 if strong else 5, 6 if strong else 5)
            p.setBrush(color)
            p.setPen(Qt.PenStyle.NoPen)
            p.drawEllipse(QPointF(x, y), 2.5, 2.5)
            p.setBrush(Qt.BrushStyle.NoBrush)
        p.end()
