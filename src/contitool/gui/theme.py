"""ContiTool desktop palette, type and platform drawing primitives."""

from __future__ import annotations

from pathlib import Path
from string import Template
import sys

from PySide6.QtCore import QPointF, QRectF, QSize, Qt
from PySide6.QtGui import (
    QColor,
    QFont,
    QFontDatabase,
    QIcon,
    QPainter,
    QPainterPath,
    QPalette,
    QPen,
    QPixmap,
)
from PySide6.QtWidgets import (
    QAbstractSpinBox,
    QApplication,
    QComboBox,
    QProxyStyle,
    QStyle,
    QStyleFactory,
    QWidget,
)

ASSETS = Path(__file__).with_name("assets")

BG_INPUT = "#0C0C0E"
BG_CHROME = "#131315"
BG_SIDEBAR = "#171719"
BG_WINDOW = "#101012"
BG_SECTION = "#1C1C20"
BG_CONTROL = "#2B2B30"
BG_HEADER = "#232328"
BG_HOVER = "#353539"
BG_SELECTED = "#351F24"
BORDER_SUBTLE = "#252529"
BORDER = "#313136"
BORDER_STRONG = "#44444A"

TEXT = "#F6F5F6"
TEXT_SECONDARY = "#C7C7CF"
TEXT_MUTED = "#A9A7AF"
DISABLED = "#929199"
ACCENT = "#B73743"
ACCENT_HOVER = "#C53E4A"
ON_ACCENT = "#FFFFFF"
ACCENT_TEXT = "#FF9699"
ACTION_EDGE = "#CD5A64"
FIELD_EDGE = "#787881"
TRACE = "#F17479"
FOCUS = "#FFDBD7"
OK = "#A4CF8E"
WARN = "#EEC16F"
ERR = "#FF9686"
INFO = "#C7C7DA"
CAN = "#C7B4F7"

MAP_GROUND = "#33292D"
MAP_LINE = "#C86369"
MAP_FILL = "#251C20"
CURRENT_BORDER = "#BD5961"
PRESSED = "#962B36"
OK_FILL = "#222F1B"
OK_BORDER = "#3E5532"
WARN_FILL = "#302819"
WARN_BORDER = "#5C4825"
ERR_FILL = "#381C21"
ERR_BORDER = "#74383D"
ERR_HOVER = "#56242C"
ERR_DOWN = "#4B2026"

TONES = {"ok": OK, "warn": WARN, "err": ERR, "info": INFO, "muted": TEXT_MUTED, "can": CAN, "accent": ACCENT_TEXT}

_UI_FAMILY: str | None = None
_MONO_FAMILY: str | None = None

_UI_CANDIDATES: tuple[str, ...] = (
    ("SF Pro Text", ".AppleSystemUIFont", "Helvetica Neue", "Arial")
    if sys.platform == "darwin"
    else ("Segoe UI Variable Text", "Segoe UI", "Inter", "Arial")
    if sys.platform == "win32"
    else ("Inter", "Noto Sans", "Ubuntu", "Cantarell", "DejaVu Sans")
)

_MONO_CANDIDATES: tuple[str, ...] = (
    ("SF Mono", "JetBrains Mono", "Menlo", "Monaco")
    if sys.platform == "darwin"
    else ("Cascadia Mono", "JetBrains Mono", "Consolas")
    if sys.platform == "win32"
    else ("JetBrains Mono", "Noto Sans Mono", "Ubuntu Mono", "DejaVu Sans Mono")
)


def _configure_smoothing(font: QFont) -> QFont:
    """Enable high-quality grayscale/subpixel antialiasing and platform-appropriate hinting."""
    font.setStyleStrategy(
        QFont.StyleStrategy.PreferAntialias | QFont.StyleStrategy.PreferQuality
    )
    if sys.platform == "darwin":
        font.setHintingPreference(QFont.HintingPreference.PreferNoHinting)
    elif sys.platform == "win32":
        font.setHintingPreference(QFont.HintingPreference.PreferVerticalHinting)
    else:
        font.setHintingPreference(QFont.HintingPreference.PreferFullHinting)
    return font


def ui_font(px: int = 13, bold: bool = False) -> QFont:
    """Platform UI sans-serif font with explicit antialiasing."""
    global _UI_FAMILY
    if _UI_FAMILY is None:
        available = set(QFontDatabase.families())
        _UI_FAMILY = next(
            (c for c in _UI_CANDIDATES if c in available),
            QFontDatabase.systemFont(QFontDatabase.SystemFont.GeneralFont).family(),
        )
    f = QFont(_UI_FAMILY)
    f.setPixelSize(px)
    if bold:
        f.setWeight(QFont.Weight.DemiBold)
    return _configure_smoothing(f)


def mono_font(px: int = 12, bold: bool = False) -> QFont:
    """Tabular engineering monospace font with explicit antialiasing."""
    global _MONO_FAMILY
    if _MONO_FAMILY is None:
        available = set(QFontDatabase.families())
        _MONO_FAMILY = next(
            (c for c in _MONO_CANDIDATES if c in available),
            QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont).family(),
        )
    f = QFont(_MONO_FAMILY)
    f.setPixelSize(px)
    if bold:
        f.setWeight(QFont.Weight.DemiBold)
    return _configure_smoothing(f)


def set_tone(widget: QWidget, tone: str) -> None:
    """Switch a widget's semantic `tone` property (ok / warn / err / info / muted) and repaint."""
    if widget.property("tone") == tone:
        return
    widget.setProperty("tone", tone)
    widget.style().unpolish(widget)
    widget.style().polish(widget)


class _Style(QProxyStyle):
    """Fusion with crisp antialiased vector check/radio/combo indicators and non-eliding button sizing."""

    _CHECKS = (
        QStyle.PrimitiveElement.PE_IndicatorCheckBox,
        QStyle.PrimitiveElement.PE_IndicatorItemViewItemCheck,
    )

    def sizeFromContents(self, ct, option, size, widget=None) -> QSize:  # noqa: ANN001, N802 (Qt override)
        sz = super().sizeFromContents(ct, option, size, widget)
        if ct == QStyle.ContentsType.CT_PushButton and widget is not None:
            name = widget.objectName()
            if name not in ("LinkBtn", "IconBtn"):
                extra = 4 if name in ("SegBtn", "TabBtn") else (6 if name in ("InlineBtn", "Chip") else 10)
                sz.setWidth(sz.width() + extra)
        return sz

    def drawPrimitive(self, element, option, painter, widget=None) -> None:  # noqa: N802 (Qt override)
        if element == QStyle.PrimitiveElement.PE_IndicatorRadioButton:
            self._draw_radio(option, painter)
            return
        if element in (
            QStyle.PrimitiveElement.PE_IndicatorSpinUp,
            QStyle.PrimitiveElement.PE_IndicatorSpinDown,
        ) and isinstance(widget, QAbstractSpinBox):
            r = QRectF(option.rect)
            c = r.center()
            up = element == QStyle.PrimitiveElement.PE_IndicatorSpinUp
            enabled = bool(option.state & QStyle.StateFlag.State_Enabled)
            hover = bool(option.state & QStyle.StateFlag.State_MouseOver)
            col = TEXT if (enabled and hover) else (TEXT_SECONDARY if enabled else TEXT_MUTED)
            painter.save()
            painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
            painter.setPen(
                QPen(QColor(col), 1.45, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin)
            )
            if up:
                painter.drawPolyline(
                    [QPointF(c.x() - 3.0, c.y() + 1.3), QPointF(c.x(), c.y() - 1.7), QPointF(c.x() + 3.0, c.y() + 1.3)]
                )
            else:
                painter.drawPolyline(
                    [QPointF(c.x() - 3.0, c.y() - 1.3), QPointF(c.x(), c.y() + 1.7), QPointF(c.x() + 3.0, c.y() - 1.3)]
                )
            painter.restore()
            return
        if element == QStyle.PrimitiveElement.PE_IndicatorArrowDown and isinstance(widget, QComboBox):
            r = QRectF(option.rect)
            c = QPointF(r.center().x() - 2.0, r.center().y())
            painter.save()
            painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
            if widget.isEditable():
                painter.setPen(QPen(QColor(BORDER_STRONG), 1.0))
                painter.drawLine(QPointF(r.left() - 3.0, r.top() - 2.0), QPointF(r.left() - 3.0, r.bottom() + 2.0))
            col = TEXT if (widget.isEnabled() and widget.underMouse()) else (TEXT_SECONDARY if widget.isEnabled() else TEXT_MUTED)
            painter.setPen(
                QPen(QColor(col), 1.5, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin)
            )
            painter.drawPolyline([QPointF(c.x() - 4.0, c.y() - 1.8), QPointF(c.x(), c.y() + 2.2), QPointF(c.x() + 4.0, c.y() - 1.8)])
            painter.restore()
            return
        if element not in self._CHECKS:
            super().drawPrimitive(element, option, painter, widget)
            return
        r = QRectF(option.rect)
        side = min(r.width(), r.height(), 16.0) - 1
        box = QRectF(r.x() + 0.5, r.center().y() - side / 2, side, side)
        on = bool(option.state & QStyle.StateFlag.State_On)
        enabled = bool(option.state & QStyle.StateFlag.State_Enabled)
        hover = bool(option.state & QStyle.StateFlag.State_MouseOver)

        painter.save()
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        painter.setOpacity(1.0 if enabled else 0.45)
        border = ACCENT_TEXT if on else (TEXT_SECONDARY if hover else TEXT_MUTED)
        painter.setPen(QPen(QColor(border), 1.1))
        painter.setBrush(QColor(ACCENT if on else BG_INPUT))
        painter.drawRoundedRect(box, 4.0, 4.0)
        if on:
            pen = QPen(QColor(ON_ACCENT), max(1.6, side * 0.13))
            pen.setCapStyle(Qt.PenCapStyle.RoundCap)
            pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
            painter.setPen(pen)
            x, y, s = box.x(), box.y(), box.width()
            painter.drawPolyline(
                [QPointF(x + s * 0.24, y + s * 0.52), QPointF(x + s * 0.43, y + s * 0.70), QPointF(x + s * 0.76, y + s * 0.32)]
            )
        painter.restore()

    @staticmethod
    def _draw_radio(option, painter) -> None:  # noqa: ANN001 (Qt option types)
        r = QRectF(option.rect)
        side = min(r.width(), r.height(), 16.0) - 1
        box = QRectF(r.x() + 0.5, r.center().y() - side / 2, side, side)
        on = bool(option.state & QStyle.StateFlag.State_On)
        hover = bool(option.state & QStyle.StateFlag.State_MouseOver)
        painter.save()
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        painter.setOpacity(1.0 if option.state & QStyle.StateFlag.State_Enabled else 0.45)
        painter.setPen(QPen(QColor(ACCENT_TEXT if on else (TEXT_SECONDARY if hover else TEXT_MUTED)), 1.1))
        painter.setBrush(QColor(ACCENT if on else BG_INPUT))
        painter.drawEllipse(box)
        if on:
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(QColor(ON_ACCENT))
            painter.drawEllipse(box.adjusted(side * 0.3, side * 0.3, -side * 0.3, -side * 0.3))
        painter.restore()


_STYLE: _Style | None = None


def apply_theme(app: QApplication) -> None:
    """Set application-wide defaults once, before the first widget is created."""
    global _STYLE
    if app.property("_contitool_themed"):
        return
    app.setProperty("_contitool_themed", True)
    _STYLE = _Style(QStyleFactory.create("Fusion"))
    app.setStyle(_STYLE)
    pal = QPalette()
    roles = {
        QPalette.ColorRole.Window: BG_WINDOW,
        QPalette.ColorRole.WindowText: TEXT,
        QPalette.ColorRole.Base: BG_INPUT,
        QPalette.ColorRole.AlternateBase: BG_CHROME,
        QPalette.ColorRole.Text: TEXT,
        QPalette.ColorRole.Button: BG_CONTROL,
        QPalette.ColorRole.ButtonText: TEXT,
        QPalette.ColorRole.Highlight: ACCENT,
        QPalette.ColorRole.HighlightedText: ON_ACCENT,
        QPalette.ColorRole.ToolTipBase: BG_HEADER,
        QPalette.ColorRole.ToolTipText: TEXT,
        QPalette.ColorRole.PlaceholderText: TEXT_MUTED,
        QPalette.ColorRole.Link: INFO,
        QPalette.ColorRole.Mid: BORDER,
        QPalette.ColorRole.Dark: BG_CHROME,
    }
    for role, hex_col in roles.items():
        pal.setColor(role, QColor(hex_col))
    for role in (QPalette.ColorRole.Text, QPalette.ColorRole.ButtonText, QPalette.ColorRole.WindowText):
        pal.setColor(QPalette.ColorGroup.Disabled, role, QColor(DISABLED))
    app.setPalette(pal)
    app.setFont(ui_font(13))
    app.setStyleSheet(build_stylesheet())


def build_app_icon() -> QIcon:
    """The open C and its bus node share the same grid at toolbar and application sizes."""
    icon = QIcon()
    for size in (32, 64, 128, 256):
        pix = QPixmap(size, size)
        pix.fill(Qt.GlobalColor.transparent)
        p = QPainter(pix)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.scale(size / 32, size / 32)
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor(ACCENT))
        p.drawRoundedRect(QRectF(1, 1, 30, 30), 8, 8)
        p.setBrush(Qt.BrushStyle.NoBrush)
        pen = QPen(QColor(ON_ACCENT), 2.8, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap)
        p.setPen(pen)
        arc = QPainterPath(QPointF(22.3, 10.1))
        arc.cubicTo(17.2, 4.5, 7.5, 7.9, 7.5, 16)
        arc.cubicTo(7.5, 24.1, 17.2, 27.5, 22.3, 21.9)
        p.drawPath(arc)
        p.drawLine(QPointF(16, 16), QPointF(24.5, 16))
        p.setBrush(QColor(ON_ACCENT))
        p.setPen(Qt.PenStyle.NoPen)
        p.drawEllipse(QPointF(16, 16), 2.8, 2.8)
        p.end()
        icon.addPixmap(pix)
    return icon


def dot_icon(color: str, size: int = 6) -> QIcon:
    """Small antialiased indicator (used sparingly for active hardware connection state)."""
    pix = QPixmap(size * 2, size * 2)
    pix.fill(Qt.GlobalColor.transparent)
    p = QPainter(pix)
    p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
    p.setPen(Qt.PenStyle.NoPen)
    p.setBrush(QColor(color))
    p.drawEllipse(QRectF(size * 0.5, size * 0.5, size, size))
    p.end()
    return QIcon(pix)


def build_stylesheet() -> str:
    """Load rules by responsibility. Missing palette entries fail at startup."""
    colors = {k: v for k, v in globals().items() if k.isupper() and isinstance(v, str)}
    colors["CHEVRON"] = (ASSETS / "chevron.svg").as_posix()
    return "\n".join(
        Template((ASSETS / file).read_text(encoding="utf-8")).substitute(colors)
        for file in ("controls.qss", "workspace.qss", "start.qss")
    )
