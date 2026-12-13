"""Selectable scan results. The tree represents the last scan, never a polling loop."""

from __future__ import annotations

from PySide6.QtCore import QPointF, Qt, Signal
from PySide6.QtGui import QColor, QPainter, QPainterPath, QPen
from PySide6.QtWidgets import (
    QButtonGroup,
    QFrame,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QVBoxLayout,
)

from contitool.can.ecus import BusScanResult, DiscoveredEcu
from contitool.gui import icons, theme
from contitool.gui.widgets.labels import PathLabel
from contitool.gui.widgets.page import hint
from contitool.i18n import tr


class _Node(QPushButton):
    def __init__(self, ecu: DiscoveredEcu) -> None:
        super().__init__()
        self.setObjectName("BusNode")
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setCheckable(True)
        self.setMinimumHeight(66)
        detail = ecu.display_name
        self.setAccessibleName(f"{ecu.diag_addr} {detail} {ecu.part_number}")
        self.setToolTip(ecu.unsupported_reason or ecu.localized_support_warning or ecu.access_summary)
        line = QHBoxLayout(self)
        line.setContentsMargins(11, 6, 10, 6)
        line.setSpacing(12)
        number = QLabel(ecu.diag_addr)
        number.setFont(theme.mono_font(15, bold=True))
        theme.set_tone(number, "info")
        line.addWidget(number)
        stack = QVBoxLayout()
        stack.setSpacing(4)
        stack.setAlignment(Qt.AlignmentFlag.AlignVCenter)
        title = PathLabel()
        title.setObjectName("FieldLabel")
        title.set_path(detail)
        part = PathLabel()
        part.setFont(theme.mono_font(12))
        theme.set_tone(part, "muted")
        part.set_path(ecu.part_number)
        stack.addWidget(title)
        stack.addWidget(part)
        line.addLayout(stack, 1)
        if ecu.unsupported_reason or ecu.support_warning or ecu.in_fbl:
            warning = QLabel()
            warning.setPixmap(icons.pixmap("alert", theme.ERR if ecu.unsupported_reason else theme.WARN, 17))
            line.addWidget(warning)


class ScanTree(QFrame):
    """Anchor the branch lines at each button, including at non-integer display scales."""

    selected = Signal(int)

    def __init__(self, result: BusScanResult, selected: int) -> None:
        super().__init__()
        self.setObjectName("ScanTree")
        self.nodes: list[_Node] = []
        self._gateway = result.topology == "gateway" and result.gateway is not None
        rows = QVBoxLayout(self)
        rows.setContentsMargins(14, 14, 14, 14)
        rows.setSpacing(8)
        host = QHBoxLayout()
        host.setContentsMargins(8, 1, 0, 10)
        self.plug = QLabel()
        self.plug.setPixmap(icons.pixmap("plug", theme.TEXT_SECONDARY, 22))
        host.addWidget(self.plug)
        iface = result.interface.upper() if result.interface else "CAN"
        host.addWidget(hint(f"{iface}   ·   " + tr("common.500_kbit_s")), 1)
        rows.addLayout(host)
        group = QButtonGroup(self)
        for i, ecu in enumerate(result.ecus):
            control = _Node(ecu)
            group.addButton(control, i)
            indent = 36 if self._gateway and ecu is not result.gateway else 0
            branch = QHBoxLayout()
            branch.setContentsMargins(indent, 0, 0, 0)
            branch.addWidget(control)
            rows.addLayout(branch)
            self.nodes.append(control)
        self.nodes[selected].setChecked(True)
        group.idClicked.connect(self.selected.emit)
        rows.addStretch(1)

    def paintEvent(self, event) -> None:
        super().paintEvent(event)
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.setPen(QPen(QColor(theme.BORDER_STRONG), 1.5))
        x = self.plug.geometry().center().x() + 0.5
        previous = self.plug.geometry().bottom() + 4
        for i, b in enumerate(self.nodes):
            rect = b.geometry()
            if self._gateway and i:
                mid = rect.center().y() + 0.5
                path = QPainterPath(QPointF(x, previous))
                path.lineTo(x, mid - 8)
                path.quadTo(x, mid, x + 8, mid)
                path.lineTo(rect.left(), mid)
                p.drawPath(path)
                previous = mid - 8
            else:
                p.drawLine(QPointF(x, previous), QPointF(x, rect.top()))
                previous = rect.bottom()
        p.end()
