"""Top-level navigation. Only the main window changes modes or controls an adapter."""

from __future__ import annotations

from PySide6.QtCore import QSize, Qt, Signal
from PySide6.QtWidgets import (
    QButtonGroup,
    QFrame,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from contitool.gui import icons, theme
from contitool.gui.connection import CanConnection
from contitool.gui.widgets.page import button, vdivider
from contitool.i18n import get_lang, tr

UNIT_LABELS = {
    "j533": "19 J533",
    "fpke": "17 FPK_E",
    "kombi": "17 Kombi",
    "bcm": "09 BCM",
    "mrr": "13 MRR",
    "ars4b": "13 ARS4B",
    "elv": "2B ELV",
}


class LanguageSwitch(QWidget):
    picked = Signal(str)

    def __init__(self) -> None:
        super().__init__()
        self.buttons: dict[str, QPushButton] = {}
        group = QButtonGroup(self)
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        for code, pos, label in (("ru", "left", "Русский"), ("en", "right", "English")):
            b = button(code.upper(), "SegBtn", slot=lambda c=code: self.picked.emit(c))
            b.setAccessibleName(label)
            b.setToolTip(label)
            b.setProperty("pos", pos)
            b.setCheckable(True)
            group.addButton(b)
            layout.addWidget(b)
            self.buttons[code] = b
        self.buttons[get_lang()].setChecked(True)


class AppHeader(QWidget):
    mode_requested = Signal(str)
    unit_requested = Signal(str)

    def __init__(self) -> None:
        super().__init__()
        root = QVBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)
        top = QFrame()
        top.setObjectName("Header")
        layout = QHBoxLayout(top)
        layout.setContentsMargins(22, 0, 22, 0)
        layout.setSpacing(8)
        logo = QLabel()
        logo.setPixmap(theme.build_app_icon().pixmap(QSize(30, 30), 2))
        layout.addWidget(logo)
        wordmark = QLabel("ContiTool")
        wordmark.setObjectName("AppName")
        layout.addWidget(wordmark)
        layout.addSpacing(9)
        line = vdivider()
        line.setFixedHeight(23)
        layout.addWidget(line)
        layout.addSpacing(9)

        self.modes: dict[str, QPushButton] = {}
        group = QButtonGroup(self)
        for key, symbol in (("home", "home"), ("ecu", "grid"), ("bus", "network"), ("terminal", "terminal")):
            b = button("", "TabBtn", slot=lambda k=key: self.mode_requested.emit(k), symbol=symbol)
            b.setCheckable(True)
            group.addButton(b)
            layout.addWidget(b)
            self.modes[key] = b
        self.modes["ecu"].setChecked(True)
        layout.addStretch(1)

        self.adapter = button("", "Chip", symbol="plug")
        self.adapter.setAutoDefault(False)
        layout.addWidget(self.adapter)
        self.settings = button("", "IconBtn", symbol="tune")
        layout.addWidget(self.settings)
        layout.addSpacing(3)
        self.language = LanguageSwitch()
        layout.addWidget(self.language)
        root.addWidget(top)

        # A separate line keeps all seven workspace switches reachable at 940 px.
        self.switcher = QFrame()
        self.switcher.setObjectName("WorkspaceTabs")
        switches = QHBoxLayout(self.switcher)
        switches.setContentsMargins(22, 5, 22, 5)
        switches.setSpacing(6)
        self.units: dict[str, QPushButton] = {}
        for key, title in UNIT_LABELS.items():
            b = button(title, "TabBtn", slot=lambda k=key: self.unit_requested.emit(k))
            b.setCheckable(True)
            switches.addWidget(b)
            self.units[key] = b
        switches.addStretch(1)
        root.addWidget(self.switcher)

    def refresh(
        self, conn: CanConnection, open_units: dict[str, str], active: str, bus_count: int, terminal: bool
    ) -> None:
        self.modes["home"].setVisible(bool(open_units))
        self.modes["home"].setToolTip(tr("Выбор блока", "Select an ECU"))
        self.modes["home"].setAccessibleName(self.modes["home"].toolTip())
        self.modes["bus"].setVisible(bus_count > 0 or active == "bus")
        bus = tr("Шина CAN", "CAN bus")
        self.modes["bus"].setText(f"{bus} ({bus_count})" if bus_count else bus)
        title = tr("Блоки", "ECUs")
        if len(open_units) == 1:
            part = next(iter(open_units.values()))
            title = f"{tr('Блок', 'ECU')} {part}".strip()
        self._unit_title = title
        self.modes["ecu"].setToolTip(title)
        mode = active if active in ("bus", "home") else "ecu"
        self.modes["terminal" if terminal else mode].setChecked(True)
        self.switcher.setVisible(len(open_units) > 1)
        for key, b in self.units.items():
            b.setVisible(key in open_units)
            b.setChecked(active == key)
            b.setToolTip(f"{UNIT_LABELS[key]}  {open_units.get(key, '')}".strip())
        self.language.buttons[get_lang()].setChecked(True)
        self.settings.setAccessibleName(tr("Настройки", "Settings"))
        self.settings.setToolTip(tr("Настройки и обновления", "Settings and updates"))
        self._show_adapter(conn)

    def _show_adapter(self, conn: CanConnection) -> None:
        if conn.port or conn.title or conn.ready:
            full = conn.display()
            status = (
                tr("Адаптер настроен", "Adapter configured")
                if conn.ready
                else tr("Подтвердите схему подключения", "Confirm the wiring")
            )
            icons.decorate(self.adapter, "plug", color=theme.OK if conn.ready else theme.WARN)
            self.adapter.setToolTip(f"{full}\n{status}")
        else:
            full = tr("Выбрать адаптер", "Select adapter")
            icons.decorate(self.adapter, "plug", color=theme.INFO)
            self.adapter.setToolTip(tr("Настроить подключение по CAN", "Configure the CAN connection"))
        self.adapter.setAccessibleName(self.adapter.toolTip())
        self._adapter_name = full
        self._fit_width()

    def _fit_width(self) -> None:
        if not hasattr(self, "_adapter_name"):
            return
        compact = self.width() < 1050 and self.modes["bus"].isVisibleTo(self)
        width = 119 if compact else 182
        compact_unit = compact and self.modes["home"].isVisibleTo(self) and len(self._unit_title) > 6
        self.modes["ecu"].setText(tr("Блок", "ECU") if compact_unit else self._unit_title)
        self.adapter.setText(
            self.adapter.fontMetrics().elidedText(self._adapter_name, Qt.TextElideMode.ElideMiddle, width)
        )
        self.modes["terminal"].setText(tr("Терминал", "Terminal") if compact else tr("CAN-терминал", "CAN terminal"))

    def resizeEvent(self, event) -> None:
        super().resizeEvent(event)
        self._fit_width()
