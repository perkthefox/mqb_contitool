"""Choose an ECU and its connection, or continue with a saved session."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QDragEnterEvent, QDragLeaveEvent, QDropEvent
from PySide6.QtWidgets import (
    QButtonGroup,
    QFrame,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)

from contitool.gui import icons, motion, theme
from contitool.gui.connection import CanConnection
from contitool.gui.recent import summarize_recent_folder as _summarize_recent_folder
from contitool.gui.targets import BY_CODE, TARGETS, Target
from contitool.gui.widgets.labels import PathLabel
from contitool.gui.widgets.page import button, clear_layout, hint, row, vdivider
from contitool.gui.widgets.vehicle_map import VehicleMap
from contitool.gui.workspace import recent_folders
from contitool.i18n import subscribe_lang_change, tr


class _TargetButton(QPushButton):
    """One route in the exclusive group. Clicking it must never start an operation."""

    hovered = Signal(str)

    def __init__(self, target: Target) -> None:
        super().__init__()
        self.target = target
        self.setObjectName("TargetButton")
        self.setCheckable(True)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        self.setMinimumHeight(52)

        layout = QHBoxLayout(self)
        layout.setContentsMargins(15, 5, 15, 5)
        layout.setSpacing(14)
        self.symbol = QLabel()
        layout.addWidget(self.symbol)
        labels = QVBoxLayout()
        labels.setSpacing(2)
        labels.setAlignment(Qt.AlignmentFlag.AlignVCenter)
        self.lbl_name = QLabel()
        self.lbl_name.setObjectName("TargetTitle")
        self.lbl_meta = QLabel()
        self.lbl_meta.setObjectName("TargetDetail")
        labels.addWidget(self.lbl_name)
        labels.addWidget(self.lbl_meta)
        layout.addLayout(labels, 1)
        self.address = QLabel(target.address)
        self.address.setFont(theme.mono_font(13, bold=True))
        self.address.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.address.setMinimumWidth(28)
        layout.addWidget(self.address)
        self.toggled.connect(self._mark_selected)
        self._mark_selected(False)

    def enterEvent(self, event) -> None:  # noqa: ANN001, N802
        super().enterEvent(event)
        self.hovered.emit(self.target.code)

    def leaveEvent(self, event) -> None:  # noqa: ANN001, N802
        super().leaveEvent(event)
        self.hovered.emit("")

    def _mark_selected(self, selected: bool) -> None:
        ink = theme.ACCENT_TEXT if selected else theme.TEXT_MUTED
        self.symbol.setPixmap(icons.pixmap(self.target.symbol, ink, 23))
        if self.target.address:
            theme.set_tone(self.address, "info" if selected else "muted")
        else:
            self.address.setPixmap(icons.pixmap("check", ink, 17) if selected else icons.pixmap("next", ink, 15))

    def retranslate_ui(self) -> None:
        target = self.target
        self.lbl_name.setText(target.title)
        self.lbl_meta.setText(target.description)
        self.setAccessibleName(f"{target.address} {target.title} {target.description}".strip())
        self.setToolTip(target.protocol)


class _RecentRow(QPushButton):
    def __init__(self, folder: Path) -> None:
        super().__init__()
        self.setObjectName("RecentRow")
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setToolTip(str(folder))
        self.setAccessibleName(tr(f"Открыть {folder}", f"Open {folder}"))
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        self.setFixedHeight(45)
        meta = _summarize_recent_folder(folder)
        layout = QHBoxLayout(self)
        layout.setContentsMargins(10, 4, 12, 4)
        layout.setSpacing(15)
        address = QLabel(meta["addr"])
        address.setObjectName("AddrBadge")
        address.setFont(theme.mono_font(12, bold=True))
        address.setAlignment(Qt.AlignmentFlag.AlignCenter)
        address.setFixedWidth(44)
        layout.addWidget(address, 0, Qt.AlignmentFlag.AlignVCenter)
        for key, strength in (("title", 4), ("subtitle", 5)):
            label = PathLabel()
            label.setFont(theme.mono_font(13 if key == "title" else 12, bold=key == "title"))
            label.set_path(meta[key])
            if key == "subtitle":
                theme.set_tone(label, "muted")
            layout.addWidget(label, strength)
        for tag in meta["tags"]:
            mark = QLabel(tag)
            mark.setObjectName("DumpTag")
            mark.setFont(theme.mono_font(11))
            layout.addWidget(mark, 0, Qt.AlignmentFlag.AlignVCenter)
        date = QLabel(meta["when"])
        theme.set_tone(date, "muted")
        layout.addWidget(date)
        arrow = QLabel()
        arrow.setPixmap(icons.pixmap("next", theme.TEXT_MUTED, 15))
        layout.addWidget(arrow)


class StartScreen(QWidget):
    """Entry points for live diagnosis, backup recovery and offline work."""

    scan_bus_requested = Signal(str)  # target_kind ("all", "j533", "fpke", "bcm", "mrr", "elv")
    read_can_requested = Signal()
    restore_requested = Signal()
    open_files_requested = Signal()
    open_folder_requested = Signal(str)  # "" = ask for a folder
    files_dropped = Signal(list)  # list[Path]
    wiring_requested = Signal()
    connection_requested = Signal()

    def __init__(self, conn: CanConnection | None = None, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setAcceptDrops(True)
        self._target_kind = "all"
        self._conn = conn
        root = QVBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        self.scroll = QScrollArea()
        self.scroll.setWidgetResizable(True)
        self.scroll.setFrameShape(QFrame.Shape.NoFrame)
        root.addWidget(self.scroll)

        canvas = QWidget()
        canvas.setObjectName("PageCanvas")
        self.scroll.setWidget(canvas)
        outer = QHBoxLayout(canvas)
        outer.setContentsMargins(30, 18, 30, 14)
        column = QWidget()
        column.setMaximumWidth(1160)
        outer.addWidget(column, 1)
        self.body = QVBoxLayout(column)
        self.body.setContentsMargins(0, 0, 0, 0)
        self.body.setSpacing(18)

        self.lbl_title = QLabel()
        self.lbl_title.setObjectName("StartTitle")
        self.btn_wiring = button("", "GhostBtn", slot=self.wiring_requested.emit, symbol="book")
        self.btn_restore = button("", "GhostBtn", slot=self.restore_requested.emit, symbol="history")
        self.body.addLayout(row(self.lbl_title, 1, self.btn_restore, self.btn_wiring, spacing=14))
        self.body.addWidget(self._build_selector(), 6)
        self.body.addWidget(self._build_files())
        self.body.addWidget(self._build_recent())
        self.body.addStretch(1)

        self.set_target_kind("all")
        if self._conn is not None:
            self._conn.changed.connect(self._update_action_labels)
        self._unsub = subscribe_lang_change(lambda _l: self.retranslate_ui())
        self.destroyed.connect(lambda *_a, u=self._unsub: u())
        self.retranslate_ui()

    def _build_selector(self) -> QWidget:
        panel = QFrame()
        panel.setObjectName("Selector")
        panel.setMaximumHeight(490)
        layout = QHBoxLayout(panel)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        picker = QWidget()
        picker.setMinimumWidth(294)
        picker.setMaximumWidth(345)
        group = QButtonGroup(self)
        self._target_cards: dict[str, _TargetButton] = {}
        choices = QVBoxLayout(picker)
        choices.setContentsMargins(11, 11, 11, 11)
        choices.setSpacing(3)
        for target in TARGETS:
            control = _TargetButton(target)
            group.addButton(control)
            control.clicked.connect(lambda _checked=False, key=target.code: self.set_target_kind(key))
            self._target_cards[target.code] = control
            choices.addWidget(control, 1)
        self.selection = motion.Selection(picker)
        layout.addWidget(picker, 31)
        layout.addWidget(vdivider())

        detail = QVBoxLayout()
        detail.setContentsMargins(0, 0, 0, 0)
        detail.setSpacing(0)
        self.vehicle = VehicleMap()
        self.vehicle.selected.connect(self.set_target_kind)
        self.vehicle.previewed.connect(self._preview_target)
        for control in self._target_cards.values():
            control.hovered.connect(self.vehicle.preview)
        self.diagram = self.vehicle.topology
        detail.addWidget(self.vehicle, 1)
        footer = QFrame()
        footer.setObjectName("TargetActions")
        actions = QHBoxLayout(footer)
        actions.setContentsMargins(22, 16, 20, 16)
        actions.setSpacing(12)
        summary = QVBoxLayout()
        summary.setSpacing(4)
        self.lbl_sub = QLabel()
        self.lbl_sub.setObjectName("ActionSummary")
        self.lbl_proto = hint()
        summary.addWidget(self.lbl_sub)
        summary.addWidget(self.lbl_proto)
        actions.addLayout(summary, 1)
        self.btn_scan = button("", "PrimaryBtn", slot=lambda: self.scan_bus_requested.emit("all"), symbol="scan")
        self.btn_read = button("", "PrimaryBtn", slot=self.read_can_requested.emit, symbol="download")
        for b in (self.btn_scan, self.btn_read):
            actions.addWidget(b)
        detail.addWidget(footer)
        layout.addLayout(detail, 69)
        return panel

    def _build_files(self) -> QWidget:
        self.drop_strip = QFrame()
        self.drop_strip.setObjectName("DropStrip")
        layout = QHBoxLayout(self.drop_strip)
        layout.setContentsMargins(20, 15, 18, 15)
        layout.setSpacing(12)
        folder = QLabel()
        folder.setPixmap(icons.pixmap("folder", theme.INFO, 26))
        layout.addWidget(folder)
        captions = QVBoxLayout()
        captions.setSpacing(4)
        self.lbl_files_title = QLabel()
        self.lbl_files_title.setObjectName("SectionTitle")
        self.lbl_files_sub = hint()
        captions.addWidget(self.lbl_files_title)
        captions.addWidget(self.lbl_files_sub)
        layout.addLayout(captions, 1)
        self.btn_folder = button("", slot=lambda: self.open_folder_requested.emit(""))
        self.btn_files = button("", slot=self.open_files_requested.emit)
        for b in (self.btn_folder, self.btn_files):
            layout.addWidget(b)
        return self.drop_strip

    def _build_recent(self) -> QWidget:
        self.recent_wrap = QWidget()
        layout = QVBoxLayout(self.recent_wrap)
        layout.setContentsMargins(0, 4, 0, 0)
        layout.setSpacing(6)
        self.lbl_recent = QLabel()
        self.lbl_recent.setObjectName("SectionTitle")
        layout.addWidget(self.lbl_recent)
        self.recent_list = QVBoxLayout()
        self.recent_list.setSpacing(0)
        layout.addLayout(self.recent_list)
        return self.recent_wrap

    def _preview_target(self, code: str) -> None:
        for key, btn in self._target_cards.items():
            theme.set_tone(btn, "info" if key == code and key != "all" else "")

    def set_target_kind(self, code: str) -> None:
        self._target_kind = code if code in BY_CODE else "all"
        control = self._target_cards[self._target_kind]
        control.setChecked(True)
        self.selection.follow(control)
        self.vehicle.set_mode(self._target_kind)
        self._update_action_labels()

    def selected_target_kind(self) -> str:
        return self._target_kind

    def set_busy(self, busy: bool) -> None:
        for btn in (self.btn_scan, self.btn_read, self.btn_restore, self.btn_folder, self.btn_files):
            btn.setEnabled(not busy)
        self.recent_wrap.setEnabled(not busy)
        self.setAcceptDrops(not busy)

    def _update_action_labels(self) -> None:
        target = BY_CODE[self._target_kind]
        scan = target.code == "all"
        read_map = {
            "all": tr("Считать блок", "Read ECU"),
            "j533": tr("Считать 19 J533", "Read 19 J533"),
            "fpke": tr("Считать панель 17", "Read 17 Cluster"),
            "bcm": tr("Считать 09 BCM", "Read 09 BCM"),
            "mrr": tr("Считать радар 13", "Read 13 Radar"),
            "elv": tr("Считать 2B ELV", "Read 2B ELV"),
        }
        self.btn_scan.setText(tr("Сканировать шину", "Scan CAN bus"))
        self.btn_scan.setVisible(scan)
        self.btn_read.setText(read_map[target.code])
        self.btn_read.setVisible(not scan)
        self.btn_restore.setVisible(target.code in ("all", "j533"))
        if self._target_kind == "bcm":
            read_tip = tr(
                "Проверить связь по UDS, считать паспорт, статус, радиоключи FFB и ошибки DTC и открыть 09 BCM",
                "Check UDS link, read passport, status, FFB remote keys & DTCs, and open 09 BCM",
            )
        elif self._target_kind == "mrr":
            read_tip = tr(
                "Проверить связь по UDS, считать статус CP (7 точек Code Flash), ключи IKA/GFA (DFLASH0) и ошибки DTC радара 13 ACC",
                "Check UDS link, read CP patch status (7 Code Flash sites), IKA/GFA keys (DFLASH0), and DTCs for 13 ACC Radar",
            )
        elif self._target_kind == "elv":
            read_tip = tr(
                "Проверить связь, считать паспорт, 32 КБ Data Flash (VIN, ключ иммо, IDp/IDac) и ошибки 2B ELV",
                "Check link, read passport, 32 KB Data Flash (VIN, immo key, IDp/IDac), and 2B ELV fault codes",
            )
        else:
            read_tip = ""
        next_step = ""
        if self._conn is not None and not self._conn.ready:
            next_step = tr("Сначала откроется настройка адаптера.", "Adapter setup will open first.")
        self.btn_scan.setToolTip(next_step)
        self.btn_read.setToolTip("\n".join(filter(None, (next_step, read_tip))))
        self.lbl_proto.setText(target.protocol)
        if scan:
            message = tr("Поиск блоков через J533", "Scan via J533 gateway")
        else:
            message = target.family
        self.lbl_sub.setText(message)

    def refresh_recent(self) -> None:
        clear_layout(self.recent_list)
        folders = recent_folders()[:5]
        self.recent_wrap.setVisible(bool(folders))
        for folder in folders:
            entry = _RecentRow(folder)
            entry.clicked.connect(lambda _checked=False, f=folder: self.open_folder_requested.emit(str(f)))
            self.recent_list.addWidget(entry)

    def retranslate_ui(self) -> None:
        self.lbl_title.setText(tr("Выбор блока", "Select an ECU"))
        for card in self._target_cards.values():
            card.retranslate_ui()
        self.vehicle.retranslate_ui()
        self._update_action_labels()
        self.btn_wiring.setText(tr("Схемы подключения", "Wiring diagrams"))
        self.btn_wiring.setToolTip(tr("Распиновка T20, T18 и T4", "T20, T18 and T4 pinouts"))
        self.btn_restore.setText(tr("Восстановить J533…", "Restore J533…"))
        self.btn_restore.setToolTip(
            tr("Записать сохранённый бэкап J533 в блок", "Write a saved J533 backup to the ECU")
        )
        self.lbl_files_title.setText(tr("Локальные дампы", "Local dumps"))
        self.lbl_files_sub.setText(tr("Перетащите папку или файлы .bin в окно", "Drop a folder or .bin files here"))
        self.btn_folder.setText(tr("Открыть папку…", "Open folder…"))
        self.btn_files.setText(tr("Выбрать файлы…", "Choose files…"))
        self.lbl_recent.setText(tr("Недавние блоки", "Recent ECUs"))
        self.refresh_recent()

    def _set_drop_highlight(self, active: bool) -> None:
        if self.drop_strip.property("drag") == active:
            return
        self.drop_strip.setProperty("drag", active)
        self.drop_strip.style().unpolish(self.drop_strip)
        self.drop_strip.style().polish(self.drop_strip)

    def dragEnterEvent(self, event: QDragEnterEvent) -> None:
        if any(url.isLocalFile() for url in event.mimeData().urls()):
            self._set_drop_highlight(True)
            event.acceptProposedAction()

    def dragLeaveEvent(self, _event: QDragLeaveEvent) -> None:
        self._set_drop_highlight(False)

    def dropEvent(self, event: QDropEvent) -> None:
        self._set_drop_highlight(False)
        paths = [Path(u.toLocalFile()) for u in event.mimeData().urls() if u.toLocalFile()]
        if paths:
            self.files_dropped.emit(paths)
            event.acceptProposedAction()
