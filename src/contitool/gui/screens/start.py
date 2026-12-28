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

    def enterEvent(self, event) -> None:
        super().enterEvent(event)
        self.hovered.emit(self.target.code)

    def leaveEvent(self, event) -> None:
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

    def preferred_width(self) -> int:
        """Reserve room for a translated name, the icon and the ECU address."""
        self.ensurePolished()
        title = max(label.fontMetrics().horizontalAdvance(label.text()) for label in (self.lbl_name, self.lbl_meta))
        return self._side_width() + title

    def _side_width(self) -> int:
        layout = self.layout()
        assert layout is not None
        margins = layout.contentsMargins()
        icon_and_id = self.symbol.sizeHint().width() + self.address.minimumWidth()
        return margins.left() + margins.right() + 2 * layout.spacing() + icon_and_id + 4

    def fit_labels(self, width: int) -> None:
        # QPushButton ignores the height-for-width of a layout placed inside it.
        available = max(1, width - self._side_width())
        height = 14
        for label in (self.lbl_name, self.lbl_meta):
            wraps = label.fontMetrics().horizontalAdvance(label.text()) > available
            label.setMinimumHeight(0)
            label.setWordWrap(wraps)
            if wraps:
                label.setMinimumHeight(label.heightForWidth(available))
            height += label.minimumSizeHint().height()
        self.setMinimumHeight(max(52, height))


class _RecentRow(QPushButton):
    def __init__(self, folder: Path) -> None:
        super().__init__()
        self.setObjectName("RecentRow")
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setToolTip(str(folder))
        self.setAccessibleName(tr("ui.start.open_recent", folder=folder))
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

    scan_bus_requested = Signal(str)  # target_kind ("all", "j533", "fpke", "bcm", "mrr", "elv", "rvc")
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
        self.scroll_area = QScrollArea()
        self.scroll_area.setWidgetResizable(True)
        self.scroll_area.setFrameShape(QFrame.Shape.NoFrame)
        root.addWidget(self.scroll_area)

        canvas = QWidget()
        canvas.setObjectName("PageCanvas")
        self.scroll_area.setWidget(canvas)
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
        self._picker = picker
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
            "all": tr("ui.start.read_ecu"),
            "j533": tr("ui.start.read_19_j533"),
            "fpke": tr("ui.start.read_17_cluster"),
            "bcm": tr("common.read_09_bcm"),
            "mrr": tr("ui.start.read_13_radar"),
            "elv": tr("common.read_2b_elv"),
            "rvc": tr("ui.rear_camera.read"),
        }
        self.btn_scan.setText(tr("ui.start.scan_bus"))
        self.btn_scan.setVisible(scan)
        self.btn_read.setText(read_map[target.code])
        self.btn_read.setVisible(not scan)
        self.btn_restore.setVisible(target.code in ("all", "j533"))
        if self._target_kind == "bcm":
            read_tip = tr("ui.start.check_uds_link_read_passport_status_ffb")
        elif self._target_kind == "mrr":
            read_tip = tr("ui.start.check_uds_link_read_cp_patch_status")
        elif self._target_kind == "elv":
            read_tip = tr("ui.start.check_link_read_passport_32_kb_data")
        else:
            read_tip = ""
        next_step = ""
        if self._conn is not None and not self._conn.ready:
            next_step = tr("ui.start.adapter_setup_will_open_first")
        self.btn_scan.setToolTip(next_step)
        self.btn_read.setToolTip("\n".join(filter(None, (next_step, read_tip))))
        self.lbl_proto.setText(target.protocol)
        if scan:
            message = tr("ui.start.scan_via_j533_gateway")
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
        self.lbl_title.setText(tr("common.select_ecu"))
        for card in self._target_cards.values():
            card.retranslate_ui()
        choices = self._picker.layout()
        assert choices is not None
        margins = choices.contentsMargins()
        preferred = max(card.preferred_width() for card in self._target_cards.values())
        padding = margins.left() + margins.right()
        width = max(294, min(preferred + padding, self._picker.maximumWidth()))
        self._picker.setMinimumWidth(width)
        for card in self._target_cards.values():
            card.fit_labels(width - padding)
        self.vehicle.retranslate_ui()
        self._update_action_labels()
        self.btn_wiring.setText(tr("ui.start.wiring_diagrams"))
        self.btn_wiring.setToolTip(tr("ui.start.t20_t18_t4_pinouts"))
        self.btn_restore.setText(tr("ui.start.restore_j533"))
        self.btn_restore.setToolTip(
            tr("ui.start.write_saved_j533_backup_ecu")
        )
        self.lbl_files_title.setText(tr("ui.start.local_dumps"))
        self.lbl_files_sub.setText(tr("ui.start.drop_folder_bin_files_here"))
        self.btn_folder.setText(tr("ui.start.open_folder"))
        self.btn_files.setText(tr("ui.start.choose_files"))
        self.lbl_recent.setText(tr("ui.start.recent_ecus"))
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
