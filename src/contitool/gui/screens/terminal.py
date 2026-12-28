"""CAN terminal: send your own CAN frames or UDS requests through the adapter and watch the bus."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import time

from PySide6.QtCore import QAbstractTableModel, QModelIndex, QSettings, QSortFilterProxyModel, Qt, QTimer, Signal
from PySide6.QtGui import QAction, QColor, QGuiApplication, QKeySequence
from PySide6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QButtonGroup,
    QComboBox,
    QFileDialog,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QSizePolicy,
    QStackedWidget,
    QTableView,
    QVBoxLayout,
    QWidget,
)

from contitool.gui import icons, theme
from contitool.gui.can_session import CanSession, TraceRow, parse_hex, parse_id
from contitool.gui.connection import CanConnection, ensure_ready
from contitool.gui.theme import mono_font, set_tone
from contitool.gui.widgets.labels import PathLabel
from contitool.gui.widgets.page import Section, button, hint
from contitool.gui.worker import OperationRunner
from contitool.i18n import subscribe_lang_change, tr
from contitool.report import Failure

BITRATES = (125_000, 250_000, 500_000, 1_000_000)
_HISTORY_MAX = 20


def _uds_presets() -> list[str]:
    return [
        "10 03  # " + tr("ui.terminal.extended_session"),
        "3E 00  # TesterPresent",
        "22 F1 87  # " + tr("common.part_number"),
        "22 F1 89  # " + tr("common.software_version"),
        "22 F1 8C  # " + tr("ui.terminal.serial_number"),
        "22 F1 90  # VIN",
        "22 02 ED  # " + tr("ui.terminal.immo_status_fpk"),
        "22 03 DE  # " + tr("ui.terminal.cp_counter_fpk"),
        "19 02 FF  # " + tr("ui.terminal.trouble_codes_dtc"),
        "14 FF FF FF  # " + tr("ui.terminal.clear_dtcs"),
        "11 02  # " + tr("ui.terminal.ecu_reset"),
    ]


def _frame_presets() -> list[str]:
    return [
        "00 00 03 00  # " + tr("ui.terminal.3c0_ignition_kl15"),
        "00 00 00 00  # " + tr("ui.terminal.3c0_ignition_kl15_off"),
        "07 00 01 00  # " + tr("ui.terminal.5bf_steering_wheel_ok"),
        "02 00 01 00  # " + tr("ui.terminal.5bf_steering_wheel_menu"),
        "02 10 03 AA AA AA AA AA  # " + tr("ui.terminal.uds_10_03_singleframe"),
    ]


class TraceModel(QAbstractTableModel):
    """Everything seen in this session, oldest first. Trimmed in chunks once it grows past CAP."""

    CAP = 20_000

    def __init__(self, parent: Any = None) -> None:
        super().__init__(parent)
        self.rows: list[TraceRow] = []

    @staticmethod
    def headers() -> list[str]:
        return [tr("ui.terminal.time_s"), tr("ui.terminal.type"), "ID", "DLC", tr("ui.terminal.data"), tr("ui.terminal.note")]

    @staticmethod
    def cells(r: TraceRow) -> list[str]:
        kind = {
            "rx": "Rx",
            "tx": "Tx",
            "uds-req": "UDS →",
            "uds-resp": "UDS ←",
            "error": tr("common.error"),
        }[r.kind]
        ident = "" if r.arb_id is None else (f"{r.arb_id:08X}" if r.extended else f"{r.arb_id:03X}")
        dlc = "" if r.kind == "error" else str(len(r.data))
        return [f"{r.t:.3f}", kind, ident, dlc, r.data.hex(" ").upper(), r.note]

    def rowCount(self, parent: QModelIndex = QModelIndex()) -> int:  # noqa: B008, N802 (Qt override)
        return 0 if parent.isValid() else len(self.rows)

    def columnCount(self, parent: QModelIndex = QModelIndex()) -> int:  # noqa: B008, N802 (Qt override)
        return 0 if parent.isValid() else 6

    def headerData(self, section: int, orientation: Qt.Orientation, role: int = Qt.ItemDataRole.DisplayRole) -> Any:  # noqa: N802
        if orientation == Qt.Orientation.Horizontal and role == Qt.ItemDataRole.DisplayRole:
            return self.headers()[section]
        return None

    def data(self, index: QModelIndex, role: int = Qt.ItemDataRole.DisplayRole) -> Any:
        r = self.rows[index.row()]
        col = index.column()
        if role in (Qt.ItemDataRole.DisplayRole, Qt.ItemDataRole.ToolTipRole):
            return self.cells(r)[col]
        if role == Qt.ItemDataRole.ForegroundRole:
            if col == 0:
                return QColor(theme.TEXT_MUTED)
            if r.kind == "error":
                return QColor(theme.ERR)
            if col == 5:
                if r.kind == "uds-resp":
                    return QColor(theme.WARN if r.data[:1] == b"\x7f" else theme.OK)
                return QColor(theme.TEXT_MUTED)
            return QColor({"tx": theme.INFO, "uds-req": theme.CAN, "uds-resp": theme.CAN}.get(r.kind, theme.TEXT))
        if role == Qt.ItemDataRole.TextAlignmentRole and col in (0, 3):
            return int(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        return None

    def append(self, new: list[TraceRow]) -> None:
        first = len(self.rows)
        self.beginInsertRows(QModelIndex(), first, first + len(new) - 1)
        self.rows.extend(new)
        self.endInsertRows()
        if len(self.rows) > self.CAP:
            drop = len(self.rows) - self.CAP + self.CAP // 4
            self.beginRemoveRows(QModelIndex(), 0, drop - 1)
            del self.rows[:drop]
            self.endRemoveRows()

    def clear(self) -> None:
        self.beginResetModel()
        self.rows = []
        self.endResetModel()

    def retranslate(self) -> None:
        self.headerDataChanged.emit(Qt.Orientation.Horizontal, 0, 5)
        if self.rows:
            self.dataChanged.emit(self.index(0, 1), self.index(len(self.rows) - 1, 1))


# The gateway sends this every 0.5 s on Diagnosis CAN; hidden until the user clears the filter
DEFAULT_TRACE_FILTER = "-17F00010"


def parse_id_filter(text: str) -> tuple[set[int], set[int]]:
    """"710, 77A" shows only these IDs; "-17F00010" hides one. Both kinds may be mixed. ValueError on bad input."""
    show: set[int] = set()
    hide: set[int] = set()
    for part in text.replace(";", ",").replace(" ", ",").split(","):
        part = part.strip()
        if not part:
            continue
        (hide if part.startswith("-") else show).add(parse_id(part.lstrip("-"))[0])
    return show, hide


class _IdFilter(QSortFilterProxyModel):
    """Shows only the listed IDs (if any) and hides the excluded ones; errors always stay visible."""

    def __init__(self, parent: Any = None) -> None:
        super().__init__(parent)
        self.show_ids: set[int] = set()
        self.hide_ids: set[int] = set()

    def set_ids(self, show: set[int], hide: set[int]) -> None:
        self.show_ids, self.hide_ids = show, hide
        self.invalidate()

    def filterAcceptsRow(self, source_row: int, _parent: QModelIndex) -> bool:  # noqa: N802 (Qt override)
        r = self.sourceModel().rows[source_row]
        if r.arb_id is None:
            return True
        if r.arb_id in self.hide_ids:
            return False
        return not self.show_ids or r.arb_id in self.show_ids


class TerminalScreen(QWidget):
    """Connection bar, live trace, and a send line for raw frames or UDS requests."""

    problem = Signal(object)  # Failure: the link closed with an error
    adapter_in_use = Signal(bool)

    def __init__(self, conn: CanConnection, runner: OperationRunner, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.conn = conn
        self.runner = runner
        self.session: CanSession | None = None
        self._closing: list[CanSession] = []  # stopped sessions whose thread has not ended yet
        self._state = "off"  # off | connecting | on | err
        self._error = ""
        self._rx = self._tx = 0

        body = QVBoxLayout(self)
        body.setContentsMargins(24, 16, 24, 16)
        body.setSpacing(14)
        body.addWidget(self._build_link_bar())
        body.addWidget(self._build_trace(), 1)
        body.addWidget(self._build_send())

        self._timer = QTimer(self)
        self._timer.setInterval(50)
        self._timer.timeout.connect(self._drain)

        conn.changed.connect(self._refresh_link)
        self._unsub = subscribe_lang_change(lambda _l: self.retranslate_ui())
        self.destroyed.connect(lambda *_a, u=self._unsub: u())
        self.retranslate_ui()

    # ────────────────────────────── layout ──────────────────────────────
    def _build_link_bar(self) -> QWidget:
        bar = QWidget()
        row = QHBoxLayout(bar)
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(12)
        self.btn_connect = button("", "PrimaryBtn", slot=self._on_connect_clicked)
        self.lbl_link = PathLabel()
        self.lbl_link.setObjectName("FieldLabel")
        self.cmb_bitrate = QComboBox()
        saved = int(QSettings().value("terminal/bitrate", 500_000))
        for br in BITRATES:
            self.cmb_bitrate.addItem("", br)
        self.cmb_bitrate.setCurrentIndex(max(0, self.cmb_bitrate.findData(saved)))
        self.cmb_bitrate.currentIndexChanged.connect(
            lambda _i: QSettings().setValue("terminal/bitrate", self.cmb_bitrate.currentData())
        )
        self.lbl_state = QLabel()
        self.lbl_state.setObjectName("StatusReadout")
        self.lbl_counts = QLabel()
        self.lbl_counts.setFont(mono_font(13))
        set_tone(self.lbl_counts, "muted")
        row.addWidget(self.lbl_state)
        row.addWidget(self.lbl_link, 1)
        row.addWidget(self.lbl_counts)
        row.addSpacing(8)
        row.addWidget(self.cmb_bitrate)
        row.addWidget(self.btn_connect)
        return bar

    def _build_trace(self) -> QWidget:
        self.sec_trace = Section()
        self.sec_trace.head.setContentsMargins(18, 10, 18, 8)
        self.sec_trace.body.setSpacing(10)
        self.lbl_filter = QLabel()
        self.lbl_filter.setObjectName("Hint")
        set_tone(self.lbl_filter, "muted")
        self.ed_filter = QLineEdit()
        self.ed_filter.setFixedWidth(190)
        self.lbl_filter.setBuddy(self.ed_filter)
        self.ed_filter.setClearButtonEnabled(True)
        self.ed_filter.textChanged.connect(self._apply_filter)
        self.btn_pause = button("", "GhostBtn")
        self.btn_pause.setCheckable(True)
        self.btn_pause.toggled.connect(self._refresh_pause)
        self.btn_clear = button("", "GhostBtn", slot=self._clear, symbol="trash")
        self.btn_save = button("", "GhostBtn", slot=self._save, symbol="save")
        for w in (self.lbl_filter, self.ed_filter, self.btn_pause, self.btn_clear, self.btn_save):
            self.sec_trace.head.addWidget(w, 0, Qt.AlignmentFlag.AlignVCenter)

        self.model = TraceModel(self)
        self.proxy = _IdFilter(self)
        self.proxy.setSourceModel(self.model)
        self.ed_filter.setText(str(QSettings().value("terminal/filter", DEFAULT_TRACE_FILTER)))
        self.table = QTableView()
        self.table.setModel(self.proxy)
        self.table.setFont(mono_font(12))
        self.table.horizontalHeader().setFont(QApplication.font())
        self.table.verticalHeader().setVisible(False)
        self.table.verticalHeader().setDefaultSectionSize(26)
        self.table.setShowGrid(False)
        self.table.setAlternatingRowColors(True)
        self.table.setWordWrap(False)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        hdr = self.table.horizontalHeader()
        hdr.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        hdr.setStretchLastSection(True)
        for col, width in enumerate((96, 80, 96, 60, 300)):
            self.table.setColumnWidth(col, width)
        hdr.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        copy = QAction(self.table)
        copy.setShortcut(QKeySequence.StandardKey.Copy)
        copy.triggered.connect(self._copy_selection)
        self.table.addAction(copy)
        self.act_hide_id = QAction(self.table)
        self.act_hide_id.triggered.connect(self._hide_selected_id)
        self.table.addAction(self.act_hide_id)
        self.table.setContextMenuPolicy(Qt.ContextMenuPolicy.ActionsContextMenu)
        self.sec_trace.body.setContentsMargins(12, 0, 12, 12)
        self.sec_trace.body.addWidget(self.table, 1)
        self.empty_trace = QWidget(self.table.viewport())
        self.empty_trace.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
        center = QVBoxLayout(self.table.viewport())
        center.addWidget(self.empty_trace, 0, Qt.AlignmentFlag.AlignCenter)
        empty = QVBoxLayout(self.empty_trace)
        empty.setSpacing(8)
        graphic = QLabel()
        graphic.setPixmap(icons.pixmap("wave", theme.INFO, 35))
        self.empty_title = QLabel()
        self.empty_title.setObjectName("SectionTitle")
        self.empty_hint = QLabel()
        self.empty_hint.setObjectName("Hint")
        for label in (graphic, self.empty_title, self.empty_hint):
            empty.addWidget(label, 0, Qt.AlignmentFlag.AlignHCenter)
        self.proxy.rowsInserted.connect(self._refresh_empty)
        self.proxy.rowsRemoved.connect(self._refresh_empty)
        self.proxy.modelReset.connect(self._refresh_empty)
        self.model.rowsInserted.connect(self._refresh_empty)
        self.model.modelReset.connect(self._refresh_empty)
        return self.sec_trace

    def _build_send(self) -> QWidget:
        self.sec_send = Section()
        self.sec_send.body.setSpacing(8)
        row = QHBoxLayout()
        row.setSpacing(8)

        modes = QHBoxLayout()
        modes.setSpacing(0)
        self.btn_mode_frame = QPushButton()
        self.btn_mode_uds = QPushButton()
        group = QButtonGroup(self)
        for b, pos in ((self.btn_mode_frame, "left"), (self.btn_mode_uds, "right")):
            b.setObjectName("SegBtn")
            b.setProperty("pos", pos)
            b.setCheckable(True)
            group.addButton(b)
            modes.addWidget(b)
        self.sec_send.head.addLayout(modes)

        self.pages = QStackedWidget()
        # raw frame: ID + up to 8 bytes
        self.ed_id = self._id_edit("710")
        self.cmb_frame = self._data_combo()
        self.cmb_frame.activated.connect(self._on_frame_preset_activated)
        self.lbl_id = QLabel()
        self.lbl_data_frame = QLabel()
        self.pages.addWidget(self._fields((self.lbl_id, self.ed_id), (self.lbl_data_frame, self.cmb_frame)))
        # UDS request over ISO-TP: target preset, request ID, response ID, service bytes
        self.cmb_target = QComboBox()
        self.cmb_target.addItem("", ("710", "77A"))
        self.cmb_target.addItem("", ("714", "77E"))
        self.cmb_target.addItem("", ("70E", "778"))
        self.cmb_target.addItem("", ("757", "7C1"))
        self.cmb_target.addItem("", ("731", "79B"))
        self.cmb_target.addItem("", ("769", "7D3"))
        self.cmb_target.currentIndexChanged.connect(self._on_target_changed)
        self.ed_tx = self._id_edit("710")
        self.ed_rx = self._id_edit("77A")
        self.cmb_uds = self._data_combo()
        self.lbl_target = QLabel()
        self.lbl_tx, self.lbl_rx, self.lbl_data_uds = QLabel(), QLabel(), QLabel()
        self.pages.addWidget(
            self._fields(
                (self.lbl_target, self.cmb_target), (self.lbl_tx, self.ed_tx),
                (self.lbl_rx, self.ed_rx), (self.lbl_data_uds, self.cmb_uds),
            )
        )
        row.addWidget(self.pages, 1)

        self.btn_send = button("", "PrimaryBtn", slot=self._send, symbol="send")
        self.btn_send.setMinimumWidth(110)
        row.addWidget(self.btn_send, 0, Qt.AlignmentFlag.AlignBottom)
        self.sec_send.body.addLayout(row)

        self.lbl_msg = hint()
        self.sec_send.body.addWidget(self.lbl_msg)

        mode = str(QSettings().value("terminal/mode", "uds"))
        (self.btn_mode_uds if mode == "uds" else self.btn_mode_frame).setChecked(True)
        self.btn_mode_uds.toggled.connect(self._on_mode)
        self._on_mode(self.btn_mode_uds.isChecked(), save=False)
        return self.sec_send

    def _on_target_changed(self, idx: int) -> None:
        pair = self.cmb_target.itemData(idx)
        if isinstance(pair, tuple) and len(pair) == 2:
            self.ed_tx.setText(pair[0])
            self.ed_rx.setText(pair[1])

    def set_target_ecu(self, kind: str) -> None:
        """Select default UDS IDs for gateway (`j533`), instrument cluster (`fpke`/`kombi`), BCM (`bcm`), ACC radar (`mrr`/`ars4b`), or ELV (`elv`)."""
        idx_map = {"j533": 0, "fpke": 1, "kombi": 1, "bcm": 2, "mrr": 3, "ars4b": 3, "elv": 4, "rvc": 5}
        idx = idx_map.get(kind.strip().lower(), 0)
        self.cmb_target.setCurrentIndex(idx)
        self._on_target_changed(idx)

    def _on_frame_preset_activated(self, _idx: int) -> None:
        txt = self.cmb_frame.currentText()
        if "#" in txt:
            comment = txt.split("#", 1)[1].strip()
            if comment.startswith("3C0:"):
                self.ed_id.setText("3C0")
            elif comment.startswith("5BF:"):
                self.ed_id.setText("5BF")

    def _id_edit(self, value: str) -> QLineEdit:
        ed = QLineEdit(value)
        ed.setFont(mono_font(13))
        ed.setFixedWidth(74)
        ed.returnPressed.connect(self._send)
        return ed

    def _data_combo(self) -> QComboBox:
        cmb = QComboBox()
        cmb.setEditable(True)
        cmb.setInsertPolicy(QComboBox.InsertPolicy.NoInsert)
        cmb.setFont(mono_font(13))
        cmb.setMaxVisibleItems(16)
        cmb.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Fixed)
        cmb.setMinimumWidth(146)
        cmb.lineEdit().returnPressed.connect(self._send)
        return cmb

    @staticmethod
    def _fields(*fields: tuple[QLabel, QWidget]) -> QWidget:
        w = QWidget()
        layout = QHBoxLayout(w)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(10)
        for label, field in fields:
            column = QVBoxLayout()
            column.setSpacing(5)
            label.setObjectName("FieldKey")
            label.setBuddy(field)
            column.addWidget(label)
            column.addWidget(field)
            stretch = int(isinstance(field, QComboBox) and field.isEditable())
            layout.addLayout(column, stretch)
        return w

    def _refresh_pause(self) -> None:
        paused = self.btn_pause.isChecked()
        self.btn_pause.setText(tr("ui.terminal.resume") if paused else tr("ui.terminal.pause"))
        icons.decorate(self.btn_pause, "play" if paused else "pause")
        self._refresh_empty()

    def _refresh_empty(self) -> None:
        if self.proxy.rowCount():
            self.empty_trace.hide()
            return
        if self.model.rows:
            title = tr("ui.terminal.no_matching_frames")
            hint_text = tr("ui.terminal.change_clear_id_filter")
        elif self.btn_pause.isChecked():
            title = tr("ui.terminal.display_paused")
            hint_text = tr("ui.terminal.resume_see_new_frames")
        elif self._state == "on":
            title = tr("ui.terminal.waiting_frames")
            hint_text = tr("ui.terminal.adapter_connected_bus_traffic_will_appear_here")
        elif self._state == "connecting":
            title = tr("ui.terminal.connecting")
            hint_text = tr("ui.terminal.opening_adapter_channel")
        elif self._state == "err":
            title = tr("ui.terminal.adapter_unavailable")
            hint_text = tr("ui.terminal.check_adapter_bus_speed")
        else:
            title = tr("ui.terminal.no_can_traffic_yet")
            if self.conn.ready:
                hint_text = tr("ui.terminal.click_connect_start_receiving_frames")
            elif self.conn.port or self.conn.title:
                hint_text = tr("ui.terminal.confirm_adapter_settings")
            else:
                hint_text = tr("ui.terminal.select_adapter_click_connect")
        self.empty_title.setText(title)
        self.empty_hint.setText(hint_text)
        self.empty_trace.show()

    # ────────────────────────────── text & state ──────────────────────────────
    def retranslate_ui(self) -> None:
        self.lbl_target.setText(tr("common.ecu"))
        self.cmb_bitrate.setAccessibleName(tr("ui.terminal.bus_speed"))
        for i, br in enumerate(BITRATES):
            self.cmb_bitrate.setItemText(i, tr("ui.terminal.br_kbit_s", br=br // 1000))
        self.sec_trace.set_text(tr("ui.terminal.traffic"))
        self.lbl_filter.setText(tr("ui.terminal.filter_id"))
        self.ed_filter.setPlaceholderText(tr("ui.terminal.710_77a_17f00010"))
        self.ed_filter.setToolTip(
            tr("ui.terminal.comma_separated_id_shows_only_those_id")
        )
        self.act_hide_id.setText(tr("ui.terminal.hide_id"))
        self._refresh_pause()
        self.btn_pause.setToolTip(tr("ui.terminal.stop_showing_new_frames_uds_replies_still"))
        self.btn_clear.setText(tr("ui.terminal.clear_list"))
        self.btn_save.setText(tr("ui.terminal.save"))
        self.sec_send.set_text(tr("ui.terminal.send"))
        self.btn_mode_frame.setText(tr("ui.terminal.can_frame"))
        self.btn_mode_uds.setText(tr("ui.terminal.uds_request"))
        self.cmb_target.setItemText(0, tr("ui.terminal.gateway_710_77a"))
        self.cmb_target.setItemText(1, tr("ui.terminal.cluster_714_77e"))
        self.cmb_target.setItemText(2, tr("ui.terminal.bcm_70e_778"))
        self.cmb_target.setItemText(3, tr("ui.terminal.radar_13_757_7c1"))
        self.cmb_target.setItemText(4, tr("ui.terminal.elv_2b_731_79b"))
        self.cmb_target.setItemText(5, tr("ui.terminal.camera_6c_769_7d3"))
        self.lbl_id.setText("ID")
        self.lbl_data_frame.setText(tr("ui.terminal.data_preset"))
        self.lbl_tx.setText(tr("ui.terminal.request"))
        self.lbl_rx.setText(tr("ui.terminal.reply"))
        self.lbl_data_uds.setText(tr("ui.terminal.service_preset"))
        self.cmb_frame.lineEdit().setPlaceholderText("02 10 03")
        self.cmb_uds.lineEdit().setPlaceholderText("22 F1 90")
        self.btn_send.setText(tr("common.send"))
        self.model.retranslate()
        self._load_history(self.cmb_frame, "frame")
        self._load_history(self.cmb_uds, "uds")
        self._refresh_link()
        self._apply_state()
        if not self.lbl_msg.property("tone"):
            self._show_mode_hint()

    def _refresh_link(self) -> None:
        configured = self.conn.port or self.conn.title or self.conn.ready
        self.lbl_link.set_path(self.conn.interface.upper() if configured else tr("ui.terminal.adapter_not_set_up"))
        if configured:
            self.lbl_link.setToolTip(self.conn.display())
        self._refresh_empty()

    def _apply_state(self) -> None:
        tone, text = {
            "off": ("muted", tr("ui.terminal.disconnected")),
            "connecting": ("info", tr("ui.terminal.connecting")),
            "on": ("ok", tr("ui.terminal.connected")),
            "err": ("err", tr("ui.terminal.connection_failed")),
        }[self._state]
        self.lbl_state.setText(text)
        set_tone(self.lbl_state, tone)
        self.lbl_state.setToolTip(self._error)
        live = self.session is not None
        self.btn_connect.setText(tr("ui.terminal.disconnect") if live else tr("common.connect"))
        self.btn_connect.setObjectName("" if live else "PrimaryBtn")
        self.btn_connect.style().unpolish(self.btn_connect)
        self.btn_connect.style().polish(self.btn_connect)
        icons.decorate(self.btn_connect, "plug")
        self._refresh_empty()
        self.cmb_bitrate.setEnabled(not live)
        self.adapter_in_use.emit(live)
        self.btn_send.setEnabled(self._state == "on")
        self.btn_send.setToolTip("" if self._state == "on" else tr("ui.terminal.connect_adapter_first"))
        self._refresh_counts()

    def _refresh_counts(self) -> None:
        self.lbl_counts.setText(f"Rx {self._rx}  ·  Tx {self._tx}")

    def _say(self, text: str, tone: str = "") -> None:
        self.lbl_msg.setText(text)
        set_tone(self.lbl_msg, tone)

    def _show_mode_hint(self) -> None:
        if self.btn_mode_uds.isChecked():
            self._say(
                tr("ui.terminal.iso_tp_replies_assembled_automatically_if_you")
            )
        else:
            self._say(
                tr("ui.terminal.up_8_data_bytes_ids_3_hex")
            )

    def _on_mode(self, uds: bool, save: bool = True) -> None:
        self.pages.setCurrentIndex(1 if uds else 0)
        if save:
            QSettings().setValue("terminal/mode", "uds" if uds else "frame")
        self._show_mode_hint()

    def prefill_uds(self, request: str) -> None:
        """Put a ready UDS request (e.g. a SWaP certificate) into the send line for the gateway."""
        self.btn_mode_uds.setChecked(True)
        self.ed_tx.setText("710")
        self.ed_rx.setText("77A")
        self.cmb_uds.setEditText(request)
        self._say(
            tr("ui.terminal.request_filled_connect_press_send_if_ecu"),
            "info",
        )

    # ────────────────────────────── history ──────────────────────────────
    @staticmethod
    def _history(mode: str) -> list[str]:
        raw = QSettings().value(f"terminal/history_{mode}", []) or []
        return [raw] if isinstance(raw, str) else [str(x) for x in raw]

    def _load_history(self, cmb: QComboBox, mode: str) -> None:
        text = cmb.currentText()
        items = self._history(mode)
        presets = _uds_presets() if mode == "uds" else _frame_presets()
        items += [p for p in presets if p not in items]
        cmb.clear()
        cmb.addItems(items)
        cmb.setEditText(text)

    def _remember(self, cmb: QComboBox, mode: str, text: str) -> None:
        items = [text] + [i for i in self._history(mode) if i != text]
        QSettings().setValue(f"terminal/history_{mode}", items[:_HISTORY_MAX])
        self._load_history(cmb, mode)

    # ────────────────────────────── session ──────────────────────────────
    def _on_connect_clicked(self) -> None:
        if self.session is not None:
            self.disconnect_bus()
        elif ensure_ready(self.conn, self):
            self.connect_bus()

    def connect_bus(self, bus: Any | None = None) -> None:
        """Open the adapter (or an already open python-can `bus`, used by tests) and start receiving."""
        if self.session is not None:
            return
        if bus is None:
            from contitool.can.fpke import close_active_fpke_link

            close_active_fpke_link()
        s = CanSession(self.conn.port, self.conn.interface, int(self.cmb_bitrate.currentData()), bus=bus, parent=self)
        s.opened.connect(self._on_opened)
        s.closed.connect(self._on_closed)
        self.session = s
        self._opened_at = time.time()
        self._state, self._error = "connecting", ""
        self._apply_state()
        s.start()
        self._timer.start()

    def holds_adapter(self) -> bool:
        return self.session is not None or bool(self._closing)

    def disconnect_bus(self) -> None:
        s, self.session = self.session, None
        if s is None:
            return
        s.stop()  # waits a few seconds; opening a VCI or a 7F 78 wait can take longer
        self._drain(s)
        if s.isRunning():  # deleting a running QThread aborts the app: let it end, the adapter stays "in use" till then
            self._closing.append(s)
            s.finished.connect(lambda s=s: (self._closing.remove(s), s.deleteLater()))
        else:
            s.deleteLater()
        self._timer.stop()
        self._state = "off"
        self._apply_state()

    def _on_opened(self) -> None:
        if self.sender() is self.session:
            self._state = "on"
            self._apply_state()

    def _on_closed(self, error: str) -> None:
        s = self.sender()
        if s is None or s is not self.session:
            return  # stopped by disconnect_bus() (the session may already be gone), already handled
        self._drain(s)
        self.session = None
        s.wait()  # `closed` is the last thing run() does: a short wait; deleting a running QThread aborts the app
        s.deleteLater()
        self._timer.stop()
        self._state, self._error = ("err", error) if error else ("off", "")
        self._apply_state()
        if error:
            self._say(error, "err")
            self.problem.emit(Failure(tr("common.can_terminal"), error, started=self._opened_at))

    def _drain(self, session: CanSession | None = None) -> None:
        s = session or self.session
        if s is None:
            return
        batch: list[TraceRow] = []
        while s.rows:
            r = s.rows.popleft()
            if r.kind == "rx":
                self._rx += 1
            elif r.kind == "tx":
                self._tx += 1
            if self.btn_pause.isChecked() and r.kind in ("rx", "tx"):
                continue
            batch.append(r)
        if batch:
            sb = self.table.verticalScrollBar()
            at_end = sb.value() >= sb.maximum() - 2
            self.model.append(batch)
            if at_end:
                self.table.scrollToBottom()
            last = next((r for r in reversed(batch) if r.kind in ("uds-resp", "error")), None)
            if last is not None:
                tone = "err" if last.kind == "error" else ("warn" if last.data[:1] == b"\x7f" else "ok")
                self._say(last.note, tone)
        self._refresh_counts()

    # ────────────────────────────── actions ──────────────────────────────
    def _send(self) -> None:
        if self.session is None or self._state != "on":
            self._say(tr("ui.terminal.connect_adapter_first_2"), "err")
            return
        try:
            if self.btn_mode_uds.isChecked():
                text = self.cmb_uds.currentText().strip()
                payload = parse_hex(text, 4095)
                if not payload:
                    raise ValueError(tr("ui.terminal.enter_request_bytes_e_g_22_f1"))
                tx, _ = parse_id(self.ed_tx.text())
                rx, _ = parse_id(self.ed_rx.text())
                if tx > 0x7FF or rx > 0x7FF:  # 0710 stays what it always was here: 11-bit 0x710
                    raise ValueError(tr("ui.terminal.uds_requests_use_11_bit_ids_only"))
                self.session.send_uds(tx, rx, payload)
                self._remember(self.cmb_uds, "uds", text)
                self._say(tr("ui.terminal.waiting_reply"), "info")
            else:
                text = self.cmb_frame.currentText().strip()
                data = parse_hex(text, 8)
                arb_id, extended = parse_id(self.ed_id.text())
                self.session.send_frame(arb_id, data, extended)
                if text:
                    self._remember(self.cmb_frame, "frame", text)
                self._say("")
        except ValueError as exc:
            self._say(str(exc), "err")

    def _apply_filter(self, text: str) -> None:
        try:
            show, hide = parse_id_filter(text)
        except ValueError:
            set_tone(self.ed_filter, "err")
            return
        set_tone(self.ed_filter, "")
        self.proxy.set_ids(show, hide)
        if hasattr(self, "empty_trace"):
            self._refresh_empty()
        QSettings().setValue("terminal/filter", text)

    def _hide_selected_id(self) -> None:
        """Context menu: add the selected row's ID to the exclusions."""
        rows = self.table.selectionModel().selectedRows()
        if not rows:
            return
        r = self.model.rows[self.proxy.mapToSource(rows[0]).row()]
        if r.arb_id is None:
            return
        ident = f"-{r.arb_id:08X}" if r.extended else f"-{r.arb_id:03X}"
        text = self.ed_filter.text().strip()
        self.ed_filter.setText(f"{text}, {ident}" if text else ident)

    def _clear(self) -> None:
        self.model.clear()
        self._rx = self._tx = 0
        self._refresh_counts()

    def _save(self) -> None:
        path, _ = QFileDialog.getSaveFileName(
            self,
            tr("ui.terminal.save_traffic"),
            str(self.conn.out_dir / "can_trace.txt"),
            "Text (*.txt *.log);;All Files (*)",
        )
        if path:
            lines = ["\t".join(TraceModel.headers())] + ["\t".join(TraceModel.cells(r)) for r in self.model.rows]
            try:
                Path(path).write_text("\n".join(lines) + "\n", encoding="utf-8")
            except OSError as exc:
                QMessageBox.warning(self, tr("ui.terminal.failed_save_traffic"), str(exc))

    def _copy_selection(self) -> None:
        rows = sorted({self.proxy.mapToSource(i).row() for i in self.table.selectionModel().selectedRows()})
        if rows:
            QGuiApplication.clipboard().setText("\n".join("\t".join(TraceModel.cells(self.model.rows[r])) for r in rows))
