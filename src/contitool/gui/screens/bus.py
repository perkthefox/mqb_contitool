"""Review a CAN scan, select a unit and open its corresponding workspace."""

from __future__ import annotations

import os
from datetime import datetime
from typing import Any

from PySide6.QtCore import Qt, QTimer, Signal
from PySide6.QtWidgets import (
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QScrollArea,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)
from shiboken6 import isValid as _qt_valid

from contitool.can.ecus import (
    BusScanResult,
    DiscoveredEcu,
    can_uds_clear_dtc,
    can_uds_read_dtc,
)
from contitool.gui import motion
from contitool.gui.connection import CanConnection, ensure_ready
from contitool.gui.diagnostics import ScanFaults
from contitool.gui.screens.fpke import FpkeDtcDialog
from contitool.gui.theme import mono_font, set_tone, ui_font
from contitool.gui.widgets.page import (
    Callout,
    CurrentStack,
    Section,
    button,
    group_label,
    run_dialog,
    status_readout,
    vdivider,
)
from contitool.gui.widgets.topology import ScanTree
from contitool.gui.worker import OperationRunner
from contitool.i18n import subscribe_lang_change, tr


class BusScreen(QWidget):
    """Interactive topology view of all ECUs discovered on Diagnosis CAN or a direct bench harness."""

    scan_requested = Signal(str)  # target_kind ("all", "j533", "fpke", "kombi", "bcm", "mrr", "ars4b", "elv")
    read_ecu_requested = Signal(object)  # DiscoveredEcu
    restore_ecu_requested = Signal(object)  # DiscoveredEcu
    open_j533_workspace_requested = Signal()
    open_fpke_workspace_requested = Signal(object)  # DiscoveredEcu
    open_kombi_workspace_requested = Signal(object)  # DiscoveredEcu
    open_bcm_workspace_requested = Signal(object)  # DiscoveredEcu
    open_mrr_workspace_requested = Signal(object)  # DiscoveredEcu
    open_ars4b_workspace_requested = Signal(object)  # DiscoveredEcu
    open_elv_workspace_requested = Signal(object)  # DiscoveredEcu
    open_rvc_workspace_requested = Signal()
    open_terminal_requested = Signal(object)  # DiscoveredEcu
    back_requested = Signal()
    note = Signal(str)

    def __init__(
        self,
        conn: CanConnection,
        runner: OperationRunner,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.conn = conn
        self.runner = runner
        self.scan_result: BusScanResult | None = None
        self._selected_address = ""
        self._scan_time = ""
        self.target_kind: str = "all"
        self.j533_loaded: bool = False
        self.fpke_loaded: bool = False
        self.kombi_loaded: bool = False
        self.bcm_loaded: bool = False
        self.mrr_loaded: bool = False
        self.ars4b_loaded: bool = False
        self.elv_loaded: bool = False
        self.rvc_loaded: bool = False
        self._faults: dict[str, ScanFaults] = {}
        self._fault_requests: dict[str, object] = {}
        self._fault_adapter = (conn.interface, conn.port)

        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)
        outer.addWidget(self._build_header())

        self.scroll = QScrollArea()
        self.scroll.setWidgetResizable(True)
        self.scroll.setFrameShape(QFrame.Shape.NoFrame)
        outer.addWidget(self.scroll, 1)

        self.conn.changed.connect(self.refresh)
        self.runner.busy_changed.connect(lambda _b: self.refresh())
        self._unsub = subscribe_lang_change(lambda _l: self.refresh())
        self.destroyed.connect(lambda *_a, u=self._unsub: u())
        self.refresh()

    @property
    def has_scan(self) -> bool:
        return self.scan_result is not None and bool(self.scan_result.ecus)

    def set_scan_result(self, result: BusScanResult) -> None:
        # A previous scan can contain a different physical ECU at the same address.
        self._reset_faults()
        self._scan_time = datetime.now().strftime("%H:%M:%S")
        self.scan_result = result
        self.refresh()

    def clear_scan(self) -> None:
        if self.scan_result is not None:
            self.scan_result = None
            self._selected_address = ""
            self._scan_time = ""
            self._reset_faults()
            self.refresh()

    def _reset_faults(self) -> None:
        self._faults.clear()
        self._fault_requests.clear()
        self._fault_adapter = (self.conn.interface, self.conn.port)

    def set_loaded_flags(
        self,
        *,
        j533_loaded: bool,
        fpke_loaded: bool,
        kombi_loaded: bool = False,
        bcm_loaded: bool = False,
        mrr_loaded: bool = False,
        ars4b_loaded: bool = False,
        elv_loaded: bool = False,
        rvc_loaded: bool = False,
    ) -> None:
        if (
            self.j533_loaded != j533_loaded
            or self.fpke_loaded != fpke_loaded
            or self.kombi_loaded != kombi_loaded
            or self.bcm_loaded != bcm_loaded
            or self.mrr_loaded != mrr_loaded
            or self.ars4b_loaded != ars4b_loaded
            or self.elv_loaded != elv_loaded
            or self.rvc_loaded != rvc_loaded
        ):
            self.j533_loaded = j533_loaded
            self.fpke_loaded = fpke_loaded
            self.kombi_loaded = kombi_loaded
            self.bcm_loaded = bcm_loaded
            self.mrr_loaded = mrr_loaded
            self.ars4b_loaded = ars4b_loaded
            self.elv_loaded = elv_loaded
            self.rvc_loaded = rvc_loaded
            self.refresh()

    def selected_target_kind(self) -> str:
        return "all"

    def _build_header(self) -> QWidget:
        bar = QFrame()
        bar.setObjectName("IdentityBar")
        lay = QHBoxLayout(bar)
        lay.setContentsMargins(24, 10, 24, 10)
        lay.setSpacing(10)

        self.lbl_title = QLabel()
        self.lbl_title.setObjectName("PartNumber")
        self.lbl_title.setFont(ui_font(17, bold=True))

        self.sep_top = vdivider()
        self.sep_top.setFixedHeight(14)

        self.lbl_topology = status_readout("", "info")

        lay.addWidget(self.lbl_title, 0, Qt.AlignmentFlag.AlignVCenter)
        lay.addWidget(self.sep_top, 0, Qt.AlignmentFlag.AlignVCenter)
        lay.addWidget(self.lbl_topology, 0, Qt.AlignmentFlag.AlignVCenter)
        lay.addStretch(1)

        self.lbl_time = QLabel()
        self.lbl_time.setObjectName("Hint")
        lay.addWidget(self.lbl_time)
        self.btn_scan = button("", slot=self._emit_scan, symbol="refresh")
        self.btn_scan.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_scan.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)

        self.btn_back = button("", "GhostBtn", slot=self.back_requested.emit, symbol="home")
        self.btn_back.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_back.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)

        lay.addWidget(self.btn_scan, 0, Qt.AlignmentFlag.AlignVCenter)
        lay.addWidget(self.btn_back, 0, Qt.AlignmentFlag.AlignVCenter)
        return bar

    def _emit_scan(self) -> None:
        self.scan_requested.emit("all")

    def refresh(self) -> None:
        if not _qt_valid(self):
            return
        if self._fault_adapter != (self.conn.interface, self.conn.port):
            self._reset_faults()
        busy = self.runner.is_busy
        self.btn_scan.setText(tr("ui.bus.rescan") if self.has_scan else tr("ui.bus.scan_bus"))
        self.btn_scan.setEnabled(not busy)
        self.btn_back.setText(tr("ui.bus.select_ecu"))
        self.lbl_time.setText(tr("ui.bus.last_scan") + "  " + self._scan_time)
        self.lbl_time.setVisible(bool(self._scan_time))

        res = self.scan_result
        if res is None or not res.ecus:
            self.lbl_title.setText(tr("ui.bus.can_bus"))
            self.lbl_topology.setText(tr("ui.bus.idle"))
            set_tone(self.lbl_topology, "muted")
        elif res.topology == "gateway":
            self.lbl_title.setText(tr("ui.bus.can_bus_ecus_count", ecus_count=len(res.ecus)))
            if res.gateway_bridge_capable:
                bus_chs = sorted({int(sl.gateway_channel) for sl in res.slaves if sl.gateway_channel is not None})
                ch_s = "/".join(f"ch{c}" for c in bus_chs) if bus_chs else "ch0/ch2"
                self.lbl_topology.setText(tr("ui.bus.via_gateway_ram_bridge_ch_s", ch_s=ch_s))
                set_tone(self.lbl_topology, "ok")
            else:
                self.lbl_topology.setText(tr("ui.bus.via_gateway_uds"))
                set_tone(self.lbl_topology, "info")
        else:
            self.lbl_title.setText(tr("ui.bus.direct_can_ecus_count", ecus_count=len(res.ecus)))
            self.lbl_topology.setText(tr("ui.bus.direct_connection"))
            set_tone(self.lbl_topology, "info")
        self.lbl_topology.setVisible(True)

        self._render_body()

    def _render_body(self) -> None:
        page = QWidget()
        page.setObjectName("PageCanvas")
        layout = QVBoxLayout(page)
        layout.setContentsMargins(24, 20, 24, 24)
        layout.setSpacing(16)
        res = self.scan_result
        self.tree = None
        self.details = None
        if res is None or not res.ecus:
            empty = Section()
            empty.set_text(
                tr("ui.bus.no_ecus_responded") if res else tr("ui.bus.no_scan_results"),
                tr("ui.bus.check_power_adapter_connection_then_scan_bus"),
            )
            layout.addWidget(empty)
            layout.addStretch(1)
            self.scroll.setWidget(page)
            return
        if res.adapter_warning:
            warn = Callout("warn")
            warn.label.setText(res.adapter_warning)
            layout.addWidget(warn)

        selected = next((i for i, unit in enumerate(res.ecus) if unit.diag_addr == self._selected_address), 0)
        self._selected_address = res.ecus[selected].diag_addr
        split = QHBoxLayout()
        split.setSpacing(20)
        self.tree = ScanTree(res, selected)
        self.tree.setMinimumWidth(282)
        self.tree.setMaximumWidth(322)
        split.addWidget(self.tree, 3, Qt.AlignmentFlag.AlignTop)
        self.details = CurrentStack()
        for ecu in res.ecus:
            self.details.addWidget(self._build_ecu_card(ecu))
        self.details.setCurrentIndex(selected)
        self.tree.selected.connect(self._select_result)
        split.addWidget(self.details, 7)
        layout.addLayout(split)
        if res.topology == "gateway" and not res.slaves:
            if res.scanned_targets == ("j533",):
                no_sl = Section()
                no_sl.set_text(
                    tr("ui.bus.only_19_j533_gateway_was_probed"),
                    tr("ui.bus.scan_full_bus_find_cluster_17_bcm"),
                )
                btn_all = button(
                    tr("ui.bus.scan_full_bus"),
                    slot=lambda: self.scan_requested.emit("all"),
                )
                btn_all.setEnabled(not self.runner.is_busy)
                no_sl.add_footer(btn_all)
                layout.addWidget(no_sl)
            else:
                no_sl = Section()
                no_sl.set_text(
                    tr("ui.bus.no_slave_ecus_responded"),
                    tr("ui.bus.check_slave_power_gateway_buses_komfort_can"),
                )
                layout.addWidget(no_sl)
        layout.addStretch(1)
        self.scroll.setWidget(page)

    def _select_result(self, index: int) -> None:
        if self.scan_result is None or self.details is None:
            return
        self._selected_address = self.scan_result.ecus[index].diag_addr
        self.details.setCurrentIndex(index)
        motion.reveal(self.details)

    def _build_ecu_card(self, ecu: DiscoveredEcu) -> QWidget:
        busy = self.runner.is_busy
        card = QWidget()
        layout = QVBoxLayout(card)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(14)
        title = QLabel(f"{ecu.diag_addr}   {ecu.display_name}")
        title.setObjectName("PageTitle")
        title.setWordWrap(True)
        layout.addWidget(title)
        sec = Section()
        sec.set_text(ecu.part_number)
        sec.lbl_title.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        sec.lbl_title.setFont(mono_font(15, bold=True))
        unverified_cluster = ecu.kind in ("fpke", "kombi") and not ecu.officially_supported
        if ecu.unsupported_reason:
            tone = "err"
        elif ecu.in_fbl or unverified_cluster:
            tone = "warn"
        elif ecu.memory_access_available:
            tone = "ok"
        else:
            tone = "info"
        # The route is already in the scan header. Keep the compatibility verdict
        # on one line and expose the exact channel to readers and on hover.
        access = ecu.access_summary
        if unverified_cluster and ecu.memory_access_available and not ecu.in_fbl and not ecu.unsupported_reason:
            badge = status_readout(tr("ui.bus.memory_unverified"), tone)
            badge.setToolTip(access)
            badge.setAccessibleDescription(access)
        else:
            badge = status_readout(access, tone)
        badge.setMaximumWidth(360)
        badge.setWordWrap(badge.sizeHint().width() > 350)
        sec.head.addWidget(badge, 0, Qt.AlignmentFlag.AlignVCenter)

        if warning := ecu.localized_support_warning:
            warning_tone = ecu.support_warning_tone if ecu.support_warning_tone in ("warn", "info") else "warn"
            box = Callout("err" if ecu.unsupported_reason else warning_tone)
            box.label.setTextFormat(Qt.TextFormat.PlainText)
            box.label.setText(warning)
            sec.body.addWidget(box)

        # Compact tabular passport columns
        vals = {it.get("did", ""): it.get("value", "").strip() for it in ecu.ident}
        fields: list[tuple[str, str]] = []
        if vals.get("F197"):
            fields.append((tr("ui.bus.system"), vals["F197"]))
        if vals.get("F189"):
            fields.append(("SW (F189)", vals["F189"]))
        if vals.get("F191"):
            hw_v = vals.get("F1A3")
            fields.append(("HW (F191)", f"{vals['F191']} / {hw_v}" if hw_v else vals["F191"]))
        if vals.get("F19E"):
            fields.append(("ODX (F19E)", vals["F19E"]))
        if vals.get("0600"):
            fields.append(("CODING (0600)", vals["0600"]))
        if vals.get("F17C"):
            fields.append(("FAZIT", vals["F17C"]))
        if vals.get("F1A0"):
            fields.append((tr("labels.can.rvc.dataset_number"), f"{vals['F1A0']} {vals.get('F1A1', '')}".strip()))


        fields.append(("CAN ID", f"0x{ecu.uds_tx_id:03X} / 0x{ecu.uds_rx_id:03X}"))
        grid = QGridLayout()
        grid.setHorizontalSpacing(14)
        grid.setVerticalSpacing(4)
        for i, (caption, text) in enumerate(fields):
            line, col = divmod(i, 3)
            key = group_label(caption)
            if line:
                key.setContentsMargins(0, 7, 0, 0)
            value = QLabel()
            value.setTextFormat(Qt.TextFormat.PlainText)
            value.setText(text)
            value.setWordWrap(True)
            value.setFont(mono_font(13))
            value.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            grid.addWidget(key, line * 2, col)
            grid.addWidget(value, line * 2 + 1, col)
            grid.setColumnStretch(col, 1)
        sec.body.addLayout(grid)
        if not ecu.ident_only:
            self._add_workspace_actions(sec, ecu, busy)
        layout.addWidget(sec)
        if ecu.ident_only:
            layout.addStretch(1)
            return card
        dtc = Section()
        dtc.set_text(tr("common.fault_codes_dtc"))
        faults = self._faults.get(ecu.diag_addr)
        if faults is not None:
            strip = QFrame()
            strip.setObjectName("ResultStrip")
            sl = QHBoxLayout(strip)
            sl.setContentsMargins(12, 5, 12, 5)
            sl.setSpacing(10)
            lbl_st = QLabel()
            lbl_st.setTextFormat(Qt.TextFormat.PlainText)
            lbl_st.setText(faults.summary(ecu.diag_addr, ecu.kind))
            lbl_st.setWordWrap(True)
            set_tone(lbl_st, faults.tone)
            sl.addWidget(lbl_st, 1)
            if faults.rows:
                btn_list = button(
                    tr("common.list"),
                    "Chip",
                    slot=lambda e=ecu: self._show_dtc_dialog(e),
                )
                btn_list.setCursor(Qt.CursorShape.PointingHandCursor)
                sl.addWidget(btn_list, 0, Qt.AlignmentFlag.AlignVCenter)
            dtc.body.addWidget(strip)
        else:
            dtc.set_text(
                tr("common.fault_codes_dtc"),
                tr("ui.bus.fault_codes_have_not_been_read_ecu"),
            )

        btn_dtc = button(
            tr("common.read_fault_codes"),
            "PrimaryBtn" if ecu.kind not in ("j533", "fpke", "kombi", "bcm", "mrr", "ars4b", "elv", "rvc") else "",
            slot=lambda e=ecu: self._read_ecu_dtcs(e), symbol="wave",
        )
        btn_dtc.setEnabled(not busy)
        btn_clr = button(
            tr("common.clear_fault_codes"),
            "DangerBtn",
            slot=lambda e=ecu: self._clear_ecu_dtcs(e),
        )
        btn_clr.setEnabled(not busy)
        dtc.add_footer(btn_dtc, btn_clr)
        layout.addWidget(dtc)
        layout.addStretch(1)
        return card

    def _add_workspace_actions(self, sec: Section, ecu: DiscoveredEcu, busy: bool) -> None:
        left_actions: list[QWidget] = []
        right_actions: list[QWidget] = []
        if ecu.kind == "j533":
            btn_read = button(
                tr("ui.bus.read_memory"),
                "PrimaryBtn",
                slot=lambda e=ecu: self.read_ecu_requested.emit(e),
            )
            btn_read.setEnabled(not busy and ecu.memory_access_available and not ecu.in_fbl)
            left_actions.append(btn_read)

            if self.j533_loaded:
                btn_open = button(
                    tr("ui.bus.open_19"),
                    slot=self.open_j533_workspace_requested.emit,
                )
                btn_open.setEnabled(not busy)
                left_actions.append(btn_open)

            btn_restore = button(
                tr("ui.bus.restore_backup"),
                "PrimaryBtn" if ecu.in_fbl else "GhostBtn",
                slot=lambda e=ecu: self.restore_ecu_requested.emit(e),
            )
            btn_restore.setEnabled(not busy and not ecu.unsupported_reason)
            (left_actions if ecu.in_fbl else right_actions).append(btn_restore)
        elif ecu.kind == "fpke":
            btn_read_fpk = button(
                tr("ui.bus.read_level_8"),
                "PrimaryBtn",
                slot=lambda e=ecu: self.read_ecu_requested.emit(e),
            )
            btn_read_fpk.setEnabled(not busy and ecu.memory_access_available)
            left_actions.append(btn_read_fpk)

            btn_open_fpk = button(
                tr("ui.bus.open_17") if self.fpke_loaded else tr("ui.bus.open_cluster_uds"),
                slot=lambda e=ecu: self.open_fpke_workspace_requested.emit(e),
            )
            btn_open_fpk.setEnabled(not busy)
            left_actions.append(btn_open_fpk)

            btn_restore_fpk = button(
                tr("ui.bus.write_dataflash"),
                "GhostBtn",
                slot=lambda e=ecu: self.restore_ecu_requested.emit(e),
            )
            btn_restore_fpk.setEnabled(not busy and ecu.memory_access_available)
            right_actions.append(btn_restore_fpk)
        elif ecu.kind == "kombi":
            btn_read_kombi = button(
                tr("ui.bus.read_sl_7"),
                "PrimaryBtn",
                slot=lambda e=ecu: self.read_ecu_requested.emit(e),
            )
            btn_read_kombi.setEnabled(not busy and ecu.memory_access_available)
            left_actions.append(btn_read_kombi)

            btn_open_kombi = button(
                tr("ui.bus.open_17_kombi") if self.kombi_loaded else tr("ui.bus.open_kombi_uds"),
                slot=lambda e=ecu: self.open_kombi_workspace_requested.emit(e),
            )
            btn_open_kombi.setEnabled(not busy)
            left_actions.append(btn_open_kombi)

            btn_restore_kombi = button(
                tr("ui.bus.write_eel"),
                "GhostBtn",
                slot=lambda e=ecu: self.restore_ecu_requested.emit(e),
            )
            btn_restore_kombi.setEnabled(not busy and ecu.memory_access_available)
            right_actions.append(btn_restore_kombi)
        elif ecu.kind == "bcm":
            btn_read_bcm = button(
                tr("common.read_09_bcm"),
                "PrimaryBtn",
                slot=lambda e=ecu: self.read_ecu_requested.emit(e),
            )
            btn_read_bcm.setEnabled(not busy and not ecu.unsupported_reason)
            left_actions.append(btn_read_bcm)

            if self.bcm_loaded:
                btn_open_bcm = button(
                    tr("ui.bus.open_09"),
                    slot=lambda e=ecu: self.open_bcm_workspace_requested.emit(e),
                )
                btn_open_bcm.setEnabled(not busy)
                left_actions.append(btn_open_bcm)
        elif ecu.kind == "mrr":
            btn_read_mrr = button(
                tr("ui.bus.read_radar_13"),
                "PrimaryBtn",
                slot=lambda e=ecu: self.read_ecu_requested.emit(e),
            )
            btn_read_mrr.setEnabled(not busy and not ecu.unsupported_reason)
            left_actions.append(btn_read_mrr)

            btn_open_mrr = button(
                tr("ui.bus.open_13") if self.mrr_loaded else tr("ui.bus.open_radar_13"),
                slot=lambda e=ecu: self.open_mrr_workspace_requested.emit(e),
            )
            btn_open_mrr.setEnabled(not busy)
            left_actions.append(btn_open_mrr)
        elif ecu.kind == "ars4b":
            btn_read_ars = button(
                tr("ui.bus.read_radar_13"),
                "PrimaryBtn",
                slot=lambda e=ecu: self.read_ecu_requested.emit(e),
            )
            btn_read_ars.setEnabled(not busy and not ecu.unsupported_reason)
            left_actions.append(btn_read_ars)

            btn_open_ars = button(
                tr("ui.bus.open_13") if self.ars4b_loaded else tr("ui.bus.open_radar_13"),
                slot=lambda e=ecu: self.open_ars4b_workspace_requested.emit(e),
            )
            btn_open_ars.setEnabled(not busy)
            left_actions.append(btn_open_ars)
        elif ecu.kind == "elv":
            btn_read_elv = button(
                tr("common.read_2b_elv"),
                "PrimaryBtn",
                slot=lambda e=ecu: self.read_ecu_requested.emit(e),
            )
            btn_read_elv.setEnabled(not busy and not ecu.unsupported_reason)
            left_actions.append(btn_read_elv)

            btn_open_elv = button(
                tr("ui.bus.open_2b") if self.elv_loaded else tr("ui.bus.open_ecu_2b"),
                slot=lambda e=ecu: self.open_elv_workspace_requested.emit(e),
            )
            btn_open_elv.setEnabled(not busy)
            left_actions.append(btn_open_elv)
        elif ecu.kind == "rvc":
            btn_read_rvc = button(
                tr("ui.rear_camera.read"),
                "PrimaryBtn",
                slot=lambda e=ecu: self.read_ecu_requested.emit(e),
            )
            btn_read_rvc.setEnabled(not busy and not ecu.unsupported_reason)
            left_actions.append(btn_read_rvc)
            if self.rvc_loaded:
                btn_open_rvc = button(tr("ui.rear_camera.open"), slot=self.open_rvc_workspace_requested.emit)
                btn_open_rvc.setEnabled(not busy)
                left_actions.append(btn_open_rvc)
        if ecu.kind not in ("j533", "fpke", "kombi"):
            btn_term = button(
                tr("common.can_terminal"),
                "",
                slot=lambda e=ecu: self.open_terminal_requested.emit(e),
            )
            btn_term.setEnabled(not busy)
            right_actions.append(btn_term)
        if left_actions or right_actions:
            foot = sec.add_footer(*left_actions)
            for b in right_actions:
                foot.addWidget(b)


    def _begin_fault_request(self, address: str) -> object:
        # A failed or cancelled operation has no success callback. Retire the
        # previous result before busy_changed redraws the card, and invalidate
        # older callbacks still queued by QTimer for this address.
        self._faults.pop(address, None)
        request = object()
        self._fault_requests[address] = request
        return request

    def _read_ecu_dtcs(self, ecu: DiscoveredEcu) -> None:
        if self.runner.is_busy or not ensure_ready(self.conn, self):
            return
        request = self._begin_fault_request(ecu.diag_addr)
        port, iface = self.conn.port, self.conn.interface

        def task(rep: Any) -> dict[str, Any]:
            return can_uds_read_dtc(
                port,
                ecu.uds_tx_id,
                ecu.uds_rx_id,
                interface=iface,
                ecu_kind=ecu.kind,
                via_gateway=ecu.via_gateway,
                reporter=rep,
            )

        def done(res: dict[str, Any]) -> None:
            if not _qt_valid(self) or self._fault_requests.get(ecu.diag_addr) is not request:
                return
            faults = ScanFaults.from_read(res)
            self._faults[ecu.diag_addr] = faults
            self.note.emit(faults.summary(ecu.diag_addr, ecu.kind))
            self.refresh()
            if (
                faults.rows
                and self.window().isVisible()
                and os.environ.get("QT_QPA_PLATFORM") != "offscreen"
            ):
                self._show_dtc_dialog(ecu)

        self.runner.run_task(
            tr("ui.bus.dtcs_diag_addr_part_number", diag_addr=ecu.diag_addr, part_number=ecu.part_number),
            task,
            on_success=lambda res: QTimer.singleShot(0, lambda: done(res)),
        )

    def _clear_ecu_dtcs(self, ecu: DiscoveredEcu) -> None:
        if self.runner.is_busy or not ensure_ready(self.conn, self):
            return
        request = self._begin_fault_request(ecu.diag_addr)
        port, iface = self.conn.port, self.conn.interface

        def task(rep: Any) -> dict[str, Any]:
            return can_uds_clear_dtc(
                port,
                ecu.uds_tx_id,
                ecu.uds_rx_id,
                interface=iface,
                ecu_kind=ecu.kind,
                via_gateway=ecu.via_gateway,
                reporter=rep,
            )

        def done(res: dict[str, Any]) -> None:
            if not _qt_valid(self) or self._fault_requests.get(ecu.diag_addr) is not request:
                return
            if not res.get("ok", True):
                return
            self._faults[ecu.diag_addr] = ScanFaults(cleared=True)
            msg = f"[{ecu.diag_addr}] " + str(res.get("summary") or tr("ui.bus.dtcs_cleared"))
            self.note.emit(msg)
            self.refresh()

        self.runner.run_task(
            tr("ui.bus.clear_dtcs_diag_addr_part_number", diag_addr=ecu.diag_addr, part_number=ecu.part_number),
            task,
            on_success=lambda res: QTimer.singleShot(0, lambda: done(res)),
        )

    def _show_dtc_dialog(self, ecu: DiscoveredEcu) -> None:
        faults = self._faults.get(ecu.diag_addr)
        if not faults or not faults.rows:
            return
        dlg = FpkeDtcDialog(
            list(faults.rows),
            part_number=f"[{ecu.diag_addr}] {ecu.part_number}",
            family=ecu.kind,
            clear_callback=None,
            parent=self.window(),
        )
        run_dialog(dlg)
