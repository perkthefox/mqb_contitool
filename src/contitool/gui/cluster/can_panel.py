"""CAN panel lifecycle and events. Widget construction lives in controls."""

from __future__ import annotations

import contextlib
import os
import weakref
from collections.abc import Callable
from typing import Any, ClassVar

from PySide6.QtCore import QTimer, Signal
from PySide6.QtWidgets import (
    QAbstractButton,
    QComboBox,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QSlider,
    QVBoxLayout,
    QWidget,
)
from shiboken6 import isValid as _qt_valid

from contitool.can.fpke import can_fpke_run_level8_action, fpke_run_procedure
from contitool.gui.can_session import parse_hex, parse_id
from contitool.gui.cluster import controls
from contitool.gui.cluster.services import ClusterServices
from contitool.gui.connection import CanConnection
from contitool.gui.diagnostics import confirmed_dtcs
from contitool.gui.dialogs.cluster import FpkeDtcDialog
from contitool.gui.theme import set_tone
from contitool.gui.worker import OperationRunner
from contitool.i18n import tr


class ClusterCanPanel(QWidget):
    """Structured bench console for FPK_E: KL15 & gauge generator, spatial MFL steering pad, CAN sender, and inspector procedures."""

    note = Signal(str)
    state_changed = Signal()
    dtc_cleared = Signal(str)
    dtc_clear_failed = Signal()
    dtc_reset_partial = Signal(str, list)

    # Supplied by the concrete Qt entry point in screens.fpke.
    services: ClassVar[Callable[[], ClusterServices]]

    # Controls created by cluster.controls.
    sw_kl15: QAbstractButton
    sw_drive: QAbstractButton
    lbl_kl15_title: QLabel
    lbl_drv_title: QLabel
    lbl_access_state: QLabel
    sld_speed: QSlider
    sld_rpm: QSlider
    lbl_spd_val: QLabel
    lbl_rpm_val: QLabel
    btn_auto_sweep: QPushButton

    cmb_preset: QComboBox
    ed_can_id: QLineEdit
    ed_can_data: QLineEdit
    btn_send_pkt: QPushButton
    strip_result: QFrame
    lbl_status: QLabel
    btn_dtc_details: QPushButton

    def __init__(
        self,
        conn: CanConnection,
        runner: OperationRunner,
        parent: QWidget | None = None,
        *,
        part_number: str = "83A920700E",
        initial_msg: str = "",
        initial_tone: str = "muted",
        initial_dtcs: list[dict[str, Any]] | None = None,
        status_sink: Callable[[str, str], None] | None = None,
        dtcs_sink: Callable[[list[dict[str, Any]] | None], None] | None = None,
        via_gateway: bool = False,
        gateway_bridge: bool = False,
        gateway_channel: int = 0,
        kombi_mode: bool = False,
    ) -> None:
        super().__init__(parent)
        self.conn = conn
        self.runner = runner
        self._part_number = part_number
        self._last_msg = initial_msg
        self._last_tone = initial_tone
        self._status_sink = status_sink
        self._dtcs_sink = dtcs_sink
        self._last_dtcs = list(initial_dtcs) if initial_dtcs is not None else None
        self._proc_buttons: list[QWidget] = []
        self._mfl_buttons: list[QWidget] = []
        self.via_gateway = bool(via_gateway)
        self.gateway_bridge = bool(gateway_bridge)
        self.gateway_channel = int(gateway_channel)
        self.kombi_mode = bool(kombi_mode)

        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(7)

        lay.addWidget(controls.build_bench_bar(self))

        mid = QHBoxLayout()
        mid.setContentsMargins(0, 0, 0, 0)
        mid.setSpacing(7)
        mid.addWidget(controls.build_mfl_pad(self), 0)
        mid.addWidget(controls.build_packet_sender(self), 1)
        lay.addLayout(mid)

        lay.addWidget(controls.build_procedures_section(self))
        lay.addWidget(self.strip_result)

        self._sweep_timer = QTimer(self)
        self._sweep_timer.setInterval(120)
        self._sweep_timer.timeout.connect(self._sync_sweep_readouts)

        panel_ref = weakref.ref(self)
        runner_ref = self.runner

        def _busy_slot(busy: bool) -> None:
            panel = panel_ref()
            if panel is not None and _qt_valid(panel):
                panel._on_runner_busy(busy)

        def _disconnect_busy(
            *_a: Any, r: OperationRunner = runner_ref, s: Callable[[bool], None] = _busy_slot
        ) -> None:
            with contextlib.suppress(RuntimeError, TypeError):
                r.busy_changed.disconnect(s)

        self._busy_slot = _busy_slot
        runner_ref.busy_changed.connect(_busy_slot)
        self.destroyed.connect(_disconnect_busy)

        self.sync_state()

    def _on_runner_busy(self, _busy: bool) -> None:
        self.sync_state()

    def sync_state(self) -> None:
        if not _qt_valid(self):
            return
        busy = self.runner.is_busy
        for b in self._proc_buttons:
            if _qt_valid(b):
                b.setEnabled(not busy)
        if _qt_valid(self.btn_send_pkt):
            self.btn_send_pkt.setEnabled(not busy and not self.via_gateway)
        self._refresh_ui()

    def apply_external_status(self, text: str, tone: str) -> None:
        if not _qt_valid(self) or not _qt_valid(self.lbl_status):
            return
        self._last_msg = text
        self._last_tone = tone
        self.lbl_status.setText(text)
        set_tone(self.lbl_status, tone)
        self.strip_result.setVisible(bool(text))

    def apply_external_dtcs(self, dtcs: list[dict[str, Any]] | None) -> None:
        if not _qt_valid(self) or not _qt_valid(self.btn_dtc_details):
            return
        self._last_dtcs = list(dtcs) if dtcs is not None else None
        self.btn_dtc_details.setVisible(bool(self._last_dtcs))

    def _ecu_kind(self) -> str:
        return "kombi" if self.kombi_mode else "fpke"

    def _active_cluster_link(self, port: str | None = None, iface: str | None = None) -> Any:
        return self.services().active_link(port, iface, ecu_kind=self._ecu_kind())

    def _open_cluster_link(self, port: str, *, interface: str, via_gateway: bool) -> Any:
        return self.services().open_link(
            port,
            interface=interface,
            via_gateway=via_gateway,
            ecu_kind=self._ecu_kind(),
        )

    def _prepare_link_params(self) -> tuple[Any | None, str, str, bool] | None:
        """Check in-memory reusable link or validate adapter readiness on the GUI thread without blocking CAN I/O."""
        services = self.services()
        port = self.conn.port
        iface = self.conn.interface or "slcan"
        via_gw = bool(self.via_gateway or (iface == "dpdu" and not self.kombi_mode))
        existing = self._active_cluster_link(port or None, iface or None)
        if existing is not None and existing.via_gateway == via_gw:
            return existing, port, iface, via_gw
        if not services.ensure_ready(self.conn, self):
            return None
        if not _qt_valid(self):
            return None
        eff_iface = self.conn.interface or "slcan"
        eff_via_gw = bool(self.via_gateway or (eff_iface == "dpdu" and not self.kombi_mode))
        return None, self.conn.port, eff_iface, eff_via_gw

    def _set_status(self, text: str, tone: str = "info") -> None:
        self._last_msg = text
        self._last_tone = tone
        if self._status_sink is not None:
            self._status_sink(text, tone)
        if not _qt_valid(self) or not _qt_valid(self.lbl_status):
            return
        self.lbl_status.setText(text)
        set_tone(self.lbl_status, tone)
        self.strip_result.setVisible(bool(text))
        if text:
            self.note.emit(text)
        self._refresh_ui()
        self.state_changed.emit()

    def _update_gauge_labels(self) -> None:
        self.lbl_spd_val.setText(f"{self.sld_speed.value()} " + tr("common.km_h"))
        self.lbl_rpm_val.setText(f"{self.sld_rpm.value()} " + tr("common.rpm"))

    def _on_kl15_toggled(self, checked: bool) -> None:
        services = self.services()
        if self.runner.is_busy or self.via_gateway:
            self._refresh_ui()
            return
        if not checked:
            link = self._active_cluster_link()
            self._sweep_timer.stop()
            if link is None:
                self._set_status(tr("ui.cluster.can_panel.kl15_ignition_turned_off"), "muted")
                return

            def task_off(_rep: Any) -> bool:
                link.set_kl15(False)
                return True

            self.runner.run_task(
                tr("ui.cluster.can_panel.turning_kl15_ignition_off"),
                task_off,
                on_success=lambda _r: QTimer.singleShot(
                    0,
                    lambda: (
                        _qt_valid(self)
                        and self._set_status(tr("ui.cluster.can_panel.kl15_ignition_turned_off"), "muted")
                    ),
                ),
            )
            return

        params = self._prepare_link_params()
        if params is None:
            if _qt_valid(self):
                self.sw_kl15.setChecked(False)
            return
        existing, port, iface, via_gw = params

        def task_on(_rep: Any) -> bool:
            lnk = (
                existing if existing is not None else self._open_cluster_link(port, interface=iface, via_gateway=via_gw)
            )
            lnk.set_kl15(True)
            return True

        self.runner.run_task(
            tr("ui.cluster.can_panel.turning_kl15_ignition"),
            task_on,
            on_success=lambda _r: QTimer.singleShot(
                0,
                lambda: (
                    _qt_valid(self)
                    and self._set_status(tr("ui.cluster.can_panel.kl15_ignition_turned"), "ok")
                ),
            ),
        )

    def _on_drive_toggled(self, checked: bool) -> None:
        services = self.services()
        if self.runner.is_busy or self.via_gateway:
            self._refresh_ui()
            return
        if not checked:
            link = self._active_cluster_link()
            self._sweep_timer.stop()
            if link is None:
                self._set_status(tr("ui.cluster.can_panel.drive_simulation_stopped"), "muted")
                return

            def task_stop(_rep: Any) -> bool:
                link.stop_drive_simulation()
                return True

            self.runner.run_task(
                tr("ui.cluster.can_panel.stopping_drive_simulation"),
                task_stop,
                on_success=lambda _r: QTimer.singleShot(
                    0,
                    lambda: (
                        _qt_valid(self)
                        and self._set_status(
                            tr("ui.cluster.can_panel.drive_simulation_stopped"), "muted"
                        )
                    ),
                ),
            )
            return

        params = self._prepare_link_params()
        if params is None:
            if _qt_valid(self):
                self.sw_drive.setChecked(False)
            return
        existing, port, iface, via_gw = params
        auto = self.btn_auto_sweep.isChecked()
        speed_val = float(self.sld_speed.value())
        rpm_val = float(self.sld_rpm.value())

        def task_start(_rep: Any) -> bool:
            lnk = (
                existing if existing is not None else self._open_cluster_link(port, interface=iface, via_gateway=via_gw)
            )
            lnk.set_drive_targets(speed_kmh=speed_val, rpm=rpm_val, auto_sweep=auto)
            lnk.start_drive_simulation(auto_sweep=auto)
            return True

        def on_started(_r: Any) -> None:
            if not _qt_valid(self):
                return
            if auto:
                self._sweep_timer.start()
            self._set_status(tr("ui.cluster.can_panel.drive_simulation_started"), "ok")

        self.runner.run_task(
            tr("ui.cluster.can_panel.starting_drive_simulation"),
            task_start,
            on_success=lambda r: QTimer.singleShot(0, lambda res=r: on_started(res)),
        )

    def _on_manual_gauge_moved(self, _val: int) -> None:
        services = self.services()
        if self.btn_auto_sweep.isChecked():
            self.btn_auto_sweep.setChecked(False)
        self._update_gauge_labels()
        link = self._active_cluster_link()
        if link is not None:
            link.set_drive_targets(
                speed_kmh=float(self.sld_speed.value()),
                rpm=float(self.sld_rpm.value()),
                auto_sweep=False,
            )

    def _on_auto_sweep_clicked(self) -> None:
        auto = self.btn_auto_sweep.isChecked()
        link = self._active_cluster_link()
        if link is not None:
            link.set_drive_targets(
                speed_kmh=float(self.sld_speed.value()),
                rpm=float(self.sld_rpm.value()),
                auto_sweep=auto,
            )
            if link.is_drive_simulation_running() and auto:
                self._sweep_timer.start()
            else:
                self._sweep_timer.stop()

    def _sync_sweep_readouts(self) -> None:
        if not _qt_valid(self):
            return
        link = self._active_cluster_link()
        if link is None or not link.is_drive_simulation_running() or not link.sim_auto_sweep:
            self._sweep_timer.stop()
            return
        self.sld_speed.blockSignals(True)
        self.sld_rpm.blockSignals(True)
        self.sld_speed.setValue(round(link.sim_speed_kmh))
        self.sld_rpm.setValue(round(link.sim_rpm))
        self.sld_speed.blockSignals(False)
        self.sld_rpm.blockSignals(False)
        self._update_gauge_labels()

    def _on_preset_selected(self, idx: int) -> None:
        item = self.cmb_preset.itemData(idx)
        if isinstance(item, tuple) and len(item) == 3:
            cid, ext, hex_str = item
            self.ed_can_id.setText(f"{cid:08X}" if ext else f"{cid:03X}")
            self.ed_can_data.setText(hex_str)

    def _send_mfl(self, code: int, event: int, title: str) -> None:
        services = self.services()
        if self.runner.is_busy or self.via_gateway:
            return
        params = self._prepare_link_params()
        if params is None:
            return
        existing, port, iface, via_gw = params

        def task(_rep: Any) -> bool:
            lnk = (
                existing if existing is not None else self._open_cluster_link(port, interface=iface, via_gateway=via_gw)
            )
            lnk.send_mfl_button(code, event, hold_s=0.15)
            return True

        self.runner.run_task(
            tr("ui.cluster.can_panel.steering_button_title", title=title),
            task,
            on_success=lambda _r: QTimer.singleShot(
                0,
                lambda: (
                    _qt_valid(self)
                    and self._set_status(
                        tr("ui.cluster.can_panel.steering_button_pressed_title", title=title),
                        "ok",
                    )
                ),
            ),
        )

    def _send_selected_packet(self) -> None:
        services = self.services()
        if self.runner.is_busy or self.via_gateway:
            return
        try:
            arb_id, extended = parse_id(self.ed_can_id.text())
            data = parse_hex(self.ed_can_data.text(), 8)
        except Exception as exc:
            self._set_status(str(exc), "err")
            return
        params = self._prepare_link_params()
        if params is None:
            return
        existing, port, iface, via_gw = params
        id_fmt = f"0x{arb_id:08X}" if extended else f"0x{arb_id:03X}"
        hex_str = data.hex(" ").upper()

        def task(_rep: Any) -> bool:
            lnk = (
                existing if existing is not None else self._open_cluster_link(port, interface=iface, via_gateway=via_gw)
            )
            lnk.send_frame(arb_id, data, extended=extended)
            return True

        self.runner.run_task(
            tr("ui.cluster.can_panel.sending_can_id_fmt", id_fmt=id_fmt),
            task,
            on_success=lambda _r: QTimer.singleShot(
                0,
                lambda: (
                    _qt_valid(self)
                    and self._set_status(
                        tr("ui.cluster.can_panel.sent_id_fmt_hex_str", id_fmt=id_fmt, hex_str=hex_str),
                        "ok",
                    )
                ),
            ),
        )

    def _clear_dtcs_sync(self) -> str | None:
        """Clear cluster DTCs asynchronously via OperationRunner (never blocks the Qt main thread)."""
        services = self.services()
        if self.runner.is_busy:
            self.dtc_clear_failed.emit()
            return None
        params = self._prepare_link_params()
        if params is None:
            self.dtc_clear_failed.emit()
            return None
        existing, port, iface, via_gw = params
        sink = self._status_sink
        dtcs_sink = self._dtcs_sink
        is_kombi = self.kombi_mode

        def task(rep: Any) -> dict[str, Any]:
            if is_kombi:
                from contitool.can.kombi import (
                    _managed_kombi_session,
                    kombi_run_procedure,
                )

                if via_gw and existing is None:
                    with _managed_kombi_session(port, interface=iface, keep_open=False, via_gateway=True) as lnk:
                        return kombi_run_procedure(lnk, "clear_dtc", reporter=rep)
                lnk = (
                    existing
                    if existing is not None
                    else self._open_cluster_link(port, interface=iface, via_gateway=via_gw)
                )
                return kombi_run_procedure(lnk, "clear_dtc", reporter=rep)
            lnk = (
                existing if existing is not None else self._open_cluster_link(port, interface=iface, via_gateway=via_gw)
            )
            return fpke_run_procedure(lnk, "clear_dtc", reporter=rep)

        def done(res: dict[str, Any]) -> None:
            msg = str(res.get("summary") or tr("common.fault_codes_cleared"))
            if dtcs_sink is not None:
                dtcs_sink([])
            if sink is not None:
                sink(msg, "ok")
            if not _qt_valid(self):
                return
            self._last_dtcs = []
            if _qt_valid(self.btn_dtc_details):
                self.btn_dtc_details.setVisible(False)
            self._set_status(msg, "ok")
            self.dtc_cleared.emit(msg)

        self.runner.run_task(
            tr("ui.cluster.can_panel.clearing_fault_codes"),
            task,
            on_success=lambda res: QTimer.singleShot(0, lambda r=res: done(r)),
        )
        return None

    def _reset_b2000_sync(self) -> str | None:
        """Reset cluster non-eraseable B2000 faults asynchronously via OperationRunner."""
        if self.runner.is_busy:
            self.dtc_clear_failed.emit()
            return None
        self._run_proc("reset_b2000", tr("ui.cluster.controls.reset_b2000"))
        if not self.runner.is_busy:
            self.dtc_clear_failed.emit()
        return None

    def show_dtc_dialog(self) -> None:
        services = self.services()
        if not self._last_dtcs or not _qt_valid(self):
            return
        dlg = FpkeDtcDialog(
            self._last_dtcs,
            part_number=self._part_number,
            family=self._ecu_kind(),
            clear_callback=self._clear_dtcs_sync,
            reset_b2000_callback=self._reset_b2000_sync,
            parent=self.window(),
        )

        def _on_op_done(ok: bool, _msg: str, _path: Any) -> None:
            if not ok:
                dlg.reset_clear_button()

        self.dtc_cleared.connect(dlg.finish_clear)
        self.dtc_clear_failed.connect(dlg.reset_clear_button)
        self.dtc_reset_partial.connect(dlg.show_partial_result)
        self.runner.operation_finished.connect(_on_op_done)
        try:
            services.run_dialog(dlg)
        finally:
            with contextlib.suppress(RuntimeError, TypeError):
                self.dtc_cleared.disconnect(dlg.finish_clear)
            with contextlib.suppress(RuntimeError, TypeError):
                self.dtc_clear_failed.disconnect(dlg.reset_clear_button)
            with contextlib.suppress(RuntimeError, TypeError):
                self.dtc_reset_partial.disconnect(dlg.show_partial_result)
            with contextlib.suppress(RuntimeError, TypeError):
                self.runner.operation_finished.disconnect(_on_op_done)

    def _run_proc(self, proc_id: str, title: str) -> None:
        services = self.services()
        if self.runner.is_busy:
            return
        if self.kombi_mode:
            from contitool.can.kombi import (
                can_kombi_run_sl7_action,
                kombi_run_procedure,
            )

            if self.via_gateway and proc_id in ("ensure_sl7", "ensure_level8", "reset_b2000"):
                if not services.ensure_ready(self.conn, self) or not _qt_valid(self):
                    return
                port = self.conn.port
                iface = self.conn.interface or "slcan"
                via_gw = self.via_gateway

                def task(rep: Any) -> dict[str, Any]:
                    return can_kombi_run_sl7_action(
                        port,
                        lambda lnk, r: kombi_run_procedure(lnk, proc_id, reporter=r),
                        interface=iface,
                        via_gateway=via_gw,
                        reporter=rep,
                    )
            else:
                params = self._prepare_link_params()
                if params is None:
                    return
                existing, port, iface, via_gw = params

                def task(rep: Any) -> dict[str, Any]:
                    lnk = (
                        existing
                        if existing is not None
                        else self._open_cluster_link(port, interface=iface, via_gateway=via_gw)
                    )
                    return kombi_run_procedure(lnk, proc_id, reporter=rep)
        else:
            needs_l8 = proc_id in ("ensure_level8", "reset_b2000")
            if (self.via_gateway or (self.conn.interface or "slcan") == "dpdu") and needs_l8:
                if not services.ensure_ready(self.conn, self) or not _qt_valid(self):
                    return
                port = self.conn.port
                iface = self.conn.interface or "slcan"
                via_gw = self.via_gateway
                gw_br = self.gateway_bridge
                gw_ch = self.gateway_channel

                def task(rep: Any) -> dict[str, Any]:
                    return can_fpke_run_level8_action(
                        port,
                        lambda lnk, r: fpke_run_procedure(lnk, proc_id, reporter=r),
                        interface=iface,
                        via_gateway=via_gw,
                        gateway_bridge=gw_br,
                        gateway_channel=gw_ch,
                        reporter=rep,
                    )
            else:
                params = self._prepare_link_params()
                if params is None:
                    return
                existing, port, iface, via_gw = params

                def task(rep: Any) -> dict[str, Any]:
                    lnk = (
                        existing
                        if existing is not None
                        else self._open_cluster_link(port, interface=iface, via_gateway=via_gw)
                    )
                    return fpke_run_procedure(lnk, proc_id, reporter=rep)

        sink = self._status_sink
        dtcs_sink = self._dtcs_sink

        if proc_id in ("immo_status", "key_poll", "read_dtc"):
            # A failed read must also replace any previous green result. The
            # runner dispatches callbacks on the GUI thread after the worker stops.
            runner = self.runner

            def read_finished(ok: bool, message: str, _path: object) -> None:
                runner.operation_finished.disconnect(read_finished)
                if not ok and (proc_id == "read_dtc" or _qt_valid(self)):
                    if proc_id == "read_dtc" and not message:
                        message = tr("can.ecus.incomplete_dtc_response")
                    self._set_status(message, "warn" if runner.was_cancelled else "err")

            def read_result(res: dict[str, Any]) -> None:
                if proc_id == "read_dtc":
                    rows = confirmed_dtcs(res)
                    if rows is None:
                        self._set_status(tr("can.ecus.incomplete_dtc_response"), "err")
                        return
                    # The document may outlive this page. Its sink checks the generation.
                    if dtcs_sink is not None:
                        dtcs_sink(rows)
                    self.apply_external_dtcs(rows)
                    self._set_status(str(res.get("summary", title)), "warn" if rows else "ok")
                    if (
                        rows and _qt_valid(self) and self.isVisible()
                        and os.environ.get("QT_QPA_PLATFORM") != "offscreen"
                    ):
                        self.show_dtc_dialog()
                    return
                if not _qt_valid(self):
                    return
                warn = (
                    not res.get("ok")
                    or any(res.get("lockout_minutes") or [])
                    or (proc_id == "key_poll" and not res.get("coil_key_id"))
                )
                self._set_status(str(res.get("summary", title)), "warn" if warn else "ok")

            runner.operation_finished.connect(read_finished)
            if runner.run_task(title, task, on_success=read_result):
                if proc_id == "read_dtc":
                    # Only a complete reply can establish an empty fault list.
                    if dtcs_sink is not None:
                        dtcs_sink(None)
                    self.apply_external_dtcs(None)
                self._set_status("", "muted")
            else:
                with contextlib.suppress(RuntimeError, TypeError):
                    runner.operation_finished.disconnect(read_finished)
            return

        def done(res: dict[str, Any]) -> None:
            summary = str(res.get("summary", title))
            dtcs = list(res.get("dtcs") or []) if proc_id == "reset_b2000" else []
            tone = "warn" if proc_id == "reset_b2000" and not res.get("ok", True) else "ok"
            if proc_id in ("clear_dtc", "reset_b2000") and dtcs_sink is not None:
                dtcs_sink(dtcs)
            if sink is not None:
                sink(summary, tone)
            if not _qt_valid(self):
                return
            if proc_id == "reset_b2000":
                self._last_dtcs = dtcs
                if _qt_valid(self.btn_dtc_details):
                    self.btn_dtc_details.setVisible(bool(dtcs))
            elif proc_id == "clear_dtc":
                self._last_dtcs = []
                if _qt_valid(self.btn_dtc_details):
                    self.btn_dtc_details.setVisible(False)
            self._set_status(summary, tone)
            if proc_id == "reset_b2000":
                if res.get("ok", True):
                    self.dtc_cleared.emit(summary)
                else:
                    self.dtc_reset_partial.emit(summary, dtcs)

        self.runner.run_task(
            title,
            task,
            on_success=lambda res: QTimer.singleShot(0, lambda: done(res)),
        )

    def _refresh_ui(self) -> None:
        if not _qt_valid(self) or not _qt_valid(self.sw_kl15):
            return
        link = self._active_cluster_link()
        direct_only = not self.via_gateway
        gw_tip = (
            tr("ui.cluster.can_panel.available_only_direct_connection_cluster_can_bus")
            if not direct_only
            else ""
        )
        for ctrl in (
            self.sw_kl15,
            self.sw_drive,
            self.sld_speed,
            self.sld_rpm,
            self.btn_auto_sweep,
            self.cmb_preset,
            self.ed_can_id,
            self.ed_can_data,
            self.btn_send_pkt,
            *self._mfl_buttons,
        ):
            if _qt_valid(ctrl):
                ctrl.setEnabled(direct_only and not self.runner.is_busy)
                if not direct_only:
                    ctrl.setToolTip(gw_tip)

        kl15_on = bool(direct_only and link and link.is_keepalive_running())
        drv_on = bool(direct_only and link and link.is_drive_simulation_running())
        lvl8_on = bool(link and link.level8_active)

        self.sw_kl15.blockSignals(True)
        self.sw_kl15.setChecked(kl15_on)
        self.sw_kl15.blockSignals(False)

        self.sw_drive.blockSignals(True)
        self.sw_drive.setChecked(drv_on)
        self.sw_drive.blockSignals(False)

        if link is not None and drv_on and link.sim_auto_sweep and not self._sweep_timer.isActive():
            self._sweep_timer.start()

        if self.via_gateway:
            self.lbl_access_state.setText(
                tr("ui.cluster.can_panel.via_j533_gateway_ram_bridge")
                if self.gateway_bridge
                else tr("common.via_j533_gateway_uds")
            )
            set_tone(self.lbl_access_state, "ok" if self.gateway_bridge else "info")
            self.lbl_access_state.setVisible(True)
        elif lvl8_on:
            self.lbl_access_state.setText(
                tr("ui.cluster.can_panel.level_sl_7") if self.kombi_mode else tr("ui.cluster.can_panel.level_8")
            )
            set_tone(self.lbl_access_state, "ok")
            self.lbl_access_state.setVisible(True)
        elif link is not None:
            self.lbl_access_state.setText(tr("ui.cluster.can_panel.connected"))
            set_tone(self.lbl_access_state, "info")
            self.lbl_access_state.setVisible(True)
        else:
            self.lbl_access_state.setText("")
            self.lbl_access_state.setVisible(False)
