"""CAN adapter settings (persisted) plus the per-session CAN termination confirmation, and their dialog."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
import time
from typing import Any

from PySide6.QtCore import QObject, QSettings, QSize, Qt, QUrl, Signal
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (
    QComboBox,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QSizePolicy,
    QListWidgetItem,
    QMessageBox,
    QVBoxLayout,
    QWidget,
)
from shiboken6 import isValid as _qt_valid

from contitool import session_log
from contitool.can import (
    SUPPORTED_CAN_INTERFACES,
    FoundAdapter,
    can_identify,
    discover_adapters,
    is_vnci_adapter,
    unsupported_ecu_reason,
)
from contitool.can import dpdu, canhacker
from contitool.gui import icons, motion, theme
from contitool.gui.theme import set_tone
from contitool.gui.widgets.labels import PathLabel, WrapCheckBox
from contitool.gui.widgets.page import Callout, Dialog, button, divider, hint, row, run_dialog
from contitool.gui.worker import OperationWorker
from contitool.i18n import localized, tr
from contitool.report import Failure
from contitool.storage import runs_root


BUILTIN_TERMINATION = ("dpdu", "j2534")  # VAS 6154 / VNCI and J2534 pass-thru adapters terminate CAN themselves


class CanConnection(QObject):
    """Where and how to talk to the bench gateway. `ready` gates every CAN operation."""

    changed = Signal()

    def __init__(self, parent: QObject | None = None) -> None:
        super().__init__(parent)
        canhacker.load_defaults()
        s = QSettings()
        self.interface = str(s.value("can/interface", "slcan"))
        self.port = str(s.value("can/port", ""))
        self.title = str(s.value("can/title", ""))
        self.out_dir = runs_root()  # always next to the program (storage.py); no longer a setting
        self.wiring_confirmed = False  # asked again every session on purpose
        self.in_use: Callable[[], str] = lambda: ""  # set by the main window: why the adapter is taken right now

    def busy_reason(self) -> str:
        """Why no new CAN link may open now (an operation, the terminal, a link check still running), or ""."""
        if any(w.isRunning() for w in _ORPHANS if w.objectName() == "link-check"):
            return tr("ui.connection.link_check_still_running_wait_few_seconds")
        return self.in_use()

    @property
    def is_vnci(self) -> bool:
        return is_vnci_adapter(self.interface, self.port, self.title, dpdu.last_module)

    @property
    def ready(self) -> bool:
        return (bool(self.port) or self.interface in (*BUILTIN_TERMINATION, "gs_usb")) and (
            self.wiring_confirmed or self.interface in BUILTIN_TERMINATION
        )

    def update(self, interface: str, port: str, out_dir: Path, wiring_confirmed: bool, title: str = "") -> None:
        if (interface, port) != (self.interface, self.port):
            from contitool.can.fpke import close_active_fpke_link

            close_active_fpke_link()  # any cached 17 FPK_E / Kombi link belongs to the previous adapter
            dpdu.close_session()  # a D-PDU link kept open belongs to the adapter that was picked before
        self.interface, self.port, self.out_dir, self.wiring_confirmed = interface, port, out_dir, wiring_confirmed
        self.title = title
        s = QSettings()
        s.setValue("can/interface", interface)
        s.setValue("can/port", port)
        s.setValue("can/title", title)
        self.changed.emit()

    def adapter_name(self) -> str:
        for code, en_name, ru_name in SUPPORTED_CAN_INTERFACES:
            if code == self.interface:
                return localized(ru_name, en_name).split(" (")[0]
        return self.interface

    def display(self) -> str:
        """Short label for the header button: "CANable2 (cu.usbmodem…)", "VAS6154A"."""
        port = self.port.replace("\\", "/").rsplit("/", 1)[-1]
        if self.title:
            return self.title if self.title == self.port else f"{self.title} ({port})"
        return f"{self.adapter_name()} ({port})" if port else self.adapter_name()


_ORPHANS: set[OperationWorker] = set()  # threads of closed dialogs, kept alive until they end


def _let_finish(worker: OperationWorker | None) -> None:
    """Never block the GUI on a closing dialog and never destroy a running thread: detach it, drop it when it ends."""
    if worker is None:
        return
    for sig in (worker.succeeded, worker.failed):
        try:
            sig.disconnect()
        except (RuntimeError, TypeError):
            pass
    worker.finished.connect(lambda w=worker: (_ORPHANS.discard(w), w.deleteLater()))
    if not worker.isRunning():
        worker.deleteLater()
        return
    worker.setParent(None)
    _ORPHANS.add(worker)
    if not worker.isRunning():
        _ORPHANS.discard(worker)
        worker.deleteLater()


DIALOG_SIZE = (760, 660)  # the dialog keeps it; texts come and go with the adapter, the body scrolls


def _link(text: str, slot: Any) -> Any:
    b = button(text, "LinkBtn", slot=slot)
    b.setCursor(Qt.CursorShape.PointingHandCursor)
    return b


class ConnectionDialog(Dialog):
    """Found adapters as a list (one is picked for you), manual entry folded away, a link check, the terminator box."""

    def __init__(self, conn: CanConnection, parent: QWidget | None = None, *, resume: bool = False) -> None:
        super().__init__(
            parent,
            tr("ui.connection.can_connection"),
            tr("ui.connection.select_adapter_you_can_check_ecu_link"),
            width=DIALOG_SIZE[0],
        )
        self.conn = conn
        self._check: OperationWorker | None = None
        self._scan: OperationWorker | None = None
        self._first_scan = True
        self._closed = False

        self._manual_open = False
        self._check_failure: Failure | None = None
        self.btn_help = button(tr("common.help"), "GhostBtn", slot=self._open_help, symbol="book")
        self.btn_help.setToolTip(tr("ui.connection.t20_t18_t4_wiring_diagrams"))
        self._title_row.addWidget(self.btn_help)
        self._build_adapters()
        self._build_checks()
        self._build_folder()

        self.lbl_next = hint()
        self.lbl_next.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        label = tr("ui.connection.save_continue") if resume else tr("common.save")
        self.btn_ok = button(label, "PrimaryBtn", slot=self._save)
        self.finish(self.lbl_next, ok=self.btn_ok)
        self.buttons.setStretchFactor(self.lbl_next, 8)
        self._scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.resize(*DIALOG_SIZE)
        self._fit_screen()
        self._toggle_manual(False)
        self.refresh()

    def _build_adapters(self) -> None:
        self.body.setSpacing(12)
        title = QLabel(tr("ui.connection.adapters"))
        title.setObjectName("SectionTitle")
        self.btn_manual = button("", "GhostBtn", slot=self._toggle_manual)
        self.btn_refresh = button(tr("ui.connection.refresh"), "GhostBtn", slot=self.refresh, symbol="refresh")
        self.body.addLayout(row(title, 1, self.btn_manual, self.btn_refresh))
        self.list = QListWidget()
        self.list.setObjectName("Adapters")
        self.list.setAccessibleName(title.text())
        self.list.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.list.currentItemChanged.connect(lambda *_a: self._picked())
        self.list.itemClicked.connect(lambda *_a: self._toggle_manual(False))
        self.body.addWidget(self.list)

        self.empty = QFrame()
        self.empty.setObjectName("AdapterEmpty")
        empty = QVBoxLayout(self.empty)
        empty.setContentsMargins(22, 32, 22, 32)
        empty.setSpacing(9)
        plug = QLabel()
        plug.setPixmap(icons.pixmap("plug", theme.INFO, 32))
        self.search_label = QLabel()
        self.search_label.setObjectName("SectionTitle")
        self.search_hint = hint()
        self.search_hint.setAlignment(Qt.AlignmentFlag.AlignCenter)
        empty.addWidget(plug, 0, Qt.AlignmentFlag.AlignCenter)
        empty.addWidget(self.search_label, 0, Qt.AlignmentFlag.AlignCenter)
        empty.addWidget(self.search_hint)
        self.body.addWidget(self.empty)
        self.manual = motion.Disclosure()
        lay = QVBoxLayout(self.manual.content)
        lay.setContentsMargins(0, 0, 0, 0)
        self.cmb_iface = QComboBox()
        self.cmb_iface.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self.cmb_iface.setMinimumContentsLength(18)
        self.cmb_iface.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        for code, en_name, ru_name in SUPPORTED_CAN_INTERFACES:
            description = localized(ru_name, en_name)
            self.cmb_iface.addItem(description.split(" (")[0], code)
            self.cmb_iface.setItemData(self.cmb_iface.count() - 1, description, Qt.ItemDataRole.ToolTipRole)
        self.ed_port = QLineEdit()
        self.ed_port.setMinimumWidth(140)
        self.ed_port.setPlaceholderText(tr("ui.connection.port_channel_e_g_com4"))
        self.ed_port.textChanged.connect(lambda *_a: self._picked())
        self.cmb_iface.setAccessibleName(tr("ui.connection.interface"))
        self.ed_port.setAccessibleName(tr("ui.connection.port_channel"))
        self.cmb_iface.currentIndexChanged.connect(self._picked)
        self.ed_port.setToolTip(tr("ui.connection.adapter_port_channel") + " (COM4, /dev/cu.usbmodem…, can0)")
        fields = QHBoxLayout()
        fields.setSpacing(12)
        fields.addWidget(self.cmb_iface, 1)
        fields.addWidget(self.ed_port, 1)
        lay.addLayout(fields)
        self.body.addWidget(self.manual)

        self.btn_check = button(tr("ui.connection.check_link"), slot=self._check_link, symbol="wave")
        self.lbl_check = hint()
        self.lbl_check.setTextFormat(Qt.TextFormat.PlainText)
        self.lbl_check.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        self.btn_report = _link(tr("common.report_problem"), self._report_check)
        self.btn_report.hide()
        check_row = row(self.btn_check, self.lbl_check, self.btn_report, 0)
        check_row.setStretchFactor(self.lbl_check, 1)
        self.body.addLayout(check_row)

    def _build_checks(self) -> None:
        self.checks = QFrame()
        self.checks.setObjectName("ConnectionChecks")
        checks = QVBoxLayout(self.checks)
        checks.setContentsMargins(16, 13, 16, 13)
        checks.setSpacing(10)
        self.chk_120ohm = WrapCheckBox()
        self._term_confirmed = self.conn.wiring_confirmed  # what the user ticked for an adapter without its own terminator
        self.chk_120ohm.setChecked(self.conn.wiring_confirmed)
        self.chk_120ohm.toggled.connect(self._term_toggled)
        checks.addWidget(self.chk_120ohm)
        self.lbl_term_help = hint(tr("ui.connection.bench_enable_adapters_terminator_jumper_switch_fit"))
        checks.addWidget(self.lbl_term_help)
        self.chk_canhacker_term = WrapCheckBox()
        self.chk_canhacker_term.setText(tr("ui.connection.enable_adapters_built_120_terminator_bench_only"))
        self.chk_canhacker_term.toggled.connect(self._canhacker_term_toggled)
        checks.insertWidget(0, self.chk_canhacker_term)
        self.chk_driver = WrapCheckBox()  # a D-PDU driver version ContiTool was not checked with
        self.chk_driver.toggled.connect(lambda *_a: self._sync())
        checks.addWidget(self.chk_driver)
        self.lbl_vnci = hint(tr("ui.connection.d_pdu_driver_reflashes_vci_30_s"))
        checks.addWidget(self.lbl_vnci)
        self.vnci_callout = Callout("warn")
        self.vnci_callout.label.setText(tr("common.vnci_instability_warning"))
        checks.addWidget(self.vnci_callout)
        self.body.addWidget(self.checks)

    def _build_folder(self) -> None:
        self.body.addStretch(1)
        self.body.addWidget(divider())
        self.out_dir = self.conn.out_dir
        self.lbl_outdir = PathLabel()
        self.lbl_outdir.setObjectName("Hint")
        label = QLabel(tr("ui.connection.dumps_sessions"))
        label.setObjectName("FieldLabel")
        open_dir = button(tr("common.open_2"), "InlineBtn", slot=self._open_outdir, symbol="folder")
        out_row = row(label, self.lbl_outdir, open_dir, 0, spacing=12)
        out_row.setStretchFactor(self.lbl_outdir, 1)
        self.body.addLayout(out_row)
        self._show_outdir()

    # ---------------------------------------------------------------- adapter list
    def refresh(self) -> None:
        """Search in the background: vendor libraries (PCAN, Kvaser, Vector) can take a while to load."""
        if self._scan is not None:
            return
        self.list.clear()
        self.list.hide()
        self.empty.show()
        self.search_label.setText(tr("ui.connection.looking_adapters"))
        self.search_hint.setText(tr("ui.connection.checking_available_can_interfaces"))
        self._scan = OperationWorker(tr("ui.connection.adapter_search"), lambda _rep: discover_adapters(), self)
        self._scan.succeeded.connect(self._show_found)
        self._scan.failed.connect(lambda _msg, _tb: self._show_found([]))
        self._scan.start()
        self._sync()

    def _show_found(self, found: list[FoundAdapter]) -> None:
        if not _qt_valid(self) or getattr(self, "_closed", False):
            return
        if self._scan is not None:
            self._scan.wait()
        self._scan = None
        self.list.clear()
        for a in found:
            item = QListWidgetItem()
            item.setData(Qt.ItemDataRole.UserRole, a)
            if a.problem:
                item.setFlags(Qt.ItemFlag.NoItemFlags)
            description = a.problem or a.detail
            item.setData(Qt.ItemDataRole.AccessibleTextRole, f"{a.title} {description}")
            item.setToolTip(f"{a.title}\n{description}")
            card = QWidget()
            lay = QHBoxLayout(card)
            lay.setContentsMargins(13, 6, 13, 6)
            lay.setSpacing(13)
            mark = QLabel()
            mark.setPixmap(icons.pixmap("alert" if a.problem else "plug", theme.WARN if a.problem else theme.INFO, 21))
            lay.addWidget(mark)
            lines = QVBoxLayout()
            lines.setSpacing(2)
            title = PathLabel()
            title.setObjectName("AdapterTitle")
            title.set_path(a.title)
            detail = PathLabel()
            detail.setObjectName("Hint")
            detail.set_path(description)
            set_tone(detail, "warn" if a.problem else "")
            set_tone(title, "muted" if a.problem else "")
            lines.addWidget(title)
            lines.addWidget(detail)
            lay.addLayout(lines, 1)
            item.setSizeHint(QSize(0, 54))
            self.list.addItem(item)
            self.list.setItemWidget(item, card)
        self.list.setVisible(bool(found))
        self.empty.setVisible(not found)
        if not found:
            self.search_label.setText(tr("ui.connection.no_adapters_found"))
            self.search_hint.setText(tr("ui.connection.plug_adapter_click_refresh_enter_its_port"))
        usable = [i for i in range(self.list.count()) if self.list.item(i).flags() & Qt.ItemFlag.ItemIsEnabled]
        saved = [i for i in usable if self._adapter(self.list.item(i)).channel == self.conn.port]
        # `0483:5740` yields two rows for one port: prefer the protocol that was saved, not just the port
        saved_iface = [i for i in saved if self._adapter(self.list.item(i)).interface == self.conn.interface]
        if saved or usable:
            self.list.setCurrentRow((saved_iface or saved or usable)[0])
        self.list.setFixedHeight(12 + min(4, len(found)) * 54)
        if self._first_scan and self.list.currentItem() is None and (
            self.conn.port or self.conn.interface == "gs_usb"
        ):  # saved adapter not found
            self.cmb_iface.setCurrentIndex(max(0, self.cmb_iface.findData(self.conn.interface)))
            self.ed_port.setText(self.conn.port)
            self._toggle_manual(True)
        self._first_scan = False
        self._sync()

    @staticmethod
    def _adapter(item: QListWidgetItem | None) -> FoundAdapter | None:
        return None if item is None else item.data(Qt.ItemDataRole.UserRole)

    def selection(self) -> tuple[str, str, str]:
        """(interface, port, title) — manual entry wins while it is open and filled in."""
        if self._manual_wins():
            return str(self.cmb_iface.currentData()), self.ed_port.text().strip(), ""
        a = self._adapter(self.list.currentItem())
        return (a.interface, a.channel, a.title) if a else ("", "", "")

    def _manual_wins(self) -> bool:
        return self._manual_open and bool(
            self.ed_port.text().strip() or self.cmb_iface.currentData() in ("j2534", "dpdu", "gs_usb")
        )

    def _toggle_manual(self, show: bool | None = None) -> None:
        show = not self._manual_open if show is None else show
        self._manual_open = show
        self.manual.expand(show)
        if show and self.isVisible():
            self.ed_port.setFocus()
        self.btn_manual.setText(tr("ui.connection.hide_manual_input") if show else tr("ui.connection.enter_manually"))
        icons.decorate(self.btn_manual, "down" if show else "next", size=15)
        self._picked()

    def _open_help(self) -> None:
        from contitool.gui.dialogs.guide import GuideDialog

        run_dialog(GuideDialog(self))

    def _unverified_driver(self) -> str | None:
        """Version of the picked D-PDU driver when it needs the user's go-ahead, else None."""
        a = None if self._manual_wins() else self._adapter(self.list.currentItem())  # the one selection() uses
        if a is None or a.interface != "dpdu" or dpdu.driver_supported(a.driver):
            return None
        return a.driver

    def _accept_driver(self) -> None:
        drv = self._unverified_driver()
        if drv is not None and self.chk_driver.isChecked():
            dpdu.accepted_drivers.add(drv)

    def _picked(self) -> None:
        if self._check is None:
            self.lbl_check.clear()  # the last result was for another adapter
            self.btn_report.hide()
        self._sync()

    def _term_toggled(self, on: bool) -> None:
        if not self.chk_120ohm.isHidden():
            self._term_confirmed = on
        self._sync()

    def _canhacker_term_toggled(self, on: bool) -> None:
        canhacker.default_terminator = on
        canhacker.save_defaults()
        self._sync()

    def _terminated(self) -> bool:
        """The bus is terminated: by the adapter's built-in 120 Ω switch, or as confirmed by the user for the line."""
        if self.selection()[0] == "canhacker" and self.chk_canhacker_term.isChecked():
            return True
        return self.chk_120ohm.isChecked()

    def _sync(self) -> None:
        iface, port, title = self.selection()
        is_vnci = is_vnci_adapter(iface, port, title)
        self.cmb_iface.setToolTip(self.cmb_iface.currentData(Qt.ItemDataRole.ToolTipRole) or "")
        builtin = iface in BUILTIN_TERMINATION  # VAS 6154 / VNCI and J2534 terminate the bus themselves: nothing to ask
        is_canhacker = iface == "canhacker"
        # CAN Hacker has a real terminator switch instead of the reminder. With that switch OFF the line still has to be
        # terminated (the car via OBD-II, or a bench resistor), so the reminder stays as the user's confirmation.
        hide_reminder = builtin or (is_canhacker and canhacker.default_terminator)
        self.chk_120ohm.setText(
            tr("ui.connection.bus_terminated_car_via_obd_ii_external")
            if is_canhacker
            else tr("ui.connection.120_resistor_between_can_h_can_l")
        )
        self.checks.setVisible(bool(iface) and (iface != "j2534" or is_vnci))
        self.chk_120ohm.setVisible(not hide_reminder)
        self.lbl_term_help.setVisible(not hide_reminder)
        self.chk_120ohm.blockSignals(True)
        self.chk_120ohm.setChecked(builtin or self._term_confirmed)
        self.chk_120ohm.blockSignals(False)
        self.chk_canhacker_term.setVisible(is_canhacker)
        self.chk_canhacker_term.blockSignals(True)
        self.chk_canhacker_term.setChecked(canhacker.default_terminator)
        self.chk_canhacker_term.blockSignals(False)
        self.lbl_vnci.setVisible(iface == "dpdu")  # only a D-PDU driver reflashes its adapter and shares it with ODIS
        self.vnci_callout.label.setText(tr("common.vnci_instability_warning"))
        self.vnci_callout.setVisible(is_vnci)
        drv = self._unverified_driver()
        self.chk_driver.setVisible(drv is not None)
        if dpdu.driver_unstable(drv or ""):
            self.chk_driver.setText(tr("ui.connection.use_d_pdu_driver_drv_anyway_versions", drv=drv))
        else:
            self.chk_driver.setText(tr(
                "ui.connection.allow_unverified_d_pdu_driver_drv_reflashes",
                drv=drv or '?',
            ))
        self.chk_driver.setToolTip(tr("ui.connection.verified_items", items=', '.join(dpdu.SUPPORTED_DRIVERS)))
        driver_ok = drv is None or self.chk_driver.isChecked()
        picked = bool(iface) and (bool(port) or iface in ("j2534", "dpdu", "gs_usb")) and driver_ok
        busy = self._check is not None
        taken = self.conn.busy_reason()
        # A link check belongs to exactly one selection, including its manual interface.
        self.list.setEnabled(not busy)
        set_tone(self.list, "inactive" if self._manual_wins() else "")
        self.manual.setEnabled(not busy)
        self.btn_manual.setEnabled(not busy)
        self.btn_refresh.setEnabled(not busy and self._scan is None)
        self.btn_check.setEnabled(picked and not busy and not taken and self._scan is None)
        self.btn_check.setVisible(bool(iface) or self._manual_open)
        self.btn_check.setToolTip(taken)
        terminated = self._terminated()
        ok = picked and terminated and not busy
        self.btn_ok.setEnabled(ok)
        if busy:
            message = tr("ui.connection.checking_ecu_link")
        elif not driver_ok:
            message = tr("ui.connection.confirm_driver_selection")
        elif not picked:
            message = tr("ui.connection.select_adapter_enter_port")
        elif not terminated:
            message = tr("ui.connection.confirm_bus_wiring")
        else:
            message = (
                tr("ui.connection.using_manual_adapter_settings")
                if self._manual_wins() else tr("ui.connection.ready_save")
            )
        self.lbl_next.setText(message)
        set_tone(self.lbl_next, "muted" if ok or not picked else "info")
        self.btn_ok.setToolTip(
            "" if ok else (
                tr("ui.connection.enable_adapters_built_120_terminator_confirm_bus")
                if is_canhacker else tr("ui.connection.select_adapter_confirm_bus_wiring_confirm_d")
            )
        )

    # ---------------------------------------------------------------- link check
    def _check_link(self) -> None:
        iface, port, _title = self.selection()
        taken = self.conn.busy_reason()
        if taken:  # a flash or the terminal holds the adapter: a second link would steal its frames
            self._check_done(taken, "warn")
            return
        self._accept_driver()
        set_tone(self.lbl_check, "")
        self.lbl_check.setText(tr("ui.connection.checking_link_ecu"))
        title = tr("ui.connection.link_check")
        self._check = OperationWorker(
            title, lambda rep: can_identify(port, interface=iface, reporter=rep), self
        )
        self._check.setObjectName("link-check")
        started = time.time()
        session_log.record_operation_start(title)

        def ok(res: dict[str, Any]) -> None:
            session_log.record_operation_end(
                title, status="ok", elapsed_sec=max(0.0, time.time() - started)
            )
            self._check_ok(res)

        def failed(msg: str, tb: str) -> None:
            session_log.record_operation_end(
                title,
                status="error",
                summary=msg,
                elapsed_sec=max(0.0, time.time() - started),
                traceback_text=tb,
            )
            self._check_failure = Failure(title, msg, tb, started)
            self._check_done(msg, "err")

        self._check.succeeded.connect(ok)
        self._check.failed.connect(failed)
        self._check.start()
        self._sync()

    def _check_ok(self, res: dict[str, Any]) -> None:
        if not _qt_valid(self) or getattr(self, "_closed", False):
            return
        values = {i["did"]: i["value"] for i in res.get("ident", [])}
        found = ", ".join(filter(None, (values.get("F187"), values.get("F197"), values.get("F189") and f"SW {values['F189']}")))
        ecu_kind = str(res.get("ecu_kind") or "")
        unsupported = res.get("unsupported") or (
            ""
            if ecu_kind in ("fpke", "kombi", "bcm", "mrr", "ars4b", "elv", "rvc")
            else unsupported_ecu_reason(res.get("ident", []))
        )
        if unsupported:
            msg = "⚠ " + tr("ui.connection.ecu_answers_but_not_supported")
            self._check_done(msg + (f": {found}" if found else "") + f" — {unsupported}", "warn")
            return
        tag = {
            "bcm": " [09 BCM]",
            "fpke": " [17 FPK_E]",
            "kombi": " [17 Kombi]",
            "mrr": " [13 ACC]",
            "ars4b": " [13 ACC ARS4-B]",
            "elv": " [2B ELV]",
            "rvc": " [6C RVC]",
        }.get(ecu_kind, "")
        if res.get("adapter_warning"):
            msg = "⚠ " + tr("ui.connection.ecu_answers") + tag + (f": {found}" if found else "")
            self._check_done(f"{msg}\n{res['adapter_warning']}", "warn")
            return
        if res.get("in_fbl"):
            msg = "✓ " + tr("ui.connection.ecu_answers_fbl_bootloader_mode") + tag
            self._check_done(msg + (f": {found}" if found else ""), "warn")
            return
        self._check_done("✓ " + tr("ui.connection.ecu_answers") + tag + (f": {found}" if found else ""), "ok")

    def _check_done(self, text: str, tone: str) -> None:
        if not _qt_valid(self) or getattr(self, "_closed", False):
            return
        if self._check is not None:
            self._check.wait()
        self._check = None
        self.lbl_check.setText(text)
        set_tone(self.lbl_check, tone)
        self.btn_report.setVisible(tone == "err" and self._check_failure is not None)
        self._sync()

    def _report_check(self) -> None:
        from contitool.gui.dialogs.problem_report import ProblemReportDialog  # it imports this module

        if self._check_failure is not None:
            run_dialog(ProblemReportDialog(self, self._check_failure, self.conn))

    # ---------------------------------------------------------------- folder & save
    def _show_outdir(self) -> None:
        self.lbl_outdir.set_path(str(self.out_dir))

    def _open_outdir(self) -> None:
        self.out_dir.mkdir(parents=True, exist_ok=True)
        QDesktopServices.openUrl(QUrl.fromLocalFile(str(self.out_dir)))

    def _save(self) -> None:
        iface, port, title = self.selection()
        if iface == "canhacker":
            canhacker.default_terminator = self.chk_canhacker_term.isChecked()
            canhacker.save_defaults()
        self._accept_driver()
        self.conn.update(iface, port, self.out_dir, self._terminated(), title)
        self.accept()

    def done(self, result: int) -> None:  # accept() and reject() both end here
        self._closed = True
        _let_finish(self._check)
        _let_finish(self._scan)
        self._check = self._scan = None
        super().done(result)


def ensure_ready(conn: CanConnection, parent: QWidget) -> bool:
    """Open the connection dialog if the adapter is not set up yet. True when CAN work may start."""
    taken = conn.busy_reason()
    if taken:
        QMessageBox.information(parent, tr("common.adapter_busy"), taken)
        return False
    if not conn.ready:
        run_dialog(ConnectionDialog(conn, parent, resume=True))
    return conn.ready
