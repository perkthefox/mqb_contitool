"""Main window: menu, mode tabs, the start/ECU screen or the CAN terminal, the log, and the status bar."""

from __future__ import annotations

import inspect
import json
import sys
import time
from pathlib import Path
from typing import Any

from PySide6.QtCore import Qt, QTimer, QUrl
from PySide6.QtGui import QAction, QCloseEvent, QDesktopServices, QKeySequence
from PySide6.QtWidgets import (
    QFileDialog,
    QMainWindow,
    QMessageBox,
    QSplitter,
    QVBoxLayout,
    QWidget,
)

from contitool import __version__, session_log
from contitool.can import (
    BusScanResult,
    DiscoveredEcu,
    can_ars4b_status,
    can_backup,
    can_bcm_read_all,
    can_cure_fbl_fingerprint,
    can_elv_read_dflash,
    can_elv_read_dflash_spc,
    can_elv_status,
    can_flash_frf,
    can_fpke_full_read,
    can_identify,
    can_kombi_full_read,
    can_mrr_read_keys,
    can_mrr_status,
    can_restore_backup,
    can_scan_bus,
    can_uds_read_dtc,
    close_active_fpke_link,
)
from contitool.can.bridge import BRIDGE_NATIVE_INTERFACES
from contitool.can.rvc import RVC_REPORT, can_rvc_calibrate, can_rvc_status
from contitool.cli.formatting import (
    Style,
    format_cflash_report,
    format_dflash_report,
    format_eeprom_report,
    format_opbt_report,
    format_uflash_report,
)
from contitool.can.payloads import fbl_sa2_rounds
from contitool.core import (
    AUTHOR_CREDIT,
    AUTHOR_DONATE_BTC,
    AUTHOR_DONATE_TRIBUTE_URL,
    AUTHOR_DONATE_USDT_TON,
    AUTHOR_DONATE_USDT_TRC20,
    AUTHOR_DRIVE2_URL,
    AUTHOR_SITE_SHORT,
    AUTHOR_SITE_URL,
    AUTHOR_TG_URL,
    analyze_cflash,
    analyze_dflash,
    analyze_dflash_datasets,
    analyze_dflash_swap,
    analyze_eeprom,
    analyze_opbt,
    analyze_uflash,
)
from contitool.core.constants import FBL_MOD_OFFSET
from contitool.core.elv import (
    ELV_DFLASH_COMPACT_SIZE,
    ELV_DFLASH_RAW64K_SIZE,
    elv_detect_folder_files,
    elv_is_dflash_bytes,
    is_elv_ident,
)
from contitool.core.elv_spc import (
    ELV_SPC_DFLASH_SIZE,
    ELV_SPC_REPORT_FILENAMES,
    ELV_VARIANT_SPC560D,
    elv_is_spc_dflash_bytes,
    elv_spc_detect_variant,
)
from contitool.core.fpke import detect_fpke_files, is_fpke_ident, is_mqb_immo_bin
from contitool.core.frf import (
    FrfImage,
    frf_ident_problems,
    frf_signature_problem,
    read_flash_file,
)
from contitool.core.kombi import detect_kombi_files, is_kombi_ident
from contitool.core.mrr import MRR_DFLASH_SIZE, mrr_detect_profile, mrr_parse_dflash_fee
from contitool.gui import motion
from contitool.gui.connection import CanConnection, ConnectionDialog, ensure_ready
from contitool.gui.dialogs.guide import GuideDialog
from contitool.gui.dialogs.identified import EcuFoundDialog
from contitool.gui.dialogs.languages import LanguagesDialog
from contitool.gui.dialogs.problem_report import ProblemReportDialog
from contitool.gui.dialogs.restore import RestoreDialog
from contitool.gui.dialogs.settings import SettingsDialog
from contitool.gui.language import save_ui_lang
from contitool.gui.screens.ars4b import Ars4bScreen
from contitool.gui.screens.bcm import BcmScreen
from contitool.gui.screens.bus import BusScreen
from contitool.gui.screens.ecu import EcuScreen
from contitool.gui.screens.elv import ElvScreen
from contitool.gui.screens.fpke import FpkeScreen
from contitool.gui.screens.kombi import KombiScreen
from contitool.gui.screens.mrr import MrrScreen
from contitool.gui.screens.rvc import RvcScreen
from contitool.gui.screens.start import StartScreen
from contitool.gui.screens.terminal import TerminalScreen
from contitool.gui.theme import build_app_icon
from contitool.gui.update_check import UpdateChecker
from contitool.gui.widgets.execution_panel import ExecutionPanel
from contitool.gui.widgets.header import AppHeader
from contitool.gui.widgets.page import Callout, CurrentStack, TextResultDialog, run_dialog
from contitool.gui.worker import OperationRunner
from contitool.gui.workspace import NAMES, Workspace, _remember_recent
from contitool.i18n import localized, source_pair, subscribe_lang_change, tr
from contitool.progress import LogEntry
from contitool.report import Failure
from contitool.storage import (
    keep_as_base,
    latest_area,
    new_session,
    unit_name,
    unit_of_cflash,
    unit_of_ident,
)

CURE_TITLE = source_pair("labels.main_window.fixing_programming_fingerprint")


class MainWindow(QMainWindow):
    """Owns the gateway being worked on, the adapter settings, and the single operation runner."""

    def __init__(self) -> None:
        super().__init__()
        self.setWindowIcon(build_app_icon())
        self.resize(1180, 840)
        self.setMinimumSize(940, 640)

        self.runner = OperationRunner(self)
        self.ws = Workspace(self)
        self.conn = CanConnection(self)
        self._active_screen = "start"
        self._last_workspace = ""
        self._last_cluster_screen: str = "fpke"  # "fpke" | "kombi" — last focused cluster for BCM/MRR/ELV material

        root = QWidget()
        self.setCentralWidget(root)
        lay = QVBoxLayout(root)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(0)
        lay.addWidget(self._build_header())

        self.vnci_banner_wrap = QWidget()
        vb_lay = QVBoxLayout(self.vnci_banner_wrap)
        vb_lay.setContentsMargins(16, 6, 16, 4)
        vb_lay.setSpacing(0)
        self.vnci_banner = Callout("warn")
        self.vnci_banner.label.setText(tr("common.vnci_instability_warning"))
        vb_lay.addWidget(self.vnci_banner)
        self.vnci_banner_wrap.setVisible(False)
        lay.addWidget(self.vnci_banner_wrap)

        self.splitter = QSplitter(Qt.Orientation.Vertical)
        self.splitter.setChildrenCollapsible(False)
        self.splitter.setHandleWidth(1)

        self.stack = CurrentStack()
        self.start_screen = StartScreen(self.conn)
        self.bus_screen = BusScreen(self.conn, self.runner)
        self.ecu_screen = EcuScreen(self.ws, self.conn, self.runner)
        self.fpke_screen = FpkeScreen(self.conn, self.runner)
        self.kombi_screen = KombiScreen(self.conn, self.runner)
        self.bcm_screen = BcmScreen(
            self.conn,
            self.runner,
            cluster_provider=self._provide_fpke_cluster_material,
        )
        self.mrr_screen = MrrScreen(
            self.conn,
            self.runner,
            cluster_provider=self._provide_fpke_cluster_material,
        )
        self.ars4b_screen = Ars4bScreen(
            self.conn,
            self.runner,
            cluster_provider=self._provide_fpke_cluster_material,
        )
        self.elv_screen = ElvScreen(
            self.conn,
            self.runner,
            cluster_provider=self._provide_fpke_cluster_material,
        )
        self.rvc_screen = RvcScreen(self.conn, self.runner)
        units = {
            "fpke": self.fpke_screen,
            "kombi": self.kombi_screen,
            "bcm": self.bcm_screen,
            "mrr": self.mrr_screen,
            "ars4b": self.ars4b_screen,
            "elv": self.elv_screen,
            "rvc": self.rvc_screen,
        }
        # The gateway keeps its document in Workspace. Other screens own their state.
        self._screens = {"j533": self.ecu_screen, **units}
        self._documents = {"j533": self.ws, **units}
        self.stack.addWidget(self.start_screen)
        self.stack.addWidget(self.bus_screen)
        for screen in self._screens.values():
            self.stack.addWidget(screen)
            screen.close_requested.connect(self.close_ecu)

        self.start_screen.scan_bus_requested.connect(self.scan_can_bus)
        self.start_screen.read_can_requested.connect(self.read_over_can)
        self.start_screen.restore_requested.connect(self.restore_backup)
        self.start_screen.open_folder_requested.connect(self.open_folder)
        self.start_screen.open_files_requested.connect(self.open_files)
        self.start_screen.files_dropped.connect(self._load_paths)
        self.start_screen.wiring_requested.connect(self.show_guide)
        self.start_screen.connection_requested.connect(self.show_connection)
        self.bus_screen.scan_requested.connect(self.scan_can_bus)
        self.bus_screen.read_ecu_requested.connect(self._on_bus_read_ecu)
        self.bus_screen.restore_ecu_requested.connect(self._on_bus_restore_ecu)
        self.bus_screen.open_j533_workspace_requested.connect(lambda: self.switch_ecu_view("j533"))
        self.bus_screen.open_fpke_workspace_requested.connect(self._on_bus_open_fpke_workspace)
        self.bus_screen.open_kombi_workspace_requested.connect(self._on_bus_open_kombi_workspace)
        self.bus_screen.open_bcm_workspace_requested.connect(self._on_bus_open_bcm_workspace)
        self.bus_screen.open_mrr_workspace_requested.connect(self._on_bus_open_mrr_workspace)
        self.bus_screen.open_ars4b_workspace_requested.connect(self._on_bus_open_ars4b_workspace)
        self.bus_screen.open_elv_workspace_requested.connect(self._on_bus_open_elv_workspace)
        self.bus_screen.open_rvc_workspace_requested.connect(lambda: self.switch_ecu_view("rvc"))
        self.bus_screen.open_terminal_requested.connect(self._on_bus_open_terminal)
        self.bus_screen.back_requested.connect(lambda: self.switch_ecu_view("start"))
        self.ecu_screen.report_requested.connect(self.show_report)
        self.ecu_screen.restore_requested.connect(lambda: self.restore_backup(force_j533=True))
        self.ecu_screen.terminal_requested.connect(self._open_in_terminal)
        self.bcm_screen.open_terminal_requested.connect(self._on_bcm_open_terminal)
        self.mrr_screen.open_terminal_requested.connect(self._on_mrr_open_terminal)
        self.ars4b_screen.open_terminal_requested.connect(self._on_ars4b_open_terminal)
        self.elv_screen.open_terminal_requested.connect(self._on_elv_open_terminal)
        self.rvc_screen.open_terminal_requested.connect(self._on_rvc_open_terminal)

        self.console = ExecutionPanel(self.runner)
        self.console.setMinimumHeight(120)
        self.console.setVisible(False)
        for screen in (self.bus_screen, *self._screens.values()):
            screen.note.connect(self.console.note)
            screen.note.connect(self._ensure_console_visible)
        self.splitter.addWidget(self.stack)
        self.splitter.addWidget(self.console)
        self.splitter.setStretchFactor(0, 1)
        self.splitter.setSizes([660, 180])
        self._journal_slide = motion.JournalSlide(self.splitter, self.console)

        self.terminal = TerminalScreen(self.conn, self.runner)
        self.conn.in_use = self._adapter_in_use
        self.modes = CurrentStack()
        self.modes.addWidget(self.splitter)
        self.modes.addWidget(self.terminal)
        lay.addWidget(self.modes, 1)
        self.stack.currentChanged.connect(lambda _index: motion.reveal(self.stack))
        self.modes.currentChanged.connect(lambda _index: motion.reveal(self.modes))
        lay.addWidget(self.console.status_widget)

        self._build_menu()

        for document in self._documents.values():
            document.changed.connect(self._refresh_screen)
            document.changed.connect(self._refresh_header)
        self.conn.changed.connect(self._refresh_header)
        self.conn.changed.connect(self._record_adapter_change)
        self._record_adapter_change()
        self.console.btn_toggle_log.toggled.connect(self._set_console_visible)
        self.console.btn_hide.clicked.connect(lambda: self._set_console_visible(False))
        self.runner.operation_started.connect(self._on_operation_started)
        self.runner.busy_changed.connect(self._on_busy)
        self.runner.operation_finished.connect(self._on_operation_finished)
        self.terminal.problem.connect(self.offer_problem_report)
        self.terminal.adapter_in_use.connect(self.btn_conn.setDisabled)
        self.terminal.adapter_in_use.connect(self.act_conn.setDisabled)
        self._opened_at = time.time()
        self._report_dlg: ProblemReportDialog | None = None
        self._quit_when_idle = False  # Quit was confirmed during an operation: close once it has ended
        self._unsub = subscribe_lang_change(lambda _l: self.retranslate_ui())
        self.retranslate_ui()
        self._refresh_screen()

    # ────────────────────────────── header & menu ──────────────────────────────
    def _build_header(self) -> AppHeader:
        self.header = AppHeader()
        self.header.mode_requested.connect(self.set_mode)
        self.header.unit_requested.connect(self.switch_ecu_view)
        self.header.adapter.clicked.connect(self.show_connection)
        self.header.settings.clicked.connect(self.show_settings)
        self.header.language.picked.connect(save_ui_lang)
        self.header.language.manage_requested.connect(self.show_languages)

        self.tab_bus = self.header.modes["bus"]
        self.tab_ecu = self.header.modes["ecu"]
        self.tab_term = self.header.modes["terminal"]
        self.btn_conn = self.header.adapter
        self.btn_settings = self.header.settings
        self._lang_buttons = self.header.language.buttons
        self.ecu_switch_track = self.header.switcher
        self.btn_sw_j533 = self.header.units["j533"]
        self.btn_sw_fpke = self.header.units["fpke"]
        self.btn_sw_kombi = self.header.units["kombi"]
        self.btn_sw_bcm = self.header.units["bcm"]
        self.btn_sw_mrr = self.header.units["mrr"]
        self.btn_sw_ars4b = self.header.units["ars4b"]
        self.btn_sw_elv = self.header.units["elv"]
        return self.header

    def _build_menu(self) -> None:
        def act(slot, shortcut: QKeySequence | QKeySequence.StandardKey | str | None = None) -> QAction:  # noqa: ANN001
            a = QAction(self)
            a.triggered.connect(lambda _c=False: slot())
            if shortcut is not None:
                a.setShortcut(QKeySequence(shortcut))
            return a

        mb = self.menuBar()
        self.menu_file = mb.addMenu("")
        self.act_scan = act(lambda: self.scan_can_bus("all"), "Ctrl+Shift+R")
        self.act_read = act(self.read_over_can, "Ctrl+R")
        self.act_folder = act(self.open_folder, QKeySequence.StandardKey.Open)
        self.act_files = act(self.open_files, "Ctrl+Shift+O")
        self.act_export = act(self._export_active)
        self.act_restore = act(self.restore_backup)
        self.act_frf = act(self._flash_frf_active)
        self.act_report = act(self.show_report, "Ctrl+I")
        self.act_sync_calc = act(self.open_sync_calculator)
        self.act_close = act(self.close_ecu, QKeySequence.StandardKey.Close)
        self.act_conn = act(self.show_connection)
        self.act_settings = act(self.show_settings, QKeySequence.StandardKey.Preferences)
        self.act_settings.setMenuRole(QAction.MenuRole.PreferencesRole)
        self.act_quit = act(self.close, QKeySequence.StandardKey.Quit)
        self.act_quit.setMenuRole(QAction.MenuRole.QuitRole)
        for a in (self.act_scan, self.act_read, self.act_folder, self.act_files, None, self.act_export, self.act_restore, self.act_frf, None, self.act_sync_calc, self.act_report, self.act_close, None, self.act_conn, self.act_settings, None, self.act_quit):
            self.menu_file.addSeparator() if a is None else self.menu_file.addAction(a)

        self.menu_view = mb.addMenu("")
        self.act_mode_bus = act(lambda: self.set_mode("bus"), "Ctrl+B")
        self.act_mode_ecu = act(lambda: self.set_mode("ecu"), "Ctrl+1")
        self.act_mode_term = act(lambda: self.set_mode("terminal"), "Ctrl+2")
        self.act_log = QAction(self)
        self.act_log.setCheckable(True)
        self.act_log.setShortcut(QKeySequence("Ctrl+J"))
        self.act_log.toggled.connect(self._set_console_visible)
        self.menu_view.addAction(self.act_mode_bus)
        self.menu_view.addAction(self.act_mode_ecu)
        self.menu_view.addAction(self.act_mode_term)
        self.menu_view.addSeparator()
        self.menu_view.addAction(self.act_log)
        self.menu_view.addSeparator()
        self.act_languages = act(self.show_languages)
        self.menu_view.addAction(self.act_languages)

        self.menu_help = mb.addMenu("")
        self.act_guide = act(self.show_guide, QKeySequence.StandardKey.HelpContents)
        self.act_problem = act(self.report_problem)
        self.act_open_logs = act(self.open_logs_folder)
        self.updates = UpdateChecker(self)
        self.act_updates = act(lambda: self.updates.check(manual=True))
        self.act_about = act(self.show_about)
        self.act_about.setMenuRole(QAction.MenuRole.AboutRole)
        self.menu_help.addAction(self.act_guide)
        self.menu_help.addAction(self.act_problem)
        self.menu_help.addAction(self.act_open_logs)
        self.menu_help.addAction(self.act_updates)
        self.menu_help.addAction(self.act_about)

    def _active_unit(self) -> str:
        """A lone ECU remains the implicit target when viewing the bus."""
        if self._active_screen in self._documents and self._documents[self._active_screen].is_open:
            return self._active_screen
        opened = [key for key, doc in self._documents.items() if doc.is_open]
        return opened[0] if len(opened) == 1 and self._active_screen != "home" else ""

    def _is_fpke_active(self) -> bool:
        return self._active_unit() == "fpke"

    def _is_kombi_active(self) -> bool:
        return self._active_unit() == "kombi"

    def _is_bcm_active(self) -> bool:
        return self._active_unit() == "bcm"

    def _is_mrr_active(self) -> bool:
        return self._active_unit() == "mrr"

    def _is_ars4b_active(self) -> bool:
        return self._active_unit() == "ars4b"

    def _is_elv_active(self) -> bool:
        return self._active_unit() == "elv"

    def _export_active(self) -> None:
        if self._is_ars4b_active():
            self.ars4b_screen.action_export_json()
        elif self._is_elv_active():
            self.elv_screen.action_export_json()
        elif self._active_unit() == "rvc":
            self.rvc_screen.action_export_json()
        elif self._is_mrr_active():
            self.mrr_screen.action_export_json()
        elif self._is_bcm_active():
            self.bcm_screen.action_export_keys_json()
        elif self._is_kombi_active():
            self.kombi_screen.export_backup()
        elif self._is_fpke_active():
            self.fpke_screen.export_backup()
        else:
            self.ecu_screen.export_backup()

    def _flash_frf_active(self) -> None:
        if self._is_mrr_active():
            self.mrr_screen.action_flash_frf()
        else:
            self.flash_frf()

    def _create_session_dir(self, unit: str, kind: str, *, dumps: bool = False) -> Path | None:
        try:
            return new_session(self.conn.out_dir, unit, kind, dumps=dumps)
        except OSError as exc:
            QMessageBox.warning(
                self,
                tr("common.session_folder_error"),
                str(exc),
            )
            return None

    def _provide_fpke_cluster_material(self) -> dict[str, Any] | None:
        scr: FpkeScreen | None = None
        if self.fpke_screen.is_open and self.kombi_screen.is_open:
            prefer = self._active_screen if self._active_screen in ("fpke", "kombi") else self._last_cluster_screen
            scr = self.kombi_screen if prefer == "kombi" else self.fpke_screen
        elif self.fpke_screen.is_open:
            scr = self.fpke_screen
        elif self.kombi_screen.is_open:
            scr = self.kombi_screen
        if scr is None:
            return None
        df_bytes = scr.document.working_dflash_bytes
        cf_bytes = scr.document.cflash_bytes
        if df_bytes is not None:
            return {
                "dflash_bytes": df_bytes,
                "cflash_bytes": cf_bytes,
                "s0_hex": str(getattr(scr, "_cached_s0_hex", "") or ""),
                "s1_hex": str(getattr(scr, "_cached_s1_hex", "") or ""),
            }
        df_path = scr.document.working_dflash_path or scr.files.get("dflash")
        if df_path is None or not df_path.is_file():
            return None
        cf_path = scr.files.get("cflash")
        try:
            df_raw = df_path.read_bytes()
            cf_raw = cf_bytes if cf_bytes is not None else (cf_path.read_bytes() if (cf_path is not None and cf_path.is_file()) else None)
        except OSError:
            return None
        return {
            "dflash_bytes": df_raw,
            "cflash_bytes": cf_raw,
            "s0_hex": str(getattr(scr, "_cached_s0_hex", "") or ""),
            "s1_hex": str(getattr(scr, "_cached_s1_hex", "") or ""),
        }

    def _refresh_header(self) -> None:
        scan = self.bus_screen.scan_result
        show_bus = self.bus_screen.has_scan or self._active_screen == "bus"
        self.act_mode_bus.setVisible(show_bus)
        self.act_mode_bus.setEnabled(show_bus)
        opened = {key: doc.part_number for key, doc in self._documents.items() if doc.is_open}
        self.bus_screen.set_loaded_flags(**{f"{key}_loaded": key in opened for key in self._documents})
        self.header.refresh(
            self.conn, opened, self._active_screen, len(scan.ecus) if scan else 0,
            self.modes.currentWidget() is self.terminal,
        )
        self.vnci_banner.label.setText(tr("common.vnci_instability_warning"))
        self.vnci_banner_wrap.setVisible(bool(self.conn.ready and self.conn.is_vnci))
        self.act_close.setEnabled(bool(opened) and self._active_screen != "home" and not self.runner.is_busy)
        unit = self._active_unit()
        self.act_report.setEnabled(unit in {"j533", "fpke", "kombi"} or (not unit and "j533" in opened))
        self.act_export.setEnabled(self._can_export(unit))
        if self._active_screen == "home":
            # Never operate on a document hidden behind the ECU picker.
            self.act_report.setEnabled(False)
            self.act_export.setEnabled(False)

    def _can_export(self, unit: str) -> bool:
        if unit == "elv":
            return bool(self.elv_screen._dflash_parsed or self.elv_screen._passport)
        if unit == "rvc":
            return bool(self.rvc_screen.report)
        if unit == "mrr":
            radar = self.mrr_screen
            return bool(radar._passport or radar._status or radar._ika_hex or radar._gfa_hex)
        if unit == "ars4b":
            session = self.ars4b_screen.session
            return bool(session.passport or session.status or session.keys)
        if unit == "bcm":
            return bool(self.bcm_screen._ika_hex or self.bcm_screen._gfa_hex or self.bcm_screen._status)
        if unit == "fpke":
            return bool(self.fpke_screen.files)
        if unit == "kombi":
            return bool(self.kombi_screen.files)
        return self.ws.is_open


    def switch_ecu_view(self, target: str) -> None:
        """Show a specific workspace or the picker without discarding other units."""
        if self.modes.currentWidget() is self.terminal:
            self.terminal.disconnect_bus()
            self.modes.setCurrentWidget(self.splitter)
        if target == "start" and any(doc.is_open for doc in self._documents.values()):
            target = "home"
        self._active_screen = target
        session_log.record_event("UI", f"View -> {target}")
        self._sync_mode()

    def set_mode(self, mode: str) -> None:
        """Release the adapter when leaving the terminal and remember the previous ECU."""
        term = mode == "terminal" and not self.runner.is_busy
        if term:
            unit = self._active_unit()
            if unit or self.ws.is_open:
                self.terminal.set_target_ecu(unit or "j533")
        else:
            self.terminal.disconnect_bus()
            if mode == "bus":
                self._active_screen = "bus"
            elif mode == "home":
                self._active_screen = "home"
            elif mode == "ecu" and self._active_screen in ("bus", "home"):
                previous = self._last_workspace
                self._active_screen = previous if previous and self._documents[previous].is_open else "start"
        self.modes.setCurrentWidget(self.terminal if term else self.splitter)
        session_log.record_event("UI", f"Mode -> {'terminal' if term else self._active_screen}")
        self._sync_mode()

    def _sync_mode(self) -> None:
        log_available = self.modes.currentWidget() is not self.terminal
        self.console.status_divider.setVisible(log_available)
        self.console.btn_toggle_log.setVisible(log_available)
        self.act_log.setEnabled(log_available)
        self._refresh_screen()
        self._refresh_header()


    def _open_in_terminal(self, request: str) -> None:
        self.set_mode("terminal")
        if self.modes.currentWidget() is self.terminal:
            self.terminal.prefill_uds(request)

    def _on_busy(self, busy: bool) -> None:
        self.start_screen.set_busy(busy)
        self.tab_term.setEnabled(not busy)
        self.act_mode_term.setEnabled(not busy)
        self.tab_term.setToolTip(tr("ui.main_window.unavailable_while_operation_runs") if busy else "")
        self._refresh_header()

    def _refresh_screen(self) -> None:
        if self._active_screen == "bus":
            self.stack.setCurrentWidget(self.bus_screen)
            return
        if self._active_screen == "home" and any(doc.is_open for doc in self._documents.values()):
            self.stack.setCurrentWidget(self.start_screen)
            self.start_screen.refresh_recent()
            return
        order = ("kombi", "fpke", "j533", "bcm", "mrr", "ars4b", "elv", "rvc")
        for key in (self._active_screen, *order):
            if key in self._documents and self._documents[key].is_open:
                self._active_screen = self._last_workspace = key
                if key in ("fpke", "kombi"):
                    self._last_cluster_screen = key
                self.stack.setCurrentWidget(self._screens[key])
                return
        self._active_screen = "start"
        self.stack.setCurrentWidget(self.start_screen)
        self.start_screen.refresh_recent()

    def _set_console_visible(self, show: bool) -> None:
        self._journal_slide.set_open(show)
        for ctrl in (self.console.btn_toggle_log, self.act_log):
            ctrl.blockSignals(True)
            ctrl.setChecked(show)
            ctrl.blockSignals(False)

    def _ensure_console_visible(self, _title: str = "") -> None:
        self._set_console_visible(True)

    def _on_operation_started(self, title: str = "") -> None:
        self._ensure_console_visible(title)
        if self.conn.ready and self.conn.is_vnci:
            self.runner.log_added.emit(
                LogEntry(timestamp=time.time(), level="warning", message=tr("common.vnci_instability_warning"))
            )

    # ────────────────────────────── loading ──────────────────────────────
    @staticmethod
    def _detect_mrr_offline_file(paths: list[Path], *, json_only: bool = False) -> Path | None:
        """Return a recognizable offline 13 ACC Radar file (mrr_keys.json, verified CodeFlash/App, or MRR Dflash)."""
        files: list[Path] = []
        for p in paths:
            if p.is_dir():
                files.extend(sorted(f for f in p.iterdir() if f.is_file()))
            elif p.is_file():
                files.append(p)
        # 1. Explicit MRR JSON reports (mrr_keys.json or exported report JSON)
        for f in files:
            if f.suffix.lower() != ".json":
                continue
            try:
                if f.stat().st_size > 2 * 1024 * 1024:
                    continue
                data = json.loads(f.read_text(encoding="utf-8"))
            except (OSError, UnicodeDecodeError, json.JSONDecodeError):
                continue
            if isinstance(data, dict) and (
                data.get("ecu_kind") == "mrr"
                or ("dflash_fee" in data and ("ika_hex" in data or "cflash_cp" in data))
            ):
                return f
        if json_only:
            return None
        # 2. Verified MRR CodeFlash / Application binary dump (skip if a J533 Uflash is present)
        if any("uflash" in f.name.lower() for f in files):
            return None
        for f in files:
            if f.suffix.lower() not in (".bin", ".raw"):
                continue
            try:
                sz = f.stat().st_size
                if sz not in (0x180000, 0x150000, 0x200000, 0x1D0000):
                    continue
                prof = mrr_detect_profile(image_bytes=f.read_bytes())
                if prof.get("verified"):
                    return f
            except OSError:
                continue
        # 3. 192 KiB Bootloader.bin or 64 KiB FBLv sector dump
        from contitool.core.mrr import MRR_BOOT_SIZE, MRR_FBLV_SECTOR_SIZE, mrr_inspect_fblv_rsa_state

        for f in files:
            if f.suffix.lower() not in (".bin", ".raw"):
                continue
            try:
                if f.stat().st_size not in (MRR_BOOT_SIZE, MRR_FBLV_SECTOR_SIZE):
                    continue
                mrr_inspect_fblv_rsa_state(f.read_bytes())
                return f
            except (OSError, ValueError):
                continue
        # 4. 64 KiB DFLASH0 containing verified AUTOSAR Fee KS_META or ShadowSecret
        for f in files:
            if f.suffix.lower() not in (".bin", ".raw"):
                continue
            try:
                if f.stat().st_size != MRR_DFLASH_SIZE:
                    continue
                fee = mrr_parse_dflash_fee(f.read_bytes())
                if fee.get("encryption_scheme", "unknown") != "unknown" or fee.get("shadow_secret_present"):
                    return f
            except (OSError, ValueError):
                continue
        return None

    @staticmethod
    def _detect_ars4b_offline_file(paths: list[Path]) -> Path | None:
        """Return a recognizable offline Continental ARS4B file (JSON report, application binary, or ARS4B DFlash)."""
        files: list[Path] = []
        for p in paths:
            if p.is_dir():
                files.extend(sorted(f for f in p.iterdir() if f.is_file()))
            elif p.is_file():
                files.append(p)
        # 1. Explicit ARS4B JSON reports (ars4b_read_report.json, ars4b_keys.json, or exported report JSON)
        for f in files:
            if f.suffix.lower() != ".json":
                continue
            try:
                if f.stat().st_size > 2 * 1024 * 1024:
                    continue
                data = json.loads(f.read_text(encoding="utf-8"))
            except (OSError, UnicodeDecodeError, json.JSONDecodeError):
                continue
            if isinstance(data, dict) and (
                data.get("ecu_kind") == "ars4b"
                or data.get("ecu") == "13_ARS4B"
                or f.name.lower() in ("ars4b_read_report.json", "ars4b_keys.json")
            ):
                return f
        # 2. ARS4B application binary (0x00FC0000 base -> GRMSTRM\x00 at offset 0x40010)
        if any("uflash" in f.name.lower() for f in files):
            return None
        for f in files:
            if f.suffix.lower() not in (".bin", ".raw"):
                continue
            try:
                sz = f.stat().st_size
                if not (0x40060 <= sz <= 0x240000):
                    continue
                with f.open("rb") as fh:
                    fh.seek(0x40010)
                    if fh.read(8) == b"GRMSTRM\x00":
                        return f
            except OSError:
                continue
        # 3. ARS4B DataFlash binary (GRMSTRM\x00 at offset 0 with ARS410 tag or 0x00800000 base)
        for f in files:
            if f.suffix.lower() not in (".bin", ".raw"):
                continue
            try:
                sz = f.stat().st_size
                if sz not in (32728, 32768, 65536, 131072):
                    continue
                with f.open("rb") as fh:
                    head = fh.read(0x100)
                if head[:8] == b"GRMSTRM\x00" and (
                    b"ARS410" in head or int.from_bytes(head[0x10:0x14], "big") == 0x00800000
                ):
                    return f
            except OSError:
                continue
        return None

    @staticmethod
    def _detect_elv_report_file(paths: list[Path]) -> Path | None:
        """Return a recognizable offline 2B ELV JSON report (`elv_report.json`, etc.)."""
        files: list[Path] = []
        for p in paths:
            if p.is_dir():
                files.extend(sorted(f for f in p.iterdir() if f.is_file()))
            elif p.is_file():
                files.append(p)
        for f in files:
            if f.suffix.lower() != ".json":
                continue
            try:
                if f.stat().st_size > 2 * 1024 * 1024:
                    continue
                data = json.loads(f.read_text(encoding="utf-8"))
            except (OSError, UnicodeDecodeError, json.JSONDecodeError):
                continue
            if isinstance(data, dict) and (
                data.get("ecu_kind") == "elv"
                or (
                    f.name.lower()
                    in (
                        "elv_report.json",
                        "elv_read_report.json",
                        "elv_backup_report.json",
                        *ELV_SPC_REPORT_FILENAMES,
                    )
                    and ("passport" in data or "status" in data or "dflash_analysis" in data)
                )
            ):
                return f
        return None

    def open_folder(self, folder: str = "") -> None:
        self.set_mode("ecu")
        chosen = folder or QFileDialog.getExistingDirectory(
            self, tr("ui.main_window.folder_ecu_dumps"), str(Path.cwd())
        )
        if chosen:
            folder_path = Path(chosen)
            if self._open_rvc_folder(folder_path):
                return
            kombi_files = detect_kombi_files([folder_path])
            fpke_files = detect_fpke_files([folder_path])
            prefer_fpke = bool(
                any(k in fpke_files for k in ("dflash", "extra", "cflash"))
                and not any(k in kombi_files for k in ("dflash", "eel_logical"))
            )
            if kombi_files and not prefer_fpke:
                if self.ws.is_open and not self.bus_screen.has_scan:
                    self.ws.close()
                self._active_screen = "kombi"
                self.kombi_screen.open_from_files(kombi_files, folder=folder_path, source="disk")
                self._refresh_header()
                self._refresh_screen()
                return
            if fpke_files:
                if self.ws.is_open and not self.bus_screen.has_scan:
                    self.ws.close()
                self._active_screen = "fpke"
                self.fpke_screen.open_from_files(fpke_files, folder=folder_path, source="disk")
                self._refresh_header()
                self._refresh_screen()
                return
            mrr_file = self._detect_mrr_offline_file([folder_path], json_only=False)
            if mrr_file is not None:
                self._active_screen = "mrr"
                self.mrr_screen.open_offline(mrr_file)
                _remember_recent(folder_path)
                self._refresh_header()
                self._refresh_screen()
                return
            ars4b_file = self._detect_ars4b_offline_file([folder_path])
            if ars4b_file is not None:
                self._active_screen = "ars4b"
                self.ars4b_screen.open_offline(ars4b_file)
                _remember_recent(folder_path)
                self._refresh_header()
                self._refresh_screen()
                return
            elv_files = elv_detect_folder_files(folder_path)
            if "dflash" in elv_files:
                try:
                    self.elv_screen.open_from_dflash_file(elv_files["dflash"])
                except (OSError, ValueError) as exc:
                    QMessageBox.warning(
                        self,
                        tr("ui.main_window.2b_elv_dump_read_error"),
                        tr(
                            "ui.main_window.could_not_open_elv_dump_dflash_name",
                            dflash_name=elv_files['dflash'].name,
                            exc=exc,
                        ),
                    )
                    return
                self._active_screen = "elv"
                _remember_recent(folder_path)
                self._refresh_header()
                self._refresh_screen()
                return
            elv_report = elv_files.get("report") or self._detect_elv_report_file([folder_path])
            if elv_report is not None:
                try:
                    self.elv_screen.open_from_report_file(elv_report)
                except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
                    QMessageBox.warning(
                        self,
                        tr("ui.main_window.2b_elv_report_read_error"),
                        tr(
                            "ui.main_window.could_not_open_elv_report_elv_report",
                            elv_report_name=elv_report.name,
                            exc=exc,
                        ),
                    )
                    return
                self._active_screen = "elv"
                _remember_recent(folder_path)
                self._refresh_header()
                self._refresh_screen()
                return
            mqb_cand = self._detect_mqb_immo_file([folder_path])
            if mqb_cand is not None:
                _remember_recent(folder_path)
                self.open_sync_calculator(mqb_immo_path=mqb_cand[0], raw=mqb_cand[1])
                return
            missing = self.ws.open_folder(folder_path)
            if self.ws.is_open:
                self._active_screen = "j533"
                if not self.bus_screen.has_scan:
                    if self.fpke_screen.is_open:
                        self.fpke_screen.close_kombi()
                    if self.kombi_screen.is_open:
                        self.kombi_screen.close_kombi()
            self._report_missing(missing, folder_path)
            self._refresh_header()
            self._refresh_screen()

    def open_files(self) -> None:
        self.set_mode("ecu")
        chosen, _ = QFileDialog.getOpenFileNames(
            self,
            tr("ui.main_window.dump_files"),
            str(Path.cwd()),
            "Binary / JSON (*.bin *.raw *.json);;All Files (*)",
        )
        if chosen:
            self._load_paths([Path(c) for c in chosen])

    def _load_paths(self, paths: list[Path]) -> None:
        if len(paths) == 1 and paths[0].is_dir():
            self.open_folder(str(paths[0]))
            return
        file_list = [p for p in paths if p.is_file()]
        if any(p.name == RVC_REPORT for p in file_list) and self._open_rvc_folder(file_list[0].parent):
            return
        kombi_files = detect_kombi_files(file_list)
        fpke_files = detect_fpke_files(file_list)
        prefer_fpke = bool(
            any(k in fpke_files for k in ("dflash", "extra", "cflash"))
            and not any(k in kombi_files for k in ("dflash", "eel_logical"))
        )
        if kombi_files and not prefer_fpke:
            if self.ws.is_open and not self.bus_screen.has_scan:
                self.ws.close()
            self._active_screen = "kombi"
            self.kombi_screen.open_from_files(kombi_files, folder=file_list[0].parent if file_list else None, source="disk")
            self._refresh_header()
            self._refresh_screen()
            return
        if fpke_files:
            if self.ws.is_open and not self.bus_screen.has_scan:
                self.ws.close()
            self._active_screen = "fpke"
            self.fpke_screen.open_from_files(fpke_files, folder=file_list[0].parent if file_list else None, source="disk")
            self._refresh_header()
            self._refresh_screen()
            return
        mrr_file = self._detect_mrr_offline_file(file_list, json_only=False)
        if mrr_file is not None:
            self._active_screen = "mrr"
            self.mrr_screen.open_offline(mrr_file)
            self._refresh_header()
            self._refresh_screen()
            return
        ars4b_file = self._detect_ars4b_offline_file(file_list)
        if ars4b_file is not None:
            self._active_screen = "ars4b"
            self.ars4b_screen.open_offline(ars4b_file)
            self._refresh_header()
            self._refresh_screen()
            return
        for cand in file_list:
            if cand.suffix.lower() in (".bin", ".raw"):
                try:
                    sz = cand.stat().st_size
                    if sz in (ELV_DFLASH_COMPACT_SIZE, ELV_DFLASH_RAW64K_SIZE, ELV_SPC_DFLASH_SIZE):
                        raw = cand.read_bytes()
                        if elv_is_dflash_bytes(raw) or elv_is_spc_dflash_bytes(raw, filename=cand.name):
                            try:
                                self.elv_screen.open_from_dflash_file(cand, raw=raw)
                            except (OSError, ValueError) as exc:
                                QMessageBox.warning(
                                    self,
                                    tr("ui.main_window.2b_elv_dump_read_error"),
                                    tr(
                                        "ui.main_window.could_not_open_elv_dump_cand_name",
                                        cand_name=cand.name,
                                        exc=exc,
                                    ),
                                )
                                return
                            self._active_screen = "elv"
                            self._refresh_header()
                            self._refresh_screen()
                            return
                except OSError:
                    continue
        elv_report = self._detect_elv_report_file(file_list)
        if elv_report is not None:
            try:
                self.elv_screen.open_from_report_file(elv_report)
            except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
                QMessageBox.warning(
                    self,
                    tr("ui.main_window.2b_elv_report_read_error"),
                    tr(
                        "ui.main_window.could_not_open_elv_report_elv_report",
                        elv_report_name=elv_report.name,
                        exc=exc,
                    ),
                )
                return
            self._active_screen = "elv"
            self._refresh_header()
            self._refresh_screen()
            return
        mqb_cand = self._detect_mqb_immo_file(file_list)
        if mqb_cand is not None:
            self.open_sync_calculator(mqb_immo_path=mqb_cand[0], raw=mqb_cand[1])
            return
        rejected = self.ws.open_files(file_list)
        if self.ws.is_open:
            self._active_screen = "j533"
            if not self.bus_screen.has_scan:
                if self.fpke_screen.is_open:
                    self.fpke_screen.close_kombi()
                if self.kombi_screen.is_open:
                    self.kombi_screen.close_kombi()
            self._refresh_header()
            self._refresh_screen()
            if rejected:
                QMessageBox.information(
                    self,
                    tr("ui.main_window.some_files_were_skipped"),
                    tr("ui.main_window.not_recognised_items", items=', '.join(rejected)),
                )
            return
        QMessageBox.warning(
            self,
            tr("ui.main_window.not_recognised_ecu_dumps"),
            tr("ui.main_window.none_files_was_recognised_as_j533_gateway"),
        )

    @staticmethod
    def _detect_mqb_immo_file(paths: list[Path]) -> tuple[Path, bytes] | None:
        candidates: list[Path] = []
        for p in paths:
            if p.is_dir():
                candidates.extend(sorted(f for f in p.iterdir() if f.is_file()))
            elif p.is_file():
                candidates.append(p)
        for cand in candidates:
            if cand.suffix.lower() not in (".bin", ".raw"):
                continue
            try:
                sz = cand.stat().st_size
                if 176 <= sz <= 256:
                    raw = cand.read_bytes()
                    if is_mqb_immo_bin(raw):
                        return cand, raw
            except OSError:
                continue
        return None

    def open_sync_calculator(
        self,
        *,
        mqb_immo_path: Path | None = None,
        raw: bytes | None = None,
    ) -> None:
        from contitool.gui.dialogs.sync_calculator import ClusterSyncCalculatorDialog

        active_scr: FpkeScreen | None = None
        if mqb_immo_path is None and raw is None:
            if self._is_kombi_active():
                active_scr = self.kombi_screen
            elif self._is_fpke_active():
                active_scr = self.fpke_screen
            elif self.kombi_screen.is_open:
                active_scr = self.kombi_screen
            elif self.fpke_screen.is_open:
                active_scr = self.fpke_screen

        if active_scr is not None:
            active_scr.open_sync_calculator_dialog()
            return

        dlg = ClusterSyncCalculatorDialog(
            self,
            conn=self.conn,
            runner=self.runner,
            dflash_bytes=raw if raw is not None else (mqb_immo_path.read_bytes() if mqb_immo_path is not None else None),
            source_path=mqb_immo_path,
            initial_elv_cs_hex=str(getattr(self.elv_screen, "current_k5_hex", "") or ""),
            via_gateway=True,
        )
        dlg.note.connect(self.console.note)
        dlg.note.connect(self._ensure_console_visible)
        run_dialog(dlg)

    def _report_missing(self, missing: list[str], folder: Path) -> None:
        if not self.ws.is_open:
            QMessageBox.warning(
                self,
                tr("ui.main_window.no_dumps_found"),
                tr("ui.main_window.folder_folder_name_has_no_codeflash_dataflash", folder_name=folder.name),
            )
        elif missing:
            names = ", ".join(NAMES[k] for k in missing)
            self._ensure_console_visible()
            self.console.note(
                tr("ui.main_window.not_found_folder_names_some_features_will", names=names)
            )

    def scan_can_bus(self, target_kind: str = "all") -> None:
        """Scan Diagnosis CAN (J533 gateway + connected slave ECUs) or a direct CAN bench harness."""
        self.terminal.disconnect_bus()
        if not ensure_ready(self.conn, self):
            return
        port, iface = self.conn.port, self.conn.interface
        eff_target = None if (not target_kind or target_kind == "all") else target_kind
        self.bus_screen.target_kind = target_kind or "all"
        self.runner.run_task(
            tr("ui.main_window.scanning_can_bus_gateway_slave_ecus"),
            lambda rep: can_scan_bus(port, interface=iface, target_kind=eff_target, reporter=rep),
            on_success=lambda res: QTimer.singleShot(0, lambda: self._on_bus_scanned(res)),
        )

    def _on_bus_scanned(self, res: BusScanResult) -> None:
        self.bus_screen.set_scan_result(res)
        for ecu in res.ecus:
            ecu_pn = (ecu.part_number or "").replace(" ", "").upper()
            if ecu.kind in ("fpke", "kombi"):
                screen = self.kombi_screen if ecu.kind == "kombi" else self.fpke_screen
                if screen.is_open and ecu.ident and not screen.document.conflicts_with_scan(ecu.ident):
                    screen.via_gateway = bool(ecu.via_gateway)
                    screen.gateway_bridge = bool(ecu.bridge_available)
                    screen.gateway_channel = int(ecu.gateway_channel or 0)
                    screen.refresh()
            elif ecu.kind == "bcm" and self.bcm_screen.is_open:
                bcm_pn = (
                    self.bcm_screen._passport.get("part_number")
                    or self.bcm_screen._passport.get("hw_part_number")
                    or ""
                ).replace(" ", "").upper()
                if not bcm_pn or not ecu_pn or bcm_pn == ecu_pn:
                    self.bcm_screen.set_routing(
                        via_gateway=bool(ecu.via_gateway),
                        gateway_bridge=bool(ecu.bridge_available),
                        gateway_channel=0 if ecu.gateway_channel is None else int(ecu.gateway_channel),
                    )
            elif ecu.kind == "mrr" and self.mrr_screen.is_open:
                mrr_pn = (
                    self.mrr_screen._passport.get("part_number")
                    or self.mrr_screen._passport.get("hw_part_number")
                    or ""
                ).replace(" ", "").upper()
                if not mrr_pn or not ecu_pn or mrr_pn == ecu_pn:
                    self.mrr_screen.set_routing(
                        via_gateway=bool(ecu.via_gateway),
                        gateway_bridge=bool(ecu.bridge_available),
                        gateway_channel=2 if ecu.gateway_channel is None else int(ecu.gateway_channel),
                    )
            elif ecu.kind == "ars4b" and self.ars4b_screen.is_open:
                ars_pn = (
                    self.ars4b_screen.session.passport.get("part_number")
                    or self.ars4b_screen.session.passport.get("hw_part_number")
                    or ""
                ).replace(" ", "").upper()
                if not ars_pn or not ecu_pn or ars_pn == ecu_pn:
                    self.ars4b_screen.set_routing(
                        via_gateway=bool(ecu.via_gateway),
                        gateway_bridge=bool(ecu.bridge_available),
                        gateway_channel=2 if ecu.gateway_channel is None else int(ecu.gateway_channel),
                    )
            elif ecu.kind == "elv" and self.elv_screen.is_open:
                elv_pn = (
                    self.elv_screen._passport.get("part_number")
                    or self.elv_screen._passport.get("hw_part_number")
                    or ""
                ).replace(" ", "").upper()
                if not elv_pn or not ecu_pn or elv_pn == ecu_pn:
                    self.elv_screen.set_routing(
                        via_gateway=bool(ecu.via_gateway),
                        gateway_bridge=bool(ecu.bridge_available),
                        gateway_channel=0 if ecu.gateway_channel is None else int(ecu.gateway_channel),
                    )
        self.switch_ecu_view("bus")

    def _on_bus_read_ecu(self, ecu: DiscoveredEcu) -> None:
        self._confirm_read(ecu.to_ident_dict())

    def _on_bus_open_bcm_workspace(self, ecu: DiscoveredEcu) -> None:
        if self.bcm_screen.is_open:
            self.bcm_screen.set_routing(
                via_gateway=bool(ecu.via_gateway),
                gateway_bridge=bool(ecu.bridge_available),
                gateway_channel=int(ecu.gateway_channel or 0),
            )
            self.switch_ecu_view("bcm")
            return
        self.bcm_screen.open_from_discovered(ecu, auto_read=True)
        self.switch_ecu_view("bcm")

    def _on_bcm_open_terminal(self, _kind: str = "bcm") -> None:
        self.set_mode("terminal")
        self.terminal.set_target_ecu("bcm")
        self.terminal.ed_tx.setText("70E")
        self.terminal.ed_rx.setText("778")

    def _on_bus_open_mrr_workspace(self, ecu: DiscoveredEcu) -> None:
        if self.mrr_screen.is_open:
            self.mrr_screen.set_routing(
                via_gateway=bool(ecu.via_gateway),
                gateway_bridge=bool(ecu.bridge_available),
                gateway_channel=2 if ecu.gateway_channel is None else int(ecu.gateway_channel),
            )
            self.switch_ecu_view("mrr")
            return
        self.mrr_screen.open_from_discovered(ecu, auto_read=True)
        self.switch_ecu_view("mrr")

    def _on_bus_open_ars4b_workspace(self, ecu: DiscoveredEcu) -> None:
        if self.ars4b_screen.is_open:
            self.ars4b_screen.set_routing(
                via_gateway=bool(ecu.via_gateway),
                gateway_bridge=bool(ecu.bridge_available),
                gateway_channel=2 if ecu.gateway_channel is None else int(ecu.gateway_channel),
            )
            self.switch_ecu_view("ars4b")
            return
        self.ars4b_screen.open_from_discovered(ecu, auto_read=True)
        self.switch_ecu_view("ars4b")

    def _on_ars4b_open_terminal(self, _kind: str = "ars4b") -> None:
        self.set_mode("terminal")
        self.terminal.set_target_ecu("ars4b")
        self.terminal.ed_tx.setText("757")
        self.terminal.ed_rx.setText("7C1")

    def _on_mrr_open_terminal(self, _kind: str = "mrr") -> None:
        self.set_mode("terminal")
        self.terminal.set_target_ecu("mrr")
        self.terminal.ed_tx.setText("757")
        self.terminal.ed_rx.setText("7C1")

    def _on_bus_open_elv_workspace(self, ecu: DiscoveredEcu) -> None:
        if self.elv_screen.is_open:
            self.elv_screen.set_routing(
                via_gateway=bool(ecu.via_gateway),
                gateway_bridge=bool(ecu.bridge_available),
                gateway_channel=0 if ecu.gateway_channel is None else int(ecu.gateway_channel),
            )
            self.switch_ecu_view("elv")
            return
        self.elv_screen.open_from_discovered(ecu)
        self.switch_ecu_view("elv")

    def _on_elv_open_terminal(self, _kind: str = "elv") -> None:
        self.set_mode("terminal")
        self.terminal.set_target_ecu("elv")
        self.terminal.ed_tx.setText("731")
        self.terminal.ed_rx.setText("79B")

    def _on_rvc_open_terminal(self, _kind: str = "rvc") -> None:
        self.set_mode("terminal")
        self.terminal.set_target_ecu("rvc")

    def _on_bus_restore_ecu(self, ecu: DiscoveredEcu) -> None:
        if ecu.kind in ("kombi", "fpke"):
            self._restore_cluster_backup(ecu.kind, ecu.to_ident_dict())
        else:
            self.restore_backup(force_j533=True)

    def _restore_cluster_backup(self, kind: str, ident: dict[str, Any], *, close_gateway: bool = False) -> None:
        from contitool.gui.cluster.state import ClusterDocument

        screen = self.kombi_screen if kind == "kombi" else self.fpke_screen
        doc = screen.document
        has_dump = doc.working_dflash_bytes is not None or doc.cflash_bytes is not None or bool(doc.files)
        if doc.is_open and has_dump and not doc.identifiers(ident.get("ident") or []):
            # Bricked / bootloader cluster returned no ident: detach the unrelated open document
            # without touching its saved files on disk so recovery can proceed immediately.
            screen.document = ClusterDocument()
        if close_gateway and self.ws.is_open and not self.bus_screen.has_scan:
            self.ws.close()
        self._active_screen = kind
        screen.open_from_ident(ident)
        self._refresh_header()
        self._refresh_screen()
        screen.restore_dflash_from_file()

    def _on_bus_open_terminal(self, ecu: DiscoveredEcu) -> None:
        self.set_mode("terminal")
        self.terminal.set_target_ecu(ecu.kind)
        self.terminal.ed_tx.setText(f"{ecu.uds_tx_id:03X}")
        self.terminal.ed_rx.setText(f"{ecu.uds_rx_id:03X}")

    def _on_bus_open_fpke_workspace(self, ecu: DiscoveredEcu) -> None:
        self._open_bus_cluster(self.fpke_screen, ecu)

    def _on_bus_open_kombi_workspace(self, ecu: DiscoveredEcu) -> None:
        self._open_bus_cluster(self.kombi_screen, ecu)

    def _open_bus_cluster(self, screen: FpkeScreen, ecu: DiscoveredEcu) -> None:
        if not screen.is_open or screen.document.conflicts_with_scan(ecu.ident):
            screen.open_from_ident(ecu.to_ident_dict())
        elif screen.document.identifiers(ecu.ident):
            screen.via_gateway = bool(ecu.via_gateway)
            screen.gateway_bridge = bool(ecu.bridge_available)
            screen.gateway_channel = int(ecu.gateway_channel or 0)
            if not screen.ident_items:
                screen.ident_items = list(ecu.ident)
            screen.refresh()
        self.switch_ecu_view(ecu.kind)

    def read_over_can(self) -> None:
        """Check the link and show who answers first; the read starts only after the user confirms."""
        # Frees the adapter if the terminal holds it. From the start page stay there: another open ECU is not what is read.
        self.set_mode("home" if self._active_screen == "home" else "ecu")
        target_kind = self.start_screen.selected_target_kind()
        if not ensure_ready(self.conn, self):
            return
        port, iface = self.conn.port, self.conn.interface
        if target_kind in ("j533", "fpke", "kombi", "bcm", "mrr", "ars4b", "elv", "rvc"):
            self.bus_screen.clear_scan()
            self._refresh_header()

            def _scan_target(rep: Any) -> dict[str, Any]:
                scan_res = can_scan_bus(port, interface=iface, target_kind=target_kind, reporter=rep)
                # Both radars answer on 0x757 -> 0x7C1: a Continental 2Q0 unit is reported as "ars4b".
                radar_kinds = {"mrr", "ars4b"} if target_kind in ("mrr", "ars4b") else {target_kind}
                for ecu in scan_res.ecus:
                    if ecu.kind in radar_kinds or (target_kind in ("fpke", "kombi") and ecu.diag_addr == "17"):
                        return ecu.to_ident_dict()
                return scan_res.ecus[0].to_ident_dict()

            self.runner.run_task(
                tr("ui.main_window.checking_ecu_link"),
                _scan_target,
                on_success=lambda ident_dict: QTimer.singleShot(0, lambda: self._confirm_read(ident_dict)),
            )
            return

        self.runner.run_task(
            tr("ui.main_window.checking_ecu_link"),
            lambda rep: can_identify(port, interface=iface, reporter=rep),
            # the runner is still busy inside on_success: ask once it has finished
            on_success=lambda res: QTimer.singleShot(0, lambda: self._confirm_read(res)),
        )

    def _confirm_read(self, ident: dict[str, Any]) -> None:
        is_v850_kombi = ident.get("ecu_kind") == "kombi" or is_kombi_ident(ident.get("ident") or [])
        is_fpke_cluster = (not is_v850_kombi) and (ident.get("ecu_kind") == "fpke" or is_fpke_ident(ident.get("ident") or []))
        is_bcm = ident.get("ecu_kind") == "bcm"
        is_mrr = ident.get("ecu_kind") == "mrr"
        is_ars4b = ident.get("ecu_kind") == "ars4b"
        is_elv = ident.get("ecu_kind") == "elv" or is_elv_ident(ident.get("ident") or [])
        dlg = EcuFoundDialog(ident, self.conn, self)
        if run_dialog(dlg) and not dlg.unsupported:
            if is_bcm:
                self._read_bcm_over_can(ident)
                return
            if is_mrr:
                self._read_mrr_over_can(ident)
                return
            if is_ars4b:
                self._read_ars4b_over_can(ident)
                return
            if is_elv:
                self._read_elv_over_can(ident)
                return
            if ident.get("ecu_kind") == "rvc":
                self._read_rvc_over_can(ident)
                return
            if dlg.restore_chosen:
                if is_v850_kombi or is_fpke_cluster:
                    self._restore_cluster_backup("kombi" if is_v850_kombi else "fpke", ident, close_gateway=True)
                else:
                    self._force_j533_restore = True
                    try:
                        self.restore_backup()
                    finally:
                        self._force_j533_restore = False
            elif is_v850_kombi:
                self._read_kombi_over_can(ident)
            elif is_fpke_cluster:
                self._read_fpke_over_can(ident)
            else:
                self._backup_over_can(ident)

    def _read_bcm_over_can(self, ident: dict[str, Any]) -> None:
        """Read 09 BCM passport, CP/RF status, FFB slots, and DTCs over UDS (without IKA/GFA), then open BcmScreen."""
        port, iface = self.conn.port, self.conn.interface
        out_root = self.conn.out_dir
        via_gw = bool(ident.get("via_gateway", False))
        gw_br = bool(ident.get("gateway_bridge", ident.get("bridge_available", False)))
        gw_ch = int(ident.get("gateway_channel") or 0)

        def task(rep: Any) -> dict[str, Any]:
            return can_bcm_read_all(
                port,
                interface=iface,
                via_gateway=via_gw,
                gateway_bridge=gw_br,
                gateway_channel=gw_ch,
                include_keys=False,
                out_root=out_root,
                reporter=rep,
            )

        def done(res: dict[str, Any]) -> None:
            self._active_screen = "bcm"
            self.bcm_screen.open_from_read_result(
                res,
                gateway_bridge=gw_br,
                gateway_channel=gw_ch,
            )
            self._refresh_header()
            self._refresh_screen()

        self.runner.run_task(
            tr("ui.main_window.reading_09_bcm_data"),
            task,
            on_success=done,
        )

    def _read_mrr_over_can(self, ident: dict[str, Any]) -> None:
        """Read 13 ACC Radar passport, Code Flash CP & SWaP state, DFLASH0 (IKA/GFA), and DTCs, then open MrrScreen."""
        port, iface = self.conn.port, self.conn.interface
        via_gw = bool(ident.get("via_gateway", False))
        gw_br = bool(ident.get("gateway_bridge", ident.get("bridge_available", False)))
        gw_ch = 2 if ident.get("gateway_channel") is None else int(ident["gateway_channel"])
        caps = set(ident.get("capabilities") or ())
        ident_list = list(ident.get("ident") or [])
        from contitool.core.mrr import mrr_support_info

        mrr_sup = mrr_support_info(ident_list) if ident_list else {}
        xcp_supported = bool(mrr_sup.get("xcp_supported", True))
        # On direct bench CAN, read full XCP keys + DFLASH0 automatically; via a vehicle gateway (or on early VW372
        # firmware without DID 0x0902 XcpGate), open over pure UDS directly.
        xcp_on_open = (not via_gw) and xcp_supported and (iface in BRIDGE_NATIVE_INTERFACES or "memory" in caps)
        mrr_unit = unit_of_ident(ident_list)
        if mrr_unit == "unknown":
            vals = {i.get("did"): i.get("value", "") for i in ident_list}
            pn = vals.get("F187") or vals.get("F191") or str(ident.get("part_number") or ident.get("hw_number") or "")
            fz = vals.get("F17C") or str(ident.get("fazit") or "")
            mrr_unit = unit_name(pn, fz)
            if mrr_unit == "unknown" and pn:
                mrr_unit = unit_name(pn, "MRR")
            if mrr_unit == "unknown":
                mrr_unit = "mrr_radar"
        s_dir = self._create_session_dir(mrr_unit, "mrr_read", dumps=True)
        if s_dir is None:
            return

        def task(rep: Any) -> dict[str, Any]:
            if xcp_on_open:
                try:
                    st_res = can_mrr_read_keys(
                        port,
                        interface=iface,
                        via_gateway=via_gw,
                        gateway_bridge=gw_br,
                        gateway_channel=gw_ch,
                        session_dir=s_dir,
                        reporter=rep,
                    )
                except Exception as exc:  # noqa: BLE001
                    if ident.get("officially_supported", True):
                        raise
                    exc_text = str(exc)
                    rep.warning(
                        tr("ui.main_window.xcp_memory_read_failed_exc_falling_back", exc=exc)
                    )
                    st_res = can_mrr_status(
                        port,
                        interface=iface,
                        via_gateway=via_gw,
                        gateway_bridge=False,
                        gateway_channel=gw_ch,
                        reporter=rep,
                    )
                    if "0x0902" in exc_text:
                        st_res["xcp_gate_unsupported"] = True
                        st_res["xcp_unavailable_reason"] = exc_text
                    st_res["session_dir"] = str(s_dir)
                    s_dir.mkdir(parents=True, exist_ok=True)
                    (s_dir / "mrr_read_report.json").write_text(
                        json.dumps(st_res, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
                    )
            else:
                st_res = can_mrr_status(
                    port,
                    interface=iface,
                    via_gateway=via_gw,
                    gateway_bridge=False,
                    gateway_channel=gw_ch,
                    reporter=rep,
                )
                st_res["session_dir"] = str(s_dir)
                s_dir.mkdir(parents=True, exist_ok=True)
                (s_dir / "mrr_read_report.json").write_text(
                    json.dumps(st_res, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
                )
            if st_res.get("dtcs") is None:
                try:
                    dtc_res = can_uds_read_dtc(
                        port,
                        0x757,
                        0x7C1,
                        interface=iface,
                        ecu_kind="mrr",
                        via_gateway=via_gw,
                        reporter=rep,
                    )
                    st_res["dtcs"] = dtc_res.get("dtcs", [])
                except Exception as exc:  # noqa: BLE001
                    rep.warning(
                        tr("ui.main_window.could_not_read_13_acc_radar_dtcs", exc=exc)
                    )
                    st_res["dtcs"] = []
            return st_res

        def done(res: dict[str, Any]) -> None:
            saved_dir = Path(str(res.get("session_dir") or s_dir))
            if saved_dir.is_dir():
                _remember_recent(saved_dir)
                self.start_screen.refresh_recent()
            self._active_screen = "mrr"
            self.mrr_screen.open_from_status_result(
                res,
                gateway_bridge=gw_br,
                gateway_channel=gw_ch,
            )
            self._refresh_header()
            self._refresh_screen()

        self.runner.run_task(
            tr("ui.main_window.reading_13_acc_radar_data"),
            task,
            on_success=done,
        )

    def _read_ars4b_over_can(self, ident: dict[str, Any]) -> None:
        """Read the Continental ARS4B radar passport, DTCs, and CP / SWaP / key state, then open Ars4bScreen."""
        port, iface = self.conn.port, self.conn.interface
        via_gw = bool(ident.get("via_gateway", False))
        gw_br = bool(ident.get("gateway_bridge", ident.get("bridge_available", False)))
        gw_ch = int(ident.get("gateway_channel") or 2)

        ident_list = list(ident.get("ident") or [])
        ars_unit = unit_of_ident(ident_list)
        if ars_unit == "unknown":
            vals = {i.get("did"): i.get("value", "") for i in ident_list}
            pn = vals.get("F187") or vals.get("F191") or str(ident.get("part_number") or ident.get("hw_number") or "")
            fz = vals.get("F17C") or str(ident.get("fazit") or "")
            ars_unit = unit_name(pn, fz)
            if ars_unit == "unknown" and pn:
                ars_unit = unit_name(pn, "ARS4B")
            if ars_unit == "unknown":
                ars_unit = "ars4b_radar"
        s_dir = self._create_session_dir(ars_unit, "ars4b_read", dumps=True)
        if s_dir is None:
            return

        def task(rep: Any) -> dict[str, Any]:
            kw: dict[str, Any] = {
                "interface": iface,
                "via_gateway": via_gw,
                "gateway_bridge": gw_br,
                "gateway_channel": gw_ch,
                "reporter": rep,
            }
            try:
                params = inspect.signature(can_ars4b_status).parameters
            except (TypeError, ValueError):
                params = {}
            has_varkw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
            if not has_varkw and params:
                for opt_k in ("via_gateway", "gateway_bridge", "gateway_channel"):
                    if opt_k not in params:
                        kw.pop(opt_k, None)
            st_res = can_ars4b_status(port, **kw)
            st_res["via_gateway"] = via_gw
            st_res["session_dir"] = str(s_dir)
            s_dir.mkdir(parents=True, exist_ok=True)
            (s_dir / "ars4b_read_report.json").write_text(
                json.dumps(st_res, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
            )
            return st_res

        def done(res: dict[str, Any]) -> None:
            saved_dir = Path(str(res.get("session_dir") or s_dir))
            if saved_dir.is_dir():
                _remember_recent(saved_dir)
                self.start_screen.refresh_recent()
            self._active_screen = "ars4b"
            self.ars4b_screen.open_from_status_result(
                res,
                gateway_bridge=gw_br,
                gateway_channel=gw_ch,
            )
            self._refresh_header()
            self._refresh_screen()

        self.runner.run_task(
            tr("ui.main_window.reading_continental_ars4b_radar_data"),
            task,
            on_success=done,
        )

    def _read_elv_over_can(self, ident: dict[str, Any]) -> None:
        """Read 2B ELV passport, status, 32 KB Data Flash (when direct CAN or bridge available), and live 02F9 MAC."""
        port, iface = self.conn.port, self.conn.interface
        via_gw = bool(ident.get("via_gateway", False))
        gw_br = bool(ident.get("gateway_bridge", ident.get("bridge_available", False)))
        gw_ch = 0 if ident.get("gateway_channel") is None else int(ident["gateway_channel"])
        caps = set(ident.get("capabilities") or ())
        read_df_on_open = (not via_gw) and (iface in BRIDGE_NATIVE_INTERFACES or "memory" in caps)

        ident_list = list(ident.get("ident") or [])
        det_variant = elv_spc_detect_variant(ident_list)
        is_spc = det_variant.get("variant") == ELV_VARIANT_SPC560D
        elv_unit = unit_of_ident(ident_list)
        if elv_unit == "unknown":
            vals = {i.get("did"): i.get("value", "") for i in ident_list}
            pn = vals.get("F187") or vals.get("F191") or "3Q0905861"
            fz = vals.get("F17C") or "ELV"
            elv_unit = unit_name(pn, fz)
            if elv_unit == "unknown":
                elv_unit = "elv_3q0905861"
        s_dir = self._create_session_dir(
            elv_unit,
            "elv_dflash_spc" if (read_df_on_open and is_spc) else "elv_dflash",
            dumps=True,
        )
        if s_dir is None:
            return

        def _fallback_status(rep: Any, warn_exc: Exception | None = None) -> dict[str, Any]:
            if warn_exc is not None:
                rep.warning(
                    tr("ui.main_window.automatic_data_flash_read_skipped_warn_exc", warn_exc=warn_exc)
                )
            st_res = can_elv_status(
                port,
                interface=iface,
                via_gateway=via_gw,
                gateway_bridge=False,
                gateway_channel=gw_ch,
                reporter=rep,
            )
            s_dir.mkdir(parents=True, exist_ok=True)
            (s_dir / "elv_report.json").write_text(
                json.dumps(st_res, indent=2, ensure_ascii=False) + "\n",
                encoding="utf-8",
            )
            return st_res

        def task(rep: Any) -> dict[str, Any]:
            if read_df_on_open:
                if is_spc:
                    try:
                        res = can_elv_read_dflash_spc(
                            port,
                            out_dir=s_dir,
                            interface=iface,
                            via_gateway=via_gw,
                            gateway_bridge=gw_br,
                            gateway_channel=gw_ch,
                            read_dtcs=True,
                            reporter=rep,
                        )
                    except Exception as exc:
                        res = _fallback_status(rep, exc)
                else:
                    try:
                        res = can_elv_read_dflash(
                            port,
                            out_dir=s_dir,
                            interface=iface,
                            via_gateway=via_gw,
                            gateway_bridge=gw_br,
                            gateway_channel=gw_ch,
                            reporter=rep,
                        )
                    except RuntimeError as exc:
                        # If probe missed F19E but full passport confirmed SPC560D, switch cleanly to SPC560D readout
                        if "0x00800000" in str(exc) or "SPC560D" in str(exc):
                            try:
                                res = can_elv_read_dflash_spc(
                                    port,
                                    out_dir=s_dir,
                                    interface=iface,
                                    via_gateway=via_gw,
                                    gateway_bridge=gw_br,
                                    gateway_channel=gw_ch,
                                    read_dtcs=True,
                                    reporter=rep,
                                )
                            except Exception as spc_exc:
                                res = _fallback_status(rep, spc_exc)
                        else:
                            raise
            else:
                res = _fallback_status(rep)
            res["session_dir"] = str(s_dir)
            return res

        def done(res: dict[str, Any]) -> None:
            saved_dir = Path(str(res.get("session_dir") or s_dir))
            if saved_dir.is_dir():
                _remember_recent(saved_dir)
                self.start_screen.refresh_recent()
            self._active_screen = "elv"
            self.elv_screen.open_from_read_result(
                res,
                via_gateway=via_gw,
                gateway_bridge=gw_br,
                gateway_channel=gw_ch,
            )
            self._refresh_header()
            self._refresh_screen()

        self.runner.run_task(
            tr("ui.main_window.reading_2b_elv_data"),
            task,
            on_success=done,
        )

    def _read_rvc_over_can(self, ident: dict[str, Any]) -> None:
        """Save both calibration blocks of the 6C camera first, then open RvcScreen. UDS only: status and faults."""
        port, iface = self.conn.port, self.conn.interface
        via_gw = bool(ident.get("via_gateway", False))
        channel = 4 if ident.get("gateway_channel") is None else int(ident["gateway_channel"])
        memory = "memory" in set(ident.get("capabilities") or ())
        vals = {i.get("did"): i.get("value", "") for i in ident.get("ident") or []}
        fazit = str(vals.get("F17C") or "")
        unit = unit_name(str(vals.get("F187") or ""), fazit)
        s_dir = self._create_session_dir(
            unit if unit != "unknown" else "rear_camera_6C", "camera_backup" if memory else "camera_status", dumps=True
        )
        if s_dir is None:
            return

        def task(rep: Any) -> dict[str, Any]:
            if not memory:
                return can_rvc_status(port, interface=iface, out_dir=s_dir, reporter=rep)
            return can_rvc_calibrate(
                port,
                s_dir,
                interface=iface,
                log_path=s_dir / "can_trace.jsonl",
                via_gateway=via_gw,
                gateway_channel=channel,
                reporter=rep,
            )

        def done(res: dict[str, Any]) -> None:
            _remember_recent(s_dir)
            self.start_screen.refresh_recent()
            self._active_screen = "rvc"
            self.rvc_screen.open_from_read(
                res,
                s_dir,
                via_gateway=via_gw,
                gateway_channel=channel,
                memory=memory,
                dump="dump" in set(ident.get("capabilities") or ()),
                fazit=fazit,
            )
            self._refresh_header()
            self._refresh_screen()

        self.runner.run_task(tr("ui.rear_camera.reading"), task, on_success=done, resolve_path=lambda _res: s_dir)

    def _open_rvc_folder(self, folder: Path) -> bool:
        """Open the saved read of a 6C camera. False when the folder holds none."""
        if not (folder / RVC_REPORT).is_file():
            return False
        try:
            self.rvc_screen.open_offline(folder)
        except (OSError, ValueError) as exc:
            QMessageBox.warning(self, tr("common.file_read_error"), str(exc))
            return True
        self._active_screen = "rvc"
        _remember_recent(folder)
        self._refresh_header()
        self._refresh_screen()
        return True

    def _read_fpke_over_can(self, ident: dict[str, Any]) -> None:
        """Read Kombi FPK_E Extra Area + IDAUTH + DataFlash 64 KB over CAN, then open the dedicated Kombi screen."""
        port, iface = self.conn.port, self.conn.interface
        ident_list = list(ident.get("ident") or [])
        via_gw = bool(ident.get("via_gateway", False))
        gw_br = bool(ident.get("gateway_bridge", ident.get("bridge_available", False)))
        gw_ch = int(ident.get("gateway_channel") or 0)
        sdir = self._create_session_dir(unit_of_ident(ident_list), "fpke_read", dumps=True)
        if sdir is None:
            return

        def task(rep: Any) -> dict[str, Any]:
            res = can_fpke_full_read(
                port,
                interface=iface,
                session_dir=sdir,
                ident=ident_list,
                keep_open=not via_gw,
                via_gateway=via_gw,
                gateway_bridge=gw_br,
                gateway_channel=gw_ch,
                reporter=rep,
            )
            res["session_dir"] = str(keep_as_base(sdir))
            return res

        def done(res: dict[str, Any]) -> None:
            folder = Path(str(res.get("session_dir", sdir)))
            detected = detect_fpke_files([folder])
            if self.ws.is_open and not self.bus_screen.has_scan:
                self.ws.close()
            self._active_screen = "fpke"
            self.fpke_screen.begin_can_read_result(ident_list)
            self.fpke_screen.idauth_info = res.get("idauth")
            self.fpke_screen.open_from_files(
                detected,
                folder=folder,
                source="can",
                via_gateway=via_gw,
                gateway_bridge=gw_br,
                gateway_channel=gw_ch,
            )
            self._refresh_header()
            self._refresh_screen()

        self.runner.run_task(
            tr("common.reading_ecu_memory"),
            task,
            on_success=done,
        )

    def _read_kombi_over_can(self, ident: dict[str, Any]) -> None:
        """Read V850E2 17 Kombi VDD DataFlash (132 EEL records at SL 7) over CAN, then open KombiScreen."""
        port, iface = self.conn.port, self.conn.interface
        ident_list = list(ident.get("ident") or [])
        via_gw = bool(ident.get("via_gateway", False))
        gw_br = bool(ident.get("gateway_bridge", ident.get("bridge_available", False)))
        gw_ch = int(ident.get("gateway_channel") or 0)
        sdir = self._create_session_dir(unit_of_ident(ident_list), "kombi_read", dumps=True)
        if sdir is None:
            return

        def task(rep: Any) -> dict[str, Any]:
            res = can_kombi_full_read(
                port,
                interface=iface,
                session_dir=sdir,
                ident=ident_list,
                keep_open=not via_gw,
                via_gateway=via_gw,
                gateway_bridge=gw_br,
                gateway_channel=gw_ch,
                reporter=rep,
            )
            res["session_dir"] = str(keep_as_base(sdir))
            return res

        def done(res: dict[str, Any]) -> None:
            folder = Path(str(res.get("session_dir", sdir)))
            detected = detect_kombi_files([folder])
            if self.ws.is_open and not self.bus_screen.has_scan:
                self.ws.close()
            self._active_screen = "kombi"
            self.kombi_screen.begin_can_read_result(ident_list)
            self.kombi_screen.open_from_files(
                detected,
                folder=folder,
                source="can",
                via_gateway=via_gw,
                gateway_bridge=gw_br,
                gateway_channel=gw_ch,
            )
            self._refresh_header()
            self._refresh_screen()

        self.runner.run_task(
            tr("ui.main_window.reading_17_kombi_eel_dataflash_sl_7"),
            task,
            on_success=done,
        )

    def _backup_over_can(self, ident: dict[str, Any]) -> None:
        """Into the gateway's own dumps/ folder; its first complete read becomes its base_read (storage.py)."""
        port, iface = self.conn.port, self.conn.interface
        sdir = self._create_session_dir(unit_of_ident(ident.get("ident") or []), "read", dumps=True)
        if sdir is None:
            return

        def task(rep: Any) -> dict[str, Any]:
            res = can_backup(port, interface=iface, session_dir=sdir, reporter=rep)
            res["session_dir"] = str(keep_as_base(sdir))
            return res

        def done(res: dict[str, Any]) -> None:
            folder = Path(str(res.get("session_dir", sdir)))
            self._active_screen = "j533"
            self._report_missing(self.ws.open_folder(folder, source="can"), folder)
            area_warns = res.get("area_warnings")
            if isinstance(area_warns, dict) and area_warns:
                self.ws.read_warnings.update({k: str(v) for k, v in area_warns.items() if v})
                self.ws.changed.emit()
            self._refresh_header()
            self._refresh_screen()
            warns = [str(w) for w in (res.get("warnings") or []) if w]
            if warns:
                QTimer.singleShot(0, lambda w=warns: self._show_backup_warnings(w))

        self.runner.run_task(tr("common.reading_ecu_memory"), task, on_success=done)

    def _show_backup_warnings(self, warnings: list[str]) -> None:
        QMessageBox.warning(
            self,
            tr("ui.main_window.eeprom_opbt_read_warning"),
            tr("ui.main_window.codeflash_uflash_dataflash_were_saved_but_optional")
            + "\n\n".join(f"• {w}" for w in warnings),
        )

    def _adapter_in_use(self) -> str:
        if self.runner.is_busy:
            return tr("ui.main_window.ecu_operation_running_wait_until_it_finishes")
        if self.terminal.holds_adapter():
            return tr("ui.main_window.can_terminal_holds_adapter_still_releasing_it")
        return ""

    def restore_backup(self, *, force_j533: bool = False) -> None:
        """Write backup files the user picks back into the ECU; the workflow refuses a backup of another ECU."""
        # The picker only offers gateway recovery. Returning to the previous
        # workspace must not retarget that action to an open instrument cluster.
        force_j533 = force_j533 or self._active_screen == "home" or bool(getattr(self, "_force_j533_restore", False))
        self.set_mode("ecu")  # frees the adapter if the terminal holds it
        if not force_j533 and self._is_kombi_active():
            self.kombi_screen.restore_dflash_from_file()
            return
        if not force_j533 and self._is_fpke_active():
            self.fpke_screen.restore_dflash_from_file()
            return
        dlg = RestoreDialog(self, str(self.ws.folder or self.conn.out_dir))
        if not run_dialog(dlg) or not dlg.kinds or not ensure_ready(self.conn, self):
            return
        close_active_fpke_link()
        files, kinds = dict(dlg.files), dlg.kinds
        port, iface = self.conn.port, self.conn.interface
        cf = files.get("cflash")
        try:
            cf_bytes = cf.read_bytes() if cf else None
            sdir = new_session(self.conn.out_dir, unit_of_cflash(cf_bytes), "restore")
        except OSError as exc:
            QMessageBox.critical(self, tr("common.file_read_error"), str(exc))
            return
        names = ", ".join(NAMES[k] for k in kinds)
        self.runner.run_task(
            tr("ui.main_window.writing_backup_ecu_names", names=names),
            lambda rep: can_restore_backup(port, files, kinds, interface=iface, session_dir=sdir, reporter=rep),
        )

    def _pick_next_active_screen(self) -> str:
        if self.kombi_screen.is_open and (self._last_cluster_screen == "kombi" or not self.fpke_screen.is_open):
            return "kombi"
        if self.fpke_screen.is_open:
            return "fpke"
        if self.kombi_screen.is_open:
            return "kombi"
        if self.ws.is_open:
            return "j533"
        if self.bcm_screen.is_open:
            return "bcm"
        if self.mrr_screen.is_open:
            return "mrr"
        if self.ars4b_screen.is_open:
            return "ars4b"
        if self.elv_screen.is_open:
            return "elv"
        if self.rvc_screen.is_open:
            return "rvc"
        if self.bus_screen.has_scan:
            return "bus"
        return "start"

    def close_ecu(self) -> None:
        if self.runner.is_busy:
            return
        if self._is_elv_active():
            self.elv_screen.close_elv()
            self._active_screen = self._pick_next_active_screen()
            self._refresh_header()
            self._refresh_screen()
            return
        if self._active_unit() == "rvc":
            self.rvc_screen.close_rvc()
            self._active_screen = self._pick_next_active_screen()
            self._refresh_header()
            self._refresh_screen()
            return
        if self._is_mrr_active():
            self.mrr_screen.close_mrr()
            self._active_screen = self._pick_next_active_screen()
            self._refresh_header()
            self._refresh_screen()
            return
        if self._is_ars4b_active():
            self.ars4b_screen.close_ars4b()
            self._active_screen = self._pick_next_active_screen()
            self._refresh_header()
            self._refresh_screen()
            return
        if self._is_bcm_active():
            self.bcm_screen.close_bcm()
            self._active_screen = self._pick_next_active_screen()
            self._refresh_header()
            self._refresh_screen()
            return
        if self._is_kombi_active():
            if self.kombi_screen.is_dflash_modified and QMessageBox.question(
                self,
                tr("ui.main_window.close_ecu"),
                tr("ui.main_window.there_dataflash_changes_were_not_written_cluster"),
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            ) != QMessageBox.StandardButton.Yes:
                return
            self.kombi_screen.close_kombi()
            self._active_screen = self._pick_next_active_screen()
            self._refresh_header()
            self._refresh_screen()
            return
        if self._is_fpke_active():
            if self.fpke_screen.is_cflash_dirty and QMessageBox.question(
                self,
                tr("ui.main_window.close_ecu"),
                tr("ui.main_window.patched_codeflash_cflash_bin_bootloader_has_not_2"),
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            ) != QMessageBox.StandardButton.Yes:
                return
            if self.fpke_screen.is_dflash_modified and QMessageBox.question(
                self,
                tr("ui.main_window.close_ecu"),
                tr("ui.main_window.there_dataflash_changes_were_not_written_cluster"),
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            ) != QMessageBox.StandardButton.Yes:
                return
            self.fpke_screen.close_kombi()
            self._active_screen = self._pick_next_active_screen()
            self._refresh_header()
            self._refresh_screen()
            return
        if not self.ws.is_open:
            return
        pending = [k for k in ("cflash", "dflash", "uflash") if self.ws.pending(k)]
        if pending and QMessageBox.question(
            self,
            tr("ui.main_window.close_ecu"),
            tr("ui.main_window.there_changes_were_not_written_ecu_edited"),
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        ) != QMessageBox.StandardButton.Yes:
            return
        self.ws.close()
        self._active_screen = self._pick_next_active_screen()
        self._refresh_header()
        self._refresh_screen()

    # ────────────────────────────── dialogs ──────────────────────────────
    def show_connection(self) -> None:
        run_dialog(ConnectionDialog(self.conn, self))

    def show_guide(self) -> None:
        run_dialog(GuideDialog(self))

    def _on_operation_finished(self, ok: bool, _summary: str, _target: object) -> None:
        if self._quit_when_idle:
            return
        failure = self.runner.last_failure
        if ok or self.runner.was_cancelled or failure is None:
            return
        if "Stage1SilentError" in failure.traceback and failure.title not in CURE_TITLE:
            QTimer.singleShot(0, self.offer_fingerprint_cure)  # a known cause with a cure: no report needed
        else:
            self.offer_problem_report(failure)

    def offer_fingerprint_cure(self) -> None:
        """Stage 1 of the RAM-loader entry went silent: offer the cure, one UDS reprogram of this ECU's application."""
        box = QMessageBox(self)
        box.setIcon(QMessageBox.Icon.Question)
        box.setWindowTitle(tr("ui.main_window.ram_loader_entry_closed"))
        box.setText(tr("ui.main_window.last_programming_fingerprint_carries_non_zero"))
        from_cf = box.addButton(tr("ui.main_window.ecus_codeflash"), QMessageBox.ButtonRole.AcceptRole)
        from_frf = box.addButton(tr("ui.main_window.frf_odx_file"), QMessageBox.ButtonRole.ActionRole)
        box.addButton(tr("common.cancel"), QMessageBox.ButtonRole.RejectRole)
        box.exec()
        if box.clickedButton() is from_frf:
            self.flash_frf()
            return
        if box.clickedButton() is not from_cf:
            return
        path, _ = QFileDialog.getOpenFileName(
            self, tr("ui.main_window.ecus_codeflash_2"), str(self.ws.folder or self.conn.out_dir),
            "Binary (*.bin *.raw);;All Files (*)",
        )
        if not path or not ensure_ready(self.conn, self):
            return
        port, iface = self.conn.port, self.conn.interface
        try:
            sdir = new_session(self.conn.out_dir, unit_of_cflash(Path(path).read_bytes()), "fingerprint")
        except OSError as exc:
            QMessageBox.critical(self, tr("common.file_read_error"), str(exc))
            return
        self.runner.run_task(
            localized(*CURE_TITLE),
            lambda rep: can_cure_fbl_fingerprint(port, Path(path), interface=iface, session_dir=sdir, reporter=rep),
        )

    def flash_frf(self, path: str = "") -> None:
        """An ODIS FRF or plain ODX over UDS with its own signature (can_flash_frf): a software update on any
        bootloader, and the cure for a fingerprint that closed the RAM-loader entry, without a backup of the ECU."""
        self.set_mode("ecu")
        path = path or QFileDialog.getOpenFileName(
            self, tr("ui.main_window.odis_flash_file_frf_odx"), str(Path.home()),
            tr("ui.main_window.odis_flash_file_frf_odx_all_files"))[0]
        if not path:
            return
        try:
            frf = read_flash_file(Path(path).read_bytes(), Path(path).name)
        except (OSError, ValueError) as exc:
            QMessageBox.critical(self, tr("ui.main_window.frf_odx_flash"), str(exc))
            return
        if not ensure_ready(self.conn, self):
            return
        port, iface = self.conn.port, self.conn.interface
        self.runner.run_task(
            tr("ui.main_window.identifying_ecu_frf"),
            lambda rep: can_identify(port, interface=iface, reporter=rep),
            # the runner is still busy inside on_success: ask once it has finished
            on_success=lambda ident: QTimer.singleShot(0, lambda: self._confirm_frf(frf, ident)),
        )

    def _confirm_frf(self, frf: FrfImage, ident: dict[str, Any]) -> None:
        vals = {i["did"]: str(i["value"]).strip() for i in ident.get("ident") or []}
        hard, soft = frf_ident_problems(frf, vals)
        head = tr(
            "ui.main_window.kind_frf_name_part_number_software_sw",
            kind=frf.kind,
            frf_name=frf.name,
            part_number=frf.part_number,
            sw_version=frf.sw_version,
            f187=vals.get('F187', '?'),
            f189=vals.get('F189', '?'),
            f191=vals.get('F191', '?'),
            f1a3=vals.get('F1A3', '?'),
        )
        title = tr("ui.main_window.kind_flash", kind=frf.kind)
        # the bootloader checks the signature with the key in CodeFlash (0xA2F7), which ContiTool can replace; the
        # engineering bootloader checks none. Both are known from this gateway's latest read or write, if any.
        unit_dir = self.conn.out_dir / unit_of_ident(ident.get("ident") or [])
        cf, uf = latest_area(unit_dir, "Cflash.bin"), latest_area(unit_dir, "Uflash.bin")
        try:
            cflash = cf.read_bytes() if cf else None
        except OSError:
            cflash = None
        fbl_modulus = cflash[FBL_MOD_OFFSET : FBL_MOD_OFFSET + 128] if cflash else None
        sa2_rounds = fbl_sa2_rounds(cflash)
        try:
            fbl_open = bool(uf) and analyze_uflash(uf.read_bytes()).rsa_bypassed
        except (OSError, ValueError):
            fbl_open = False
        why = frf_signature_problem(frf, fbl_modulus=fbl_modulus, fbl_open=fbl_open)
        if why:
            src = tr("ui.main_window.bootloader_key_taken_cf", cf=cf) if cf else ""
            QMessageBox.critical(self, title, head + why + src)
            return
        if hard:
            QMessageBox.critical(self, title, head + tr(
                "ui.main_window.kind_other_hardware",
                kind=frf.kind,
            ) + "; ".join(hard) + ".")
            return
        text = head + tr("ui.main_window.application_erased_written_again_over_uds_kind", kind=frf.kind)
        if soft:
            text += (tr("ui.main_window.odis_would_not_flash_kind_onto_ecu", kind=frf.kind)
                     + "; ".join(soft) + tr("ui.main_window.flash_it_anyway"))
        else:
            text += tr("ui.main_window.flash_it")
        if QMessageBox.question(self, title, text, QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                                QMessageBox.StandardButton.No) != QMessageBox.StandardButton.Yes:
            return
        port, iface = self.conn.port, self.conn.interface
        try:
            sdir = new_session(self.conn.out_dir, unit_of_ident(ident.get("ident") or []), "frf")
        except OSError as exc:
            QMessageBox.critical(self, title, str(exc))
            return
        self.runner.run_task(
            tr("ui.main_window.flashing_frf_name", frf_name=frf.name),
            lambda rep: can_flash_frf(port, frf, interface=iface, session_dir=sdir, allow_unlisted=bool(soft),
                                      fbl_modulus=fbl_modulus, fbl_open=fbl_open, sa2_rounds=sa2_rounds,
                                      reporter=rep),
        )

    def _record_adapter_change(self) -> None:
        session_log.record_adapter(
            interface=self.conn.interface,
            port=self.conn.port,
            title=self.conn.title,
            out_dir=str(self.conn.out_dir),
        )

    def open_logs_folder(self) -> None:
        """Open the current session's log folder (or the `_logs` directory) in the OS file manager."""
        session_log.flush_active_session()
        target = session_log.active_session_dir() or session_log.logs_root(self.conn.out_dir)
        try:
            target.mkdir(parents=True, exist_ok=True)
        except OSError:
            return
        QDesktopServices.openUrl(QUrl.fromLocalFile(str(target)))

    def report_problem(self) -> None:
        """Help menu: about the last failed operation, or everything since the last operation started."""
        since = self.runner.started_at or self._opened_at
        self.offer_problem_report(self.runner.last_failure or Failure(tr("ui.main_window.problem_report"), "", started=since))

    def offer_problem_report(self, failure: Failure) -> None:
        """Non-blocking: the log and the screen stay usable while the offer is open; a newer failure replaces it."""
        if self._report_dlg is not None:
            self._report_dlg.close()
        dumps: dict[str, Path]
        if self._is_kombi_active():
            dumps = self.kombi_screen.document.report_files(include_code_edits=False)
        elif self._is_fpke_active():
            dumps = self.fpke_screen.document.report_files(include_code_edits=True)
        elif self._is_bcm_active():
            dumps = {}
        elif self._is_mrr_active():
            dumps = {}
            mem_rep = self.mrr_screen._last_mem_report
            for reg in (mem_rep.get("regions") or []):
                if isinstance(reg, dict) and reg.get("file"):
                    p = Path(str(reg["file"]))
                    if p.is_file():
                        dumps[f"loaded/{p.name}"] = p
            s_dir_raw = mem_rep.get("session_dir")
            if s_dir_raw:
                s_dir_p = Path(str(s_dir_raw))
                if s_dir_p.is_dir():
                    for name in ("mrr_keys.json", "mrr_read_report.json", "Dflash.bin", "Cflash.bin"):
                        cand = s_dir_p / name
                        if cand.is_file():
                            dumps.setdefault(f"loaded/{cand.name}", cand)
        elif self._is_ars4b_active():
            dumps = self.ars4b_screen.session.report_files()
        elif self._is_elv_active():
            dumps = {}
            df_path = self.elv_screen._dflash_path
            if df_path is not None and df_path.is_file():
                dumps[f"loaded/{df_path.name}"] = df_path
                for rep_name in (
                    "elv_report.json",
                    "elv_read_report.json",
                    "elv_backup_report.json",
                    "elv_spc_report.json",
                    "elv_spc_backup_report.json",
                ):
                    rep_p = df_path.parent / rep_name
                    if rep_p.is_file():
                        dumps[f"loaded/{rep_p.name}"] = rep_p
            rep_path = getattr(self.elv_screen, "_report_path", None)
            if isinstance(rep_path, Path) and rep_path.is_file():
                dumps.setdefault(f"loaded/{rep_path.name}", rep_path)
        else:
            dumps = {f"loaded/{p.name}": p for p in self.ws.original.values()}
            dumps.update({f"edited/{p.name}": p for k, p in self.ws.current.items() if self.ws.modified(k)})
        dlg = ProblemReportDialog(self, failure, self.conn, self.console.txt_full.toPlainText(), dumps)
        dlg.setModal(False)
        dlg.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
        dlg.destroyed.connect(lambda *_a, d=dlg: setattr(self, "_report_dlg", None) if self._report_dlg is d else None)
        self._report_dlg = dlg
        dlg.show()

    def show_languages(self) -> None:
        dialog = LanguagesDialog(self)
        if run_dialog(dialog):
            save_ui_lang(dialog.language_code)

    def show_settings(self) -> None:
        dlg = SettingsDialog(self)
        if not run_dialog(dlg):
            return
        if dlg.check_now_requested:
            self.updates.check(manual=True)
        elif dlg.selected_channel != dlg.initial_channel and getattr(sys, "frozen", False):
            self.updates.check(manual=False)

    def show_about(self) -> None:
        QMessageBox.about(
            self,
            tr("ui.main_window.about"),
            tr(
                "ui.main_window.contitool_version_service_tool_vag_mqb_control",
                version=__version__,
                author_credit=AUTHOR_CREDIT,
                author_site_url=AUTHOR_SITE_URL,
                author_site_short=AUTHOR_SITE_SHORT,
                author_drive2_url=AUTHOR_DRIVE2_URL,
                author_tg_url=AUTHOR_TG_URL,
                author_donate_tribute_url=AUTHOR_DONATE_TRIBUTE_URL,
                author_donate_usdt_ton=AUTHOR_DONATE_USDT_TON,
                author_donate_usdt_trc20=AUTHOR_DONATE_USDT_TRC20,
                author_donate_btc=AUTHOR_DONATE_BTC,
            ),
        )

    def show_report(self) -> None:
        """Full offline analysis of every loaded dump, as plain text."""
        if self._is_kombi_active():
            self.kombi_screen.show_report()
            return
        if self._is_fpke_active():
            self.fpke_screen.show_report()
            return
        if not self.ws.is_open:
            return
        plain = Style(False)
        sections: list[str] = []
        cf_path = self.ws.path("cflash")
        try:
            cf_raw = cf_path.read_bytes() if cf_path is not None and cf_path.is_file() else None
            for kind, build in (
                ("cflash", lambda raw, p: format_cflash_report(analyze_cflash(raw), plain, p)),
                ("uflash", lambda raw, p: format_uflash_report(analyze_uflash(raw), plain, p)),
                (
                    "dflash",
                    lambda raw, p: format_dflash_report(
                        analyze_dflash(raw),
                        analyze_dflash_swap(raw),
                        plain,
                        p,
                        dataset_summary=analyze_dflash_datasets(raw),
                    ),
                ),
                ("eeprom", lambda raw, p: format_eeprom_report(analyze_eeprom(raw, cf_raw), plain, p)),
                (
                    "opbt",
                    lambda raw, p: format_opbt_report(
                        analyze_opbt(raw, extra_idcode=self.ws.extra_idcode, chip_id=self.ws.chip_id),
                        plain,
                        p,
                    ),
                ),
            ):
                path = self.ws.path(kind)
                if path is not None:
                    sections.append(build(path.read_bytes(), str(path)))
        except OSError as exc:
            QMessageBox.warning(self, tr("ui.main_window.dump_read_error"), str(exc))
            return
        run_dialog(
            TextResultDialog(
                self,
                tr("common.full_report"),
                "\n\n".join(sections),
                self.ws.part_number,
            )
        )

    # ────────────────────────────── misc ──────────────────────────────
    def retranslate_ui(self) -> None:
        self.setWindowTitle(f"ContiTool {__version__}")
        self.menu_file.setTitle(tr("common.file"))
        self.act_scan.setText(tr("ui.main_window.scan_can_bus"))
        self.act_read.setText(tr("ui.main_window.read_ecu_over_can"))
        self.act_folder.setText(tr("ui.main_window.open_dump_folder"))
        self.act_files.setText(tr("ui.main_window.open_files"))
        self.act_export.setText(tr("ui.main_window.save_copy_data"))
        self.act_restore.setText(tr("common.write_backup_ecu"))
        self.act_frf.setText(tr("ui.main_window.flash_odis_frf_odx"))
        self.act_sync_calc.setText(
            tr("Калькулятор WFS5 S0 / S1 / Sync...", "WFS5 S0 / S1 / Sync Calculator...")
        )
        self.act_report.setText(tr("common.full_report"))
        self.act_close.setText(tr("common.close_ecu"))
        self.act_conn.setText(tr("ui.main_window.configure_adapter"))
        self.act_settings.setText(tr("ui.main_window.settings"))

        self.act_quit.setText(tr("ui.main_window.quit"))
        self.menu_view.setTitle(tr("ui.main_window.view"))
        self.act_mode_bus.setText(tr("ui.main_window.can_bus_topology"))
        self.act_mode_ecu.setText(tr("common.ecu"))
        self.act_mode_term.setText(tr("common.can_terminal"))
        self.act_log.setText(tr("common.operation_log"))
        self.act_languages.setText(tr("ui.language.manage"))
        self.menu_help.setTitle(tr("common.help"))
        self.act_guide.setText(tr("ui.main_window.bench_guide"))
        self.act_problem.setText(tr("common.report_problem"))
        self.act_open_logs.setText(tr("ui.main_window.open_logs_folder"))
        self.act_updates.setText(tr("ui.main_window.check_updates"))
        self.act_about.setText(tr("ui.main_window.about_contitool"))
        self._refresh_header()

    def closeEvent(self, event: QCloseEvent) -> None:
        if self.runner.is_busy and self._quit_when_idle:
            event.ignore()
            return
        if not self._quit_when_idle and self.fpke_screen.is_open and self.fpke_screen.is_cflash_dirty:
            ans_cf = QMessageBox.question(
                self,
                tr("ui.main_window.unsaved_codeflash"),
                tr("ui.main_window.patched_codeflash_cflash_bin_bootloader_has_not"),
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if ans_cf != QMessageBox.StandardButton.Yes:
                event.ignore()
                return
        if self.runner.is_busy:
            ans = QMessageBox.warning(
                self,
                tr("ui.main_window.operation_progress"),
                tr("ui.main_window.interrupting_flash_write_can_corrupt_ecu_firmware"),
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if ans != QMessageBox.StandardButton.Yes:
                event.ignore()
                return
            if self.runner.is_busy:
                # the task closes its link and a flash write finishes first; a QThread destroyed while running aborts
                self._quit_when_idle = True
                self.runner.cancel_current()
                self.runner.busy_changed.connect(lambda busy: busy or QTimer.singleShot(0, self.close))
                self.console.note(tr("ui.main_window.contitool_quits_as_soon_as_operation_stops"))
                event.ignore()
                return
        self._unsub()
        close_active_fpke_link()
        self.terminal.disconnect_bus()
        for session in list(self.terminal._closing):  # a QThread destroyed while running aborts the process
            session.wait()
        event.accept()
