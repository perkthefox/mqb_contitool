"""Controller for the FPK_E and Kombi workspace."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QFileDialog,
    QHBoxLayout,
    QLabel,
    QMessageBox,
    QPushButton,
    QVBoxLayout,
    QWidget,
)
from shiboken6 import isValid as _qt_valid

from contitool.can.fpke import (
    FPKE_NATIVE_INTERFACES,
    close_active_fpke_link,
    fpke_finish_coil_key_learning,
    get_active_fpke_link,
    open_or_reuse_fpke_link,
)
from contitool.coil_state import valid_key_ids
from contitool.core.fpke import (
    analyze_cluster_speaker_patch,
    analyze_fpke_b2000_dflash,
    analyze_fpke_cflash_bootloader,
    analyze_fpke_dflash,
    apply_fpke_dflash_edits,
    extract_fpke_immo_passport,
    format_fpke_report,
    format_fpke_transfer_plan,
    fpke_support_info,
    fpke_verify_s0_s1,
    repair_fpke_b2000_dflash,
    summarize_fpke_dflash_changes,
    transfer_fpke_donor_to_target,
)
from contitool.gui.cluster.actions import boot, files, memory, transfer
from contitool.gui.cluster.can_panel import ClusterCanPanel
from contitool.gui.cluster.navigation import (
    FPKE_GROUPS,
    OPTIONAL_DUMPS,
    REQUIRED_DUMPS,
    build_write_bar,
    update_identity,
    update_navigation,
    update_write_bar,
)
from contitool.gui.cluster.navigation import nav_title as _fpke_nav_title
from contitool.gui.cluster.pages.boot import build_boot_page
from contitool.gui.cluster.pages.dataset import build_dataset_page
from contitool.gui.cluster.pages.extra import build_extra_page
from contitool.gui.cluster.pages.identity import build_identity_page
from contitool.gui.cluster.pages.memory import add_write_section, build_read_page
from contitool.gui.cluster.pages.protection import (
    build_keys_page,
    build_protection_page,
)
from contitool.gui.cluster.pages.transfer import build_transfer_page
from contitool.gui.cluster.services import ClusterServices
from contitool.gui.cluster.state import ClusterDocument, ClusterOptions, TransferState
from contitool.gui.connection import CanConnection, ensure_ready
from contitool.gui.dialogs.cluster import FpkeDtcDialog, _FpkeOdxSignDialog
from contitool.gui.dialogs.cluster_learning import ClusterLearningDialog
from contitool.gui.widgets.commands import CommandMenu
from contitool.gui.widgets.page import (
    Callout,
    Dialog,
    TextResultDialog,
    button,
    run_dialog,
)
from contitool.gui.widgets.unit_screen import UnitScreen
from contitool.gui.worker import OperationRunner
from contitool.i18n import subscribe_lang_change, tr

__all__ = [
    "OPTIONAL_DUMPS",
    "REQUIRED_DUMPS",
    "FpkeCanDialog",
    "FpkeCoilKeyLearnDialog",
    "FpkeDtcDialog",
    "FpkeScreen",
    "QFileDialog",
    "QMessageBox",
    "_FpkeCanControlPanel",
    "_FpkeOdxSignDialog",
    "_fpke_nav_title",
]


def _services() -> ClusterServices:
    """Pick up the current connection and dialog handlers at the start of each command."""
    return ClusterServices(
        active_link=get_active_fpke_link,
        open_link=open_or_reuse_fpke_link,
        ensure_ready=ensure_ready,
        run_dialog=run_dialog,
        validate=fpke_verify_s0_s1,
        finish=fpke_finish_coil_key_learning,
    )


class _FpkeCanControlPanel(ClusterCanPanel):
    services = staticmethod(_services)


class FpkeCoilKeyLearnDialog(ClusterLearningDialog):
    services = staticmethod(_services)


class FpkeCanDialog(Dialog):
    """Dedicated standalone window for FPK_E / Kombi CAN packet control, KL15 toggle, and service procedures."""

    note = Signal(str)

    def __init__(
        self,
        conn: CanConnection,
        runner: OperationRunner,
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
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(
            parent,
            tr("common.can_control"),
            part_number,
            width=740,
        )
        self._scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.body.setContentsMargins(20, 14, 20, 14)
        self.body.setSpacing(8)
        self.panel = _FpkeCanControlPanel(
            conn,
            runner,
            self,
            part_number=part_number,
            initial_msg=initial_msg,
            initial_tone=initial_tone,
            initial_dtcs=initial_dtcs,
            status_sink=status_sink,
            dtcs_sink=dtcs_sink,
            via_gateway=via_gateway,
            gateway_bridge=gateway_bridge,
            gateway_channel=gateway_channel,
            kombi_mode=kombi_mode,
        )
        self.panel.note.connect(self.note.emit)
        self.panel.state_changed.connect(self._adjust_for_result)
        self.body.addWidget(self.panel)
        self.finish(cancel_text=tr("common.close"))
        self.resize(self.width(), self.height() + 26)
        self._fit_screen()

    def _adjust_for_result(self) -> None:
        if not _qt_valid(self) or not _qt_valid(self.panel):
            return
        if self.panel.strip_result.isVisible():
            self.fit_height()
            self.resize(self.width(), self.height() + 6)
            self._fit_screen()


class FpkeScreen(UnitScreen):
    """Dedicated workspace for Continental FPK_E instrument clusters: CP/IKA & immo data, vehicle keys, MCU config, CAN read."""

    changed = Signal()
    note = Signal(str)

    # Built once by cluster.navigation.build_write_bar.
    lbl_write_bar: QLabel
    btn_revert_df: QPushButton
    btn_save_df: QPushButton
    btn_write_ecu: QPushButton

    def __init__(
        self,
        conn: CanConnection,
        runner: OperationRunner,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.conn = conn
        self.runner = runner
        self.document = ClusterDocument()
        self.options = ClusterOptions()
        self._key = "secrets"
        self._active_can_panel: _FpkeCanControlPanel | None = None
        self._session_gen = 0
        self._page_commit_fn: Callable[[bool], bool] | None = None
        self._cached_s0_hex: str = ""
        self._cached_s1_hex: str = ""

        outer = self._build_workspace("17", FPKE_GROUPS, self._workspace_actions())

        self.write_bar = build_write_bar(self)
        outer.addWidget(self.write_bar)

        conn.changed.connect(self._on_conn_or_busy)
        runner.busy_changed.connect(self._on_busy_changed)
        self._unsub = subscribe_lang_change(self._on_lang_changed)
        self.destroyed.connect(lambda *_a, u=self._unsub: u())
        self.refresh()

    def _on_lang_changed(self, _lang: str) -> None:
        if not _qt_valid(self):
            return
        if self.document.cflash_bytes is not None:
            self._set_cflash_bytes(self.document.cflash_bytes)
        self.refresh()

    @property
    def part_number(self) -> str:
        vals = {item.get("did", ""): item.get("value", "").strip() for item in self.document.ident_items}
        if vals.get("F187"):
            return vals["F187"]
        meta = (self.document.dflash_info or {}).get("metadata") or {}
        if meta.get("part_number"):
            return str(meta["part_number"])
        if vals.get("F191"):
            return vals["F191"]
        return "83A920700E"

    def _memory_blocker(self) -> str | None:
        """What stops level-8 memory work here: `"adapter"`, `"gateway"` or None.

        Direct CAN needs a native adapter. Through a gateway the selected adapter must carry the J533 bridge (native,
        or a VAS 6154 / VNCI: the gateway then sends the level-8 stream for it). When an offline dump is opened from
        disk before any CAN scan (`document.source != "can"`), `dpdu` is allowed and auto-probes `19 J533` on run."""
        doc = getattr(self, "document", None)
        can_route_known = doc is None or doc.source == "can"
        allow_dpdu = self.via_gateway or not can_route_known
        usable = (*FPKE_NATIVE_INTERFACES, "dpdu") if allow_dpdu else FPKE_NATIVE_INTERFACES
        if (self.conn.interface or "slcan") not in usable:
            return "adapter"
        if self.via_gateway and not self.gateway_bridge:
            return "gateway"
        return None

    def _write_blocked(self) -> bool:
        """Tell the user why a DataFlash write cannot run on this connection; True when it cannot."""
        blocker = self._memory_blocker()
        iface = self.conn.interface or "slcan"
        if blocker == "adapter":
            QMessageBox.warning(
                self,
                tr("ui.fpke.unsupported_adapter"),
                tr("ui.fpke.adapter_iface_selected_writing_fpk_cluster_through", iface=iface)
                if self.document.via_gateway
                else tr("ui.fpke.adapter_iface_selected_writing_fpk_cluster_requires", iface=iface),
            )
        elif blocker == "gateway":
            QMessageBox.warning(
                self,
                tr("ui.fpke.ram_bridge_unavailable"),
                tr("ui.fpke.writing_cluster_dataflash_through_gateway_requires"),
            )
        return blocker is not None

    @property
    def is_dflash_modified(self) -> bool:
        return self.document.is_dflash_modified

    @property
    def is_cflash_modified(self) -> bool:
        return self.document.is_cflash_modified

    @property
    def is_cflash_dirty(self) -> bool:
        """True when Cflash was patched in memory without a workspace folder and has not been saved to disk yet."""
        return self.document.cflash_dirty

    def _set_cflash_bytes(
        self,
        raw: bytes | None,
        *,
        precomputed_info: dict[str, Any] | None = None,
    ) -> None:
        self.document.cflash_bytes = raw
        if raw is None:
            self.document.cflash_boot_info = None
            self.document.cflash_boot_err = None
            self.document.cflash_speaker_info = None
            self.document.cflash_speaker_err = None
            return
        try:
            self.document.cflash_speaker_info = analyze_cluster_speaker_patch(raw)
            self.document.cflash_speaker_err = None
        except Exception as exc:
            self.document.cflash_speaker_info = None
            self.document.cflash_speaker_err = str(exc)
        if self._is_kombi_mode():
            self.document.cflash_boot_info = None
            self.document.cflash_boot_err = None
            return
        if precomputed_info is not None:
            self.document.cflash_boot_info = precomputed_info
            self.document.cflash_boot_err = None
            return
        try:
            self.document.cflash_boot_info = analyze_fpke_cflash_bootloader(raw)
            self.document.cflash_boot_err = None
        except Exception as exc:
            self.document.cflash_boot_info = None
            self.document.cflash_boot_err = str(exc)

    def _advance_cluster_session(self) -> None:
        self._session_gen += 1
        self._page_commit_fn = None
        self._cached_s0_hex = ""
        self._cached_s1_hex = ""

    @property
    def transfer(self) -> TransferState:
        return self.document.transfer

    def _is_current_document(self, document: ClusterDocument, generation: int) -> bool:
        return _qt_valid(self) and self.document is document and self._session_gen == generation and document.is_open

    def begin_can_read_result(self, items: list[dict[str, str]]) -> None:
        """Bind a completed full read before the file loader inherits session data."""
        if not self.document.matches_can_identity(items):
            self.document = ClusterDocument(is_open=True, source="can")
        self.document.ident_items = list(items)

    def open_from_ident(self, ident: dict[str, Any]) -> None:
        self._advance_cluster_session()
        items = list(ident.get("ident") or [])
        if items and not self.document.matches_can_identity(items):
            self.document = ClusterDocument()
        self.document.is_open = True
        self.document.source = "can"
        self.document.via_gateway = bool(ident.get("via_gateway", False))
        self.document.gateway_bridge = bool(ident.get("gateway_bridge", ident.get("bridge_available", False)))
        self.document.gateway_channel = int(ident.get("gateway_channel") or 0)
        self.document.ident_items = items
        self._key = "read"
        self.select("read")
        self.refresh()
        self.changed.emit()

    def close_kombi(self) -> None:
        close_active_fpke_link()
        self._advance_cluster_session()
        self.document.files.clear()
        self.document.ident_items.clear()
        self.document = ClusterDocument()
        self._active_can_panel = None
        self.changed.emit()

    def _is_kombi_mode(self) -> bool:
        return False

    def _supports_coil_key_learn(self) -> bool:
        return True

    def _analyze_dflash(self, df_bytes: bytes, cf_bytes: bytes | None = None) -> dict[str, Any]:
        return analyze_fpke_dflash(df_bytes, cf_bytes)

    def _analyze_b2000_dflash(self, df_bytes: bytes, cf_bytes: bytes | None = None) -> dict[str, Any]:
        return analyze_fpke_b2000_dflash(df_bytes, cf_bytes)

    def _repair_b2000_dflash(
        self,
        df_bytes: bytes,
        cf_bytes: bytes | None = None,
        *,
        clear_all_dtcs: bool = False,
    ) -> tuple[bytes, dict[str, Any]]:
        return repair_fpke_b2000_dflash(df_bytes, cf_bytes, clear_all_dtcs=clear_all_dtcs)

    def _apply_dflash_edits(self, df_bytes: bytes, **kwargs: Any) -> bytes:
        return apply_fpke_dflash_edits(df_bytes, **kwargs)

    def _extract_immo_passport(self, df_bytes: bytes, cf_bytes: bytes | None = None) -> dict[str, Any]:
        return extract_fpke_immo_passport(df_bytes, cf_bytes)

    def _summarize_dflash_changes(
        self,
        before_bytes: bytes,
        after_bytes: bytes,
        cf_bytes: bytes | None = None,
    ) -> dict[str, Any]:
        return summarize_fpke_dflash_changes(before_bytes, after_bytes, cf_bytes)

    def _transfer_donor(
        self,
        donor_passport: dict[str, Any],
        target_df: bytes,
        **kwargs: Any,
    ) -> tuple[bytes, dict[str, Any]]:
        return transfer_fpke_donor_to_target(donor_passport, target_df, **kwargs)

    def _format_transfer_plan(self, plan: dict[str, Any]) -> str:
        return format_fpke_transfer_plan(plan)

    def _format_report(self) -> str:
        return format_fpke_report(
            dflash_info=self.document.dflash_info,
            extra_info=self.document.extra_info,
            ident=self.document.ident_items,
            idauth_info=self.document.idauth_info,
            bolo_info=self.document.cflash_boot_info,
        )

    def _edited_dflash_name(self) -> str:
        return self.document.orig_dflash_path.name if self.document.orig_dflash_path else "Dflash.bin"

    def _record_can_status(self, msg: str, tone: str) -> None:
        self.document.can_status_msg = msg
        self.document.can_status_tone = tone
        if self._active_can_panel is not None and _qt_valid(self._active_can_panel):
            self._active_can_panel.apply_external_status(msg, tone)

    def _record_can_dtcs(self, dtcs: list[dict[str, Any]] | None) -> None:
        self.document.last_dtcs = list(dtcs) if dtcs is not None else None
        if self._active_can_panel is not None and _qt_valid(self._active_can_panel):
            self._active_can_panel.apply_external_dtcs(self.document.last_dtcs)

    def _can_result_sinks(self) -> tuple[Callable[[str, str], None], Callable[[list[dict[str, Any]] | None], None]]:
        document, generation = self.document, self._session_gen

        def status(message: str, tone: str) -> None:
            if self._is_current_document(document, generation):
                self._record_can_status(message, tone)

        def dtcs(rows: list[dict[str, Any]] | None) -> None:
            if self._is_current_document(document, generation):
                self._record_can_dtcs(rows)

        return status, dtcs

    def open_can_control_dialog(self) -> None:
        status_sink, dtcs_sink = self._can_result_sinks()
        dlg = FpkeCanDialog(
            self.conn,
            self.runner,
            part_number=self.part_number,
            initial_msg=self.document.can_status_msg,
            initial_tone=self.document.can_status_tone,
            initial_dtcs=self.document.last_dtcs,
            status_sink=status_sink,
            dtcs_sink=dtcs_sink,
            via_gateway=self.document.via_gateway,
            gateway_bridge=self.document.gateway_bridge,
            gateway_channel=self.document.gateway_channel,
            kombi_mode=self._is_kombi_mode(),
            parent=self,
        )
        dlg.note.connect(self.note.emit)
        run_dialog(dlg)
        if _qt_valid(self) and self.document.is_open:
            self._on_conn_or_busy()

    def show_report(self) -> None:
        if not self.document.is_open:
            return
        txt = self._format_report()
        run_dialog(
            TextResultDialog(
                self,
                tr("common.full_report"),
                txt,
                self.part_number,
            )
        )

    def _workspace_actions(self) -> CommandMenu:
        menu = CommandMenu()
        self.btn_report = menu.add("file", self.show_report)
        self.btn_export = menu.add("folder", self.export_backup)
        self.btn_can_ctrl = menu.add("steering", self.open_can_control_dialog)
        menu.separate()
        self.btn_restore = menu.add("history", self.restore_dflash_from_file)
        return menu

    def select(self, key: str) -> None:
        if key in self._nav_items:
            self.nav.setCurrentItem(self._nav_items[key])

    def refresh(self) -> None:
        if not self.document.is_open or not _qt_valid(self):
            return
        self._refresh_identity()
        self._refresh_nav()
        update_write_bar(self)
        self._render_page()

    def _on_busy_changed(self, _busy: bool) -> None:
        self._on_conn_or_busy()

    def _on_conn_or_busy(self) -> None:
        if not self.document.is_open or not _qt_valid(self):
            return
        self._refresh_identity()
        self._refresh_nav()
        update_write_bar(self)
        if self._key == "can_ctrl" and self._active_can_panel is not None and _qt_valid(self._active_can_panel):
            self._active_can_panel.sync_state()
            return
        if self._page_commit_fn is not None:
            # Retain unsaved fields during unrelated operations and adapter notifications.
            self.page_area.widget().setEnabled(not self.runner.is_busy)
            return
        self._render_page()

    def _refresh_identity(self) -> None:
        update_identity(self)

    def _refresh_nav(self) -> None:
        ecu_kind = "kombi" if self._is_kombi_mode() else "fpke"
        update_navigation(self, active_link=get_active_fpke_link(ecu_kind=ecu_kind))

    def _support_info(self) -> dict[str, Any]:
        sup_src: Any = self.document.ident_items
        if not sup_src and self.document.dflash_info:
            sup_src = (self.document.dflash_info or {}).get("metadata") or {}
        return fpke_support_info(sup_src)

    def _nav_title(self, key: str) -> str:
        return _fpke_nav_title(key)

    def _render_page(self) -> None:
        self._active_can_panel = None
        self._page_commit_fn = None
        page, lay = self._new_page()

        head_row = QHBoxLayout()
        head_row.setContentsMargins(0, 0, 0, 0)
        head_row.setSpacing(8)
        title = QLabel(self._nav_title(self._key))
        title.setObjectName("PageTitle")
        head_row.addWidget(title)
        head_row.addStretch(1)
        if self._key == "secrets":
            if self.document.dflash_info:
                btn_cmp = button(
                    tr("ui.fpke.compare_file"),
                    "InlineBtn",
                    slot=lambda: self.compare_immo_with_file(),
                )
                btn_immo_json = button(
                    tr("ui.fpke.export_json"),
                    "InlineBtn",
                    slot=self.export_immo_passport,
                )
                head_row.addWidget(btn_cmp)
                head_row.addWidget(btn_immo_json)
            else:
                btn_sync_calc = button(
                    tr("Калькулятор S0 / S1", "S0 / S1 Calculator"),
                    "InlineBtn",
                    slot=self.open_sync_calculator_dialog,
                )
                head_row.addWidget(btn_sync_calc)
        elif self._key == "keys":
            btn_sync_calc = button(
                tr("Калькулятор S0 / S1", "S0 / S1 Calculator"),
                "InlineBtn",
                slot=self.open_sync_calculator_dialog,
            )
            head_row.addWidget(btn_sync_calc)
            if self.document.dflash_info:
                btn_coil_learn = button(
                    tr("ui.fpke.learn_via_lf_coil"),
                    "InlineBtn",
                    slot=self.open_coil_key_learn_dialog,
                )
                head_row.addWidget(btn_coil_learn)
        elif self._key == "transfer" and self.document.dflash_info:
            if self.transfer.donor_passport is not None:
                btn_pick_donor = button(
                    tr("ui.fpke.change_donor"),
                    "InlineBtn",
                    slot=self.pick_donor_source,
                )
                head_row.addWidget(btn_pick_donor)
            if self.transfer.donor_dflash is not None:
                btn_save_plan = button(
                    tr("ui.fpke.export_plan_json"),
                    "InlineBtn",
                    slot=self.export_transfer_plan,
                )
                head_row.addWidget(btn_save_plan)
        elif self._key == "can_ctrl":
            btn_pop = button(
                tr("ui.fpke.open_controls_new_window"),
                "InlineBtn",
                slot=self.open_can_control_dialog,
            )
            head_row.addWidget(btn_pop)
        lay.addLayout(head_row)

        sup_info = self._support_info()
        if sup_info["warning"]:
            sup_box = Callout("warn")
            sup_box.label.setText(sup_info["warning"])
            lay.addWidget(sup_box)

        if self._key == "secrets":
            build_identity_page(self, lay)
        elif self._key == "cp":
            build_protection_page(self, lay)
        elif self._key == "keys":
            build_keys_page(self, lay)
        elif self._key == "transfer":
            build_transfer_page(self, lay)
        elif self._key == "dataset":
            build_dataset_page(self, lay)
        elif self._key == "extra":
            self._build_extra_page(lay)
        elif self._key == "boot":
            build_boot_page(self, lay)
        elif self._key == "read":
            self._build_read_page(lay)
        elif self._key == "can_ctrl":
            self._build_can_ctrl_page(lay)

        lay.addStretch(1)
        if self._page_commit_fn is not None:
            page.setEnabled(not self.runner.is_busy)
        old_page = self.page_area.takeWidget()
        self.page_area.setWidget(page)
        if old_page is not None:
            old_page.hide()
            old_page.setParent(self)
            old_page.deleteLater()

    def _build_extra_page(self, lay: QVBoxLayout) -> None:
        build_extra_page(self, lay)

    def _build_read_page(self, lay: QVBoxLayout) -> None:
        build_read_page(self, lay)

    def _add_write_section(self, lay: QVBoxLayout, *, busy: bool, native_ok: bool) -> None:
        add_write_section(self, lay, busy=busy, native_ok=native_ok)

    def _build_can_ctrl_page(self, lay: QVBoxLayout) -> None:
        status_sink, dtcs_sink = self._can_result_sinks()
        panel = _FpkeCanControlPanel(
            self.conn,
            self.runner,
            self,
            part_number=self.part_number,
            initial_msg=self.document.can_status_msg,
            initial_tone=self.document.can_status_tone,
            initial_dtcs=self.document.last_dtcs,
            status_sink=status_sink,
            dtcs_sink=dtcs_sink,
            via_gateway=self.document.via_gateway,
            gateway_bridge=self.document.gateway_bridge and not self._is_kombi_mode(),
            kombi_mode=self._is_kombi_mode(),
            gateway_channel=self.document.gateway_channel,
        )
        panel.note.connect(self.note.emit)
        panel.state_changed.connect(self._refresh_nav)
        self._active_can_panel = panel
        lay.addWidget(panel)

    def _open_elv_cs_hex(self) -> str:
        win = self.window()
        elv_scr = getattr(win, "elv_screen", None)
        return str(getattr(elv_scr, "current_k5_hex", "") or "")

    def open_sync_calculator_dialog(self) -> None:
        from contitool.gui.dialogs.sync_calculator import ClusterSyncCalculatorDialog

        document, generation = self.document, self._session_gen
        df_bytes, cf_bytes = self._own_dflash_and_cflash()
        src_path = self.document.working_dflash_path or self.document.orig_dflash_path

        def _cache_applied(s0_hex: str, s1_hex: str) -> None:
            if not self._is_current_document(document, generation):
                return
            self._cached_s0_hex = s0_hex
            self._cached_s1_hex = s1_hex
            self.note.emit(
                tr(
                    "Рассчитанные S0 / S1 сохранены для мастера привязки ключей через катушку LF.",
                    "Calculated S0 / S1 cached for the stock LF coil key learning wizard.",
                )
            )

        dlg = ClusterSyncCalculatorDialog(
            self.window(),
            conn=self.conn,
            runner=self.runner,
            dflash_info=self.document.dflash_info,
            dflash_bytes=df_bytes,
            cflash_bytes=cf_bytes,
            source_path=src_path,
            initial_elv_cs_hex=self._open_elv_cs_hex(),
            initial_s0_hex=self._cached_s0_hex,
            initial_s1_hex=self._cached_s1_hex,
            via_gateway=self.document.via_gateway,
            on_apply_s0_s1=_cache_applied if self.document.dflash_info else None,
        )
        dlg.note.connect(self.note.emit)
        run_dialog(dlg)

    def open_coil_key_learn_dialog(self) -> None:
        if not self.document.dflash_info:
            return
        document, generation = self.document, self._session_gen

        def _on_s0_s1_cached(s0_hex: str, s1_hex: str) -> None:
            if not self._is_current_document(document, generation):
                return
            self._cached_s0_hex = s0_hex
            self._cached_s1_hex = s1_hex

        def _on_learned_keys_synced(learned_ids: list[str], learned_cnt: int, allowed_cnt: int) -> bool:
            if not self._is_current_document(document, generation):
                if _qt_valid(self):
                    self.note.emit(tr("ui.fpke.coil_sync_stale"))
                return False
            if (
                not valid_key_ids(learned_ids, learned_cnt)
                or not learned_cnt
                or type(allowed_cnt) is not int
                or not learned_cnt <= allowed_cnt <= 8
            ):
                self.note.emit(tr("ui.fpke.coil_sync_invalid"))
                return False
            try:
                df_cur, cf_cur = self._own_dflash_and_cflash()
                if df_cur is None:
                    self.note.emit(tr("ui.fpke.coil_sync_missing"))
                    return False
                was_unmodified = not document.is_dflash_modified
                new_df = self._apply_dflash_edits(
                    df_cur,
                    key_display_ids=list(learned_ids) + [""] * (8 - learned_cnt),
                    learned_keys=learned_cnt,
                    allowed_keys=allowed_cnt,
                    slot_s0_hex="FF" * 16,
                    slot_s1_hex="FF" * 16,
                    immo_mode=1,
                    cflash=cf_cur,
                )
                # Keep the original readback untouched on disk; if there were no prior pending edits,
                # mark this coil-learned state as already synced with the ECU so WriteBar does not
                # urge the user to flash stale EEL 0x006A back onto the cluster.
                if was_unmodified:
                    document.ecu_synced_dflash_bytes = new_df
                ok = self._commit_dflash_bytes(
                    new_df,
                    tr("ui.fpke.coil_learned_key_list_learned_cnt_keys", learned_cnt=learned_cnt),
                )
                if not ok and was_unmodified:
                    document.ecu_synced_dflash_bytes = None
                return ok
            except Exception as exc:
                self.note.emit(
                    tr("ui.fpke.warning_failed_synchronize_learned_key_list_working", exc=exc)
                )
                return False

        dlg = FpkeCoilKeyLearnDialog(
            self.conn,
            self.runner,
            dflash_info=self.document.dflash_info,
            part_number=self.part_number,
            initial_s0_hex=self._cached_s0_hex,
            initial_s1_hex=self._cached_s1_hex,
            initial_elv_cs_hex=self._open_elv_cs_hex(),
            on_s0_s1_cached=_on_s0_s1_cached,
            on_learned_keys_synced=_on_learned_keys_synced,
            via_gateway=self.document.via_gateway,
            gateway_bridge=self.document.gateway_bridge,
            gateway_channel=self.document.gateway_channel,
            kombi_mode=self._is_kombi_mode(),
            parent=self.window(),
        )
        dlg.note.connect(self.note.emit)
        run_dialog(dlg)

    def require_connection(self) -> bool:
        return ensure_ready(self.conn, self)

    @staticmethod
    def show_dialog(dialog: Dialog) -> int:
        return run_dialog(dialog)

    # Files

    def open_from_files(
        self,
        detected: dict[str, Path],
        *,
        folder: Path | None = None,
        source: str = "disk",
        via_gateway: bool | None = None,
        gateway_bridge: bool | None = None,
        gateway_channel: int | None = None,
    ) -> None:
        # A partial read can retain the displayed path from document.files.
        # Reopen its source so the loader also finds the separate working copy.
        original = self.document.orig_dflash_path
        current = self.document.working_dflash_path
        if (
            source == "can" and current is not None and current != original
            and detected.get("dflash") == current and original is not None and original.is_file()
        ):
            detected = {**detected, "dflash": original}
        files.open_from_files(
            self,
            detected,
            folder=folder,
            source=source,
            via_gateway=via_gateway,
            gateway_bridge=gateway_bridge,
            gateway_channel=gateway_channel,
        )

    def _commit_dflash_bytes(self, new_df: bytes, log_msg: str) -> bool:
        return files.commit_dflash_bytes(self, new_df, log_msg)

    def revert_dflash_edits(self) -> None:
        files.revert_dflash_edits(self)

    def save_edited_dflash_as(self) -> None:
        files.save_edited_dflash_as(self)

    def export_backup(self) -> None:
        files.export_backup(self)

    def _own_dflash_and_cflash(self) -> tuple[bytes | None, bytes | None]:
        return files.own_dflash_and_cflash(self)

    def export_immo_passport(self) -> None:
        files.export_immo_passport(self)

    def export_mqb_immo_file(self) -> None:
        files.export_mqb_immo_file(self)

    def compare_immo_with_file(self, other_path: Path | None = None) -> None:
        files.compare_immo_with_file(self, other_path)

    # Transfer

    def set_donor_source(self, path: Path) -> None:
        transfer.set_donor_source(self, path)

    def set_recipient_dflash(self, path: Path) -> None:
        transfer.set_recipient_dflash(self, path)

    def pick_donor_source(self) -> None:
        transfer.pick_donor_source(self)

    def pick_recipient_dflash(self) -> None:
        transfer.pick_recipient_dflash(self)

    def swap_transfer_roles(self) -> None:
        transfer.swap_transfer_roles(self)

    def apply_donor_transfer_to_current(self) -> bool:
        return transfer.apply_donor_transfer_to_current(self)

    def apply_and_write_donor_transfer(self) -> None:
        transfer.apply_and_write_donor_transfer(self)

    def show_transfer_plan_dialog(self) -> None:
        transfer.show_transfer_plan_dialog(self)

    def export_transfer_plan(self) -> None:
        transfer.export_transfer_plan(self)

    # Boot

    def generate_and_embed_fbl_rsa_key(self) -> None:
        boot.generate_and_embed_fbl_rsa_key(self)

    def embed_fbl_rsa_key_from_file(self, path: Path | str | None = None) -> None:
        boot.embed_fbl_rsa_key_from_file(self, path)

    def sign_odx_datablock(self) -> None:
        boot.sign_odx_datablock(self)

    def restore_stock_fbl_rsa_key(self) -> None:
        boot.restore_stock_fbl_rsa_key(self)

    def load_cflash_from_file(self, path: Path | None = None) -> None:
        boot.load_cflash_from_file(self, path)

    def apply_cflash_engineering_bootloader(self, *, restore_stock: bool = False) -> None:
        boot.apply_cflash_engineering_bootloader(self, restore_stock=restore_stock)

    def save_cflash_as(self) -> Path | None:
        return boot.save_cflash_as(self)

    def load_cflash_for_speaker(self, path: Path | None = None) -> None:
        boot.load_cflash_for_speaker(self, path)

    def apply_cflash_speaker_patch(self, *, restore_stock: bool = False) -> None:
        boot.apply_cflash_speaker_patch(self, restore_stock=restore_stock)

    def repair_dflash_b2000(self, *, clear_all_dtcs: bool = False) -> None:
        boot.repair_dflash_b2000(self, clear_all_dtcs=clear_all_dtcs)

    def run_can_reset_b2000(self) -> None:
        boot.run_can_reset_b2000(self)

    # Memory

    def _run_full_read(self) -> None:
        memory.run_full_read(self)

    def _run_region_read(self, mode: str, *, use_stream: bool = False) -> None:
        memory.run_region_read(self, mode, use_stream=use_stream)

    def _adopt_written_session(
        self,
        res: dict[str, Any],
        fallback_dir: Path,
        *,
        expected_gen: int | None = None,
    ) -> None:
        memory.adopt_written_session(self, res, fallback_dir, expected_gen=expected_gen)

    def write_dflash_to_ecu(self, *, confirm: bool = True) -> None:
        memory.write_dflash_to_ecu(self, confirm=confirm)

    def restore_dflash_from_file(self, path: Path | None = None, *, confirm: bool = True) -> None:
        memory.restore_dflash_from_file(self, path, confirm=confirm)

    # Existing screen attributes expose the same live document to other windows.
    @property
    def is_open(self) -> bool:
        return self.document.is_open

    @property
    def source(self) -> str:
        return self.document.source

    @property
    def folder(self) -> Path | None:
        return self.document.folder

    @property
    def files(self) -> dict[str, Path]:
        return self.document.files

    @property
    def dflash_info(self) -> dict[str, Any] | None:
        return self.document.dflash_info

    @property
    def extra_info(self) -> dict[str, Any] | None:
        return self.document.extra_info

    @property
    def extra_raw(self) -> bytes | None:
        return self.document.extra_raw

    @property
    def via_gateway(self) -> bool:
        return self.document.via_gateway

    @via_gateway.setter
    def via_gateway(self, value: bool) -> None:
        self.document.via_gateway = value

    @property
    def gateway_bridge(self) -> bool:
        return self.document.gateway_bridge

    @gateway_bridge.setter
    def gateway_bridge(self, value: bool) -> None:
        self.document.gateway_bridge = value

    @property
    def gateway_channel(self) -> int:
        return self.document.gateway_channel

    @gateway_channel.setter
    def gateway_channel(self, value: int) -> None:
        self.document.gateway_channel = value

    @property
    def ident_items(self) -> list[dict[str, str]]:
        return self.document.ident_items

    @ident_items.setter
    def ident_items(self, value: list[dict[str, str]]) -> None:
        self.document.ident_items = value

    @property
    def idauth_info(self) -> dict[str, Any] | None:
        return self.document.idauth_info

    @idauth_info.setter
    def idauth_info(self, value: dict[str, Any] | None) -> None:
        self.document.idauth_info = value

    @property
    def _wake_seconds(self) -> float:
        return self.options.wake_seconds

    @_wake_seconds.setter
    def _wake_seconds(self, value: float) -> None:
        self.options.wake_seconds = value

    @property
    def _orig_dflash_path(self) -> Path | None:
        return self.document.orig_dflash_path

    @property
    def _working_dflash_path(self) -> Path | None:
        return self.document.working_dflash_path

    @property
    def _working_dflash_bytes(self) -> bytes | None:
        return self.document.working_dflash_bytes

    @property
    def _orig_cflash_path(self) -> Path | None:
        return self.document.orig_cflash_path

    @property
    def _working_cflash_path(self) -> Path | None:
        return self.document.working_cflash_path

    @property
    def _cflash_bytes(self) -> bytes | None:
        return self.document.cflash_bytes

    @property
    def _cflash_dirty(self) -> bool:
        return self.document.cflash_dirty

    @_cflash_dirty.setter
    def _cflash_dirty(self, value: bool) -> None:
        self.document.cflash_dirty = value

    @property
    def _cflash_boot_info(self) -> dict[str, Any] | None:
        return self.document.cflash_boot_info

    @property
    def _donor_passport(self) -> dict[str, Any] | None:
        return self.transfer.donor_passport

    @property
    def _fbl_key_file(self) -> Path | None:
        return self.document.fbl_key_file

    @property
    def _last_dtcs(self) -> list[dict[str, Any]] | None:
        return self.document.last_dtcs

    @property
    def _recovery_sw_profile(self) -> str | None:
        return self.document.recovery_sw_profile

    @_recovery_sw_profile.setter
    def _recovery_sw_profile(self, value: str | None) -> None:
        self.document.recovery_sw_profile = value
