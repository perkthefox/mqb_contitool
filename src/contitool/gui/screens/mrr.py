"""Working screen for VAG MQB 13 ACC Radar / J428 (Bosch MRRevo14F Gen1 3Q0 & Gen2 5Q0/3QF)."""

from __future__ import annotations

import contextlib
import json
import secrets as _py_secrets
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from PySide6.QtCore import Qt, QTimer, QUrl, Signal
from PySide6.QtGui import QDesktopServices, QGuiApplication
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFileDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)
from shiboken6 import isValid as _qt_valid

from contitool.can.bridge import BRIDGE_NATIVE_INTERFACES
from contitool.can.ecus import DiscoveredEcu, can_uds_clear_dtc, can_uds_read_dtc
from contitool.can.mrr import (
    can_mrr_activate_swap,
    can_mrr_deactivate_cp,
    can_mrr_flash_frf,
    can_mrr_patch_fblv_rsa,
    can_mrr_patch_swap_rsa_check,
    can_mrr_read_keys,
    can_mrr_read_memory,
    can_mrr_reset_cp_counter,
    can_mrr_restore_cp_stock,
    can_mrr_restore_swap_stock,
    can_mrr_set_swap_rsa_key,
    can_mrr_status,
    can_mrr_stil_jump_fblv,
    can_mrr_swap_status,
    can_mrr_write_keys,
)
from contitool.core.bcm import bcm_extract_cluster_ffb_material
from contitool.core.crypto import (
    generate_rsa1024_e3_keypair,
    load_rsa1024_key_material,
    save_rsa1024_keypair_bundle,
)
from contitool.core.fpke import is_fpke_dflash
from contitool.core.kombi import is_kombi_dflash
from contitool.core.mrr import (
    MRR_APP_BASE,
    MRR_BOOT_BASE,
    MRR_BOOT_SIZE,
    MRR_DFLASH_ADDR,
    MRR_DFLASH_SIZE,
    MRR_FBLV_SECTOR_ADDR,
    MRR_FBLV_SECTOR_SIZE,
    MRR_GEN1_SWAP_PACKAGES,
    MRR_GEN2_SWAP_GROUPS,
    MRR_GEN2_SWAP_PRESETS,
    MRR_SRAM_ADDR,
    MRR_UDS_RX_ID,
    MRR_UDS_TX_ID,
    MrrFrfImage,
    mrr_build_signed_swap_fsc,
    mrr_describe_gen2_swap_groups,
    mrr_detect_profile,
    mrr_frf_compatibility,
    mrr_get_swap_patch_stats,
    mrr_inspect_cflash_cp_state,
    mrr_inspect_cflash_swap_state,
    mrr_inspect_fblv_rsa_state,
    mrr_inspect_swap_rsa_check,
    mrr_inspect_swap_rsa_key,
    mrr_is_stil_supported_part,
    mrr_parse_dflash_fee,
    mrr_patch_fblv_rsa_check,
    mrr_patch_swap_rsa_check,
    mrr_read_frf,
    mrr_set_swap_rsa_key,
    mrr_support_info,
)
from contitool.gui.connection import CanConnection, WrapCheckBox, ensure_ready
from contitool.gui.dialogs.crypto import MrrFscDialog, RsaKeyDialog
from contitool.gui.diagnostics import RADAR_CP_CODES, display_fault
from contitool.gui.theme import mono_font, set_tone
from contitool.gui.widgets.commands import CommandMenu
from contitool.gui.widgets.fault_table import fault_summary, fault_table
from contitool.gui.widgets.fields import field_box, ledger_row, metric_strip
from contitool.gui.widgets.page import (
    Callout,
    Dialog,
    Section,
    TextResultDialog,
    button,
    clear_layout,
    copy_button,
    group_label,
    hint,
    run_dialog,
    set_pill,
    status_readout,
)
from contitool.gui.widgets.unit_screen import UnitScreen
from contitool.gui.worker import OperationRunner
from contitool.gui.workspace import _remember_recent
from contitool.i18n import localized, subscribe_lang_change, tr
from contitool.storage import new_session, unit_name

MRR_GROUPS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("main", ("cp_keys", "memory")),
    ("service", ("status", "dtc")),
)

_PROFILE_CHOICES: tuple[tuple[str, str], ...] = (
    ("0130", "0130 · 3Q0 907 572 A (MPC5674K, 1.5 MiB)"),
    ("0192", "0192 · 3Q0 907 572 B (MPC5674K, 1.5 MiB)"),
    ("0194", "0194 · 3Q0 907 572 B/C (MPC5674K, 1.5 MiB)"),
    ("0196", "0196 · 3Q0 907 572 C (MPC5674K, 1.5 MiB)"),
    ("0682", "0682 · 3QF 907 561 D (MPC5675K, 2.0 MiB)"),
    ("X720", "X720 · 5Q0 907 572 M (MPC5675K, 2.0 MiB)"),
    ("0771", "0771 · 5Q0 907 572 R (MPC5675K, 2.0 MiB)"),
    ("0780", "0780 · 5Q0 907 572 S (MPC5675K, 2.0 MiB)"),
)



def _status_reasons(ru: str, en: str) -> str:
    """Saved reports keep a joined list of messages in each source language."""
    russian, english = ru.split("; "), en.split("; ")
    if len(russian) != len(english):
        return localized(ru, en)
    return "; ".join(localized(a, b) for a, b in zip(russian, english, strict=True))


def _mrr_nav_title(key: str) -> str:
    return {
        "cp_keys": tr("common.component_protection"),
        "memory": tr("ui.mrr.memory_frf"),
        "status": tr("common.passport_status"),
        "dtc": tr("common.fault_codes_dtc"),
    }[key]


def _human_patch_state(state: str | None) -> tuple[str, str]:
    if state == "cp_disabled":
        return tr("ui.mrr.cp_off_patched"), "ok"
    if state == "stock":
        return tr("common.factory_stock"), "info"
    if state == "partial":
        return tr("common.partial_patch"), "warn"
    if state == "unsupported_sw":
        return tr("ui.mrr.unverified_sw"), "warn"
    if state == "unknown":
        return tr("ui.mrr.bytes_mismatch"), "err"
    return tr("common.not_read_3"), "muted"


def _human_swap_state(state: str | None) -> tuple[str, str]:
    if state == "swap_activated":
        return tr("ui.mrr.swap_patched"), "ok"
    if state == "stock":
        return tr("common.factory_stock"), "info"
    if state == "partial":
        return tr("common.partial_patch"), "warn"
    if state == "unsupported_sw":
        return tr("ui.mrr.unverified_sw"), "warn"
    if state == "unknown":
        return tr("ui.mrr.bytes_mismatch"), "err"
    return tr("common.not_read_3"), "muted"


def _fmt_size_kib(n_bytes: int) -> str:
    if n_bytes >= 1024 * 1024 and n_bytes % (512 * 1024) == 0:
        mb = n_bytes / (1024 * 1024)
        return tr("ui.ars4b.reports.mb_mib", mb=f'{mb:.1f}')
    if n_bytes >= 1024:
        return tr("ui.ars4b.reports.n_bytes_kib", n_bytes=n_bytes // 1024)
    return tr("ui.ars4b.reports.n_bytes_b", n_bytes=n_bytes)


class MrrFlashCpDialog(Dialog):
    """Architectural confirmation dialog before erasing & programming C90FL Code Flash sectors on 13 ACC Radar."""

    def __init__(
        self,
        *,
        restore_stock: bool,
        profile: dict[str, Any],
        part_number: str,
        session_dir: Path | None = None,
        via_gateway: bool = False,
        parent: QWidget | None = None,
    ) -> None:
        title = (
            tr("ui.mrr.restore_factory_cp_check")
            if restore_stock
            else tr("ui.mrr.component_protection_cp_deactivation")
        )
        subtitle = tr(
            "ui.mrr.13_acc_radar_part_number_sw_profile",
            part_number=part_number,
            sw=profile['sw'],
            mcu=profile['mcu'],
        )
        super().__init__(parent, title, subtitle, width=640)
        self.body.setSpacing(10)

        sectors = profile.get("cp_affected_sectors") or ()
        sec_list = ", ".join(
            f"<code>0x{addr:08X}</code> ({_fmt_size_kib(sz)})" for addr, sz in sectors
        ) or "—"
        n_pts = len(profile.get("patches") or ())

        if restore_stock:
            what_html = tr("ui.mrr.what_contitool_will_do_read_target_code", sec_list=sec_list, n_pts=n_pts)
        else:
            what_html = tr("ui.mrr.what_contitool_will_do_read_target_code_2", sec_list=sec_list, n_pts=n_pts)
        lbl_what = hint(what_html)
        lbl_what.setTextFormat(Qt.TextFormat.RichText)
        self.body.addWidget(lbl_what)

        bkp_box = Callout("info")
        backup_target = (
            tr("ui.mrr.session_dir_name", session_dir_name=session_dir.name)
            if session_dir is not None
            else tr("ui.mrr.new_writes_session_folder")
        )
        bkp_box.label.setText(
            tr(
                "ui.mrr.automatic_backup_original_sectors_will_be_saved",
                bkp_target=backup_target,
            )
        )
        self.body.addWidget(bkp_box)

        if via_gateway:
            gw_box = Callout("warn")
            gw_box.label.setText(
                tr("ui.mrr.vehicle_flashing_via_j533_gateway_ram_bridge")
            )
            self.body.addWidget(gw_box)

        warn_box = Callout("warn")
        warn_box.label.setText(
            tr("ui.mrr.keep_12_v_power_can_adapter_connected")
        )
        self.body.addWidget(warn_box)

        ok_text = (
            tr("ui.mrr.restore_stock_cp")
            if restore_stock
            else tr("ui.mrr.flash_cp_off_patch")
        )
        self.btn_ok = button(ok_text, "DangerBtn" if restore_stock else "PrimaryBtn", slot=self.accept)
        self.finish(ok=self.btn_ok)


class MrrFlashSwapDialog(Dialog):
    """Architectural confirmation dialog before flashing the direct Code Flash SWaP / FSC activation patch."""

    def __init__(
        self,
        *,
        restore_stock: bool,
        profile: dict[str, Any],
        part_number: str,
        session_dir: Path | None = None,
        package_index: int = 6,
        groups: tuple[int, int, int, int] = (8, 3, 4, 7),
        via_gateway: bool = False,
        parent: QWidget | None = None,
    ) -> None:
        title = (
            tr("ui.mrr.restore_factory_swap_fsc_evaluation")
            if restore_stock
            else tr("ui.mrr.direct_swap_fsc_feature_activation_code_flash")
        )
        subtitle = tr(
            "ui.mrr.13_acc_radar_part_number_sw_profile",
            part_number=part_number,
            sw=profile['sw'],
            mcu=profile['mcu'],
        )
        super().__init__(parent, title, subtitle, width=640)
        self.body.setSpacing(10)

        sectors = profile.get("swap_affected_sectors") or ()
        sec_list = ", ".join(
            f"<code>0x{addr:08X}</code> ({_fmt_size_kib(sz)})" for addr, sz in sectors
        ) or "—"
        swap_cfg = profile.get("swap_config") or {}
        gen = int(swap_cfg.get("generation") or (1 if profile.get("mcu") == "MPC5674K" else 2))
        n_pts, _n_bytes = mrr_get_swap_patch_stats(profile)
        sector_word = (tr("ui.mrr.sectors") if len(sectors) > 1 else tr("ui.mrr.sector"))

        if restore_stock:
            what_html = tr(
                "ui.mrr.what_contitool_will_do_read_target_code_3",
                sec_word=sector_word,
                sec_list=sec_list,
                n_pts=n_pts,
            )
        elif gen == 1:
            pkg = MRR_GEN1_SWAP_PACKAGES.get(package_index, MRR_GEN1_SWAP_PACKAGES[6])
            pkg_title = localized(pkg['title_ru'], pkg['title_en'])
            what_html = tr(
                "ui.mrr.what_contitool_will_do_read_code_flash",
                sec_word=sector_word,
                sec_list=sec_list,
                n_pts=n_pts,
                fsid_hex=pkg['fsid_hex'],
                level=pkg['level'],
                pkg_title=pkg_title,
            )
        else:
            grp_info = mrr_describe_gen2_swap_groups(groups)
            fsid_str = ", ".join(f"<code>{f}</code>" for f in grp_info["active_fsids"]) or tr("common.none")
            b12_13 = grp_info["coding_byte12_13_hex"]
            what_html = tr(
                "ui.mrr.what_contitool_will_do_read_code_flash_2",
                sec_word=sector_word,
                sec_list=sec_list,
                n_pts=n_pts,
                groups=groups[0],
                groups_2=groups[1],
                groups_3=groups[2],
                groups_4=groups[3],
                b12_13=b12_13,
                fsid_str=fsid_str,
            )
        lbl_what = hint(what_html)
        lbl_what.setTextFormat(Qt.TextFormat.RichText)
        self.body.addWidget(lbl_what)

        bkp_box = Callout("info")
        backup_target = (
            tr("ui.mrr.session_dir_name", session_dir_name=session_dir.name)
            if session_dir is not None
            else tr("ui.mrr.new_writes_session_folder")
        )
        bkp_box.label.setText(
            tr(
                "ui.mrr.automatic_backup_original_sec_word_will_be",
                sec_word=sector_word,
                bkp_target=backup_target,
            )
        )
        self.body.addWidget(bkp_box)

        if via_gateway:
            gw_box = Callout("warn")
            gw_box.label.setText(
                tr("ui.mrr.vehicle_flashing_via_j533_gateway_ram_bridge")
            )
            self.body.addWidget(gw_box)

        warn_box = Callout("warn")
        warn_box.label.setText(
            tr("ui.mrr.keep_12_v_power_can_adapter_connected")
        )
        self.body.addWidget(warn_box)

        ok_text = (
            tr("ui.mrr.restore_stock_swap")
            if restore_stock
            else tr("ui.mrr.flash_swap_fsc_activation")
        )
        self.btn_ok = button(ok_text, "DangerBtn" if restore_stock else "PrimaryBtn", slot=self.accept)
        self.finish(ok=self.btn_ok)


class MrrFlashFrfDialog(Dialog):
    """Confirmation dialog before flashing a factory-signed ODIS FRF / ODX-F over pure UDS 10 02."""

    def __init__(
        self,
        *,
        frf: MrrFrfImage,
        part_number: str,
        current_sw: str = "",
        warnings: list[str] | None = None,
        recovery_mode: bool = False,
        stil_recovery: bool = False,
        via_gateway: bool = False,
        parent: QWidget | None = None,
    ) -> None:
        title = tr("ui.mrr.flash_factory_frf_odx_f_uds_10")
        cur_txt = f"{part_number} ({current_sw})" if current_sw else part_number
        subtitle = tr(
            "ui.mrr.13_acc_radar_cur_txt_part_number",
            cur_txt=cur_txt,
            part_number=frf.part_number,
            sw_version=frf.sw_version,
            mcu=frf.mcu,
        )
        super().__init__(parent, title, subtitle, width=660)
        self.body.setSpacing(10)

        fmt_txt = "LZSS 0xA0" if frf.app.data_format == 0xA0 else "RAW 0x00"
        what_html = tr(
            "ui.mrr.what_contitool_will_do_pure_uds_0x757",
            fmt_size_kib=_fmt_size_kib(frf.driver.uncompressed_size),
            stream_count=len(frf.app.stream) // 1024,
            fmt_txt=fmt_txt,
            fmt_size_kib_2=_fmt_size_kib(frf.app.uncompressed_size),
        )
        lbl_what = hint(what_html)
        lbl_what.setTextFormat(Qt.TextFormat.RichText)
        self.body.addWidget(lbl_what)

        info_box = Callout("info")
        route = (
            tr("ui.mrr.runs_natively_through_j533_gateway_uds_routing")
            if via_gateway
            else tr("ui.mrr.runs_via_standard_odis_uds_programming_protocol")
        )
        info_box.label.setText(
            tr("ui.mrr.rsa_1024_signatures_pre_verified_both_driver", route=route)
        )
        self.body.addWidget(info_box)

        if stil_recovery:
            stil_box = Callout("info")
            stil_box.label.setText(tr("ui.mrr.bosch_stil_dialog_note"))
            self.body.addWidget(stil_box)
        elif recovery_mode:
            rec_box = Callout("info")
            rec_box.label.setText(
                tr("ui.mrr.fblv_recovery_mode_application_passport_read")
            )
            self.body.addWidget(rec_box)

        warn_lines = list(warnings or [])
        if warn_lines:
            w_box = Callout("warn")
            w_box.label.setText(
                tr("ui.mrr.please_note")
                + "<br>".join(f"• {w}" for w in warn_lines)
            )
            self.body.addWidget(w_box)

        pwr_box = Callout("warn")
        pwr_box.label.setText(
            tr("ui.mrr.keep_12_v_power_can_adapter_connected_2")
        )
        self.body.addWidget(pwr_box)

        ok_text = (
            tr("ui.mrr.confirm_flash_frf")
            if warn_lines
            else tr("ui.mrr.flash_frf_odx_f")
        )
        self.btn_ok = button(ok_text, "PrimaryBtn", slot=self.accept)
        self.finish(ok=self.btn_ok)


class MrrScreen(UnitScreen):
    """Unified architectural workspace for 13 ACC Radar (Bosch MRRevo14F Gen1 3Q0 & Gen2 5Q0/3QF)."""

    changed = Signal()
    open_terminal_requested = Signal(str)
    note = Signal(str)

    def __init__(
        self,
        conn: CanConnection,
        runner: OperationRunner,
        *,
        cluster_provider: Callable[[], dict[str, Any] | None] | None = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.conn = conn
        self.runner = runner
        self._cluster_provider = cluster_provider

        self._is_open = False
        self._session_gen: int = 0
        self._offline_mode = False
        self._via_gateway = False
        self._gateway_bridge = False
        self._gateway_channel = 2
        self._key = "cp_keys"
        self._last_rendered_key = ""
        self._show_patch_points = False
        self._show_swap_points = False
        self._cp_points_table: QFrame | None = None
        self._btn_cp_points: QPushButton | None = None
        self._cp_points_count: int = 0
        self._swap_points_table: QFrame | None = None
        self._btn_swap_points: QPushButton | None = None
        self._swap_points_count: int = 0

        self._passport: dict[str, Any] = {}
        self._status: dict[str, Any] = {}
        self._swap_uds: dict[str, Any] = {}
        self._profile: dict[str, Any] = mrr_detect_profile()
        self._profile_override: str = ""
        self._ika_hex: str = ""
        self._gfa_hex: str = ""
        self._ecu_boot_sum_hex: str = ""
        self._cflash_cp: dict[str, Any] = {}
        self._cflash_swap: dict[str, Any] = {}
        self._cflash_swap_rsa: dict[str, Any] = {}
        self._cflash_swap_rsa_check: dict[str, Any] = {}
        self._fblv_rsa: dict[str, Any] = {}
        self._key_file: Path | None = None
        self._offline_cflash_path: Path | None = None
        self._frf_recovery_mode: bool = False
        self._frf_stil_recovery: bool = False
        self._frf_allow_unsigned: bool = False
        self._dflash_fee: dict[str, Any] = {}
        self._sram_mirrors: dict[str, Any] = {}
        self._last_mem_report: dict[str, Any] = {}
        self._dtcs: list[dict[str, Any]] | None = None

        # Persistent form drafts (None = inherit from extracted radar key; "" = explicitly cleared by user)
        self._draft_cur_ika: str | None = None
        self._draft_new_ika: str = ""
        self._draft_new_gfa: str | None = None
        self._draft_write_reset: bool = True
        self._draft_swap_gen1_pkg: int = 6
        self._draft_swap_gen2_groups: list[int] = [8, 3, 4, 7]

        self._can_action_buttons: list[tuple[QPushButton, bool, bool]] = []

        self._build_workspace("13", MRR_GROUPS, self._workspace_actions())

        self.conn.changed.connect(self._on_conn_or_busy)
        self.runner.busy_changed.connect(self._on_busy_changed)
        self._unsub = subscribe_lang_change(self._on_lang_changed)
        self.destroyed.connect(lambda *_a, u=self._unsub: u())
        self.select("cp_keys")
        self.refresh()

    # ────────────────────────────── Public State API ──────────────────────────────

    @property
    def is_open(self) -> bool:
        return self._is_open

    @property
    def part_number(self) -> str:
        pn = self._passport.get("part_number") or self._passport.get("hw_part_number")
        if pn:
            return str(pn)
        if self._profile_override or self._profile.get("verified"):
            return str(self._profile.get("unit") or "13 ACC")
        return tr("ui.mrr.13_acc_radar")

    @property
    def via_gateway(self) -> bool:
        return self._via_gateway

    @property
    def gateway_bridge(self) -> bool:
        return self._gateway_bridge

    @property
    def gateway_channel(self) -> int:
        return self._gateway_channel

    def _reset_session_state(self) -> None:
        self._session_gen += 1
        self._passport = {}
        self._status = {}
        self._swap_uds = {}
        self._profile_override = ""
        self._profile = mrr_detect_profile()
        self._ika_hex = ""
        self._gfa_hex = ""
        self._ecu_boot_sum_hex = ""
        self._cflash_cp = {}
        self._cflash_swap = {}
        self._cflash_swap_rsa = {}
        self._cflash_swap_rsa_check = {}
        self._fblv_rsa = {}
        self._key_file = None
        self._offline_cflash_path = None
        self._dflash_fee = {}
        self._sram_mirrors = {}
        self._last_mem_report = {}
        self._selected_frf: MrrFrfImage | None = None
        self._selected_frf_path: Path | None = None
        self._frf_recovery_mode = False
        self._frf_stil_recovery = False
        self._frf_allow_unsigned = False
        self._last_frf_report: dict[str, Any] = {}
        self._dtcs = None
        self._draft_cur_ika = None
        self._draft_new_ika = ""
        self._draft_new_gfa = None
        self._draft_write_reset = True
        self._draft_swap_gen1_pkg = 6
        self._draft_swap_gen2_groups = [8, 3, 4, 7]
        self._show_patch_points = False
        self._show_swap_points = False
        self._cp_points_table = None
        self._btn_cp_points = None
        self._cp_points_count = 0
        self._swap_points_table = None
        self._btn_swap_points = None
        self._swap_points_count = 0
        self._xcp_gate_unsupported = False

    def _unit_folder_name(self) -> str:
        hw_pn = str(self._passport.get("hw_part_number") or self._passport.get("part_number") or "")
        fazit = str(self._passport.get("fazit") or "")
        u = unit_name(hw_pn, fazit)
        if u != "unknown":
            return u
        if hw_pn:
            fallback = unit_name(hw_pn, "MRR")
            if fallback != "unknown":
                return fallback
        return f"mrr_{self._profile.get('sw', 'unknown')}"

    def _mrr_session_dir(self, kind: str, *, dumps: bool = False) -> Path | None:
        try:
            return new_session(self.conn.out_dir, self._unit_folder_name(), kind, dumps=dumps)
        except OSError as exc:
            QMessageBox.warning(
                self,
                tr("common.session_folder_error"),
                str(exc),
            )
            return None

    def _callback_valid(self, expected_gen: int | None) -> bool:
        if not _qt_valid(self) or not self._is_open:
            return False
        if expected_gen is not None and self._session_gen != expected_gen:
            return False
        return True

    def select(self, key: str) -> None:
        if key in self._nav_items:
            self.nav.setCurrentItem(self._nav_items[key])

    def open_from_discovered(
        self,
        ecu: DiscoveredEcu | None = None,
        *,
        via_gateway: bool = False,
        gateway_bridge: bool = False,
        gateway_channel: int = 2,
        auto_read: bool = True,
    ) -> None:
        self._reset_session_state()
        self._is_open = True
        self._offline_mode = False
        if ecu is not None:
            self._via_gateway = bool(ecu.via_gateway)
            self._gateway_bridge = bool(ecu.bridge_available)
            self._gateway_channel = 2 if ecu.gateway_channel is None else int(ecu.gateway_channel)
            self._passport = {
                "part_number": ecu.part_number,
                "sw_version": ecu.sw_version,
                "hw_part_number": ecu.hw_number,
                "hw_version": ecu.hw_version,
                "fazit": ecu.fazit,
                "system_name": ecu.system_name,
                "asam_odx": ecu.did_value("F19E"),
                "vin": ecu.vin,
            }
            self._profile = mrr_detect_profile(self._passport)
        else:
            self._via_gateway = bool(via_gateway)
            self._gateway_bridge = bool(gateway_bridge)
            self._gateway_channel = int(gateway_channel)
        self._key = "cp_keys"
        self.select("cp_keys")
        self.refresh()
        self.changed.emit()
        if auto_read and self._can_enabled():
            # When connected via a vehicle gateway, open over pure UDS first so we never abruptly halt other vehicle buses
            # with J533CanBridge before the user explicitly requests XCP key/memory read.
            use_xcp_on_open = (not self._via_gateway) and self._xcp_available()
            gen = self._session_gen
            QTimer.singleShot(
                0,
                lambda g=gen, x=use_xcp_on_open: self._callback_valid(g) and (self.action_read_keys() if x else self.action_read_status()),
            )

    def open_from_status_result(
        self,
        res: dict[str, Any],
        *,
        gateway_bridge: bool = False,
        gateway_channel: int = 2,
    ) -> None:
        self._reset_session_state()
        self._is_open = True
        self._offline_mode = False
        self._via_gateway = bool(res.get("via_gateway", False))
        self._gateway_bridge = bool(gateway_bridge or res.get("gateway_bridged", False))
        self._gateway_channel = int(gateway_channel)
        self._key = "cp_keys"
        self.select("cp_keys")
        self._on_status_read(res)

    def open_offline(self, file_path: Path | None = None) -> None:
        """Open the 13 ACC Radar workspace offline (from local mrr_keys.json, mrr_read_report.json, Dflash.bin, or CodeFlash)."""
        self._reset_session_state()
        self._is_open = True
        self._offline_mode = True
        self._via_gateway = False
        self._gateway_bridge = False
        self._gateway_channel = 2
        if file_path is not None and file_path.is_file():
            try:
                if file_path.suffix.lower() == ".json":
                    data = json.loads(file_path.read_text(encoding="utf-8"))
                    if isinstance(data, dict):
                        self._apply_live_result(data, keep_offline=True)
                        if isinstance(data.get("regions"), list):
                            self._last_mem_report = dict(data)
                else:
                    self._load_offline_dump_file(file_path)
                _remember_recent(file_path.parent)
            except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
                self.note.emit(tr("ui.mrr.error_loading_mrr_file_exc", exc=exc))
        self._key = "cp_keys"
        self.select("cp_keys")
        self.refresh()
        self.changed.emit()

    def _load_offline_dump_file(self, path: Path) -> None:
        """Load local MRR Dflash.bin and/or CodeFlash/Application binary directly into workspace state."""
        raw = path.read_bytes()
        sibling_dflash: Path | None = None
        sibling_cflash: Path | None = None
        if len(raw) == MRR_DFLASH_SIZE and raw[:4] != b"FBLv":
            fee = mrr_parse_dflash_fee(raw)
            self._apply_dflash_fee(fee)
            for cand in ("Cflash.bin", "Application.bin"):
                p_cf = path.parent / cand
                if p_cf.is_file():
                    sibling_cflash = p_cf
                    break
        elif len(raw) in (MRR_FBLV_SECTOR_SIZE, MRR_BOOT_SIZE):
            self._fblv_rsa = mrr_inspect_fblv_rsa_state(raw)
        else:
            self._offline_cflash_path = path
            self._apply_cflash_bytes(raw)
            p_df = path.parent / "Dflash.bin"
            if p_df.is_file() and p_df.stat().st_size == MRR_DFLASH_SIZE:
                sibling_dflash = p_df
        if sibling_dflash is not None:
            with contextlib.suppress(OSError, ValueError):
                self._apply_dflash_fee(mrr_parse_dflash_fee(sibling_dflash.read_bytes()))
        if sibling_cflash is not None:
            with contextlib.suppress(OSError, ValueError):
                self._offline_cflash_path = sibling_cflash
                self._apply_cflash_bytes(sibling_cflash.read_bytes())

    def _apply_dflash_fee(self, fee: dict[str, Any]) -> None:
        self._dflash_fee = dict(fee)
        if fee.get("ika_hex"):
            self._ika_hex = str(fee["ika_hex"]).lower()
            self._draft_cur_ika = self._ika_hex.upper()
        if fee.get("gfa_hex"):
            self._gfa_hex = str(fee["gfa_hex"]).lower()
            if self._draft_new_gfa is None:
                self._draft_new_gfa = self._gfa_hex.upper()
        if fee.get("ecu_boot_sum_hex"):
            self._ecu_boot_sum_hex = str(fee["ecu_boot_sum_hex"]).lower()

    def _apply_cflash_bytes(self, raw: bytes) -> None:
        cp_rep = mrr_inspect_cflash_cp_state(raw, profile=self._selected_sw_profile())
        self._cflash_cp = cp_rep
        if cp_rep.get("sw") and not self._passport.get("sw_version"):
            self._passport.setdefault("sw_version", str(cp_rep["sw"]))
        if cp_rep.get("unit") and not self._passport.get("part_number"):
            self._passport.setdefault("part_number", str(cp_rep["unit"]))
        if cp_rep.get("fazit") and not self._passport.get("fazit"):
            self._passport.setdefault("fazit", str(cp_rep["fazit"]))
        with contextlib.suppress(ValueError):
            sw_rep = mrr_inspect_cflash_swap_state(raw, profile=self._selected_sw_profile())
            self._cflash_swap = sw_rep
            if sw_rep.get("swap_patch_state") == "swap_activated":
                pkg_idx = sw_rep.get("package_index")
                if pkg_idx is not None and int(pkg_idx) in MRR_GEN1_SWAP_PACKAGES and int(pkg_idx) != 3:
                    self._draft_swap_gen1_pkg = int(pkg_idx)
                grps = sw_rep.get("groups")
                if isinstance(grps, (list, tuple)) and len(grps) == 4:
                    self._draft_swap_gen2_groups = [int(x) for x in grps]

        with contextlib.suppress(ValueError):
            self._cflash_swap_rsa = mrr_inspect_swap_rsa_key(raw, profile=self._selected_sw_profile())
        with contextlib.suppress(ValueError):
            self._cflash_swap_rsa_check = mrr_inspect_swap_rsa_check(raw, profile=self._selected_sw_profile())
        if len(raw) in (0x00180000, 0x00200000):
            with contextlib.suppress(ValueError):
                self._fblv_rsa = mrr_inspect_fblv_rsa_state(raw)
    def close_mrr(self) -> None:
        self._is_open = False
        self._offline_mode = False
        self._via_gateway = False
        self._gateway_bridge = False
        self._gateway_channel = 2
        self._key = "cp_keys"
        self._reset_session_state()
        self.changed.emit()

    def set_routing(self, *, via_gateway: bool, gateway_bridge: bool, gateway_channel: int = 2) -> None:
        self._via_gateway = bool(via_gateway)
        self._gateway_bridge = bool(gateway_bridge)
        self._gateway_channel = int(gateway_channel)
        self.refresh()

    def _selected_sw_profile(self) -> str | None:
        return self._profile_override or None

    def _can_enabled(self) -> bool:
        return bool(self.conn.ready and not self.conn.busy_reason() and not self.runner.is_busy)

    def _is_xcp_gate_unsupported(self) -> bool:
        if getattr(self, "_xcp_gate_unsupported", False):
            return True
        pp = getattr(self, "_passport", None)
        if isinstance(pp, dict) and pp:
            return mrr_support_info(pp).get("xcp_supported") is False
        return False

    def _xcp_available(self) -> bool:
        if MrrScreen._is_xcp_gate_unsupported(self):
            return False
        iface = self.conn.interface or "slcan"
        if self._via_gateway:
            return bool(self._gateway_bridge) and iface in (*BRIDGE_NATIVE_INTERFACES, "dpdu")
        return iface in (*BRIDGE_NATIVE_INTERFACES, "dpdu")

    def _snapshot_routing(self) -> tuple[str, str, bool, bool, int, str | None]:
        return (
            self.conn.port,
            self.conn.interface,
            self._via_gateway,
            self._gateway_bridge,
            self._gateway_channel,
            self._selected_sw_profile(),
        )

    # ────────────────────────────── Layout Builders ──────────────────────────────

    def _workspace_actions(self) -> CommandMenu:
        return self._device_commands(
            self.action_smart_poll, self.action_export_json, lambda: self.open_terminal_requested.emit("mrr")
        )

    # ────────────────────────────── Architectural Helpers ──────────────────────────────

    @staticmethod
    def _compact_section(title: str, desc: str = "") -> Section:
        sec = Section()
        sec.set_text(title, desc)
        sec.head.setContentsMargins(16, 10, 16, 2)
        sec.body.setContentsMargins(16, 4, 16, 12)
        sec.body.setSpacing(9)
        return sec

    @staticmethod
    def _bind_hex_validator(ed: QLineEdit, badge: QLabel, expected_bytes: int, *, allow_empty: bool = True) -> None:
        def _check(txt: str) -> None:
            raw = "".join(txt.split()).replace("0x", "").replace("0X", "")
            if not raw:
                set_tone(ed, "")
                badge.setText(tr("common.auto_empty") if allow_empty else f"0/{expected_bytes * 2}")
                set_tone(badge, "muted" if allow_empty else "err")
                if badge.parent() is not None:
                    badge.setVisible(True)
                return
            hex_ok = all(c in "0123456789abcdefABCDEF" for c in raw)
            exact = hex_ok and len(raw) == expected_bytes * 2
            set_tone(ed, "" if exact else "err")
            badge.setText(
                f"{len(raw) // 2}/{expected_bytes} B"
                if len(raw) % 2 == 0
                else f"{len(raw)}/{expected_bytes * 2}"
            )
            set_tone(badge, "ok" if exact else "err")
            if badge.parent() is not None:
                badge.setVisible(True)

        ed.textChanged.connect(_check)
        _check(ed.text())

    def _register_can_btn(
        self,
        btn: QPushButton,
        *,
        needs_xcp: bool = False,
        needs_flash_write: bool = False,
    ) -> QPushButton:
        btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._can_action_buttons.append((btn, needs_xcp, needs_flash_write))
        self._apply_btn_enabled(btn, needs_xcp=needs_xcp, needs_flash_write=needs_flash_write)
        return btn

    def _apply_btn_enabled(self, btn: QPushButton, *, needs_xcp: bool, needs_flash_write: bool) -> None:
        can_ok = self._can_enabled()
        xcp_ok = can_ok and self._xcp_available()
        if needs_flash_write:
            prof_ok = bool(self._profile.get("verified") and self._profile.get("flash_write_supported"))
            btn.setEnabled(xcp_ok and prof_ok)
        elif needs_xcp:
            btn.setEnabled(xcp_ok)
        else:
            btn.setEnabled(can_ok)

    def _copy_text(self, value: str, label: str) -> None:
        cleaned = value.strip()
        if not cleaned or cleaned == "—":
            return
        cb = QGuiApplication.clipboard()
        if cb is not None:
            cb.setText(cleaned)
            self.note.emit(tr("ui.ars4b.fields.copied_clipboard_label", label=label))

    # ────────────────────────────── Reactive Updates ──────────────────────────────

    def _on_conn_or_busy(self) -> None:
        if not self._is_open or not _qt_valid(self):
            return
        self._refresh_identity()
        self._sync_action_buttons()

    def _on_busy_changed(self, _busy: bool) -> None:
        if not self._is_open or not _qt_valid(self):
            return
        self._refresh_identity()
        self._sync_action_buttons()

    def _on_lang_changed(self, _lang: str) -> None:
        if not _qt_valid(self):
            return
        self.refresh()

    def _sync_action_buttons(self) -> None:
        alive: list[tuple[QPushButton, bool, bool]] = []
        for btn, needs_xcp, needs_flash_write in self._can_action_buttons:
            if _qt_valid(btn):
                self._apply_btn_enabled(btn, needs_xcp=needs_xcp, needs_flash_write=needs_flash_write)
                alive.append((btn, needs_xcp, needs_flash_write))
        self._can_action_buttons = alive

    def refresh(self) -> None:
        if not _qt_valid(self):
            return
        self._profile = mrr_detect_profile(self._passport, sw_version=self._profile_override or "")
        self._refresh_identity()
        self._refresh_nav()
        self._render_page()

    def _refresh_identity(self) -> None:
        p = self._passport
        prof = self._profile
        busy = self.runner.is_busy
        can_ok = self._can_enabled()

        self.lbl_pn.setText(self.part_number)
        sys_raw = p.get("system_name") or prof.get("family") or "MRR"
        self.lbl_sys.set_path(tr("ui.mrr.acc_radar_13_sys_raw", sys_raw=sys_raw))

        if self._offline_mode:
            self.pill_source.setText(tr("ui.mrr.local_files_offline"))
            set_tone(self.pill_source, "muted")
        elif self._via_gateway:
            if self._xcp_available():
                self.pill_source.setText(
                    tr(
                        "ui.cluster.navigation.via_j533_gateway_ram_bridge_ch_gateway",
                        gateway_channel=self._gateway_channel,
                    )
                )
                set_tone(self.pill_source, "ok")
            else:
                self.pill_source.setText(tr("common.via_j533_gateway_uds_only"))
                set_tone(self.pill_source, "warn")
        elif self._xcp_available():
            self.pill_source.setText(tr("ui.mrr.direct_extended_can_uds_xcp"))
            set_tone(self.pill_source, "info")
        else:
            self.pill_source.setText(tr("common.direct_can_uds_only"))
            set_tone(self.pill_source, "warn")

        self.btn_poll_top.setText(tr("common.poll_radar"))
        self.btn_poll_top.setEnabled(can_ok)
        self.btn_poll_top.setToolTip(
            tr("ui.mrr.read_passport_cp_status_7_code_flash")
            if self._xcp_available()
            else tr("ui.mrr.read_passport_component_protection_status_dtcs_over")
        )
        self.btn_export_top.setText(tr("common.save_data_as_json"))
        self.btn_export_top.setEnabled(bool(self._passport or self._status or self._ika_hex or self._gfa_hex))
        self.btn_term_top.setText(tr("common.open_can_terminal"))
        self.btn_term_top.setEnabled(not busy)
        self.btn_close_top.setEnabled(not busy)

        top_fields: list[tuple[str, str]] = []
        sw_val = p.get("sw_version") or (prof["sw"] if prof.get("verified") else "")
        if sw_val:
            top_fields.append((tr("common.software"), str(sw_val)))
        hw_pn = p.get("hw_part_number") or ""
        hw_v = p.get("hw_version") or ""
        if hw_pn:
            top_fields.append((tr("common.hardware"), f"{hw_pn} / {hw_v}" if hw_v else hw_pn))
        if p.get("fazit"):
            top_fields.append(("FAZIT", str(p["fazit"])))
        if p.get("asam_odx"):
            top_fields.append(("ASAM / ODX", str(p["asam_odx"])))
        prof_lbl = f"{prof['sw']} · {prof['mcu']}" if prof.get("verified") else f"{prof['mcu']} · {_fmt_size_kib(int(prof['cflash_size']))}"
        top_fields.append((tr("ui.mrr.profile_mcu"), prof_lbl))
        top_fields.append(("CAN UDS", "0x757 → 0x7C1"))

        self._set_passport(top_fields)

    def _refresh_nav(self) -> None:
        st = self._status
        prof = self._profile
        patch_state = self._cflash_cp.get("cp_patch_state")
        cp_active = st.get("cp_active")
        cp_cnt = st.get("cp_counter")

        self._group_labels["main"].setText(tr("common.main"))
        self._group_labels["service"].setText(tr("common.service"))

        for key, nav_row in self.nav_rows.items():
            nav_row.lbl_name.setText(_mrr_nav_title(key))
            nav_row.set_active(key == self._key)

        # CP pill
        if patch_state == "cp_disabled":
            set_pill(self.nav_rows["cp_keys"].pill, "CP OFF", "ok")
        elif patch_state == "partial":
            set_pill(self.nav_rows["cp_keys"].pill, tr("common.partial"), "warn")
        elif patch_state == "unknown":
            set_pill(self.nav_rows["cp_keys"].pill, tr("ui.mrr.mismatch"), "err")
        elif cp_active is True:
            set_pill(self.nav_rows["cp_keys"].pill, tr("common.cp_active"), "err")
        elif patch_state == "stock":
            set_pill(self.nav_rows["cp_keys"].pill, tr("labels.ars4b.reports.stock"), "ok")
        elif self._ika_hex and self._gfa_hex:
            set_pill(self.nav_rows["cp_keys"].pill, "IKA + GFA", "info")
        else:
            set_pill(self.nav_rows["cp_keys"].pill, "—", "muted")

        # Memory pill
        if self._last_mem_report.get("regions"):
            set_pill(self.nav_rows["memory"].pill, tr("common.saved"), "info")
        else:
            set_pill(self.nav_rows["memory"].pill, _fmt_size_kib(int(prof["cflash_size"])), "muted")

        # Status pill
        if cp_cnt is not None:
            if cp_active is True and patch_state != "cp_disabled":
                set_pill(self.nav_rows["status"].pill, f"03DE={cp_cnt}", "err")
            else:
                set_pill(self.nav_rows["status"].pill, tr("common.ok_3"), "ok")
        elif self._passport:
            set_pill(self.nav_rows["status"].pill, str(self._passport.get("sw_version") or "UDS"), "info")
        else:
            set_pill(self.nav_rows["status"].pill, "—", "muted")

        # DTC pill
        if self._dtcs is None:
            set_pill(self.nav_rows["dtc"].pill, "—", "muted")
        elif len(self._dtcs) == 0:
            set_pill(self.nav_rows["dtc"].pill, tr("common.none"), "ok")
        else:
            n_act = sum(1 for d in self._dtcs if d.get("active"))
            set_pill(
                self.nav_rows["dtc"].pill,
                tr("ui.ars4b.navigation.dtcs_count", dtcs_count=len(self._dtcs)),
                "err" if n_act else "warn",
            )

        # Bottom summary ledger
        self.ledger_title.setText(tr("common.13_acc_data"))
        clear_layout(self.ledger)

        if patch_state == "cp_disabled":
            p_txt = f"CP OFF ({self._cflash_cp.get('patched_points', 7)}/{self._cflash_cp.get('total_points', 7)})"
            p_tone = "ok"
        elif patch_state == "stock":
            p_txt = tr("ui.mrr.stock_0_total_points", total_points=self._cflash_cp.get('total_points', 7))
            p_tone = "warn" if cp_active is True else "info"
        elif patch_state == "partial":
            p_txt = tr(
                "ui.mrr.partial_patched_points_total_points",
                patched_points=self._cflash_cp.get('patched_points', 0),
                total_points=self._cflash_cp.get('total_points', 7),
            )
            p_tone = "warn"
        elif patch_state == "unsupported_sw":
            p_txt, p_tone = tr("common.unverified"), "warn"
        elif patch_state == "unknown":
            p_txt, p_tone = tr("ui.mrr.mismatch_2"), "err"
        else:
            p_txt, p_tone = tr("common.not_read"), "muted"
        self.ledger.addWidget(ledger_row(tr("ui.mrr.cp_flash_patch"), p_txt, p_tone))

        swap_state = self._cflash_swap.get("swap_patch_state")
        if swap_state == "swap_activated":
            sw_txt = f"SWaP ON ({self._cflash_swap.get('patched_points', 0)}/{self._cflash_swap.get('total_points', 0)})"
            sw_tone = "ok"
        elif swap_state == "stock":
            sw_txt = tr("ui.mrr.stock_0_total_points", total_points=self._cflash_swap.get('total_points', 0))
            sw_tone = "info"
        elif swap_state == "partial":
            sw_txt = tr(
                "ui.mrr.partial_patched_points_total_points",
                patched_points=self._cflash_swap.get('patched_points', 0),
                total_points=self._cflash_swap.get('total_points', 0),
            )
            sw_tone = "warn"
        elif swap_state == "unsupported_sw":
            sw_txt, sw_tone = tr("common.unverified"), "warn"
        elif swap_state == "unknown":
            sw_txt, sw_tone = tr("ui.mrr.mismatch_2"), "err"
        else:
            sw_txt, sw_tone = tr("common.not_read"), "muted"
        self.ledger.addWidget(ledger_row(tr("ui.mrr.swap_fsc_patch"), sw_txt, sw_tone))

        if self._swap_uds:
            u_act = int(self._swap_uds.get("active_count") or 0)
            u_rej = int(self._swap_uds.get("rejected_count") or 0)
            if u_rej > 0:
                u_txt, u_tone = tr("ui.mrr.rejected_u_rej", u_rej=u_rej), "err"
            elif u_act > 0:
                u_txt, u_tone = tr("ui.mrr.active_u_act", u_act=u_act), "ok"
            else:
                u_txt, u_tone = tr("ui.mrr.empty_0"), "muted"
        else:
            u_txt, u_tone = "—", "muted"
        self.ledger.addWidget(ledger_row("SWaP (3C00)", u_txt, u_tone))

        if cp_cnt is not None:
            cnt_tone = "ok" if cp_cnt == 0 else ("err" if cp_cnt > 0x1E else "info")
            cnt_txt = f"0x{cp_cnt:04X} ({cp_cnt})"
        else:
            cnt_txt, cnt_tone = "—", "muted"
        self.ledger.addWidget(ledger_row(tr("ui.mrr.counter_03de"), cnt_txt, cnt_tone))

        if self._ika_hex:
            ika_txt = tr("common.virgin") if self._dflash_fee.get("ika_virgin") else tr("common.read")
            ika_tone = "warn" if self._dflash_fee.get("ika_virgin") else "ok"
        elif st.get("ika_virgin") is True:
            ika_txt, ika_tone = tr("common.virgin"), "warn"
        elif st.get("ika_personalized") is True:
            ika_txt, ika_tone = tr("common.learned"), "info"
        else:
            ika_txt, ika_tone = tr("common.none"), "muted"
        self.ledger.addWidget(
            ledger_row("IKA (00BE)", ika_txt, ika_tone, self._ika_hex.upper() if self._ika_hex else "")
        )

        if self._gfa_hex:
            gfa_txt, gfa_tone = tr("common.read"), "ok"
        elif st.get("gfa_learned") is True:
            gfa_txt, gfa_tone = tr("common.learned"), "info"
        elif st.get("gfa_missing") is True:
            gfa_txt, gfa_tone = tr("ui.mrr.missing"), "warn"
        else:
            gfa_txt, gfa_tone = tr("common.none"), "muted"
        self.ledger.addWidget(
            ledger_row("GFA (00BD)", gfa_txt, gfa_tone, self._gfa_hex.upper() if self._gfa_hex else "")
        )

        if "xcp_gate_enabled" in st:
            xg_txt = tr("ui.mrr.open") if st["xcp_gate_enabled"] else tr("ui.mrr.closed")
            xg_tone = "ok" if st["xcp_gate_enabled"] else "muted"
        elif self._is_xcp_gate_unsupported():
            xg_txt, xg_tone = tr("ui.mrr.absent"), "warn"
        else:
            xg_txt, xg_tone = "—", "muted"
        self.ledger.addWidget(ledger_row("XcpGate (0902)", xg_txt, xg_tone))

    def _render_page(self) -> None:
        self._can_action_buttons = []
        self._cp_points_table = None
        self._btn_cp_points = None
        self._cp_points_count = 0
        self._swap_points_table = None
        self._btn_swap_points = None
        self._swap_points_count = 0

        vbar = self.page_area.verticalScrollBar()
        saved_scroll = vbar.value() if self._last_rendered_key == self._key else 0

        page, lay = self._new_page()

        head_row = QHBoxLayout()
        head_row.setContentsMargins(0, 0, 0, 2)
        head_row.setSpacing(10)
        title = QLabel(_mrr_nav_title(self._key))
        title.setObjectName("PageTitle")
        head_row.addWidget(title)
        head_row.addStretch(1)

        if self._key == "memory":
            if self._xcp_available():
                fast_ok = bool(self._profile.get("verified") and self._profile.get("fast_driver_supported"))
                mode_lbl = (
                    tr("ui.mrr.fast_can_0x77e_25_kib_s")
                    if fast_ok
                    else tr("ui.mrr.xcp_short_upload_0xf4")
                )
                head_row.addWidget(status_readout(mode_lbl, "ok" if fast_ok else "info"))
            else:
                head_row.addWidget(status_readout(tr("common.xcp_unavailable_uds_only"), "warn"))
        elif self._key == "status":
            lbl_p = QLabel(tr("common.sw_profile"))
            lbl_p.setObjectName("Hint")
            self.cmb_profile = QComboBox()
            self.cmb_profile.setMinimumWidth(250)
            self.cmb_profile.addItem(tr("ui.mrr.auto_detect_did_f189"), "")
            for code, desc in _PROFILE_CHOICES:
                self.cmb_profile.addItem(desc, code)
            idx_p = self.cmb_profile.findData(self._profile_override)
            if idx_p >= 0:
                self.cmb_profile.setCurrentIndex(idx_p)
            self.cmb_profile.currentIndexChanged.connect(
                lambda _i, c=self.cmb_profile: self._on_profile_changed(str(c.currentData() or ""))
            )
            head_row.addWidget(lbl_p)
            head_row.addWidget(self.cmb_profile)

        lay.addLayout(head_row)

        sup_info = mrr_support_info(self._passport)
        if sup_info["warning"]:
            sup_tone = sup_info["tone"] if sup_info["tone"] in ("warn", "info") else "warn"
            sup_box = Callout(sup_tone)
            sup_box.label.setText(sup_info["warning"])
            if sup_info.get("can_upgrade_via_frf"):
                self.btn_suggest_frf = button(
                    tr("ui.mrr.flash_supported_frf_btn"),
                    "PrimaryBtn" if self._key != "memory" else "InlineBtn",
                    slot=self.action_jump_to_frf_upgrade,
                )
                self.btn_suggest_frf.setCursor(Qt.CursorShape.PointingHandCursor)
                sup_box_lay = sup_box.layout()
                if sup_box_lay is not None:
                    sup_box_lay.addWidget(self.btn_suggest_frf, 0, Qt.AlignmentFlag.AlignVCenter)
            lay.addWidget(sup_box)

        if self._key == "cp_keys":
            self._build_cp_keys_page(lay)
        elif self._key == "memory":
            self._build_memory_page(lay)
        elif self._key == "status":
            self._build_status_page(lay)
        elif self._key == "dtc":
            self._build_dtc_page(lay)

        lay.addStretch(1)

        self.page_area.setUpdatesEnabled(False)
        try:
            old_page = self.page_area.takeWidget()
            self.page_area.setWidget(page)
            if old_page is not None:
                old_page.hide()
                old_page.setParent(self)
                old_page.deleteLater()
            self._last_rendered_key = self._key
            if saved_scroll:
                self.page_area.verticalScrollBar().setValue(saved_scroll)
        finally:
            self.page_area.setUpdatesEnabled(True)
        if saved_scroll:
            QTimer.singleShot(
                0,
                lambda s=saved_scroll: _qt_valid(self) and self.page_area.verticalScrollBar().setValue(s),
            )

    # ────────────────────────────── Page 1: Component Protection & Keys ──────────────────────────────

    def _build_cp_keys_page(self, lay: QVBoxLayout) -> None:
        st = self._status
        prof = self._profile
        cp_cnt = st.get("cp_counter")
        cp_active = st.get("cp_active")
        patch_state = self._cflash_cp.get("cp_patch_state")
        patched_pts = int(self._cflash_cp.get("patched_points", 0) or 0)
        total_pts = int(self._cflash_cp.get("total_points", 7) or 7)
        points = list(self._cflash_cp.get("points") or [])

        # ── Card 1: Live CP Overview & Code Flash Patch ──
        sec_cp = self._compact_section(
            tr("ui.mrr.component_protection_status_code_flash_patch"),
            tr("ui.mrr.bypass_cp_via_7_site_code_flash"),
        )
        badge_txt, badge_tone = _human_patch_state(patch_state)
        if patch_state == "stock" and cp_active is True:
            badge_txt, badge_tone = tr("ui.mrr.cp_active_stock"), "err"
        sec_cp.head.addWidget(status_readout(badge_txt, badge_tone), 0, Qt.AlignmentFlag.AlignVCenter)

        # 4-column architectural KPI strip
        if patch_state == "cp_disabled":
            cf_val, cf_tone = f"CP OFF ({patched_pts}/{total_pts})", "ok"
        elif patch_state == "stock":
            cf_val, cf_tone = tr(
                "ui.mrr.stock_0_total_pts",
                total_pts=total_pts,
            ), ("warn" if cp_active else "info")
        elif patch_state == "partial":
            cf_val, cf_tone = tr(
                "ui.mrr.partial_patched_pts_total_pts",
                patched_pts=patched_pts,
                total_pts=total_pts,
            ), "warn"
        elif patch_state == "unsupported_sw":
            cf_val, cf_tone = tr("ui.mrr.unverified_sw"), "warn"
        elif patch_state == "unknown":
            cf_val, cf_tone = tr("ui.mrr.mismatch_3"), "err"
        else:
            cf_val, cf_tone = tr("common.not_read_3"), "muted"

        if cp_cnt is None:
            cnt_val, cnt_tone = "—", "muted"
        elif cp_cnt >= 0x23:
            cnt_val, cnt_tone = tr(
                "ui.mrr.0x_cp_cnt_cp_cnt_2_lock",
                cp_cnt=f'{cp_cnt:04X}',
                cp_cnt_2=cp_cnt,
            ), "err"
        elif cp_cnt > 0x1E:
            cnt_val, cnt_tone = tr(
                "ui.mrr.0x_cp_cnt_cp_cnt_2_cp",
                cp_cnt=f'{cp_cnt:04X}',
                cp_cnt_2=cp_cnt,
            ), "err"
        elif cp_cnt == 0:
            cnt_val, cnt_tone = tr("ui.mrr.0x0000_ok"), "ok"
        else:
            cnt_val, cnt_tone = f"0x{cp_cnt:04X} ({cp_cnt})", "info"

        if st.get("ika_virgin") is True or self._dflash_fee.get("ika_virgin") is True:
            ika_st_val, ika_st_tone = tr("ui.mrr.factory_virgin"), "warn"
        elif st.get("ika_personalized") is True or self._ika_hex:
            ika_st_val, ika_st_tone = tr("common.personalized"), "ok"
        else:
            ika_st_val, ika_st_tone = "—", "muted"

        if st.get("gfa_learned") is True or self._dflash_fee.get("gfa_learned") is True:
            gfa_st_val, gfa_st_tone = tr("ui.mrr.learned"), "ok"
        elif st.get("gfa_missing") is True:
            gfa_st_val, gfa_st_tone = tr("ui.mrr.not_learned"), "warn"
        elif self._gfa_hex:
            gfa_st_val, gfa_st_tone = tr("common.read_4"), "info"
        else:
            gfa_st_val, gfa_st_tone = "—", "muted"

        sec_cp.body.addWidget(
            metric_strip(
                [
                    (tr("ui.mrr.code_flash_patch"), cf_val, cf_tone),
                    (tr("ui.mrr.counter_0x03de"), cnt_val, cnt_tone),
                    (tr("ui.mrr.ika_state"), ika_st_val, ika_st_tone),
                    (tr("ui.mrr.gfa_state"), gfa_st_val, gfa_st_tone),
                ]
            )
        )

        # Contextual callout & footer actions
        cp_footer_btns: list[QPushButton] = []

        if not patch_state:
            box = Callout("info")
            if self._xcp_available():
                box.label.setText(
                    tr("ui.mrr.radar_flash_has_not_been_read_yet")
                )
                btn_read = self._register_can_btn(
                    button(tr("ui.mrr.read_radar_data_xcp"), "PrimaryBtn", slot=self.action_read_keys),
                    needs_xcp=True,
                )
                cp_footer_btns.append(btn_read)
            else:
                box.label.setText(
                    tr("ui.mrr.uds_only_link_no_xcp_j533_ch2")
                )
                btn_poll = self._register_can_btn(
                    button(tr("ui.mrr.poll_uds_status"), "PrimaryBtn", slot=self.action_read_status),
                    needs_xcp=False,
                )
                cp_footer_btns.append(btn_poll)
            sec_cp.body.addWidget(box)

        elif patch_state == "cp_disabled":
            box = Callout("ok")
            box.label.setText(
                tr(
                    "ui.mrr.component_protection_bypassed_code_flash_patched",
                    patched_pts=patched_pts,
                    total_pts=total_pts,
                )
            )
            sec_cp.body.addWidget(box)
            btn_restore = self._register_can_btn(
                button(tr("ui.mrr.restore_factory_stock_cp"), slot=self.action_restore_cp_stock),
                needs_xcp=True,
                needs_flash_write=True,
            )
            cp_footer_btns.append(btn_restore)

        elif patch_state == "stock":
            box = Callout("warn" if cp_active else "info")
            if cp_active:
                box.label.setText(
                    tr("ui.mrr.factory_stock_firmware_detected_0_total_pts", total_pts=total_pts)
                )
            else:
                box.label.setText(
                    tr("ui.mrr.factory_stock_firmware_detected_0_total_pts_2", total_pts=total_pts)
                )
            sec_cp.body.addWidget(box)
            btn_off = self._register_can_btn(
                button(tr("ui.mrr.deactivate_cp_code_flash"), "PrimaryBtn", slot=self.action_deactivate_cp),
                needs_xcp=True,
                needs_flash_write=True,
            )
            cp_footer_btns.append(btn_off)

        elif patch_state == "partial":
            box = Callout("warn")
            box.label.setText(
                tr(
                    "ui.mrr.partial_code_flash_patch_detected_patched_pts",
                    patched_pts=patched_pts,
                    total_pts=total_pts,
                )
            )
            sec_cp.body.addWidget(box)
            cp_footer_btns.append(
                self._register_can_btn(
                    button(tr("ui.mrr.finish_cp_off_patch"), "PrimaryBtn", slot=self.action_deactivate_cp),
                    needs_xcp=True,
                    needs_flash_write=True,
                )
            )
            cp_footer_btns.append(
                self._register_can_btn(
                    button(tr("ui.mrr.restore_stock"), slot=self.action_restore_cp_stock),
                    needs_xcp=True,
                    needs_flash_write=True,
                )
            )

        else:
            # unsupported_sw or unknown byte mismatch
            box = Callout("err" if patch_state == "unknown" else "warn")
            if patch_state == "unsupported_sw":
                box.label.setText(
                    tr("ui.mrr.cp_swap_patches_sw_sw_unverified_disabled", sw=prof['sw'])
                )
            else:
                box.label.setText(
                    tr("ui.mrr.bytes_7_code_flash_sites_do_not", sw=prof['sw'])
                )
            sec_cp.body.addWidget(box)

        # Secondary utility actions on Card 1
        if patch_state:
            if (cp_cnt is None or cp_cnt > 0 or cp_active) and prof.get("verified") and prof.get("sram_auth_success_trigger_addr"):
                btn_rst = self._register_can_btn(
                    button(tr("ui.mrr.reset_cp_counter_03de_0"), slot=self.action_reset_cp_counter),
                    needs_xcp=True,
                )
                cp_footer_btns.append(btn_rst)
            btn_reread = self._register_can_btn(
                button(tr("ui.mrr.re_read_flash"), "GhostBtn", slot=self.action_read_keys),
                needs_xcp=True,
            )
            cp_footer_btns.append(btn_reread)

        # Collapsible 7-point patch verification table (toggled in-place without page rebuild)
        if points:
            btn_pts = button(
                tr("ui.mrr.hide_points_count_code_flash_sites", points_count=len(points))
                if self._show_patch_points
                else tr("ui.mrr.inspect_points_count_code_flash_sites", points_count=len(points)),
                "GhostBtn",
                slot=self._toggle_patch_points,
            )
            btn_pts.setCursor(Qt.CursorShape.PointingHandCursor)
            cp_footer_btns.append(btn_pts)
            tbl_cp = self._build_patch_points_table(points)
            sec_cp.body.addWidget(tbl_cp)
            tbl_cp.setVisible(self._show_patch_points)
            self._cp_points_table = tbl_cp
            self._btn_cp_points = btn_pts
            self._cp_points_count = len(points)

        sec_cp.add_footer(*cp_footer_btns)
        lay.addWidget(sec_cp)

        # ── Card 1B: Direct Code Flash SWaP / FSC Feature Activation (Gen 1 & Gen 2) ──
        self._build_swap_card(lay)

        # ── Card 1C: Custom SWaP RSA-1024 (e=3) Key & Signed FSC Activation String ──
        self._build_swap_rsa_card(lay)

        # ── Card 2: Extracted Radar Keys (DFLASH0 Fee + SRAM) ──
        sec_keys = self._compact_section(
            tr("ui.mrr.radar_keys_dflash0_fee_sram"),
            tr("ui.mrr.decrypts_autosar_fee_slots_0x2a_0x2d_0x40"),
        )
        if self._ika_hex and self._gfa_hex:
            sec_keys.head.addWidget(status_readout(tr("ui.mrr.ika_gfa_loaded"), "ok"))
        elif self._ika_hex:
            sec_keys.head.addWidget(status_readout(tr("ui.mrr.ika_loaded"), "info"))
        else:
            sec_keys.head.addWidget(status_readout(tr("common.not_read_yet"), "muted"))

        self.ed_read_ika = QLineEdit(self._ika_hex.upper())
        self.ed_read_ika.setFont(mono_font(12, bold=True))
        self.ed_read_ika.setReadOnly(True)
        self.ed_read_ika.setCursorPosition(0)
        self.ed_read_ika.setPlaceholderText(tr("ui.mrr.click_read_ika_gfa_open_dflash_bin"))
        btn_cp_ika = copy_button(slot=lambda: self._copy_text(self.ed_read_ika.text(), "IKA"))
        btn_cp_ika.setEnabled(bool(self._ika_hex))
        c_ika, _ = field_box(
            tr("ui.mrr.individual_key_ika_16_b_slot_0"),
            self.ed_read_ika,
            badge_text="16 B" if self._ika_hex else "",
            badge_tone="ok" if self._ika_hex else "muted",
            trailing=(btn_cp_ika,),
        )
        sec_keys.body.addWidget(c_ika)

        self.ed_read_gfa = QLineEdit(self._gfa_hex.upper())
        self.ed_read_gfa.setFont(mono_font(12))
        self.ed_read_gfa.setReadOnly(True)
        self.ed_read_gfa.setCursorPosition(0)
        self.ed_read_gfa.setPlaceholderText(tr("ui.mrr.vehicle_group_key_gfa"))
        btn_cp_gfa = copy_button(slot=lambda: self._copy_text(self.ed_read_gfa.text(), "GFA"))
        btn_cp_gfa.setEnabled(bool(self._gfa_hex))
        c_gfa, _ = field_box(
            tr("ui.mrr.vehicle_group_key_gfa_16_b_slot"),
            self.ed_read_gfa,
            badge_text="16 B" if self._gfa_hex else "",
            badge_tone="ok" if self._gfa_hex else "muted",
            trailing=(btn_cp_gfa,),
        )
        sec_keys.body.addWidget(c_gfa)

        if self._ecu_boot_sum_hex:
            self.ed_read_bsum = QLineEdit(self._ecu_boot_sum_hex.upper())
            self.ed_read_bsum.setFont(mono_font(11))
            self.ed_read_bsum.setReadOnly(True)
            self.ed_read_bsum.setCursorPosition(0)
            btn_cp_bs = copy_button(slot=lambda: self._copy_text(self.ed_read_bsum.text(), "ECU_BOOT_SUM"))
            c_bs, _ = field_box(
                tr("ui.mrr.dflash_master_key_ecu_boot_sum_16"),
                self.ed_read_bsum,
                badge_text="16 B",
                badge_tone="muted",
                trailing=(btn_cp_bs,),
            )
            sec_keys.body.addWidget(c_bs)

        btn_rd_keys = self._register_can_btn(
            button(
                tr("ui.mrr.read_ika_gfa_over_can_xcp"),
                "PrimaryBtn" if not self._ika_hex else "",
                slot=self.action_read_keys,
            ),
            needs_xcp=True,
        )
        btn_from_file = button(tr("ui.mrr.dflash_bin"), slot=self.action_extract_keys_from_file)
        btn_from_file.setCursor(Qt.CursorShape.PointingHandCursor)
        sec_keys.add_footer(btn_rd_keys, btn_from_file)
        self._secondary_section(lay, "keys", sec_keys)

        # ── Card 3: Standard UDS Pairing (2E 00BE / 00BD) ──
        sec_write = self._compact_section(
            tr("ui.mrr.vehicle_pairing_write_ika_gfa_over_uds"),
            tr("ui.mrr.standard_34_byte_ks_containers_over_uds"),
        )
        sec_write.head.addWidget(status_readout(tr("ui.mrr.all_sw_versions_uds"), "info"))

        from contitool.core.mrr import MRR_VIRGIN_IKA

        is_virgin_radar_ika = bool(st.get("ika_virgin") is True or self._dflash_fee.get("ika_virgin") is True)
        default_cur_ika = (
            self._ika_hex.upper()
            if self._ika_hex
            else (MRR_VIRGIN_IKA.hex().upper() if is_virgin_radar_ika else "")
        )
        cur_ika_init = default_cur_ika if self._draft_cur_ika is None else self._draft_cur_ika
        self.ed_cur_ika = QLineEdit(cur_ika_init)
        self.ed_cur_ika.setFont(mono_font(12))
        self.ed_cur_ika.setPlaceholderText(
            tr("ui.mrr.32_hex_blank_auto_read_current_ika")
        )
        self.ed_cur_ika.textChanged.connect(lambda t: setattr(self, "_draft_cur_ika", t))
        btn_use_ika = button(
            tr("common.use_read_ika"),
            "InlineBtn",
            slot=lambda: self.ed_cur_ika.setText(self._ika_hex.upper()),
        )
        btn_use_ika.setEnabled(bool(self._ika_hex))
        c_cur, b_cur = field_box(
            tr("ui.mrr.current_radar_ika_encrypts_container"),
            self.ed_cur_ika,
            trailing=(btn_use_ika,),
            tip=tr("ui.mrr.current_working_radar_ika_used_encrypt_2e"),
        )
        self._bind_hex_validator(self.ed_cur_ika, b_cur, 16, allow_empty=True)
        sec_write.body.addWidget(c_cur)

        self.ed_new_ika = QLineEdit(self._draft_new_ika)
        self.ed_new_ika.setFont(mono_font(12))
        self.ed_new_ika.setPlaceholderText(
            tr("common.blank_keep_current_ika_write_gfa_only")
        )
        self.ed_new_ika.textChanged.connect(lambda t: setattr(self, "_draft_new_ika", t))
        btn_gen_ika = button(
            tr("common.generate"),
            "InlineBtn",
            slot=lambda: self.ed_new_ika.setText(_py_secrets.token_hex(16).upper()),
        )
        btn_same_ika = button(
            tr("common.current_ika"),
            "InlineBtn",
            slot=lambda: self.ed_new_ika.setText(self.ed_cur_ika.text().strip().upper()),
        )
        c_new_ika, b_new_ika = field_box(
            tr("common.new_ika_did_0x00be_optional"),
            self.ed_new_ika,
            trailing=(btn_gen_ika, btn_same_ika),
            tip=tr("ui.mrr.writing_2e_00be_erases_gfa_ff_16"),
        )
        self._bind_hex_validator(self.ed_new_ika, b_new_ika, 16, allow_empty=True)
        sec_write.body.addWidget(c_new_ika)

        new_gfa_init = (self._gfa_hex.upper() if self._draft_new_gfa is None else self._draft_new_gfa)
        self.ed_new_gfa = QLineEdit(new_gfa_init)
        self.ed_new_gfa.setFont(mono_font(12))
        self.ed_new_gfa.setPlaceholderText("32 HEX (16 B)")
        self.ed_new_gfa.textChanged.connect(lambda t: setattr(self, "_draft_new_gfa", t))
        btn_gfa_17 = button(
            tr("common.17_fpk_e_1"),
            "InlineBtn",
            slot=self.action_fill_gfa_from_cluster,
        )
        c_new_gfa, b_new_gfa = field_box(
            tr("common.target_vehicle_gfa_did_0x00bd"),
            self.ed_new_gfa,
            trailing=(btn_gfa_17,),
            tip=tr("ui.mrr.vehicle_group_key_gfa_matches_slot_1"),
        )
        self._bind_hex_validator(self.ed_new_gfa, b_new_gfa, 16, allow_empty=True)
        sec_write.body.addWidget(c_new_gfa)

        self.chk_wr_reset = QCheckBox(
            tr("ui.mrr.reboot_radar_uds_11_02_clear_dtcs")
        )
        self.chk_wr_reset.setChecked(self._draft_write_reset)
        self.chk_wr_reset.toggled.connect(lambda v: setattr(self, "_draft_write_reset", bool(v)))
        sec_write.body.addWidget(self.chk_wr_reset)

        wr_note = Callout("info")
        wr_note.label.setText(
            tr("ui.mrr.writing_new_ika_00be_erases_gfa_radar")
        )
        sec_write.body.addWidget(wr_note)

        btn_wr_gfa = self._register_can_btn(
            button(tr("common.write_gfa_00bd"), "PrimaryBtn", slot=lambda: self.action_write_keys(include_ika=False)),
            needs_xcp=False,
        )
        btn_wr_both = self._register_can_btn(
            button(tr("common.write_ika_gfa_00be_00bd"), slot=lambda: self.action_write_keys(include_ika=True)),
            needs_xcp=False,
        )
        sec_write.add_footer(btn_wr_gfa, btn_wr_both)
        self._secondary_section(lay, "write", sec_write)

    def _build_swap_card(self, lay: QVBoxLayout) -> None:
        prof = self._profile
        swap_cfg = prof.get("swap_config") or {}
        gen = int(swap_cfg.get("generation") or (1 if prof.get("mcu") == "MPC5674K" else 2))
        swap_state = self._cflash_swap.get("swap_patch_state")
        exp_pts, exp_bytes = mrr_get_swap_patch_stats(prof)
        patched_pts = int(self._cflash_swap.get("patched_points", 0) or 0)
        total_pts = int(self._cflash_swap.get("total_points", exp_pts) or exp_pts)
        points = list(self._cflash_swap.get("points") or [])

        sec_swap = self._compact_section(
            tr("ui.mrr.swap_fsc_feature_activation_code_flash"),
            tr("ui.mrr.direct_code_flash_swap_patch_without_fsc"),
        )
        badge_txt, badge_tone = _human_swap_state(swap_state)
        sec_swap.head.addWidget(status_readout(badge_txt, badge_tone), 0, Qt.AlignmentFlag.AlignVCenter)

        if swap_state == "swap_activated":
            sw_val, sw_tone = f"SWaP ON ({patched_pts}/{total_pts})", "ok"
        elif swap_state == "stock":
            sw_val, sw_tone = tr("ui.mrr.stock_0_total_pts", total_pts=total_pts), "info"
        elif swap_state == "partial":
            sw_val, sw_tone = tr(
                "ui.mrr.partial_patched_pts_total_pts",
                patched_pts=patched_pts,
                total_pts=total_pts,
            ), "warn"
        elif swap_state == "unsupported_sw":
            sw_val, sw_tone = tr("ui.mrr.unverified_sw"), "warn"
        elif swap_state == "unknown":
            sw_val, sw_tone = tr("ui.mrr.mismatch_3"), "err"
        else:
            sw_val, sw_tone = tr("common.not_read_3"), "muted"

        sec_tuples = prof.get("swap_affected_sectors") or ()
        if sec_tuples:
            sec_addr_txt = " + ".join(f"0x{a:06X}" for a, _ in sec_tuples)
        else:
            sec_addr_txt = "0x140000" if gen == 1 else "0x060000"
        gen_val = tr("ui.mrr.gen_gen_sec_addr_txt", gen=gen, sec_addr_txt=sec_addr_txt)

        active_fsids = list(self._cflash_swap.get("active_fsids") or [])
        if swap_state == "swap_activated" and active_fsids:
            if gen == 1:
                fsid_val = f"0x{active_fsids[0]}"
            else:
                fsid_val = ", ".join(f[-4:] for f in active_fsids)
            fsid_tone = "ok"
        elif gen == 1:
            sel_pkg = MRR_GEN1_SWAP_PACKAGES.get(self._draft_swap_gen1_pkg, MRR_GEN1_SWAP_PACKAGES[6])
            fsid_val = tr("ui.mrr.target_0x_fsid_hex", fsid_hex=sel_pkg['fsid_hex'])
            fsid_tone = "info"
        else:
            g_tup = (
                int(self._draft_swap_gen2_groups[0]),
                int(self._draft_swap_gen2_groups[1]),
                int(self._draft_swap_gen2_groups[2]),
                int(self._draft_swap_gen2_groups[3]),
            )
            g_desc = mrr_describe_gen2_swap_groups(g_tup)
            short_list = ", ".join(f[-4:] for f in g_desc["active_fsids"]) or tr("common.none")
            fsid_val = tr("ui.mrr.target_short_list", short_list=short_list)
            fsid_tone = "info"

        if gen == 1:
            lvl = (
                self._cflash_swap.get("feature_level")
                if swap_state == "swap_activated"
                else MRR_GEN1_SWAP_PACKAGES.get(self._draft_swap_gen1_pkg, MRR_GEN1_SWAP_PACKAGES[6])["level"]
            )
            lvl_val = tr("ui.mrr.level_lvl", lvl=lvl)
            lvl_tone = "ok" if swap_state == "swap_activated" else "info"
        else:
            b12_13 = (
                self._cflash_swap.get("coding_byte12_13_hex")
                if swap_state == "swap_activated"
                else mrr_describe_gen2_swap_groups(tuple(self._draft_swap_gen2_groups))["coding_byte12_13_hex"]
            )
            lvl_val = f"0600[12..13] = {b12_13}"
            lvl_tone = "ok" if swap_state == "swap_activated" else "info"

        sec_swap.body.addWidget(
            metric_strip(
                [
                    (tr("ui.mrr.swap_fsc_patch_2"), sw_val, sw_tone),
                    (tr("ui.mrr.gen_sector"), gen_val, "info"),
                    (tr("ui.mrr.active_fs_id"), fsid_val, fsid_tone),
                    (tr("ui.mrr.level_coding"), lvl_val, lvl_tone),
                ]
            )
        )

        if self._swap_uds:
            sec_swap.body.addWidget(self._build_swap_uds_panel(self._swap_uds, swap_patch_state=swap_state))

        if gen == 1:
            self.cmb_swap_gen1_pkg = QComboBox()
            for idx_k in (6, 5, 4, 2, 1, 0):
                p_meta = MRR_GEN1_SWAP_PACKAGES[idx_k]
                title_p = localized(p_meta['title_ru'], p_meta['title_en'])
                self.cmb_swap_gen1_pkg.addItem(
                    f"0x{p_meta['fsid_hex']} — {title_p}",
                    idx_k,
                )
            cur_i = self.cmb_swap_gen1_pkg.findData(self._draft_swap_gen1_pkg)
            if cur_i >= 0:
                self.cmb_swap_gen1_pkg.setCurrentIndex(cur_i)
            self.cmb_swap_gen1_pkg.currentIndexChanged.connect(
                lambda _i, c=self.cmb_swap_gen1_pkg: self._on_swap_gen1_pkg_changed(
                    int(6 if c.currentData() is None else c.currentData())
                )
            )
            cell_pkg, _ = field_box(
                tr("ui.mrr.target_swap_feature_package_gen_1_3q0"),
                self.cmb_swap_gen1_pkg,
                badge_text=tr("ui.mrr.exp_pts_sites_exp_bytes_b", exp_pts=exp_pts, exp_bytes=exp_bytes),
                badge_tone="info",
            )
            sec_swap.body.addWidget(cell_pkg)
        else:
            self.cmb_swap_gen2_preset = QComboBox()
            cur_tuple = tuple(int(x) for x in self._draft_swap_gen2_groups[:4])
            matched_preset = "custom"
            for pr in MRR_GEN2_SWAP_PRESETS:
                self.cmb_swap_gen2_preset.addItem(localized(pr['title_ru'], pr['title_en']), pr["id"])
                if tuple(pr["groups"]) == cur_tuple:
                    matched_preset = str(pr["id"])
            self.cmb_swap_gen2_preset.addItem(
                tr("ui.mrr.custom_4_group_combination_g0_g3"),
                "custom",
            )
            p_idx = self.cmb_swap_gen2_preset.findData(matched_preset)
            if p_idx >= 0:
                self.cmb_swap_gen2_preset.setCurrentIndex(p_idx)
            self.cmb_swap_gen2_preset.currentIndexChanged.connect(
                lambda _i, c=self.cmb_swap_gen2_preset: self._on_swap_gen2_preset_changed(str(c.currentData() or "custom"))
            )
            cell_preset, _ = field_box(
                tr("ui.mrr.swap_fsc_activation_preset_gen_2_5q0"),
                self.cmb_swap_gen2_preset,
                badge_text=tr("ui.mrr.exp_pts_sites_exp_bytes_b", exp_pts=exp_pts, exp_bytes=exp_bytes),
                badge_tone="info",
            )
            sec_swap.body.addWidget(cell_preset)

            grp_grid = QGridLayout()
            grp_grid.setHorizontalSpacing(12)
            grp_grid.setVerticalSpacing(8)
            grp_grid.setColumnStretch(0, 1)
            grp_grid.setColumnStretch(1, 1)
            self._swap_gen2_combos: list[QComboBox] = []
            for g_idx, g_meta in enumerate(MRR_GEN2_SWAP_GROUPS):
                cmb_g = QComboBox()
                for var_code, (_fsid_int, ru_lbl, en_lbl) in g_meta["variants"].items():
                    cmb_g.addItem(localized(ru_lbl, en_lbl), int(var_code))
                v_i = cmb_g.findData(int(self._draft_swap_gen2_groups[g_idx]))
                if v_i >= 0:
                    cmb_g.setCurrentIndex(v_i)
                cmb_g.currentIndexChanged.connect(
                    lambda _i, gi=g_idx, c=cmb_g: self._on_swap_gen2_group_changed(gi, int(c.currentData() or 0))
                )
                self._swap_gen2_combos.append(cmb_g)
                cell_g, _ = field_box(
                    localized(g_meta['title_ru'], g_meta['title_en']),
                    cmb_g,
                )
                grp_grid.addWidget(cell_g, g_idx // 2, g_idx % 2)
            sec_swap.body.addLayout(grp_grid)

        swap_footer_btns: list[QPushButton] = []
        if swap_state == "partial":
            act_lbl = tr("ui.mrr.update_swap_3c00")
        elif swap_state == "swap_activated":
            act_lbl = tr("ui.mrr.update_swap_fsc")
        else:
            act_lbl = tr("ui.mrr.activate_swap_fsc")
        btn_act_swap = self._register_can_btn(
            button(
                act_lbl,
                "PrimaryBtn",
                slot=self.action_activate_swap,
            ),
            needs_xcp=True,
            needs_flash_write=True,
        )
        swap_footer_btns.append(btn_act_swap)

        btn_uds_swap = self._register_can_btn(
            button(
                tr("ui.mrr.check_uds_22_3c_00"),
                slot=self.action_read_swap_uds,
            ),
            needs_xcp=False,
        )
        swap_footer_btns.append(btn_uds_swap)

        if swap_state in ("swap_activated", "partial"):
            btn_rst_swap = self._register_can_btn(
                button(tr("ui.mrr.restore_stock_swap_2"), slot=self.action_restore_swap_stock),
                needs_xcp=True,
                needs_flash_write=True,
            )
            swap_footer_btns.append(btn_rst_swap)

        if points:
            btn_sw_pts = button(
                tr("ui.mrr.hide_points_count_sites", points_count=len(points))
                if self._show_swap_points
                else tr("ui.mrr.swap_sites_points_count", points_count=len(points)),
                "GhostBtn",
                slot=self._toggle_swap_points,
            )
            btn_sw_pts.setCursor(Qt.CursorShape.PointingHandCursor)
            swap_footer_btns.append(btn_sw_pts)
            tbl_sw = self._build_patch_points_table(points)
            sec_swap.body.addWidget(tbl_sw)
            tbl_sw.setVisible(self._show_swap_points)
            self._swap_points_table = tbl_sw
            self._btn_swap_points = btn_sw_pts
            self._swap_points_count = len(points)

        sec_swap.add_footer(*swap_footer_btns)
        self._secondary_section(lay, "swap", sec_swap)

    def _build_swap_rsa_card(self, lay: QVBoxLayout) -> None:
        prof = self._profile
        rsa_info = self._cflash_swap_rsa
        chk_info = self._cflash_swap_rsa_check
        uds_mod_hex = str(self._swap_uds.get("rsa_modulus_hex") or "")
        dump_mod_hex = str(rsa_info.get("modulus_hex") or "")
        active_mod_hex = (dump_mod_hex or uds_mod_hex).upper()
        key_pa = rsa_info.get("physical_address") or (
            f"0x{int(prof['swap_rsa_key_pa']):08X}" if prof.get("swap_rsa_key_pa") is not None else "—"
        )
        patch_spec = prof.get("swap_rsa_verify_patch")
        chk_pa = chk_info.get("physical_address") or (
            f"0x{int(patch_spec[0]):08X}" if patch_spec else "—"
        )
        rsa_sectors = prof.get("swap_rsa_affected_sectors") or ()
        sec_txt = (
            ", ".join(f"0x{a:06X} ({_fmt_size_kib(sz)})" for a, sz in rsa_sectors)
            if rsa_sectors
            else "—"
        )

        chk_state = str(chk_info.get("state") or "")
        if chk_state == "rsa_disabled":
            chk_lbl, chk_tone = tr("ui.mrr.swap_rsa_check_disabled_badge"), "ok"
        elif chk_state == "stock":
            chk_lbl, chk_tone = tr("common.factory_stock"), "info"
        elif chk_state == "unsupported_sw":
            chk_lbl, chk_tone = tr("ui.mrr.unverified_sw"), "warn"
        elif chk_state == "unknown":
            chk_lbl, chk_tone = tr("ui.mrr.mismatch_3"), "err"
        else:
            chk_lbl, chk_tone = tr("common.not_read_3"), "muted"

        state = str(rsa_info.get("state") or "")
        if not state and self._swap_uds.get("rsa_key_kind"):
            rk = str(self._swap_uds["rsa_key_kind"])
            if rk in ("series_0780", "series_gen1", "dev_x720"):
                state = "stock"
            else:
                state = "custom"

        if state == "custom":
            st_lbl, st_tone = tr("ui.mrr.swap_rsa_state_custom"), "ok"
        elif state in ("stock", "known_vag"):
            st_lbl, st_tone = tr("common.factory_stock"), "info"
        elif state == "unsupported_sw":
            st_lbl, st_tone = tr("ui.mrr.unverified_sw"), "warn"
        else:
            st_lbl, st_tone = tr("common.not_read_3"), "muted"

        head_lbl, head_tone = (chk_lbl, chk_tone) if chk_state == "rsa_disabled" else (st_lbl, st_tone)
        sec_rsa = self._compact_section(
            tr("ui.mrr.swap_rsa_card_title"),
            tr("ui.mrr.swap_rsa_card_desc"),
        )
        sec_rsa.head.addWidget(status_readout(head_lbl, head_tone), 0, Qt.AlignmentFlag.AlignVCenter)

        sec_rsa.body.addWidget(
            metric_strip(
                [
                    (tr("ui.mrr.swap_rsa_check_label"), f"{chk_lbl} · {chk_pa}", chk_tone),
                    (tr("common.swap_key"), st_lbl, st_tone),
                    (tr("common.address"), str(key_pa), "info"),
                    (tr("ui.mrr.gen_sector"), sec_txt, "info"),
                ]
            )
        )

        ed_mod = QLineEdit(active_mod_hex)
        ed_mod.setReadOnly(True)
        ed_mod.setFont(mono_font(10))
        ed_mod.setCursorPosition(0)
        ed_mod.setPlaceholderText(tr("ui.mrr.swap_rsa_modulus_placeholder"))
        btn_cp_mod = copy_button(slot=lambda: self._copy_text(ed_mod.text(), "SWaP RSA-1024 N"))
        btn_cp_mod.setEnabled(bool(active_mod_hex))
        c_mod, _ = field_box(
            tr("ui.mrr.swap_rsa_active_modulus_label"),
            ed_mod,
            badge_text="128 B" if active_mod_hex else "",
            badge_tone="ok" if state == "custom" else ("info" if active_mod_hex else "muted"),
            trailing=(btn_cp_mod,),
        )
        sec_rsa.body.addWidget(c_mod)

        btn_chk_live = self._register_can_btn(
            button(
                tr("ui.mrr.swap_rsa_check_restore_live_btn")
                if chk_state == "rsa_disabled"
                else tr("ui.mrr.swap_rsa_check_disable_live_btn"),
                "PrimaryBtn" if chk_state != "rsa_disabled" else "",
                slot=lambda: self.action_patch_swap_rsa_check_live(restore_stock=(chk_state == "rsa_disabled")),
            ),
            needs_xcp=True,
            needs_flash_write=True,
        )
        btn_chk_file = button(
            tr("ui.mrr.swap_rsa_check_restore_file_btn")
            if chk_state == "rsa_disabled"
            else tr("ui.mrr.swap_rsa_check_disable_file_btn"),
            slot=lambda: self.action_patch_swap_rsa_check_file(restore_stock=(chk_state == "rsa_disabled")),
        )
        btn_chk_file.setCursor(Qt.CursorShape.PointingHandCursor)

        btn_sign_fsc = button(
            tr("ui.mrr.swap_rsa_issue_fsc_btn"),
            "PrimaryBtn" if chk_state == "rsa_disabled" else "",
            slot=self.action_issue_mrr_fsc,
        )
        btn_sign_fsc.setCursor(Qt.CursorShape.PointingHandCursor)

        btn_live_key = self._register_can_btn(
            button(tr("ui.mrr.swap_rsa_replace_live_btn"), slot=self.action_replace_swap_rsa_live),
            needs_xcp=True,
            needs_flash_write=True,
        )
        btn_file_key = button(
            tr("ui.mrr.swap_rsa_replace_file_btn"),
            slot=lambda: self.action_replace_swap_rsa_file(restore_stock=False),
        )
        btn_file_key.setCursor(Qt.CursorShape.PointingHandCursor)
        footer_btns: list[QWidget] = [btn_chk_live, btn_sign_fsc, btn_chk_file]
        if chk_state != "rsa_disabled":
            btn_chk_rst_file = button(
                tr("ui.mrr.swap_rsa_check_restore_file_btn"),
                "GhostBtn",
                slot=lambda: self.action_patch_swap_rsa_check_file(restore_stock=True),
            )
            btn_chk_rst_file.setCursor(Qt.CursorShape.PointingHandCursor)
            footer_btns.append(btn_chk_rst_file)
        footer_btns.extend([btn_live_key, btn_file_key])
        if state == "custom":
            btn_rst_live = self._register_can_btn(
                button(tr("ui.mrr.swap_rsa_restore_live_btn"), "GhostBtn", slot=self.action_restore_swap_rsa_live),
                needs_xcp=True,
                needs_flash_write=True,
            )
            footer_btns.append(btn_rst_live)
        sec_rsa.add_footer(*footer_btns)
        self._secondary_section(lay, "swap_rsa", sec_rsa)

    @staticmethod
    def _build_swap_uds_panel(swap_uds: dict[str, Any], *, swap_patch_state: str | None = None) -> QFrame:
        wrap = QFrame()
        wrap.setObjectName("ResultStrip")
        vlay = QVBoxLayout(wrap)
        vlay.setContentsMargins(0, 6, 0, 6)
        vlay.setSpacing(4)

        features = list(swap_uds.get("features") or [])
        n_act = int(swap_uds.get("active_count") or 0)
        n_rej = int(swap_uds.get("rejected_count") or 0)

        top = QHBoxLayout()
        top.setContentsMargins(12, 0, 12, 2)
        top.setSpacing(10)
        top.addWidget(group_label(tr("ui.mrr.live_swap_fec_status_over_can_uds")))
        top.addStretch(1)
        if n_rej > 0:
            ro_sum = status_readout(
                tr("ui.mrr.active_n_act_rejected_n_rej", n_act=n_act, n_rej=n_rej),
                "err",
            )
        elif n_act > 0:
            ro_sum = status_readout(tr("ui.mrr.active_n_act", n_act=n_act), "ok")
        elif features:
            ro_sum = status_readout(tr("ui.mrr.inactive_features_count", features_count=len(features)), "muted")
        else:
            ro_sum = status_readout(tr("ui.mrr.no_certificates_00_00"), "muted")
        top.addWidget(ro_sum)
        vlay.addLayout(top)

        if features:
            hdr = QFrame()
            hdr.setObjectName("TableHead")
            hl = QHBoxLayout(hdr)
            hl.setContentsMargins(12, 4, 12, 4)
            hl.setSpacing(10)
            for text_h, stretch, fix_w in (
                ("FS-ID", 0, 92),
                (tr("ui.mrr.feature"), 1, 0),
                (tr("ui.mrr.status_3c00"), 0, 192),
            ):
                lbl = group_label(text_h)
                if fix_w:
                    lbl.setFixedWidth(fix_w)
                hl.addWidget(lbl, stretch)
            vlay.addWidget(hdr)

            for idx, feat in enumerate(features):
                row_f = QFrame()
                row_f.setObjectName("TableRow")
                if idx == len(features) - 1:
                    row_f.setProperty("last", True)
                rl = QHBoxLayout(row_f)
                rl.setContentsMargins(12, 5, 12, 5)
                rl.setSpacing(10)

                c_id = QLabel(f"0x{feat.get('fsid_hex', '00000000')}")
                c_id.setFont(mono_font(11, bold=True))
                c_id.setFixedWidth(92)
                c_id.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)

                name_col = QVBoxLayout()
                name_col.setContentsMargins(0, 0, 0, 0)
                name_col.setSpacing(1)
                c_name = QLabel(localized(str(feat.get('name_ru') or '—'), str(feat.get('name_en') or '—')))
                c_name.setWordWrap(True)
                name_col.addWidget(c_name)
                reason = _status_reasons(str(feat.get("reason_ru") or ""), str(feat.get("reason_en") or ""))
                if reason:
                    c_why = QLabel(reason)
                    c_why.setObjectName("Hint")
                    c_why.setWordWrap(True)
                    set_tone(c_why, "err")
                    name_col.addWidget(c_why)

                st_lbl = localized(str(feat.get('label_ru') or '—'), str(feat.get('label_en') or '—'))
                st_hex = str(feat.get("status_hex") or "")
                st_tone = str(feat.get("tone") or "muted")
                c_st = status_readout(f"{st_lbl} · {st_hex}" if st_hex else st_lbl, st_tone)
                c_st.setFixedWidth(192)
                c_st.setAlignment(Qt.AlignmentFlag.AlignCenter)
                if reason:
                    c_st.setToolTip(reason)

                rl.addWidget(c_id, 0, Qt.AlignmentFlag.AlignTop)
                rl.addLayout(name_col, 1)
                rl.addWidget(c_st, 0, Qt.AlignmentFlag.AlignTop)
                vlay.addWidget(row_f)
        else:
            empty_msg = (
                tr("ui.mrr.standard_did_0x3c00_empty_no_nvm_fsc")
                if swap_patch_state == "swap_activated"
                else tr("ui.mrr.no_swap_fec_certificates_stored_did_0x3c00")
            )
            lbl_empty = QLabel(empty_msg)
            lbl_empty.setObjectName("Hint")
            lbl_empty.setWordWrap(True)
            lbl_empty.setContentsMargins(12, 2, 12, 2)
            vlay.addWidget(lbl_empty)

        meta_parts: list[str] = []
        if swap_uds.get("fes_vcrn_hex"):
            v_hex = str(swap_uds["fes_vcrn_hex"]).upper()
            v_txt = tr("ui.mrr.v_hex_virgin", v_hex=v_hex) if swap_uds.get("fes_vcrn_virgin") else v_hex
            meta_parts.append(f"VCRN 3C0A: {v_txt}")
        if swap_uds.get("rsa_key_kind"):
            rk = str(swap_uds["rsa_key_kind"])
            if rk == "dev_x720":
                rk_lbl = "Dev (X720)"
            elif rk == "series_0780":
                rk_lbl = "Series (0771/0780)"
            else:
                rk_lbl = f"{str(swap_uds.get('rsa_modulus_prefix_hex') or '').upper()[:12]}…"
            meta_parts.append(f"RSA 3C05: {rk_lbl}")
        if swap_uds.get("coding_byte12_13_hex"):
            grps = swap_uds.get("coding_groups") or []
            g_str = f" ({','.join(str(x) for x in grps)})" if len(grps) == 4 else ""
            meta_parts.append(f"Coding 0600[12..13]: {swap_uds['coding_byte12_13_hex']}{g_str}")
        if meta_parts:
            lbl_meta = QLabel("  ·  ".join(meta_parts))
            lbl_meta.setFont(mono_font(10))
            set_tone(lbl_meta, "muted")
            lbl_meta.setContentsMargins(12, 2, 12, 0)
            lbl_meta.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            vlay.addWidget(lbl_meta)

        if swap_patch_state == "partial":
            lbl_partial = QLabel(
                tr("ui.mrr.partial_legacy_swap_patch_detected_uds_22")
            )
            lbl_partial.setObjectName("Hint")
            lbl_partial.setWordWrap(True)
            lbl_partial.setContentsMargins(12, 2, 12, 2)
            set_tone(lbl_partial, "warn")
            vlay.addWidget(lbl_partial)

        return wrap

    @staticmethod
    def _build_patch_points_table(points: list[dict[str, Any]]) -> QFrame:
        wrap = QFrame()
        wrap.setObjectName("ResultStrip")
        vlay = QVBoxLayout(wrap)
        vlay.setContentsMargins(0, 4, 0, 4)
        vlay.setSpacing(0)

        hdr = QFrame()
        hdr.setObjectName("TableHead")
        hl = QHBoxLayout(hdr)
        hl.setContentsMargins(12, 4, 12, 5)
        hl.setSpacing(10)
        for text_h, stretch, fix_w in (
            (tr("common.address"), 0, 92),
            (tr("ui.mrr.patch_site"), 1, 0),
            (tr("ui.mrr.bytes"), 0, 120),
            (tr("common.state_2"), 0, 82),
        ):
            lbl = group_label(text_h)
            if fix_w:
                lbl.setFixedWidth(fix_w)
            hl.addWidget(lbl, stretch)
        vlay.addWidget(hdr)

        for idx, pt in enumerate(points):
            row_f = QFrame()
            row_f.setObjectName("TableRow")
            if idx == len(points) - 1:
                row_f.setProperty("last", True)
            rl = QHBoxLayout(row_f)
            rl.setContentsMargins(12, 5, 12, 5)
            rl.setSpacing(10)

            c_addr = QLabel(str(pt.get("physical_address") or "—"))
            c_addr.setFont(mono_font(11))
            c_addr.setFixedWidth(92)
            set_tone(c_addr, "muted")

            c_name = QLabel(str(pt.get("name") or "—"))
            c_name.setWordWrap(True)

            actual = str(pt.get("actual_hex") or "").upper()
            short_hex = actual if len(actual) <= 14 else (actual[:12] + "…")
            c_bytes = QLabel(short_hex or "—")
            c_bytes.setFont(mono_font(10))
            c_bytes.setFixedWidth(120)
            c_bytes.setToolTip(actual)
            set_tone(c_bytes, "muted")

            p_st = str(pt.get("state") or "unknown")
            if p_st == "cp_disabled":
                c_st = status_readout("CP OFF", "ok")
            elif p_st == "swap_activated":
                c_st = status_readout("SWaP ON", "ok")
            elif p_st == "stock":
                c_st = status_readout(tr("labels.ars4b.reports.stock"), "info")
            elif p_st == "legacy":
                c_st = status_readout(tr("ui.mrr.legacy"), "warn")
            else:
                c_st = status_readout(tr("ui.mrr.other"), "err")
            c_st.setFixedWidth(82)
            c_st.setAlignment(Qt.AlignmentFlag.AlignCenter)

            rl.addWidget(c_addr)
            rl.addWidget(c_name, 1)
            rl.addWidget(c_bytes)
            rl.addWidget(c_st)
            vlay.addWidget(row_f)
        return wrap

    # ────────────────────────────── Page 2: Memory & FRF ──────────────────────────────

    def _build_memory_page(self, lay: QVBoxLayout) -> None:
        prof = self._profile
        fast_ok = bool(prof.get("verified") and prof.get("fast_driver_supported"))

        # ── Card 1: Factory ODIS FRF / ODX-F Flashing over pure UDS 10 02 ──
        firmware = self._build_frf_card()

        # ── Card 2: Live Memory Backup over CAN ──
        sec_live = self._compact_section(
            tr("ui.mrr.live_radar_memory_backup_over_can_xcp"),
            tr("ui.mrr.automatically_opens_xcpgate_did_0x0902_bit_3"),
        )
        sec_live.head.addWidget(
            status_readout(
                f"{prof['mcu']} · {_fmt_size_kib(int(prof['cflash_size']))}",
                "info",
            )
        )

        # Structured 2-column memory map cards (never overflows horizontally)
        mem_grid = QGridLayout()
        mem_grid.setHorizontalSpacing(10)
        mem_grid.setVerticalSpacing(8)
        mem_grid.setColumnStretch(0, 1)
        mem_grid.setColumnStretch(1, 1)
        regions = (
            (
                "dflash",
                tr("ui.mrr.dflash0_fee_keys"),
                f"0x{MRR_DFLASH_ADDR:08X}",
                _fmt_size_kib(MRR_DFLASH_SIZE),
                tr("ui.mrr.ika_gfa_keys_cp_counter"),
            ),
            (
                "boot",
                tr("ui.mrr.bootloader"),
                f"0x{MRR_BOOT_BASE:08X}",
                _fmt_size_kib(MRR_BOOT_SIZE),
                tr("ui.mrr.bootloader_ecu_boot_sum"),
            ),
            (
                "app",
                tr("ui.mrr.application"),
                f"0x{MRR_APP_BASE:08X}",
                _fmt_size_kib(int(prof["app_size"])),
                tr("ui.mrr.main_application_firmware"),
            ),
            (
                "cflash",
                tr("ui.mrr.full_code_flash"),
                f"0x{MRR_BOOT_BASE:08X}",
                _fmt_size_kib(int(prof["cflash_size"])),
                tr("ui.mrr.bootloader_application"),
            ),
            (
                "sram",
                tr("ui.mrr.sram_ram"),
                f"0x{MRR_SRAM_ADDR:08X}",
                _fmt_size_kib(int(prof["sram_size"])),
                tr("ui.mrr.live_mirrors_runtime_state"),
            ),
        )

        for idx, (reg_code, title_r, addr_r, sz_r, sub_r) in enumerate(regions):
            tile = QFrame()
            tile.setObjectName("MetaStrip")
            tile.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
            tl = QHBoxLayout(tile)
            tl.setContentsMargins(12, 8, 10, 8)
            tl.setSpacing(10)

            info_col = QVBoxLayout()
            info_col.setContentsMargins(0, 0, 0, 0)
            info_col.setSpacing(2)

            row_top = QHBoxLayout()
            row_top.setContentsMargins(0, 0, 0, 0)
            row_top.setSpacing(8)
            lbl_t = QLabel(title_r)
            lbl_t.setWordWrap(True)
            lbl_t.setObjectName("FieldLabel")
            lbl_t.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
            lbl_sz = QLabel(sz_r)
            lbl_sz.setFont(mono_font(10))
            set_tone(lbl_sz, "info")
            row_top.addWidget(lbl_t, 1)
            row_top.addWidget(lbl_sz, 0)
            info_col.addLayout(row_top)

            lbl_m = QLabel(f"{addr_r} · {sub_r}")
            lbl_m.setObjectName("Hint")
            lbl_m.setWordWrap(True)
            lbl_m.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
            info_col.addWidget(lbl_m)
            tl.addLayout(info_col, 1)

            btn_r = self._register_can_btn(
                button(tr("common.read_2"), "InlineBtn", slot=lambda r=reg_code: self.action_read_memory(r)),
                needs_xcp=True,
            )
            btn_r.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)
            tl.addWidget(btn_r, 0, Qt.AlignmentFlag.AlignVCenter)
            mem_grid.addWidget(tile, idx // 2, idx % 2)
        regions = Section()
        regions.set_text(tr("common.read_single_memory_area"))
        regions.body.addLayout(mem_grid)

        if not fast_ok:
            slow_note = Callout("info")
            slow_note.label.setText(
                tr("ui.mrr.profile_sw_reading_uses_standard_xcp_short", sw=prof['sw'])
            )
            sec_live.body.addWidget(slow_note)

        # Inline Last Live Read Summary
        if self._last_mem_report.get("regions"):
            sec_live.body.addWidget(self._build_last_read_summary(self._last_mem_report))

        btn_full = self._register_can_btn(
            button(tr("ui.mrr.read_full_backup"), "PrimaryBtn", slot=lambda: self.action_read_memory("all")),
            needs_xcp=True,
        )
        btn_df_fast = self._register_can_btn(
            button(tr("ui.mrr.dflash0_only_64_kib"), slot=lambda: self.action_read_memory("dflash")),
            needs_xcp=True,
        )
        btn_full.setToolTip(tr("ui.mrr.read_codeflash_dflash0_sram"))
        sec_live.add_footer(btn_full, btn_df_fast)
        lay.addWidget(sec_live)
        self._secondary_section(lay, "regions", regions)
        self._secondary_section(lay, "firmware", firmware)
        self._secondary_section(lay, "fblv_rsa", self._build_fblv_rsa_card())

    def _build_fblv_rsa_card(self) -> Section:
        sec_fbl = self._compact_section(
            tr("ui.mrr.fblv_rsa_card_title"),
            tr("ui.mrr.fblv_rsa_card_desc"),
        )
        fbl_state = str(self._fblv_rsa.get("fblv_rsa_state") or "")
        if fbl_state == "rsa_disabled":
            st_txt, st_tone = tr("ui.mrr.fblv_rsa_state_disabled"), "ok"
        elif fbl_state == "stock":
            st_txt, st_tone = tr("ui.mrr.fblv_rsa_state_stock"), "info"
        elif fbl_state == "unknown":
            st_txt, st_tone = tr("ui.mrr.bytes_mismatch"), "err"
        else:
            st_txt, st_tone = tr("common.not_read_3"), "muted"
        sec_fbl.head.addWidget(status_readout(st_txt, st_tone))

        fn_pa = str(self._fblv_rsa.get("verify_fn_pa") or "0x00028A14 / 0x00028C14")
        boot_sum = str(self._fblv_rsa.get("ecu_boot_sum_hex") or self._ecu_boot_sum_hex or "").upper()
        boot_sum_short = (boot_sum[:12] + "…") if len(boot_sum) > 12 else (boot_sum or tr("ui.mrr.fblv_unchanged"))
        sec_fbl.body.addWidget(
            metric_strip(
                [
                    (tr("ui.mrr.fblv_signature"), st_txt, st_tone),
                    (tr("common.address"), fn_pa, "info"),
                    (tr("ui.mrr.gen_sector"), "0x020000 (64 KiB)", "info"),
                    ("ECU_BOOT_SUM", boot_sum_short, "ok"),
                ]
            )
        )

        note_box = Callout("info")
        note_box.label.setText(tr("ui.mrr.fblv_rsa_patch_explanation"))
        sec_fbl.body.addWidget(note_box)

        btn_patch_file = button(
            tr("ui.mrr.fblv_patch_file_btn"),
            "PrimaryBtn",
            slot=lambda: self.action_patch_fblv_file(restore_stock=False),
        )
        btn_patch_file.setCursor(Qt.CursorShape.PointingHandCursor)
        btn_restore_file = button(
            tr("ui.mrr.fblv_restore_file_btn"),
            slot=lambda: self.action_patch_fblv_file(restore_stock=True),
        )
        btn_restore_file.setCursor(Qt.CursorShape.PointingHandCursor)
        btn_live_off = self._register_can_btn(
            button(tr("ui.mrr.fblv_patch_live_btn"), slot=lambda: self.action_patch_fblv_live(restore_stock=False)),
            needs_xcp=True,
            needs_flash_write=True,
        )
        fbl_btns: list[QWidget] = [btn_patch_file, btn_restore_file, btn_live_off]
        if fbl_state == "rsa_disabled":
            btn_live_rst = self._register_can_btn(
                button(
                    tr("ui.mrr.fblv_restore_live_btn"),
                    "GhostBtn",
                    slot=lambda: self.action_patch_fblv_live(restore_stock=True),
                ),
                needs_xcp=True,
                needs_flash_write=True,
            )
            fbl_btns.append(btn_live_rst)
        sec_fbl.add_footer(*fbl_btns)
        return sec_fbl

    def _build_last_read_summary(self, rep: dict[str, Any]) -> QFrame:
        wrap = QFrame()
        wrap.setObjectName("ResultStrip")
        vlay = QVBoxLayout(wrap)
        vlay.setContentsMargins(12, 8, 12, 8)
        vlay.setSpacing(6)

        top = QHBoxLayout()
        top.setSpacing(8)
        lbl_h = group_label(tr("ui.mrr.last_memory_read"))
        top.addWidget(lbl_h, 0, Qt.AlignmentFlag.AlignVCenter)
        mode_s = str(rep.get("mode") or "")
        elapsed = rep.get("total_elapsed_sec")
        if mode_s or elapsed is not None:
            meta_lbl = QLabel(tr(
                "ui.mrr.mode_s_elapsed_s",
                mode_s=mode_s,
                elapsed=elapsed,
            ) if elapsed is not None else mode_s)
            meta_lbl.setFont(mono_font(10))
            set_tone(meta_lbl, "muted")
            top.addWidget(meta_lbl, 0, Qt.AlignmentFlag.AlignVCenter)
        top.addStretch(1)

        s_dir = rep.get("session_dir")
        if s_dir and Path(str(s_dir)).exists():
            btn_dir = button(
                tr("common.open_folder"),
                "InlineBtn",
                slot=lambda d=str(s_dir): QDesktopServices.openUrl(QUrl.fromLocalFile(d)),
            )
            btn_dir.setCursor(Qt.CursorShape.PointingHandCursor)
            top.addWidget(btn_dir)
        btn_raw = button(
            tr("ui.mrr.json_report"),
            "GhostBtn",
            slot=lambda r=rep: self._show_json_dialog(tr("ui.mrr.memory_read_report"), r),
        )
        btn_raw.setCursor(Qt.CursorShape.PointingHandCursor)
        top.addWidget(btn_raw)
        vlay.addLayout(top)

        for idx, reg in enumerate(rep.get("regions") or []):
            r_frame = QFrame()
            r_frame.setObjectName("TableRow")
            if idx == len(rep["regions"]) - 1:
                r_frame.setProperty("last", True)
            rl = QHBoxLayout(r_frame)
            rl.setContentsMargins(0, 4, 0, 4)
            rl.setSpacing(10)
            fname = Path(str(reg["file"])).name if reg.get("file") else str(reg.get("name") or "—")
            lbl_n = QLabel(fname)
            lbl_n.setFont(mono_font(11, bold=True))
            lbl_sz = QLabel(_fmt_size_kib(int(reg.get("length", 0))))
            lbl_sz.setFont(mono_font(11))
            set_tone(lbl_sz, "muted")
            bps = int(reg.get("bytes_per_sec") or 0)
            lbl_spd = QLabel(
                tr("ui.mrr.bps_kib_s", bps=f'{bps / 1024:.1f}')
                if bps >= 1024
                else tr("ui.mrr.bps_b_s", bps=bps)
            )
            lbl_spd.setFont(mono_font(10))
            set_tone(lbl_spd, "ok" if bps >= 10240 else "muted")
            sha = str(reg.get("sha256") or "")
            lbl_sha = QLabel(f"SHA {sha[:10]}…")
            lbl_sha.setFont(mono_font(10))
            lbl_sha.setToolTip(sha)
            set_tone(lbl_sha, "muted")
            rl.addWidget(lbl_n)
            rl.addWidget(lbl_sz)
            rl.addStretch(1)
            rl.addWidget(lbl_spd)
            rl.addWidget(lbl_sha)
            vlay.addWidget(r_frame)
        return wrap

    def _build_frf_card(self) -> Section:
        sec_frf = self._compact_section(
            tr("ui.mrr.factory_frf_odx_f_flashing_uds_10"),
            tr("ui.mrr.standard_odis_programming_frf_odx_3q0_mpc5674k"),
        )
        frf = self._selected_frf
        target_pn = (
            (frf.part_number if frf is not None else "")
            or str(self._passport.get("part_number") or self._passport.get("hw_part_number") or "")
        )
        stil_part_ok = mrr_is_stil_supported_part(target_pn, allow_unknown=True)
        eff_recovery = bool(self._frf_recovery_mode or (self._frf_stil_recovery and stil_part_ok))
        hard_errs: list[str] = []
        soft_warns: list[str] = []
        if frf is not None:
            hard_errs, soft_warns = mrr_frf_compatibility(
                frf,
                self._passport,
                recovery_mode=eff_recovery,
                allow_unsigned=self._frf_allow_unsigned,
            )
            badge_txt = f"{frf.part_number} · {frf.sw_version} · {frf.mcu}"
            badge_tone = "err" if hard_errs else ("warn" if soft_warns else "ok")
        else:
            badge_txt = tr("ui.mrr.uds_10_02_no_xcp")
            badge_tone = "info"
        sec_frf.head.addWidget(status_readout(badge_txt, badge_tone))

        # File selection strip
        pick_row = QHBoxLayout()
        pick_row.setContentsMargins(0, 0, 0, 0)
        pick_row.setSpacing(8)
        file_box = QFrame()
        file_box.setObjectName("MetaStrip")
        fb_lay = QHBoxLayout(file_box)
        fb_lay.setContentsMargins(12, 7, 10, 7)
        fb_lay.setSpacing(8)
        if self._selected_frf_path is not None:
            lbl_file = QLabel(self._selected_frf_path.name)
            lbl_file.setFont(mono_font(11, bold=True))
            lbl_file.setToolTip(str(self._selected_frf_path))
        elif frf is not None:
            lbl_file = QLabel(frf.name)
            lbl_file.setFont(mono_font(11, bold=True))
        else:
            lbl_file = QLabel(tr("ui.mrr.select_factory_frf_odx_container"))
            lbl_file.setObjectName("Hint")
        lbl_file.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        fb_lay.addWidget(lbl_file, 1)
        if frf is not None:
            btn_clr = button(tr("common.clear_3"), "GhostBtn", slot=self.action_clear_frf)
            btn_clr.setCursor(Qt.CursorShape.PointingHandCursor)
            fb_lay.addWidget(btn_clr, 0)
        pick_row.addWidget(file_box, 1)

        btn_pick = button(tr("ui.mrr.choose_frf_odx"), slot=self.action_choose_frf)
        btn_pick.setCursor(Qt.CursorShape.PointingHandCursor)
        pick_row.addWidget(btn_pick, 0)
        sec_frf.body.addLayout(pick_row)

        if frf is not None:
            eng_tag = tr("ui.mrr.eng") if frf.is_engineering else ""
            fmt_tag = "A0" if frf.app.data_format == 0xA0 else "RAW"
            rsa_ok = frf.driver.rsa_valid and frf.app.rsa_valid
            sec_frf.body.addWidget(
                metric_strip(
                    [
                        (
                            tr("ui.mrr.part_sw"),
                            f"{frf.part_number or '—'} · {frf.sw_version}{eng_tag}",
                            "info" if not frf.is_engineering else "warn",
                        ),
                        (
                            tr("ui.mrr.gen_mcu"),
                            f"{frf.family} · {frf.mcu}",
                            "err" if hard_errs else "info",
                        ),
                        (
                            tr("ui.mrr.payload_0x10"),
                            tr(
                                "ui.mrr.payload_size",
                                packed=len(frf.app.stream) // 1024,
                                unpacked=frf.app.uncompressed_size // 1024,
                                format=fmt_tag,
                            ),
                            "muted",
                        ),
                        (
                            tr("ui.mrr.fblv_signature"),
                            tr("ui.mrr.rsa_1024_crc_ok") if rsa_ok else tr("ui.mrr.rsa_invalid"),
                            "ok" if rsa_ok else "err",
                        ),
                    ]
                )
            )
            if hard_errs:
                c_err = Callout("err")
                c_err.label.setText(
                    tr("ui.mrr.flashing_blocked")
                    + "<br>".join(f"• {e}" for e in hard_errs)
                )
                sec_frf.body.addWidget(c_err)
            elif soft_warns:
                c_warn = Callout("warn")
                c_warn.label.setText("<br>".join(f"• {w}" for w in soft_warns))
                sec_frf.body.addWidget(c_warn)
            else:
                lbl_ok = QLabel(
                    tr("ui.mrr.container_verified_rsa_1024_crc_32_mcu")
                )
                lbl_ok.setObjectName("Hint")
                lbl_ok.setWordWrap(True)
                sec_frf.body.addWidget(lbl_ok)

        chk_rec = WrapCheckBox()
        chk_rec.setText(
            tr("ui.mrr.bootloader_recovery_mode_if_radar_already_stuck")
        )
        chk_rec.setChecked(self._frf_recovery_mode)
        chk_rec.toggled.connect(self._on_frf_recovery_toggled)
        sec_frf.body.addWidget(chk_rec)

        if stil_part_ok:
            chk_stil = WrapCheckBox()
            chk_stil.setText(tr("ui.mrr.bosch_stil_cold_boot_recovery_checkbox"))
            chk_stil.setChecked(self._frf_stil_recovery)
            chk_stil.toggled.connect(self._on_frf_stil_recovery_toggled)
            sec_frf.body.addWidget(chk_stil)

        chk_unsigned = WrapCheckBox()
        chk_unsigned.setText(
            tr("ui.mrr.allow_unsigned_odx_requires_patched_fblv")
        )
        chk_unsigned.setChecked(self._frf_allow_unsigned)
        chk_unsigned.toggled.connect(self._on_frf_allow_unsigned_toggled)
        sec_frf.body.addWidget(chk_unsigned)

        if self._last_frf_report.get("complete"):
            sec_frf.body.addWidget(self._build_last_frf_summary(self._last_frf_report))

        footer_btns: list[QPushButton] = []
        if stil_part_ok:
            btn_stil_jump = button(
                tr("ui.mrr.jump_stil_to_fblv_btn"),
                "GhostBtn",
                slot=self.action_stil_jump_fblv,
            )
            self._register_can_btn(btn_stil_jump, needs_xcp=False)
            footer_btns.append(btn_stil_jump)

        btn_flash = button(
            tr("ui.mrr.flash_frf_odx_f_over_uds"),
            "PrimaryBtn",
            slot=self.action_flash_frf,
        )
        if hard_errs:
            btn_flash.setEnabled(False)
        else:
            self._register_can_btn(btn_flash, needs_xcp=False)
        footer_btns.append(btn_flash)
        sec_frf.add_footer(*footer_btns)
        return sec_frf

    def _build_last_frf_summary(self, rep: dict[str, Any]) -> QFrame:
        wrap = QFrame()
        wrap.setObjectName("ResultStrip")
        rl = QHBoxLayout(wrap)
        rl.setContentsMargins(12, 8, 12, 8)
        rl.setSpacing(10)
        frf_meta = rep.get("frf") or {}
        p_before = rep.get("passport_before") or {}
        p_after = rep.get("passport_after") or {}
        app_up = rep.get("application_upload") or {}
        old_sw = p_before.get("sw_version") or "—"
        new_sw = p_after.get("sw_version") or frf_meta.get("sw_version") or "—"
        pn_after = p_after.get("part_number") or frf_meta.get("part_number") or "—"
        elapsed = app_up.get("elapsed_sec")
        lbl = QLabel(
            tr(
                "ui.mrr.last_frf_flash_pn_after_sw_old",
                pn_after=pn_after,
                old_sw=old_sw,
                new_sw=new_sw,
                state=(tr("ui.mrr.elapsed_s", elapsed=elapsed) if elapsed is not None else ''),
            )
        )
        lbl.setFont(mono_font(10))
        set_tone(lbl, "ok")
        rl.addWidget(lbl, 1)
        btn_json = button(
            tr("ui.mrr.json_report"),
            "GhostBtn",
            slot=lambda r=rep: self._show_json_dialog(tr("ui.mrr.frf_odx_f_flash_report"), r),
        )
        btn_json.setCursor(Qt.CursorShape.PointingHandCursor)
        rl.addWidget(btn_json, 0)
        return wrap

    # ────────────────────────────── Page 3: Passport & Status ──────────────────────────────

    @staticmethod
    def _kv_cell(k_txt: str, v_txt: str, tone: str = "") -> QWidget:
        """Compact vertical label+value pair with tight internal rhythm (Gestalt proximity)."""
        w = QWidget()
        v = QVBoxLayout(w)
        v.setContentsMargins(0, 0, 0, 0)
        v.setSpacing(2)
        lk = group_label(k_txt)
        lk.setWordWrap(True)
        lv = QLabel(str(v_txt))
        lv.setWordWrap(True)
        lv.setFont(mono_font(12, bold=(tone in ("ok", "warn", "err"))))
        if tone in ("ok", "warn", "err", "info", "muted"):
            set_tone(lv, tone)
        lv.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        v.addWidget(lk)
        v.addWidget(lv)
        return w

    def _build_status_page(self, lay: QVBoxLayout) -> None:
        p = self._passport
        st = self._status
        prof = self._profile
        patch_state = self._cflash_cp.get("cp_patch_state")

        # ── Card 1: Component Protection (KS) & XcpGate Diagnostics ──
        sec_ks = self._compact_section(
            tr("ui.mrr.component_protection_ks_xcpgate"),
            tr("ui.mrr.uds_diagnostic_registers_0x03de_0x0440_0x043f"),
        )
        cp_cnt = st.get("cp_counter")
        if patch_state == "cp_disabled":
            sec_ks.head.addWidget(status_readout(tr("ui.mrr.cp_bypassed_patch"), "ok"))
        elif st.get("cp_active") is True:
            sec_ks.head.addWidget(status_readout(tr("ui.bcm.cp_active_03de_cp_cnt", cp_cnt=cp_cnt), "err"))
        elif cp_cnt is not None:
            sec_ks.head.addWidget(status_readout(tr("ui.bcm.cp_ok_03de_cp_cnt", cp_cnt=cp_cnt), "ok"))
        else:
            sec_ks.head.addWidget(status_readout(tr("ui.mrr.not_polled"), "muted"))

        g_ks = QGridLayout()
        g_ks.setHorizontalSpacing(22)
        g_ks.setVerticalSpacing(12)
        if cp_cnt is None:
            cnt_desc, cnt_tone = "—", "muted"
        elif cp_cnt >= 0x23:
            cnt_desc, cnt_tone = tr(
                "ui.mrr.0x_cp_cnt_cp_cnt_2_lock",
                cp_cnt=f'{cp_cnt:04X}',
                cp_cnt_2=cp_cnt,
            ), "err"
        elif cp_cnt > 0x1E:
            cnt_desc, cnt_tone = tr(
                "ui.mrr.0x_cp_cnt_cp_cnt_2_cp",
                cp_cnt=f'{cp_cnt:04X}',
                cp_cnt_2=cp_cnt,
            ), "err"
        elif cp_cnt == 0:
            cnt_desc, cnt_tone = tr("ui.mrr.0x0000_0_ok"), "ok"
        else:
            cnt_desc, cnt_tone = f"0x{cp_cnt:04X} ({cp_cnt})", "info"

        ika_desc, ika_tone = (
            (tr("ui.mrr.factory_virgin"), "warn")
            if st.get("ika_virgin")
            else (tr("common.personalized"), "ok")
        ) if "ika_virgin" in st else ("—", "muted")

        gfa_desc, gfa_tone = (
            (tr("ui.mrr.learned"), "ok")
            if st.get("gfa_learned")
            else (tr("ui.mrr.not_learned"), "warn")
        ) if "gfa_learned" in st else ("—", "muted")

        xg_desc, xg_tone = (
            (tr("ui.mrr.open_0x_xcp_gate_byte_bit_3", xcp_gate_byte=f"{st['xcp_gate_byte']:02X}"), "ok")
            if st.get("xcp_gate_enabled")
            else (tr("ui.mrr.closed_0x_xcp_gate_byte", xcp_gate_byte=f"{st['xcp_gate_byte']:02X}"), "muted")
        ) if "xcp_gate_byte" in st else ("—", "muted")

        ks_triples = [
            (tr("ui.mrr.cp_counter_0x03de"), cnt_desc, cnt_tone),
            (tr("common.ika_state_0x0440"), ika_desc, ika_tone),
            (tr("ui.mrr.gfa_state_0x0440"), gfa_desc, gfa_tone),
            (tr("ui.mrr.xcp_gate_0x0902"), xg_desc, xg_tone),
            (tr("ui.mrr.ks_vcrn_0x02f9"), (st.get("ks_vcrn_hex") or "—").upper(), ""),
            (tr("ui.mrr.ks_options_0x043f"), (st.get("ks_options_hex") or "—").upper(), ""),
        ]
        for idx, (k_txt, v_txt, tone) in enumerate(ks_triples):
            r, c = divmod(idx, 3)
            g_ks.addWidget(self._kv_cell(k_txt, v_txt, tone), r, c)
        sec_ks.body.addLayout(g_ks)

        raw_dids = dict(st.get("raw_status_dids") or {})
        if not raw_dids:
            if cp_cnt is not None:
                raw_dids["03DE"] = f"{cp_cnt:04x}"
            if st.get("ks_info_hex"):
                raw_dids["0440"] = str(st["ks_info_hex"])
            if st.get("ks_options_hex"):
                raw_dids["043F"] = str(st["ks_options_hex"])
            if st.get("ks_nonce_hex"):
                raw_dids["02E0"] = str(st["ks_nonce_hex"])
            if st.get("ks_vcrn_hex"):
                raw_dids["02F9"] = str(st["ks_vcrn_hex"])
            if "xcp_gate_byte" in st:
                raw_dids["0902"] = f"{int(st['xcp_gate_byte']):02x}"
        if raw_dids:
            strip = QFrame()
            strip.setObjectName("ResultStrip")
            sl = QHBoxLayout(strip)
            sl.setContentsMargins(10, 5, 10, 5)
            sl.setSpacing(14)
            for tag in ("03DE", "0440", "043F", "02E0", "02F9", "0902"):
                if tag in raw_dids:
                    lbl = QLabel(f"{tag}: {str(raw_dids[tag]).upper()}")
                    lbl.setFont(mono_font(10))
                    set_tone(lbl, "muted")
                    lbl.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
                    sl.addWidget(lbl)
            sl.addStretch(1)
            sec_ks.body.addWidget(strip)

        btn_poll_uds = self._register_can_btn(
            button(tr("ui.mrr.poll_uds_status"), "PrimaryBtn", slot=self.action_read_status),
            needs_xcp=False,
        )
        btn_poll_xcp = self._register_can_btn(
            button(tr("ui.mrr.full_poll_uds_xcp"), slot=self.action_read_keys),
            needs_xcp=True,
        )
        sec_ks.add_footer(btn_poll_uds, btn_poll_xcp)
        lay.addWidget(sec_ks)

        # ── Card 2: UDS Passport & Long Coding ──
        sec_pp = self._compact_section(
            tr("ui.mrr.13_acc_control_unit_passport_uds"),
        )
        g_pp = QGridLayout()
        g_pp.setHorizontalSpacing(22)
        g_pp.setVerticalSpacing(12)
        fw_supported = bool(prof.get("verified") and prof.get("flash_write_supported"))
        pp_triples = [
            (tr("common.part_number_f187"), p.get("part_number") or "—", ""),
            (tr("common.sw_version_f189"), p.get("sw_version") or "—", ""),
            (
                tr("common.hardware_f191_f1a3"),
                f"{p.get('hw_part_number') or '—'} / {p.get('hw_version') or '—'}",
                "",
            ),
            (tr("ui.mrr.system_name_f197"), p.get("system_name") or prof.get("family") or "—", ""),
            ("FAZIT (F17C)", p.get("fazit") or "—", ""),
            ("ASAM / ODX (F19E)", p.get("asam_odx") or prof.get("odx_name") or "—", ""),
            (
                tr("ui.mrr.profile_mcu_2"),
                f"{prof['sw']} · {prof['mcu']} ({_fmt_size_kib(int(prof['cflash_size']))})"
                + ("" if prof.get("verified") else tr("ui.mrr.unverified")),
                "info" if prof.get("verified") else "warn",
            ),
            ("VIN (F190)", p.get("vin") or "—", ""),
            (
                tr("ui.mrr.live_xcp_flash_write"),
                tr("ui.mrr.supported")
                if fw_supported
                else tr("ui.mrr.offline_patch_uds_ika_gfa"),
                "ok" if fw_supported else "muted",
            ),
        ]
        for idx, (k_txt, v_txt, tone) in enumerate(pp_triples):
            r, c = divmod(idx, 3)
            g_pp.addWidget(self._kv_cell(k_txt, str(v_txt), tone), r, c)
        sec_pp.body.addLayout(g_pp)

        coding_hex = str(p.get("coding") or "").upper()
        if coding_hex:
            spaced_coding = " ".join(coding_hex[i : i + 2] for i in range(0, len(coding_hex), 2))
            ed_cod = QLineEdit(spaced_coding)
            ed_cod.setReadOnly(True)
            ed_cod.setFont(mono_font(11))
            btn_cp_cod = copy_button(slot=lambda v=coding_hex: self._copy_text(v, tr("ui.mrr.coding_0600")),
            )
            c_cod, _ = field_box(
                tr("ui.mrr.long_coding_did_0x0600"),
                ed_cod,
                badge_text=f"{len(coding_hex) // 2} B",
                badge_tone="muted",
                trailing=(btn_cp_cod,),
            )
            sec_pp.body.addWidget(c_cod)

        lay.addWidget(sec_pp)

        # ── Card 3: DFLASH0 Fee Telemetry (when available) ──
        if self._dflash_fee:
            fee = self._dflash_fee
            sec_fee = self._compact_section(
                tr("ui.mrr.dflash0_telemetry_autosar_fee"),
            )
            g_fee = QGridLayout()
            g_fee.setHorizontalSpacing(22)
            g_fee.setVerticalSpacing(12)
            fee_triples = [
                (tr("ui.mrr.active_cluster"), str(fee.get("active_cluster_offset") or "—"), ""),
                (tr("ui.mrr.directory_entries"), str(fee.get("directory_entry_count") or 0), ""),
                (tr("ui.mrr.encryption"), str(fee.get("encryption_scheme") or "—"), "info"),
                (
                    tr("ui.mrr.slot_copies"),
                    tr("ui.mrr.identical") if fee.get("copies_match") else tr("ui.mrr.differ"),
                    "ok" if fee.get("copies_match") else "warn",
                ),
                (tr("ui.mrr.writes_00be_00bd"), f"{fee.get('cnt_00be', 0)} / {fee.get('cnt_00bd', 0)}", ""),
                (
                    "SHADOW SECRET",
                    tr("ui.mrr.present") if fee.get("shadow_secret_present") else tr("ui.mrr.absent"),
                    "info" if fee.get("shadow_secret_present") else "muted",
                ),
            ]
            for idx, (k_txt, v_txt, tone) in enumerate(fee_triples):
                r, c = divmod(idx, 3)
                g_fee.addWidget(self._kv_cell(k_txt, v_txt, tone), r, c)
            sec_fee.body.addLayout(g_fee)
            lay.addWidget(sec_fee)

    # ────────────────────────────── Page 4: Fault Codes (DTC) ──────────────────────────────

    def _build_dtc_page(self, lay: QVBoxLayout) -> None:
        sec = self._compact_section(tr("common.radar_fault_memory"))
        source = tr("common.13_acc_radar_event_memory_uds_19") + "\n" + tr(
            "ui.mrr.decoded_via_official_odis_engineering_vw37x_vw48x"
        )
        sec.lbl_title.setToolTip(source)
        sec.lbl_title.setAccessibleDescription(source)

        if self._dtcs is None:
            sec.head.addWidget(status_readout(tr("common.not_read_2"), "muted"))
            lbl = QLabel(tr("ui.mrr.fault_codes_have_not_been_read_yet"))
            lbl.setObjectName("Hint")
            lbl.setWordWrap(True)
            sec.body.addWidget(lbl)
        elif not self._dtcs:
            sec.head.addWidget(status_readout(tr("common.no_faults"), "ok"))
            ok_box = Callout("ok")
            ok_box.label.setText(
                tr("common.no_active_stored_fault_codes_13_acc")
            )
            sec.body.addWidget(ok_box)
        else:
            sec.head.addWidget(fault_summary(self._dtcs))

            has_cp_dtc = any(str(d.get("display") or "") in RADAR_CP_CODES for d in self._dtcs)
            if has_cp_dtc:
                cp_strip = QFrame()
                cp_strip.setObjectName("MetaStrip")
                csl = QHBoxLayout(cp_strip)
                csl.setContentsMargins(12, 7, 10, 7)
                csl.setSpacing(10)
                lbl_cp = QLabel(
                    tr("ui.mrr.component_protection_cp_fault_detected_clear_it")
                )
                lbl_cp.setWordWrap(True)
                set_tone(lbl_cp, "warn")
                btn_go_cp = button(
                    tr("common.component_protection_2"),
                    "InlineBtn",
                    slot=lambda: self.select("cp_keys"),
                )
                btn_go_cp.setCursor(Qt.CursorShape.PointingHandCursor)
                csl.addWidget(lbl_cp, 1)
                csl.addWidget(btn_go_cp, 0, Qt.AlignmentFlag.AlignVCenter)
                sec.body.addWidget(cp_strip)

            sec.body.addWidget(
                fault_table(self._dtcs, "mrr", highlighted=RADAR_CP_CODES)
            )

        btn_rd = self._register_can_btn(
            button(tr("common.read_fault_codes"), "PrimaryBtn", slot=self.action_read_dtc),
            needs_xcp=False,
        )
        btn_clr = self._register_can_btn(
            button(
                tr("common.clear_fault_codes"),
                "DangerBtn",
                slot=self.action_clear_dtc,
            ),
            needs_xcp=False,
        )
        btn_clr.setToolTip("UDS 14 FF FF FF")
        footer_btns: list[QWidget] = [btn_rd, btn_clr]
        if self._dtcs:
            btn_copy = button(tr("ui.mrr.copy_list"), "InlineBtn", slot=self._copy_dtcs_text)
            btn_copy.setCursor(Qt.CursorShape.PointingHandCursor)
            footer_btns.append(btn_copy)
        sec.add_footer(*footer_btns)
        lay.addWidget(sec)

    # ────────────────────────────── Actions & Handlers ──────────────────────────────

    def _toggle_patch_points(self) -> None:
        self._show_patch_points = not self._show_patch_points
        if self._cp_points_table is not None and _qt_valid(self._cp_points_table):
            self._cp_points_table.setVisible(self._show_patch_points)
            if self._btn_cp_points is not None and _qt_valid(self._btn_cp_points):
                n = self._cp_points_count
                self._btn_cp_points.setText(
                    tr("ui.mrr.hide_n_code_flash_sites", n=n)
                    if self._show_patch_points
                    else tr("ui.mrr.inspect_n_code_flash_sites", n=n)
                )
            return
        self._render_page()

    def _toggle_swap_points(self) -> None:
        self._show_swap_points = not self._show_swap_points
        if self._swap_points_table is not None and _qt_valid(self._swap_points_table):
            self._swap_points_table.setVisible(self._show_swap_points)
            if self._btn_swap_points is not None and _qt_valid(self._btn_swap_points):
                n = self._swap_points_count
                self._btn_swap_points.setText(
                    tr("ui.mrr.hide_n_sites", n=n)
                    if self._show_swap_points
                    else tr("ui.mrr.swap_sites_n", n=n)
                )
            return
        self._render_page()

    def _on_swap_gen1_pkg_changed(self, pkg_idx: int) -> None:
        if pkg_idx in MRR_GEN1_SWAP_PACKAGES and pkg_idx != 3:
            self._draft_swap_gen1_pkg = int(pkg_idx)
            self._render_page()

    def _on_swap_gen2_preset_changed(self, preset_id: str) -> None:
        for pr in MRR_GEN2_SWAP_PRESETS:
            if pr["id"] == preset_id:
                self._draft_swap_gen2_groups = [int(x) for x in pr["groups"]]
                self._render_page()
                return

    def _on_swap_gen2_group_changed(self, group_idx: int, variant_val: int) -> None:
        if 0 <= group_idx < 4:
            self._draft_swap_gen2_groups[group_idx] = int(variant_val)
            self._render_page()

    def _on_profile_changed(self, code: str) -> None:
        self._profile_override = code
        self.refresh()

    def _show_json_dialog(self, title: str, data: dict[str, Any]) -> None:
        run_dialog(
            TextResultDialog(
                self,
                title,
                json.dumps(data, ensure_ascii=False, indent=2),
                self.part_number,
            )
        )

    def _apply_live_result(self, res: dict[str, Any], *, keep_offline: bool = False) -> None:
        was_offline = self._offline_mode
        if isinstance(res.get("passport"), dict) and res["passport"]:
            self._passport = dict(res["passport"])
            if not keep_offline:
                self._offline_mode = False
                if was_offline:
                    self._offline_cflash_path = None
                    if not res.get("cflash_cp"):
                        self._cflash_cp = {}
                    if not res.get("cflash_swap"):
                        self._cflash_swap = {}
                    if not res.get("cflash_swap_rsa"):
                        self._cflash_swap_rsa = {}
                    if not res.get("cflash_swap_rsa_check"):
                        self._cflash_swap_rsa_check = {}
                    if not res.get("fblv_rsa"):
                        self._fblv_rsa = {}
        if isinstance(res.get("status"), dict) and res["status"]:
            self._status = dict(res["status"])
        if isinstance(res.get("swap_uds"), dict) and res["swap_uds"]:
            self._swap_uds = dict(res["swap_uds"])
        if res.get("dtcs") is not None:
            self._dtcs = list(res.get("dtcs") or [])
        if isinstance(res.get("cflash_cp"), dict) and res["cflash_cp"]:
            self._cflash_cp = dict(res["cflash_cp"])
        if isinstance(res.get("cflash_swap"), dict) and res["cflash_swap"]:
            self._cflash_swap = dict(res["cflash_swap"])
            if self._cflash_swap.get("swap_patch_state") == "swap_activated":
                pkg_idx = self._cflash_swap.get("package_index")
                if pkg_idx is not None and int(pkg_idx) in MRR_GEN1_SWAP_PACKAGES and int(pkg_idx) != 3:
                    self._draft_swap_gen1_pkg = int(pkg_idx)
                grps = self._cflash_swap.get("groups")
                if isinstance(grps, (list, tuple)) and len(grps) == 4:
                    self._draft_swap_gen2_groups = [int(x) for x in grps]
        if res.get("ika_hex"):
            self._ika_hex = str(res["ika_hex"]).lower()
            self._draft_cur_ika = self._ika_hex.upper()
        if res.get("gfa_hex"):
            self._gfa_hex = str(res["gfa_hex"]).lower()
            if self._draft_new_gfa is None:
                self._draft_new_gfa = self._gfa_hex.upper()
        if res.get("ecu_boot_sum_hex"):
            self._ecu_boot_sum_hex = str(res["ecu_boot_sum_hex"]).lower()
        if isinstance(res.get("cflash_swap_rsa"), dict) and res["cflash_swap_rsa"]:
            self._cflash_swap_rsa = dict(res["cflash_swap_rsa"])
        if isinstance(res.get("cflash_swap_rsa_check"), dict) and res["cflash_swap_rsa_check"]:
            self._cflash_swap_rsa_check = dict(res["cflash_swap_rsa_check"])
        if isinstance(res.get("fblv_rsa"), dict) and res["fblv_rsa"]:
            self._fblv_rsa = dict(res["fblv_rsa"])
        if isinstance(res.get("dflash_fee"), dict) and res["dflash_fee"]:
            self._dflash_fee = dict(res["dflash_fee"])
        if isinstance(res.get("sram_mirrors"), dict) and res["sram_mirrors"]:
            self._sram_mirrors = dict(res["sram_mirrors"])
        if res.get("xcp_gate_unsupported"):
            self._xcp_gate_unsupported = True
        elif res.get("ika_hex") or (isinstance(res.get("status"), dict) and "xcp_gate_enabled" in res["status"]):
            self._xcp_gate_unsupported = False

    def action_smart_poll(self) -> None:
        if self._xcp_available():
            self.action_read_keys()
        else:
            self.action_read_status()

    def action_read_status(self) -> None:
        if not ensure_ready(self.conn, self):
            return
        port, iface, via_gw, _gw_br, gw_ch, sw_prof = self._snapshot_routing()
        gen = self._session_gen

        def task(rep: Any) -> dict[str, Any]:
            return can_mrr_status(
                port,
                interface=iface,
                via_gateway=via_gw,
                gateway_bridge=False,
                gateway_channel=gw_ch,
                sw_profile=sw_prof,
                reporter=rep,
            )

        self.runner.run_task(
            tr("ui.mrr.reading_13_acc_radar_passport_status"),
            task,
            on_success=lambda res, g=gen: self._on_status_read(res, expected_gen=g),
        )

    def _on_status_read(self, res: dict[str, Any], *, expected_gen: int | None = None) -> None:
        if not self._callback_valid(expected_gen):
            return
        self._apply_live_result(res)
        self.refresh()
        self.changed.emit()

    def action_read_swap_uds(self) -> None:
        if not ensure_ready(self.conn, self):
            return
        port, iface, via_gw, _gw_br, gw_ch, sw_prof = self._snapshot_routing()
        gen = self._session_gen

        def task(rep: Any) -> dict[str, Any]:
            return can_mrr_swap_status(
                port,
                interface=iface,
                via_gateway=via_gw,
                gateway_bridge=False,
                gateway_channel=gw_ch,
                sw_profile=sw_prof,
                include_metadata=True,
                reporter=rep,
            )

        self.runner.run_task(
            tr("ui.mrr.checking_swap_fec_status_via_uds_22"),
            task,
            on_success=lambda res, g=gen: self._on_swap_uds_read(res, expected_gen=g),
        )

    def _on_swap_uds_read(self, res: dict[str, Any], *, expected_gen: int | None = None) -> None:
        if not self._callback_valid(expected_gen):
            return
        self._apply_live_result(res)
        sw_uds = self._swap_uds
        if sw_uds:
            # Keep an explicitly requested result visible when the page refreshes.
            self._expanded_sections.add("swap")
            n_act = int(sw_uds.get("active_count") or 0)
            n_rej = int(sw_uds.get("rejected_count") or 0)
            self.note.emit(
                tr("ui.mrr.swap_fec_uds_22_3c_00_n", n_act=n_act, n_rej=n_rej)
            )
        self.refresh()
        self.changed.emit()

    def action_read_keys(self) -> None:
        if not ensure_ready(self.conn, self):
            return
        port, iface, via_gw, gw_br, gw_ch, sw_prof = self._snapshot_routing()
        s_dir = self._mrr_session_dir("mrr_keys", dumps=True)
        if s_dir is None:
            return
        gen = self._session_gen

        def task(rep: Any) -> dict[str, Any]:
            return can_mrr_read_keys(
                port,
                interface=iface,
                via_gateway=via_gw,
                gateway_bridge=gw_br,
                gateway_channel=gw_ch,
                sw_profile=sw_prof,
                session_dir=s_dir,
                reporter=rep,
            )

        self.runner.run_task(
            tr("ui.mrr.reading_code_flash_cp_patch_status_dflash0"),
            task,
            on_success=lambda res, g=gen: self._on_keys_read(res, expected_gen=g),
        )

    def _on_keys_read(self, res: dict[str, Any], *, expected_gen: int | None = None) -> None:
        if not self._callback_valid(expected_gen):
            return
        self._apply_live_result(res)
        s_dir = res.get("session_dir")
        if s_dir and Path(str(s_dir)).is_dir():
            _remember_recent(Path(str(s_dir)))
        self.refresh()
        self.changed.emit()

    def action_export_json(self) -> None:
        safe_pn = self.part_number.replace(" ", "_").replace("/", "_")
        path_str, _ = QFileDialog.getSaveFileName(
            self,
            tr("ui.mrr.save_13_acc_radar_data_json"),
            str(self.conn.out_dir / f"mrr_{safe_pn}_report.json"),
            "JSON (*.json)",
        )
        if not path_str:
            return
        payload = {
            "ecu_kind": "mrr",
            "passport": self._passport,
            "profile": self._profile.get("sw"),
            "profile_verified": bool(self._profile.get("verified", False)),
            "ika_hex": self._ika_hex,
            "gfa_hex": self._gfa_hex,
            "ecu_boot_sum_hex": self._ecu_boot_sum_hex,
            "status": self._status,
            "swap_uds": self._swap_uds,
            "cflash_cp": self._cflash_cp,
            "cflash_swap": self._cflash_swap,
            "cflash_swap_rsa": self._cflash_swap_rsa,
            "cflash_swap_rsa_check": self._cflash_swap_rsa_check,
            "fblv_rsa": self._fblv_rsa,
            "dflash_fee": self._dflash_fee,
            "dtcs": self._dtcs,
        }
        try:
            Path(path_str).write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        except OSError as exc:
            QMessageBox.warning(self, tr("common.save_error"), str(exc))
            return
        self.note.emit(tr("ui.mrr.13_acc_radar_data_saved_path_str", path_str=path_str))

    def action_extract_keys_from_file(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self,
            tr("ui.mrr.open_radar_dflash_bin_64_kib_dump"),
            str(self.conn.out_dir),
            "Binary (*.bin *.raw);;All Files (*)",
        )
        if not path:
            return
        try:
            raw = Path(path).read_bytes()
            if len(raw) != MRR_DFLASH_SIZE:
                QMessageBox.warning(
                    self,
                    tr("ui.mrr.invalid_file_size"),
                    tr("ui.mrr.expected_65536_byte_64_kib_dflash0_dump", raw_count=len(raw)),
                )
                return
            fee = mrr_parse_dflash_fee(raw)
        except (OSError, ValueError) as exc:
            QMessageBox.warning(self, tr("ui.mrr.dflash_bin_parse_error"), str(exc))
            return

        self._dflash_fee = fee
        if fee.get("ika_hex"):
            self._ika_hex = str(fee["ika_hex"]).lower()
            self._draft_cur_ika = self._ika_hex.upper()
        if fee.get("gfa_hex"):
            self._gfa_hex = str(fee["gfa_hex"]).lower()
            self._draft_new_gfa = self._gfa_hex.upper()
        if fee.get("ecu_boot_sum_hex"):
            self._ecu_boot_sum_hex = str(fee["ecu_boot_sum_hex"]).lower()
        self.note.emit(
            tr(
                "ui.mrr.extracted_keys_path_name_ika_ika_hex",
                path_name=Path(path).name,
                ika_hex=(self._ika_hex or '—').upper(),
                gfa_hex=(self._gfa_hex or '—').upper(),
            )
        )
        self.refresh()

    def action_fill_gfa_from_cluster(self) -> None:
        mat = None
        try:
            if self._cluster_provider is not None:
                src = self._cluster_provider()
                if src and src.get("dflash_bytes"):
                    mat = bcm_extract_cluster_ffb_material(src["dflash_bytes"], src.get("cflash_bytes"))
            if mat is None:
                path, _ = QFileDialog.getOpenFileName(
                    self,
                    tr("ui.mrr.select_17_fpk_e_kombi_cluster_dataflash"),
                    str(self.conn.out_dir),
                    "Binary (*.bin *.raw);;All Files (*)",
                )
                if not path:
                    return
                raw = Path(path).read_bytes()
                if not (is_kombi_dflash(raw) or is_fpke_dflash(raw)):
                    QMessageBox.warning(
                        self,
                        tr("common.17_fpk_e_kombi_dump_error"),
                        tr("ui.bcm.selected_file_not_recognised_17_fpk_e"),
                    )
                    return
                mat = bcm_extract_cluster_ffb_material(raw)
        except (OSError, ValueError) as exc:
            QMessageBox.warning(self, tr("common.17_fpk_e_kombi_dump_error"), str(exc))
            return

        gfa_hex = str((mat or {}).get("gfa_hex") or "")
        if gfa_hex:
            self._draft_new_gfa = gfa_hex.upper()
            if hasattr(self, "ed_new_gfa") and _qt_valid(self.ed_new_gfa):
                self.ed_new_gfa.setText(self._draft_new_gfa)
            self.note.emit(
                tr("ui.mrr.loaded_gfa_17_cluster_draft_new_gfa", draft_new_gfa=self._draft_new_gfa)
            )
        else:
            QMessageBox.information(
                self,
                "ContiTool",
                tr("ui.mrr.no_vehicle_group_key_gfa_slot_1"),
            )

    @staticmethod
    def _clean_hex_key16(raw_txt: str) -> tuple[bool, str]:
        cleaned = "".join(raw_txt.split()).replace("0x", "").replace("0X", "")
        if not cleaned:
            return True, ""
        ok = len(cleaned) == 32 and all(c in "0123456789abcdefABCDEF" for c in cleaned)
        return ok, cleaned.upper()

    def action_write_keys(self, *, include_ika: bool | None = None) -> None:
        if self.runner.is_busy or not ensure_ready(self.conn, self):
            return
        cur_ika_raw = (
            self.ed_cur_ika.text()
            if hasattr(self, "ed_cur_ika") and _qt_valid(self.ed_cur_ika)
            else (self._draft_cur_ika or "")
        ).strip()
        new_ika_raw = (
            self.ed_new_ika.text()
            if hasattr(self, "ed_new_ika") and _qt_valid(self.ed_new_ika)
            else self._draft_new_ika
        ).strip()
        new_gfa_raw = (
            self.ed_new_gfa.text()
            if hasattr(self, "ed_new_gfa") and _qt_valid(self.ed_new_gfa)
            else (self._draft_new_gfa or "")
        ).strip()

        cur_ok, cur_ika_txt = self._clean_hex_key16(cur_ika_raw)
        if not cur_ok:
            QMessageBox.warning(
                self,
                tr("common.invalid_current_ika"),
                tr("common.current_radar_ika_must_be_exactly_32"),
            )
            return

        new_ika_ok, new_ika_txt = self._clean_hex_key16(new_ika_raw)
        if include_ika is not False and not new_ika_ok:
            QMessageBox.warning(
                self,
                tr("common.invalid_new_ika"),
                tr("common.new_ika_did_0x00be_must_be_exactly"),
            )
            return

        new_gfa_ok, new_gfa_txt = self._clean_hex_key16(new_gfa_raw)
        if not new_gfa_ok:
            QMessageBox.warning(
                self,
                tr("common.invalid_gfa"),
                tr("common.target_vehicle_group_key_gfa_did_0x00bd"),
            )
            return

        cur_ika = cur_ika_txt or None
        if include_ika is False:
            new_ika = None
            new_gfa = new_gfa_txt or None
            if not new_gfa:
                QMessageBox.warning(
                    self,
                    tr("ui.mrr.gfa_not_specified"),
                    tr("ui.mrr.enter_target_vehicle_group_key_gfa_32"),
                )
                return
        elif include_ika is True:
            new_ika = new_ika_txt or None
            new_gfa = new_gfa_txt or None
            if not new_ika:
                QMessageBox.warning(
                    self,
                    tr("ui.mrr.new_ika_not_specified"),
                    tr("ui.mrr.enter_new_16_byte_ika_32_hex"),
                )
                return
        else:
            new_ika = new_ika_txt or None
            new_gfa = new_gfa_txt or None
            if not new_ika and not new_gfa:
                QMessageBox.warning(
                    self,
                    tr("common.no_keys_specified"),
                    tr("common.enter_new_ika_00be_vehicle_group_key"),
                )
                return

        if cur_ika is None and (self._status.get("ika_virgin") is True or self._dflash_fee.get("ika_virgin") is True):
            cur_ika = MRR_VIRGIN_IKA.hex().upper()
        if cur_ika is None and not self._xcp_available():
            QMessageBox.warning(
                self,
                tr("ui.mrr.current_ika_required"),
                tr("ui.mrr.without_xcp_ram_bridge_contitool_cannot_auto"),
            )
            return

        if new_ika and not new_gfa:
            ans = QMessageBox.warning(
                self,
                tr("ui.mrr.gfa_not_specified"),
                tr("ui.mrr.writing_new_ika_2e_00be_without_gfa"),
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if ans != QMessageBox.StandardButton.Yes:
                return

        if new_ika and new_gfa:
            confirm_body = tr("ui.mrr.write_new_ika_2e_00be_group_key", new_ika=new_ika, new_gfa=new_gfa)
        elif new_ika:
            confirm_body = tr("ui.mrr.write_new_ika_2e_00be_13_acc", new_ika=new_ika)
        else:
            confirm_body = tr("ui.mrr.write_group_key_gfa_2e_00bd_13", new_gfa=new_gfa)
        if (
            QMessageBox.question(
                self,
                tr("ui.mrr.confirm_13_acc_radar_nvm_write"),
                confirm_body,
            )
            != QMessageBox.StandardButton.Yes
        ):
            return

        port, iface, via_gw, gw_br, gw_ch, sw_prof = self._snapshot_routing()
        do_rst = self._draft_write_reset
        gen = self._session_gen

        self.runner.run_task(
            tr("ui.mrr.writing_ika_gfa_13_acc_radar"),
            lambda rep: can_mrr_write_keys(
                port,
                current_ika=cur_ika,
                new_ika=new_ika,
                new_gfa=new_gfa,
                reset_after=do_rst,
                interface=iface,
                via_gateway=via_gw,
                gateway_bridge=gw_br,
                gateway_channel=gw_ch,
                sw_profile=sw_prof,
                reporter=rep,
            ),
            on_success=lambda res, g=gen: self._on_keys_written(res, expected_gen=g),
        )

    def _on_keys_written(self, res: dict[str, Any], *, expected_gen: int | None = None) -> None:
        if not self._callback_valid(expected_gen):
            return
        if isinstance(res.get("cflash_swap_rsa"), dict) and res["cflash_swap_rsa"]:
            self._cflash_swap_rsa = dict(res["cflash_swap_rsa"])
        if isinstance(res.get("cflash_swap_rsa_check"), dict) and res["cflash_swap_rsa_check"]:
            self._cflash_swap_rsa_check = dict(res["cflash_swap_rsa_check"])
        if isinstance(res.get("fblv_rsa"), dict) and res["fblv_rsa"]:
            self._fblv_rsa = dict(res["fblv_rsa"])
        if isinstance(res.get("dflash_fee"), dict) and res["dflash_fee"]:
            self._dflash_fee = dict(res["dflash_fee"])
        status_after = res.get("status_after") if isinstance(res.get("status_after"), dict) else {}
        if status_after:
            self._status = dict(status_after)
        if res.get("active_ika_hex"):
            self._ika_hex = str(res["active_ika_hex"]).lower()
            self._draft_cur_ika = self._ika_hex.upper()
            if res.get("ika_written"):
                self._draft_new_ika = ""
            if self._dflash_fee:
                self._dflash_fee["ika_hex"] = self._ika_hex
                if "ika_virgin" in status_after:
                    self._dflash_fee["ika_virgin"] = bool(status_after["ika_virgin"])
                elif res.get("ika_written"):
                    self._dflash_fee["ika_virgin"] = False
        if res.get("active_gfa_hex"):
            self._gfa_hex = str(res["active_gfa_hex"]).lower()
            self._draft_new_gfa = self._gfa_hex.upper()
            if self._dflash_fee:
                self._dflash_fee["gfa_hex"] = self._gfa_hex
                self._dflash_fee["gfa_learned"] = True
        elif res.get("gfa_cleared"):
            self._gfa_hex = ""
            self._draft_new_gfa = ""
            if self._dflash_fee:
                self._dflash_fee["gfa_hex"] = ""
                self._dflash_fee["gfa_learned"] = False
        if res.get("dtcs") is not None:
            self._dtcs = list(res.get("dtcs") or [])
        self.note.emit(
            tr("ui.mrr.ika_gfa_keys_written_13_acc_radar")
        )
        self.refresh()
        self.changed.emit()

    def action_reset_cp_counter(self) -> None:
        if not ensure_ready(self.conn, self):
            return
        port, iface, via_gw, gw_br, gw_ch, sw_prof = self._snapshot_routing()
        gen = self._session_gen
        self.runner.run_task(
            tr("ui.mrr.resetting_cp_counter_03de_0_clearing_dtcs"),
            lambda rep: can_mrr_reset_cp_counter(
                port,
                interface=iface,
                via_gateway=via_gw,
                gateway_bridge=gw_br,
                gateway_channel=gw_ch,
                sw_profile=sw_prof,
                reporter=rep,
            ),
            on_success=lambda res, g=gen: self._on_cp_counter_reset(res, expected_gen=g),
        )

    def _on_cp_counter_reset(self, res: dict[str, Any], *, expected_gen: int | None = None) -> None:
        if not self._callback_valid(expected_gen):
            return
        if isinstance(res.get("status_after"), dict) and res["status_after"]:
            self._status = dict(res["status_after"])
        if res.get("dtcs") is not None:
            self._dtcs = list(res.get("dtcs") or [])
        self.refresh()
        self.changed.emit()

    def action_deactivate_cp(self) -> None:
        if not ensure_ready(self.conn, self):
            return
        if not run_dialog(
            MrrFlashCpDialog(
                restore_stock=False,
                profile=self._profile,
                part_number=self.part_number,
                session_dir=None,
                via_gateway=self._via_gateway,
                parent=self,
            )
        ):
            return
        s_dir = self._mrr_session_dir("mrr_cp_off", dumps=False)
        if s_dir is None:
            return
        port, iface, via_gw, gw_br, gw_ch, sw_prof = self._snapshot_routing()
        gen = self._session_gen
        self.runner.run_task(
            tr("ui.mrr.deactivating_cp_13_acc_radar"),
            lambda rep: can_mrr_deactivate_cp(
                port,
                interface=iface,
                via_gateway=via_gw,
                gateway_bridge=gw_br,
                gateway_channel=gw_ch,
                sw_profile=sw_prof,
                session_dir=s_dir,
                reporter=rep,
            ),
            on_success=lambda res, g=gen: self._on_cp_flashed(res, expected_gen=g),
        )

    def action_restore_cp_stock(self) -> None:
        if not ensure_ready(self.conn, self):
            return
        if not run_dialog(
            MrrFlashCpDialog(
                restore_stock=True,
                profile=self._profile,
                part_number=self.part_number,
                session_dir=None,
                via_gateway=self._via_gateway,
                parent=self,
            )
        ):
            return
        s_dir = self._mrr_session_dir("mrr_cp_restore", dumps=False)
        if s_dir is None:
            return
        port, iface, via_gw, gw_br, gw_ch, sw_prof = self._snapshot_routing()
        gen = self._session_gen
        self.runner.run_task(
            tr("ui.mrr.restoring_stock_cp_13_acc_radar"),
            lambda rep: can_mrr_restore_cp_stock(
                port,
                interface=iface,
                via_gateway=via_gw,
                gateway_bridge=gw_br,
                gateway_channel=gw_ch,
                sw_profile=sw_prof,
                session_dir=s_dir,
                reporter=rep,
            ),
            on_success=lambda res, g=gen: self._on_cp_flashed(res, expected_gen=g),
        )

    def _on_cp_flashed(self, res: dict[str, Any], *, expected_gen: int | None = None) -> None:
        if not self._callback_valid(expected_gen):
            return
        if isinstance(res.get("status_after"), dict) and res["status_after"]:
            self._status = dict(res["status_after"])
        if isinstance(res.get("cflash_cp"), dict) and res["cflash_cp"]:
            self._cflash_cp = dict(res["cflash_cp"])
        if res.get("dtcs") is not None:
            self._dtcs = list(res.get("dtcs") or [])
        self.refresh()
        self.changed.emit()

    def action_activate_swap(self) -> None:
        if not ensure_ready(self.conn, self):
            return
        pkg_idx = int(self._draft_swap_gen1_pkg)
        grp_tup = (
            int(self._draft_swap_gen2_groups[0]),
            int(self._draft_swap_gen2_groups[1]),
            int(self._draft_swap_gen2_groups[2]),
            int(self._draft_swap_gen2_groups[3]),
        )
        if not run_dialog(
            MrrFlashSwapDialog(
                restore_stock=False,
                profile=self._profile,
                part_number=self.part_number,
                session_dir=None,
                package_index=pkg_idx,
                groups=grp_tup,
                via_gateway=self._via_gateway,
                parent=self,
            )
        ):
            return
        s_dir = self._mrr_session_dir("mrr_swap_on", dumps=False)
        if s_dir is None:
            return
        port, iface, via_gw, gw_br, gw_ch, sw_prof = self._snapshot_routing()
        gen = self._session_gen
        self.runner.run_task(
            tr("ui.mrr.activating_swap_fsc_features_13_acc_radar"),
            lambda rep: can_mrr_activate_swap(
                port,
                package_index=pkg_idx,
                groups=grp_tup,
                interface=iface,
                via_gateway=via_gw,
                gateway_bridge=gw_br,
                gateway_channel=gw_ch,
                sw_profile=sw_prof,
                session_dir=s_dir,
                reporter=rep,
            ),
            on_success=lambda res, g=gen: self._on_swap_flashed(res, expected_gen=g),
        )

    def action_restore_swap_stock(self) -> None:
        if not ensure_ready(self.conn, self):
            return
        if not run_dialog(
            MrrFlashSwapDialog(
                restore_stock=True,
                profile=self._profile,
                part_number=self.part_number,
                session_dir=None,
                via_gateway=self._via_gateway,
                parent=self,
            )
        ):
            return
        s_dir = self._mrr_session_dir("mrr_swap_restore", dumps=False)
        if s_dir is None:
            return
        port, iface, via_gw, gw_br, gw_ch, sw_prof = self._snapshot_routing()
        gen = self._session_gen
        self.runner.run_task(
            tr("ui.mrr.restoring_stock_swap_fsc_13_acc_radar"),
            lambda rep: can_mrr_restore_swap_stock(
                port,
                interface=iface,
                via_gateway=via_gw,
                gateway_bridge=gw_br,
                gateway_channel=gw_ch,
                sw_profile=sw_prof,
                session_dir=s_dir,
                reporter=rep,
            ),
            on_success=lambda res, g=gen: self._on_swap_flashed(res, expected_gen=g),
        )

    def _on_swap_flashed(self, res: dict[str, Any], *, expected_gen: int | None = None) -> None:
        if not self._callback_valid(expected_gen):
            return
        if isinstance(res.get("status_after"), dict) and res["status_after"]:
            self._status = dict(res["status_after"])
        if isinstance(res.get("cflash_swap"), dict) and res["cflash_swap"]:
            self._cflash_swap = dict(res["cflash_swap"])
        if isinstance(res.get("swap_uds"), dict) and res["swap_uds"]:
            self._swap_uds = dict(res["swap_uds"])
        if res.get("dtcs") is not None:
            self._dtcs = list(res.get("dtcs") or [])
        self.refresh()
        self.changed.emit()

    def action_read_memory(self, region: str) -> None:
        if not ensure_ready(self.conn, self):
            return
        port, iface, via_gw, gw_br, gw_ch, sw_prof = self._snapshot_routing()
        s_dir = self._mrr_session_dir(f"mrr_{region}", dumps=True)
        if s_dir is None:
            return
        gen = self._session_gen
        self.runner.run_task(
            tr("ui.mrr.reading_13_acc_radar_memory_region", region=region),
            lambda rep: can_mrr_read_memory(
                port,
                region=region,
                fast=True,
                interface=iface,
                via_gateway=via_gw,
                gateway_bridge=gw_br,
                gateway_channel=gw_ch,
                sw_profile=sw_prof,
                session_dir=s_dir,
                reporter=rep,
            ),
            on_success=lambda res, g=gen: self._on_memory_read(res, expected_gen=g),
        )

    def _on_memory_read(self, res: dict[str, Any], *, expected_gen: int | None = None) -> None:
        if not self._callback_valid(expected_gen):
            return
        self._last_mem_report = dict(res)
        if isinstance(res.get("passport"), dict) and res["passport"]:
            self._passport = dict(res["passport"])
            self._offline_mode = False
        fee = res.get("dflash_fee")
        if isinstance(fee, dict):
            self._apply_dflash_fee(fee)
        if isinstance(res.get("cflash_cp"), dict) and res["cflash_cp"]:
            self._cflash_cp = dict(res["cflash_cp"])
        if isinstance(res.get("cflash_swap"), dict) and res["cflash_swap"]:
            self._cflash_swap = dict(res["cflash_swap"])
        if isinstance(res.get("cflash_swap_rsa"), dict) and res["cflash_swap_rsa"]:
            self._cflash_swap_rsa = dict(res["cflash_swap_rsa"])
        if isinstance(res.get("cflash_swap_rsa_check"), dict) and res["cflash_swap_rsa_check"]:
            self._cflash_swap_rsa_check = dict(res["cflash_swap_rsa_check"])
        if isinstance(res.get("fblv_rsa"), dict) and res["fblv_rsa"]:
            self._fblv_rsa = dict(res["fblv_rsa"])
        s_dir = res.get("session_dir")
        if s_dir:
            p_dir = Path(str(s_dir))
            if p_dir.is_dir():
                _remember_recent(p_dir)
            self.note.emit(tr("ui.mrr.dump_saved_s_dir", s_dir=s_dir))
        self.refresh()
        self.changed.emit()

    def _on_frf_recovery_toggled(self, checked: bool) -> None:
        self._frf_recovery_mode = bool(checked)
        if self._key == "memory":
            self._render_page()

    def _on_frf_stil_recovery_toggled(self, checked: bool) -> None:
        self._frf_stil_recovery = bool(checked)
        if self._key == "memory":
            self._render_page()

    def _on_frf_allow_unsigned_toggled(self, checked: bool) -> None:
        self._frf_allow_unsigned = bool(checked)
        if self._key == "memory":
            self._render_page()

    def load_frf_file(self, path: Path) -> MrrFrfImage:
        """Load, decrypt, and validate an MRR `.frf` or `.odx`/`.odx-f` container into screen state."""
        img = mrr_read_frf(path.read_bytes(), path.name)
        self._selected_frf = img
        self._selected_frf_path = path
        self.refresh()
        return img

    def action_choose_frf(self) -> bool:
        path_str, _ = QFileDialog.getOpenFileName(
            self,
            tr("ui.mrr.select_13_acc_radar_firmware_frf_odx"),
            str(self._selected_frf_path.parent) if self._selected_frf_path else "",
            tr("ui.mrr.odis_flash_containers_frf_odx_odx_f"),
        )
        if not path_str:
            return False
        path = Path(path_str)
        try:
            img = self.load_frf_file(path)
        except Exception as exc:  # noqa: BLE001
            QMessageBox.critical(
                self,
                tr("ui.mrr.could_not_open_frf_odx"),
                str(exc),
            )
            return False
        self.note.emit(
            tr(
                "ui.mrr.selected_kind_part_number_sw_sw_version",
                kind=img.kind,
                part_number=img.part_number,
                sw_version=img.sw_version,
                mcu=img.mcu,
            )
        )
        return True

    def action_clear_frf(self) -> None:
        self._selected_frf = None
        self._selected_frf_path = None
        self.refresh()

    def action_jump_to_frf_upgrade(self) -> None:
        """Switch directly to Memory & FRF, expand the FRF card, and open the FRF/ODX file picker."""
        self._expanded_sections.add("firmware")
        if self._key != "memory":
            self.select("memory")
        else:
            self._render_page()
        if self._selected_frf is None:
            self.action_choose_frf()

    def action_stil_jump_fblv(self) -> None:
        if not ensure_ready(self.conn, self):
            return
        cur_pn = (
            (self._selected_frf.part_number if self._selected_frf is not None else "")
            or str(self._passport.get("part_number") or self._passport.get("hw_part_number") or "")
        )
        if not mrr_is_stil_supported_part(cur_pn, allow_unknown=True):
            QMessageBox.warning(
                self,
                tr("ui.mrr.confirm_jump_stil_to_fblv_title"),
                tr("can.mrr.stil_only_3q_5q", part_number=cur_pn or "unknown"),
            )
            return
        if self._via_gateway:
            QMessageBox.warning(
                self,
                tr("ui.mrr.confirm_jump_stil_to_fblv_title"),
                tr("can.mrr.stil_requires_direct_bench"),
            )
            return
        if self.conn.interface != "gs_usb":
            QMessageBox.warning(
                self,
                tr("ui.mrr.confirm_jump_stil_to_fblv_title"),
                tr("can.mrr.stil_requires_gs_usb", interface=self.conn.interface),
            )
            return
        ans = QMessageBox.question(
            self,
            tr("ui.mrr.confirm_jump_stil_to_fblv_title"),
            tr("ui.mrr.confirm_jump_stil_to_fblv_body"),
            QMessageBox.StandardButton.Ok | QMessageBox.StandardButton.Cancel,
            QMessageBox.StandardButton.Ok,
        )
        if ans != QMessageBox.StandardButton.Ok:
            return
        s_dir = self._mrr_session_dir("mrr_stil", dumps=False)
        if s_dir is None:
            return
        port, iface, _via_gw, _gw_br, _gw_ch, sw_prof = self._snapshot_routing()
        gen = self._session_gen
        self.runner.run_task(
            tr("ui.mrr.jumping_bosch_stil_to_vag_fblv"),
            lambda rep: can_mrr_stil_jump_fblv(
                port,
                part_number=cur_pn or None,
                interface=iface,
                via_gateway=False,
                sw_profile=sw_prof,
                session_dir=s_dir,
                reporter=rep,
            ),
            on_success=lambda res, g=gen: self._on_stil_jumped_fblv(res, expected_gen=g),
        )

    def _on_stil_jumped_fblv(self, res: dict[str, Any], *, expected_gen: int | None = None) -> None:
        if not self._callback_valid(expected_gen):
            return
        self._frf_recovery_mode = True
        # Because `can_mrr_stil_jump_fblv` closes the CAN link when it finishes, FBLv's 5 s S3Server timer expires
        # while the user picks an FRF/ODX file (#415). Keep `_frf_recovery_mode = True` (so fast 5 s `10 02` probe
        # catches FBLv immediately if still awake, and auto-falls back to STIL on `gs_usb` if S3Server expired)
        # without forcibly clearing a user-enabled `_frf_stil_recovery` flag.
        self.note.emit(tr("can.mrr.stil_fblv_ready"))
        self.refresh()
        self.changed.emit()

    def action_flash_frf(self) -> None:
        if not ensure_ready(self.conn, self):
            return
        if self._selected_frf is None:
            if not self.action_choose_frf() or self._selected_frf is None:
                return
        frf = self._selected_frf
        stil_rec = bool(self._frf_stil_recovery and mrr_is_stil_supported_part(frf.part_number, allow_unknown=False))
        if self._frf_stil_recovery and not stil_rec:
            QMessageBox.warning(
                self,
                tr("ui.mrr.incompatible_firmware"),
                tr("can.mrr.stil_only_3q_5q", part_number=frf.part_number or "unknown"),
            )
            return
        if stil_rec and self._via_gateway:
            QMessageBox.warning(
                self,
                tr("ui.mrr.confirm_jump_stil_to_fblv_title"),
                tr("can.mrr.stil_requires_direct_bench"),
            )
            return
        if stil_rec and self.conn.interface != "gs_usb":
            QMessageBox.warning(
                self,
                tr("ui.mrr.confirm_jump_stil_to_fblv_title"),
                tr("can.mrr.stil_requires_gs_usb", interface=self.conn.interface),
            )
            return
        recovery = bool(self._frf_recovery_mode or stil_rec)
        allow_unsigned = bool(self._frf_allow_unsigned)
        hard_errs, soft_warns = mrr_frf_compatibility(
            frf,
            self._passport,
            recovery_mode=recovery,
            allow_unsigned=allow_unsigned,
        )
        if hard_errs:
            QMessageBox.critical(
                self,
                tr("ui.mrr.incompatible_firmware"),
                "\n".join(hard_errs),
            )
            return
        if not run_dialog(
            MrrFlashFrfDialog(
                frf=frf,
                part_number=self.part_number,
                current_sw=str(self._passport.get("sw_version") or ""),
                warnings=soft_warns,
                recovery_mode=recovery,
                stil_recovery=stil_rec,
                via_gateway=self._via_gateway,
                parent=self,
            )
        ):
            return
        if self.runner.is_busy or not ensure_ready(self.conn, self):
            return
        s_dir = self._mrr_session_dir("mrr_frf", dumps=False)
        if s_dir is None:
            return
        port, iface, via_gw, _gw_br, _gw_ch, sw_prof = self._snapshot_routing()
        allow_mis = bool(soft_warns)
        gen = self._session_gen
        self.runner.run_task(
            tr(
                "ui.mrr.flashing_part_number_sw_version_kind_13",
                part_number=frf.part_number,
                sw_version=frf.sw_version,
                kind=frf.kind,
            ),
            lambda rep: can_mrr_flash_frf(
                port,
                frf,
                allow_mismatch=allow_mis,
                allow_unsigned=allow_unsigned,
                recovery_mode=recovery,
                stil_recovery=stil_rec,
                interface=iface,
                via_gateway=via_gw,
                sw_profile=sw_prof,
                session_dir=s_dir,
                reporter=rep,
            ),
            on_success=lambda res, g=gen: self._on_frf_flashed(res, expected_gen=g),
        )

    def _on_frf_flashed(self, res: dict[str, Any], *, expected_gen: int | None = None) -> None:
        if not self._callback_valid(expected_gen):
            return
        self._last_frf_report = dict(res)
        self._profile_override = ""
        if isinstance(res.get("passport_after"), dict) and res["passport_after"]:
            self._passport = dict(res["passport_after"])
            self._profile = mrr_detect_profile(self._passport)
            self._offline_mode = False
        if isinstance(res.get("status_after"), dict) and res["status_after"]:
            self._status = dict(res["status_after"])
        if isinstance(res.get("swap_uds"), dict) and res["swap_uds"]:
            self._swap_uds = dict(res["swap_uds"])
        if res.get("dtcs") is not None:
            self._dtcs = list(res.get("dtcs") or [])
        # Flashing a stock FRF replaces Code Flash application, invalidating cached patch inspections.
        self._cflash_cp = {}
        self._cflash_swap = {}
        self._cflash_swap_rsa = {}
        self._cflash_swap_rsa_check = {}
        new_sw = self._passport.get("sw_version") or (res.get("frf") or {}).get("sw_version") or "—"
        self.note.emit(
            tr(
                "ui.mrr.factory_frf_flashed_successfully_part_number_sw",
                part_number=self.part_number,
                new_sw=new_sw,
            )
        )
        self.refresh()
        self.changed.emit()

    def action_read_dtc(self) -> None:
        if not ensure_ready(self.conn, self):
            return
        port, iface, via_gw, _gw_br, _gw_ch, _sw_prof = self._snapshot_routing()
        gen = self._session_gen
        self.runner.run_task(
            tr("ui.mrr.reading_dtcs_13_acc_radar"),
            lambda rep: can_uds_read_dtc(
                port,
                MRR_UDS_TX_ID,
                MRR_UDS_RX_ID,
                interface=iface,
                ecu_kind="mrr",
                via_gateway=via_gw,
                reporter=rep,
            ),
            on_success=lambda res, g=gen: self._on_dtc_read(res, expected_gen=g),
        )

    def action_clear_dtc(self) -> None:
        if not ensure_ready(self.conn, self):
            return
        port, iface, via_gw, _gw_br, _gw_ch, _sw_prof = self._snapshot_routing()
        gen = self._session_gen

        def task(rep: Any) -> dict[str, Any]:
            can_uds_clear_dtc(
                port,
                MRR_UDS_TX_ID,
                MRR_UDS_RX_ID,
                interface=iface,
                ecu_kind="mrr",
                via_gateway=via_gw,
                reporter=rep,
            )
            return can_uds_read_dtc(
                port,
                MRR_UDS_TX_ID,
                MRR_UDS_RX_ID,
                interface=iface,
                ecu_kind="mrr",
                via_gateway=via_gw,
                reporter=rep,
            )

        self.runner.run_task(
            tr("ui.mrr.clearing_re_reading_dtcs_13_acc_radar"),
            task,
            on_success=lambda res, g=gen: self._on_dtc_read(res, expected_gen=g),
        )

    def _on_dtc_read(self, res: dict[str, Any], *, expected_gen: int | None = None) -> None:
        if not self._callback_valid(expected_gen):
            return
        self._dtcs = list(res.get("dtcs") or [])
        self.refresh()

    def _copy_dtcs_text(self) -> None:
        if not self._dtcs:
            return
        lines = [f"13 ACC Radar — {self.part_number}"]
        for recorded in self._dtcs:
            d = display_fault(recorded, "mrr")
            tag = tr("common.active_2") if d.get("active") else tr("common.stored_2")
            lines.append(f"[{tag}] {d.get('display')} ({d.get('code')}, {d.get('status')}) — {d.get('description')}")
        self._copy_text("\n".join(lines), tr("ui.mrr.dtc_list"))

    # ────────────────────────────── FBLv Bootloader RSA & SWaP RSA / FSC Actions ──────────────────────────────

    def action_patch_fblv_file(self, *, restore_stock: bool = False) -> None:
        """Disable or restore the RSA-1024 signature check in a local Bootloader.bin / FBLv / Cflash.bin dump."""
        start_dir = str(self._offline_cflash_path.parent) if self._offline_cflash_path else str(self.conn.out_dir)
        in_str, _ = QFileDialog.getOpenFileName(
            self,
            tr("ui.mrr.fblv_select_input_dump"),
            start_dir,
            "Binary (*.bin *.raw);;All Files (*)",
        )
        if not in_str:
            return
        in_path = Path(in_str)
        try:
            raw = in_path.read_bytes()
            patched, manifest = mrr_patch_fblv_rsa_check(raw, restore_stock=restore_stock)
        except (OSError, ValueError) as exc:
            QMessageBox.warning(self, tr("ui.mrr.fblv_patch_error"), str(exc))
            return

        suffix = "_rsa_stock" if restore_stock else "_no_rsa"
        default_out = in_path.with_name(f"{in_path.stem}{suffix}{in_path.suffix or '.bin'}")
        out_str, _ = QFileDialog.getSaveFileName(
            self,
            tr("ui.mrr.fblv_save_patched_dump"),
            str(default_out),
            "Binary (*.bin *.raw);;All Files (*)",
        )
        if not out_str:
            return
        out_path = Path(out_str)
        if out_path.resolve() == in_path.resolve():
            QMessageBox.warning(self, tr("common.save_error"), tr("cli.main.refusing_overwrite_input_dump"))
            return
        try:
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_bytes(patched)
        except OSError as exc:
            QMessageBox.warning(self, tr("common.save_error"), str(exc))
            return

        if self._offline_mode:
            self._fblv_rsa = mrr_inspect_fblv_rsa_state(patched)
        self._expanded_sections.add("fblv_rsa")
        self.note.emit(
            tr(
                "ui.mrr.fblv_file_patched_note",
                out_path=out_path,
                pa=manifest["verify_fn_pa"],
                state=manifest["fblv_rsa_state"],
            )
        )
        self.refresh()

    def action_patch_fblv_live(self, *, restore_stock: bool = False) -> None:
        """Disable or restore the RSA-1024 signature check in live FBLv sector 0x00020000 over CAN/XCP."""
        if not ensure_ready(self.conn, self):
            return
        msg = (
            tr("ui.mrr.fblv_confirm_live_restore")
            if restore_stock
            else tr("ui.mrr.fblv_confirm_live_disable")
        )
        if (
            QMessageBox.question(
                self,
                tr("ui.mrr.fblv_rsa_card_title"),
                msg,
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            != QMessageBox.StandardButton.Yes
        ):
            return
        s_dir = self._mrr_session_dir("mrr_fblv_restore" if restore_stock else "mrr_fblv_no_rsa", dumps=False)
        if s_dir is None:
            return
        port, iface, via_gw, gw_br, gw_ch, sw_prof = self._snapshot_routing()
        gen = self._session_gen
        task_title = (
            tr("ui.mrr.fblv_restoring_live_task")
            if restore_stock
            else tr("ui.mrr.fblv_disabling_live_task")
        )
        self.runner.run_task(
            task_title,
            lambda rep: can_mrr_patch_fblv_rsa(
                port,
                restore_stock=restore_stock,
                interface=iface,
                via_gateway=via_gw,
                gateway_bridge=gw_br,
                gateway_channel=gw_ch,
                sw_profile=sw_prof,
                session_dir=s_dir,
                reporter=rep,
            ),
            on_success=lambda res, g=gen: self._on_fblv_flashed(res, expected_gen=g),
        )

    def _on_fblv_flashed(self, res: dict[str, Any], *, expected_gen: int | None = None) -> None:
        if not self._callback_valid(expected_gen):
            return
        if isinstance(res.get("fblv_rsa"), dict) and res["fblv_rsa"]:
            self._fblv_rsa = dict(res["fblv_rsa"])
        if res.get("dtcs") is not None:
            self._dtcs = list(res.get("dtcs") or [])
        self._expanded_sections.add("fblv_rsa")
        self.refresh()
        self.changed.emit()

    def _resolve_mrr_rsa_modulus(
        self,
        key_path: Path | None,
        *,
        base_dir: Path,
        rep: Any,
    ) -> tuple[bytes, Path]:
        if key_path is None:
            bundle = base_dir / "ContiTool_keys" / f"mrr_swap_{time.strftime('%Y%m%d_%H%M%S')}.json"
            kp = generate_rsa1024_e3_keypair(reporter=rep)
            for p in save_rsa1024_keypair_bundle(bundle, kp):
                rep.success(tr("ui.cluster.boot.key_saved_p", p=p))
            modulus, _ = load_rsa1024_key_material(bundle)
            return modulus, bundle
        modulus, _ = load_rsa1024_key_material(key_path)
        return modulus, key_path

    def action_replace_swap_rsa_live(self) -> None:
        if not ensure_ready(self.conn, self):
            return
        dlg = RsaKeyDialog("swap", self)
        if not run_dialog(dlg):
            return
        chosen_key = dlg.key_path
        if (
            QMessageBox.question(
                self,
                tr("common.swap_key"),
                tr("ui.mrr.swap_rsa_confirm_live_replace"),
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            != QMessageBox.StandardButton.Yes
        ):
            return
        s_dir = self._mrr_session_dir("mrr_swap_rsa", dumps=False)
        if s_dir is None:
            return
        port, iface, via_gw, gw_br, gw_ch, sw_prof = self._snapshot_routing()
        gen = self._session_gen
        out_root = self.conn.out_dir

        def task(rep: Any) -> dict[str, Any]:
            modulus, saved_key_path = self._resolve_mrr_rsa_modulus(chosen_key, base_dir=out_root, rep=rep)
            res = can_mrr_set_swap_rsa_key(
                port,
                modulus_128b=modulus,
                restore_stock=False,
                interface=iface,
                via_gateway=via_gw,
                gateway_bridge=gw_br,
                gateway_channel=gw_ch,
                sw_profile=sw_prof,
                session_dir=s_dir,
                reporter=rep,
            )
            res["key_file"] = str(saved_key_path)
            return res

        self.runner.run_task(
            tr("ui.mrr.swap_rsa_flashing_live_task"),
            task,
            on_success=lambda res, g=gen: self._on_swap_rsa_flashed(res, expected_gen=g),
        )

    def action_restore_swap_rsa_live(self) -> None:
        if not ensure_ready(self.conn, self):
            return
        if (
            QMessageBox.question(
                self,
                tr("common.swap_key"),
                tr("ui.mrr.swap_rsa_confirm_live_restore"),
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            != QMessageBox.StandardButton.Yes
        ):
            return
        s_dir = self._mrr_session_dir("mrr_swap_rsa_restore", dumps=False)
        if s_dir is None:
            return
        port, iface, via_gw, gw_br, gw_ch, sw_prof = self._snapshot_routing()
        gen = self._session_gen
        self.runner.run_task(
            tr("ui.mrr.swap_rsa_restoring_live_task"),
            lambda rep: can_mrr_set_swap_rsa_key(
                port,
                restore_stock=True,
                interface=iface,
                via_gateway=via_gw,
                gateway_bridge=gw_br,
                gateway_channel=gw_ch,
                sw_profile=sw_prof,
                session_dir=s_dir,
                reporter=rep,
            ),
            on_success=lambda res, g=gen: self._on_swap_rsa_flashed(res, expected_gen=g),
        )

    def _on_swap_rsa_flashed(self, res: dict[str, Any], *, expected_gen: int | None = None) -> None:
        if not self._callback_valid(expected_gen):
            return
        if res.get("key_file"):
            self._key_file = Path(str(res["key_file"]))
        if isinstance(res.get("cflash_swap_rsa"), dict) and res["cflash_swap_rsa"]:
            self._cflash_swap_rsa = dict(res["cflash_swap_rsa"])
        if isinstance(res.get("cflash_swap_rsa_check"), dict) and res["cflash_swap_rsa_check"]:
            self._cflash_swap_rsa_check = dict(res["cflash_swap_rsa_check"])
        if isinstance(res.get("swap_uds"), dict) and res["swap_uds"]:
            self._swap_uds = dict(res["swap_uds"])
        if res.get("dtcs") is not None:
            self._dtcs = list(res.get("dtcs") or [])
        self._expanded_sections.add("swap_rsa")
        self.refresh()
        self.changed.emit()

    def action_replace_swap_rsa_file(self, *, restore_stock: bool = False) -> None:
        """Replace or restore the 128-byte SWaP RSA-1024 (e=3) modulus in a local Cflash.bin / Application.bin dump."""
        chosen_key: Path | None = None
        if not restore_stock:
            dlg = RsaKeyDialog("swap", self)
            if not run_dialog(dlg):
                return
            chosen_key = dlg.key_path

        start_dir = str(self._offline_cflash_path) if self._offline_cflash_path else str(self.conn.out_dir)
        in_str, _ = QFileDialog.getOpenFileName(
            self,
            tr("ui.mrr.swap_rsa_select_input_dump"),
            start_dir,
            "Binary (*.bin *.raw);;All Files (*)",
        )
        if not in_str:
            return
        in_path = Path(in_str)
        suffix = "_swap_rsa_stock" if restore_stock else "_swap_rsa_custom"
        default_out = in_path.with_name(f"{in_path.stem}{suffix}{in_path.suffix or '.bin'}")
        out_str, _ = QFileDialog.getSaveFileName(
            self,
            tr("ui.mrr.swap_rsa_save_patched_dump"),
            str(default_out),
            "Binary (*.bin *.raw);;All Files (*)",
        )
        if not out_str:
            return
        out_path = Path(out_str)
        if out_path.resolve() == in_path.resolve():
            QMessageBox.warning(self, tr("common.save_error"), tr("cli.main.refusing_overwrite_input_dump"))
            return

        sw_prof = self._selected_sw_profile()
        gen = self._session_gen

        def task(rep: Any) -> dict[str, Any]:
            raw = in_path.read_bytes()
            saved_key: Path | None = None
            modulus: bytes | None = None
            if not restore_stock:
                modulus, saved_key = self._resolve_mrr_rsa_modulus(
                    chosen_key,
                    base_dir=out_path.parent,
                    rep=rep,
                )
            patched, manifest = mrr_set_swap_rsa_key(
                raw,
                modulus,
                restore_stock=restore_stock,
                profile=sw_prof,
            )
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_bytes(patched)
            return {
                "out_path": str(out_path),
                "key_file": str(saved_key) if saved_key else None,
                "manifest": manifest,
                "cflash_swap_rsa": mrr_inspect_swap_rsa_key(patched, profile=manifest["sw"]),
            }

        def done(res: dict[str, Any]) -> None:
            if not self._callback_valid(gen):
                return
            if res.get("key_file"):
                self._key_file = Path(str(res["key_file"]))
            if self._offline_mode:
                if isinstance(res.get("cflash_swap_rsa"), dict):
                    self._cflash_swap_rsa = dict(res["cflash_swap_rsa"])
                self._offline_cflash_path = Path(str(res["out_path"]))
            self._expanded_sections.add("swap_rsa")
            self.note.emit(
                tr("ui.mrr.swap_rsa_file_patched_note", out_path=res["out_path"])
            )
            self.refresh()

        self.runner.run_task(tr("common.swap_key"), task, on_success=done)

    def _prefilled_mrr_vcrn_hex(self) -> str:
        fes_v = str(self._swap_uds.get("fes_vcrn_hex") or "").strip().upper()
        if len(fes_v) == 10 and not self._swap_uds.get("fes_vcrn_virgin") and fes_v != "FFFFFFFFFF":
            return fes_v
        ks_v = str(self._status.get("ks_vcrn_hex") or "").strip().upper()
        if len(ks_v) == 10 and ks_v != "FFFFFFFFFF":
            return ks_v
        return ""

    def action_patch_swap_rsa_check_live(self, *, restore_stock: bool = False) -> None:
        if not ensure_ready(self.conn, self):
            return
        confirm_key = (
            "ui.mrr.swap_rsa_check_confirm_live_restore"
            if restore_stock
            else "ui.mrr.swap_rsa_check_confirm_live_disable"
        )
        if (
            QMessageBox.question(
                self,
                tr("ui.mrr.swap_rsa_check_label"),
                tr(confirm_key),
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            != QMessageBox.StandardButton.Yes
        ):
            return
        s_dir = self._mrr_session_dir(
            "mrr_swap_rsa_check_restore" if restore_stock else "mrr_swap_rsa_check_off",
            dumps=False,
        )
        if s_dir is None:
            return
        port, iface, via_gw, gw_br, gw_ch, sw_prof = self._snapshot_routing()
        gen = self._session_gen
        self.runner.run_task(
            tr("ui.mrr.swap_rsa_check_flashing_live_task"),
            lambda rep: can_mrr_patch_swap_rsa_check(
                port,
                restore_stock=restore_stock,
                interface=iface,
                via_gateway=via_gw,
                gateway_bridge=gw_br,
                gateway_channel=gw_ch,
                sw_profile=sw_prof,
                session_dir=s_dir,
                reporter=rep,
            ),
            on_success=lambda res, g=gen: self._on_swap_rsa_flashed(res, expected_gen=g),
        )

    def action_patch_swap_rsa_check_file(self, *, restore_stock: bool = False) -> None:
        """Disable or restore FES SWaP RSA-1024 signature verification in a local Cflash.bin / Application.bin dump."""
        start_dir = str(self._offline_cflash_path) if self._offline_cflash_path else str(self.conn.out_dir)
        in_str, _ = QFileDialog.getOpenFileName(
            self,
            tr("ui.mrr.swap_rsa_select_input_dump"),
            start_dir,
            "Binary (*.bin *.raw);;All Files (*)",
        )
        if not in_str:
            return
        in_path = Path(in_str)
        suffix = "_swap_rsa_check_stock" if restore_stock else "_swap_rsa_off"
        default_out = in_path.with_name(f"{in_path.stem}{suffix}{in_path.suffix or '.bin'}")
        out_str, _ = QFileDialog.getSaveFileName(
            self,
            tr("ui.mrr.swap_rsa_save_patched_dump"),
            str(default_out),
            "Binary (*.bin *.raw);;All Files (*)",
        )
        if not out_str:
            return
        out_path = Path(out_str)
        if out_path.resolve() == in_path.resolve():
            QMessageBox.warning(self, tr("common.save_error"), tr("cli.main.refusing_overwrite_input_dump"))
            return

        sw_prof = self._selected_sw_profile()
        gen = self._session_gen

        def task(_rep: Any) -> dict[str, Any]:
            raw = in_path.read_bytes()
            patched, manifest = mrr_patch_swap_rsa_check(
                raw,
                restore_stock=restore_stock,
                profile=sw_prof,
            )
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_bytes(patched)
            return {
                "out_path": str(out_path),
                "manifest": manifest,
                "cflash_swap_rsa_check": mrr_inspect_swap_rsa_check(patched, profile=manifest["sw"]),
            }

        def done(res: dict[str, Any]) -> None:
            if not self._callback_valid(gen):
                return
            if self._offline_mode:
                if isinstance(res.get("cflash_swap_rsa_check"), dict):
                    self._cflash_swap_rsa_check = dict(res["cflash_swap_rsa_check"])
                self._offline_cflash_path = Path(str(res["out_path"]))
            self._expanded_sections.add("swap_rsa")
            self.note.emit(
                tr("ui.mrr.swap_rsa_check_file_patched_note", out_path=res["out_path"])
            )
            self.refresh()

        self.runner.run_task(tr("ui.mrr.swap_rsa_check_label"), task, on_success=done)

    def action_issue_mrr_fsc(self) -> None:
        """Open MrrFscDialog, build a signed or zero-signature `11 02` / `11 07` SWaP FSC string, save `.fsc`, and display HEX."""
        swap_cfg = self._profile.get("swap_config") or {}
        gen = int(swap_cfg.get("generation") or (1 if self._profile.get("mcu") == "MPC5674K" else 2))
        default_zero = self._cflash_swap_rsa_check.get("state") == "rsa_disabled"
        dlg = MrrFscDialog(
            vcrn=self._prefilled_mrr_vcrn_hex(),
            vin=str(self._passport.get("vin") or ""),
            generation=gen,
            key_path=self._key_file,
            zero_signature=default_zero,
            parent=self,
        )
        if not run_dialog(dlg):
            return
        zero_sig = dlg.zero_signature
        key_path = dlg.key_path
        fecs = dlg.selected_fecs
        vcrn = dlg.vcrn
        vin = dlg.vin
        if (not zero_sig and key_path is None) or not fecs or len(vcrn) != 5:
            return

        base_folder = self._offline_cflash_path.parent if self._offline_cflash_path else self.conn.out_dir
        sig_suffix = "_ZERO" if zero_sig else ""
        fname = (
            f"FSC_MRR_{fecs[0]:08X}{sig_suffix}.fsc"
            if len(fecs) == 1
            else f"FSC_MRR_MULTI_{len(fecs)}FEC_{vcrn.hex().upper()}{sig_suffix}.fsc"
        )
        out_file = base_folder / fname

        def task(rep: Any) -> bytes:
            if zero_sig:
                fsc = mrr_build_signed_swap_fsc(fecs, vcrn, vin, zero_signature=True)
            else:
                assert key_path is not None
                modulus, d_int = load_rsa1024_key_material(key_path)
                if d_int is None:
                    raise ValueError(tr("ui.ecu.file_has_no_private_key_part_nothing"))
                fsc = mrr_build_signed_swap_fsc(fecs, vcrn, vin, modulus, d_int)
            out_file.parent.mkdir(parents=True, exist_ok=True)
            out_file.write_bytes(fsc)
            rep.success(tr("ui.ecu.saved_out_file", out_file=out_file))
            return fsc

        sess_gen = self._session_gen

        def done(fsc: bytes) -> None:
            if not self._callback_valid(sess_gen):
                return
            if not zero_sig and key_path is not None:
                self._key_file = key_path
            hex_str = fsc.hex().upper()
            uds_write_cmd = f"2E3C01{hex_str}"
            fec_list_txt = ", ".join(f"0x{c:08X}" for c in fecs)
            fmt_tag = "11 02 (171 B)" if len(fecs) == 1 else f"11 07 ({len(fsc)} B, {len(fecs)} FeCs)"
            body_text = (
                f"# {out_file} [{fmt_tag} · {fec_list_txt}]\n"
                f"{hex_str}\n\n"
                f"# UDS WriteDataByIdentifier DID 0x3C01\n"
                f"{uds_write_cmd}"
            )
            holder: list[TextResultDialog] = []

            def copy_hex() -> None:
                self._copy_text(hex_str, "SWaP Activation HEX")

            def to_terminal() -> None:
                holder[0].accept()
                self.open_terminal_requested.emit("mrr")

            dlg_res = TextResultDialog(
                self,
                tr("ui.mrr.swap_fsc_ready_title"),
                body_text,
                tr("ui.mrr.swap_fsc_ready_subtitle"),
                actions=(
                    button(tr("ui.mrr.copy_swap_hex_btn"), "PrimaryBtn", slot=copy_hex),
                    button(tr("common.open_can_terminal"), slot=to_terminal),
                ),
            )
            holder.append(dlg_res)
            run_dialog(dlg_res)

        label_fecs = f"{fecs[0]:08X}" if len(fecs) == 1 else f"{len(fecs)} FeCs"
        self.runner.run_task(
            tr("ui.ecu.signing_certificate_fec", fec=label_fecs),
            task,
            on_success=lambda fsc: QTimer.singleShot(0, lambda: done(fsc)),
        )
