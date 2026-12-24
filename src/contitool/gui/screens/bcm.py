"""Working screen for VAG MQB 09 BCM / J519 (Continental MPC5607B): KS (IKA/GFA) read/write and WFS Ch 3 FFB adaptation."""

from __future__ import annotations

import hashlib
import json
import secrets as _py_secrets
from collections.abc import Callable
from pathlib import Path
from typing import Any

from PySide6.QtCore import Qt, QTimer, Signal
from PySide6.QtGui import QGuiApplication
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
    QSizePolicy,
    QSpinBox,
    QVBoxLayout,
    QWidget,
)
from shiboken6 import isValid as _qt_valid

from contitool.can.bcm import (
    can_bcm_adapt_ffb,
    can_bcm_adapt_ffb_from_cluster,
    can_bcm_clear_dtcs,
    can_bcm_read_all,
    can_bcm_read_gfa,
    can_bcm_read_keys,
    can_bcm_read_nvm_backup,
    can_bcm_repair_nvm_and_b2000,
    can_bcm_status,
    can_bcm_write_keys,
    can_bcm_write_nvm_backup,
)
from contitool.can.ecus import DiscoveredEcu, can_uds_read_dtc
from contitool.core.bcm import (
    BCM_DATASET_NVM_IDS,
    BCM_FREQUENCIES,
    BCM_UDS_RX_ID,
    BCM_UDS_TX_ID,
    bcm_derive_k_ffb,
    bcm_detect_profile,
    bcm_extract_cluster_ffb_material,
    bcm_is_b2000_or_checksum_dtc,
    bcm_merge_cluster_and_bcm_ffb_keys,
    bcm_parse_nvm_backup_payload,
    bcm_support_info,
)
from contitool.core.fpke import is_fpke_dflash
from contitool.core.kombi import is_kombi_dflash
from contitool.gui.connection import CanConnection, ensure_ready
from contitool.gui.diagnostics import confirmed_dtcs
from contitool.gui.theme import mono_font, set_tone
from contitool.gui.widgets.commands import CommandMenu
from contitool.gui.widgets.fault_table import fault_summary, fault_table
from contitool.gui.widgets.fields import WrappingComboBox, field_box, ledger_row
from contitool.gui.widgets.labels import WrapCheckBox
from contitool.gui.widgets.page import (
    Callout,
    Dialog,
    Section,
    button,
    clear_layout,
    copy_button,
    divider,
    group_label,
    hint,
    run_dialog,
    set_pill,
    status_readout,
)
from contitool.gui.widgets.unit_screen import UnitScreen
from contitool.gui.worker import OperationRunner
from contitool.i18n import subscribe_lang_change, tr

BCM_GROUPS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("main", ("cp_keys", "ffb")),
    ("service", ("status", "dtc")),
)


class BcmReadKeysDialog(Dialog):
    """Confirmation dialog shown before keyless WFS Ch 3 + XCP extraction of IKA / GFA on 09 BCM."""

    def __init__(
        self,
        *,
        include_ika: bool = True,
        via_gateway: bool = False,
        status: dict[str, Any] | None = None,
        parent: QWidget | None = None,
    ) -> None:
        title = (
            tr("ui.bcm.read_ika_gfa_keys")
            if include_ika
            else tr("ui.bcm.read_gfa_group_key")
        )
        subtitle = tr("ui.bcm.reading_cp_keys_via_wfs_ch_3")
        super().__init__(parent, title, subtitle, width=620)
        self.body.setSpacing(8)

        st = status or {}
        slots = st.get("ffb_slots") or []
        pop_count = sum(1 for s in slots if s.get("populated")) or int(st.get("ffb_learned_count") or 0)

        if include_ika:
            what_text = tr("ui.bcm.what_contitool_will_do_extract_gfa_ika")
        else:
            what_text = tr("ui.bcm.what_contitool_will_do_extract_vehicle_group")
        what_lbl = hint(what_text)
        what_lbl.setTextFormat(Qt.TextFormat.RichText)
        self.body.addWidget(what_lbl)

        cp_warn = Callout("warn")
        cp_warn.label.setText(
            tr("ui.bcm.component_protection_safe_cp_bench_without_19")
        )
        self.body.addWidget(cp_warn)

        ffb_info = Callout("info")
        if pop_count > 0:
            ffb_info.label.setText(
                tr("ui.bcm.ffb_remote_keys_pop_count_learned_command", pop_count=pop_count)
            )
        else:
            ffb_info.label.setText(
                tr("ui.bcm.ffb_remote_keys_if_any_remote_keys")
            )
        self.body.addWidget(ffb_info)

        if via_gateway:
            gw_warn = Callout("warn")
            gw_warn.label.setText(
                tr("ui.bcm.vehicle_operation_via_j533_gateway_ram_bridge")
            )
            self.body.addWidget(gw_warn)

        ok_lbl = tr("ui.bcm.read_ika_gfa") if include_ika else tr("ui.bcm.read_gfa")
        self.btn_ok = button(ok_lbl, "PrimaryBtn", slot=self.accept)
        self.finish(ok=self.btn_ok)


class BcmRepairNvmDialog(Dialog):
    """Options dialog for recalculating `09 BCM` FEE NvM CRCs (`UDS 3D 12`) and clearing `B2000xx` (`10 4F` + `14 FF FF FF`)."""

    def __init__(
        self,
        *,
        cp_active: bool = False,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(
            parent,
            tr("ui.bcm.repair_nvm_b2000_title"),
            tr("ui.bcm.repair_nvm_b2000_subtitle"),
            width=620,
        )
        self.body.setSpacing(8)

        info_box = Callout("info")
        info_box.label.setText(tr("ui.bcm.repair_nvm_b2000_desc"))
        self.body.addWidget(info_box)

        self.chk_all_nvm = WrapCheckBox(tr("ui.bcm.repair_all_nvm_chk"))
        self.chk_all_nvm.setChecked(False)
        self.body.addWidget(self.chk_all_nvm)

        self.chk_reset_cp = WrapCheckBox(tr("ui.bcm.repair_reset_cp_counter_chk"))
        self.chk_reset_cp.setChecked(bool(cp_active))
        self.body.addWidget(self.chk_reset_cp)

        self.chk_hard_reset = WrapCheckBox(tr("ui.bcm.hard_reset_bcm_after_write_uds_11"))
        self.chk_hard_reset.setChecked(True)
        self.body.addWidget(self.chk_hard_reset)

        self.btn_ok = button(tr("ui.bcm.repair_nvm_b2000_run_btn"), "PrimaryBtn", slot=self.accept)
        self.finish(ok=self.btn_ok)


class BcmWriteNvmDialog(Dialog):
    """Options dialog for writing a `bcm_nvm_backup.json` / `bcm_nvm_logical.bin` backup or dataset via `UDS 3D 12`."""

    def __init__(
        self,
        file_path: Path,
        *,
        block_count: int,
        dataset_count: int,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(
            parent,
            tr("ui.bcm.restore_nvm_3d_12_title"),
            file_path.name,
            width=620,
        )
        self.body.setSpacing(8)

        info_box = Callout("info")
        info_box.label.setText(
            tr(
                "ui.bcm.restore_nvm_3d_12_summary",
                block_count=block_count,
                dataset_count=dataset_count,
            )
        )
        self.body.addWidget(info_box)

        self.chk_only_datasets = WrapCheckBox(
            tr("ui.bcm.write_nvm_only_datasets_chk", dataset_count=dataset_count)
        )
        self.chk_only_datasets.setChecked(False)
        self.chk_only_datasets.setEnabled(dataset_count > 0)
        self.body.addWidget(self.chk_only_datasets)

        self.chk_keep_ffb = WrapCheckBox(tr("ui.bcm.write_nvm_keep_ffb_chk"))
        self.chk_keep_ffb.setChecked(True)
        self.body.addWidget(self.chk_keep_ffb)

        self.chk_hard_reset = WrapCheckBox(tr("ui.bcm.hard_reset_bcm_after_write_uds_11"))
        self.chk_hard_reset.setChecked(True)
        self.body.addWidget(self.chk_hard_reset)

        self.btn_ok = button(tr("ui.bcm.restore_nvm_3d_12_run_btn"), "PrimaryBtn", slot=self.accept)
        self.finish(ok=self.btn_ok)


def _bcm_nav_title(key: str) -> str:
    return {
        "cp_keys": tr("common.component_protection"),
        "ffb": tr("ui.bcm.ffb_remote_keys"),
        "status": tr("common.passport_status"),
        "dtc": tr("common.fault_codes_dtc"),
    }[key]


class BcmScreen(UnitScreen):
    """Unified workspace for 09 BCM / J519 matching EcuScreen (19 J533) and FpkeScreen (17 FPK_E)."""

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
        self._adapter = (conn.port, conn.interface)
        self._is_open = False
        self._session_gen: int = 0
        self._via_gateway = False
        self._gateway_bridge = False
        self._gateway_channel = 0
        self._passport: dict[str, Any] = {}
        self._status: dict[str, Any] = {}
        self._profile: dict[str, Any] = bcm_detect_profile()
        self._profile_override: str = ""  # "", "ea_0511", "dd_0273"
        self._ika_hex: str = ""
        self._ika_virgin: bool = False
        self._gfa_hex: str = ""
        self._gfa_virgin: bool = False
        self._k_ffb_hex: str = ""
        self._last_report_path: str = ""
        self._cluster_material: dict[str, Any] | None = None
        self._cluster_source_manual: bool = False
        self._cluster_source_digest: tuple[bytes, bytes | None] | None = None
        self._ffb_drafts_dirty: bool = False
        self._dtcs: list[dict[str, Any]] | None = None
        self._key = "cp_keys"

        # Persistent form drafts across page re-renders (None = inherit from live/cluster state; "" = explicitly cleared)
        self._draft_cur_ika: str | None = None
        self._draft_new_ika: str = ""
        self._draft_new_gfa: str | None = None
        self._draft_write_reset: bool = True
        self._draft_ffb_gfa: str | None = None
        self._draft_ffb_kc: str | None = None
        self._draft_ffb_kffb: str | None = None
        self._draft_ffb_freq: int = 0x03
        self._draft_sync_gfa: bool = False
        self._draft_ffb_rows: list[dict[str, Any]] = [
            {"enabled": idx == 1, "serial": "", "counter": 0, "source": "manual"}
            for idx in range(1, 8)
        ]

        self._build_workspace("09", BCM_GROUPS, self._workspace_actions())

        self.conn.changed.connect(self._on_conn_or_busy)
        self.runner.busy_changed.connect(lambda _b: self._on_conn_or_busy(check_adapter=False))
        self._unsub = subscribe_lang_change(lambda _l: self.refresh())
        self.destroyed.connect(lambda *_a, u=self._unsub: u())
        self.select("cp_keys")
        self.refresh()

    # ────────────────────────────── Public State API ──────────────────────────────

    @property
    def is_open(self) -> bool:
        return self._is_open

    @property
    def part_number(self) -> str:
        return (
            self._passport.get("part_number")
            or self._passport.get("hw_part_number")
            or "5Q0937084"
        )

    @property
    def via_gateway(self) -> bool:
        return self._via_gateway

    @property
    def gateway_bridge(self) -> bool:
        return self._gateway_bridge

    @property
    def gateway_channel(self) -> int:
        return self._gateway_channel

    def select(self, key: str) -> None:
        if key in self._nav_items:
            self.nav.setCurrentItem(self._nav_items[key])

    def _reset_session_state(self) -> None:
        self._session_gen += 1
        self._passport = {}
        self._status = {}
        self._dtcs = None
        self._ika_hex = ""
        self._ika_virgin = False
        self._gfa_hex = ""
        self._gfa_virgin = False
        self._k_ffb_hex = ""
        self._last_report_path = ""
        self._profile_override = ""
        self._profile = bcm_detect_profile()
        self._via_gateway = False
        self._gateway_bridge = False
        self._gateway_channel = 0
        self._cluster_material = None
        self._cluster_source_manual = False
        self._cluster_source_digest = None
        self._ffb_drafts_dirty = False
        self._kffb_manual_override = False
        self._updating_kffb_from_kc = False
        self._draft_cur_ika = None
        self._draft_new_ika = ""
        self._draft_new_gfa = None
        self._draft_write_reset = True
        self._draft_ffb_gfa = None
        self._draft_ffb_kc = None
        self._draft_ffb_kffb = None
        self._draft_ffb_freq = 0x03
        self._draft_sync_gfa = False
        self._draft_ffb_rows = [
            {"enabled": idx == 1, "serial": "", "counter": 0, "source": "manual"}
            for idx in range(1, 8)
        ]

    def open_from_discovered(
        self,
        ecu: DiscoveredEcu | None = None,
        *,
        via_gateway: bool = False,
        gateway_bridge: bool = False,
        gateway_channel: int = 0,
        auto_read: bool = True,
    ) -> None:
        """Open the 09 BCM workspace from a bus scan `DiscoveredEcu` and immediately read all BCM data."""
        self._reset_session_state()
        self._is_open = True
        if ecu is not None:
            self._via_gateway = bool(ecu.via_gateway)
            self._gateway_bridge = bool(ecu.bridge_available)
            self._gateway_channel = 0 if ecu.gateway_channel is None else int(ecu.gateway_channel)
            self._passport = {
                "part_number": ecu.part_number,
                "sw_version": ecu.sw_version,
                "hw_part_number": ecu.hw_number,
                "hw_version": ecu.hw_version,
                "fazit": ecu.fazit,
                "system_name": ecu.system_name,
                "vin": ecu.vin,
            }
            self._profile = bcm_detect_profile(self._passport, sw_profile=self._profile_override or None)
        else:
            self._via_gateway = bool(via_gateway)
            self._gateway_bridge = bool(gateway_bridge)
            self._gateway_channel = int(gateway_channel)
        self._sync_cluster_material_if_available(silent=True)
        self.select(self._key)
        self.refresh()
        self.changed.emit()
        if auto_read and self.conn.ready and not self.conn.busy_reason() and not self.runner.is_busy:
            gen = self._session_gen
            QTimer.singleShot(
                0,
                lambda g=gen: _qt_valid(self) and self._is_open and self._session_gen == g and self.action_read_all(),
            )

    def open_from_read_result(
        self,
        res: dict[str, Any],
        *,
        gateway_bridge: bool = False,
        gateway_channel: int = 0,
    ) -> None:
        """Open the 09 BCM workspace on its first page populated from `can_bcm_read_all()`."""
        self._reset_session_state()
        self._is_open = True
        self._via_gateway = bool(res.get("via_gateway", False))
        self._gateway_bridge = bool(gateway_bridge or res.get("gateway_bridged", False))
        self._gateway_channel = int(gateway_channel)
        self._key = "cp_keys"
        self.select("cp_keys")
        self._sync_cluster_material_if_available(silent=True)
        self._on_all_read(res, expected_gen=self._session_gen)

    def close_bcm(self) -> None:
        self._is_open = False
        self._reset_session_state()
        self.changed.emit()

    def set_routing(self, *, via_gateway: bool, gateway_bridge: bool, gateway_channel: int = 0) -> None:
        if (self._via_gateway, self._gateway_bridge, self._gateway_channel) != (
            bool(via_gateway), bool(gateway_bridge), int(gateway_channel)
        ):
            self._session_gen += 1
        self._via_gateway = bool(via_gateway)
        self._gateway_bridge = bool(gateway_bridge)
        self._gateway_channel = int(gateway_channel)
        self.refresh()

    def _selected_sw_profile(self) -> str | None:
        return self._profile_override or None

    # ────────────────────────────── Layout Builders (Unified with EcuScreen & FpkeScreen) ──────────────────────────────

    def _workspace_actions(self) -> CommandMenu:
        return self._device_commands(
            self.action_read_all, self.action_export_keys_json, lambda: self.open_terminal_requested.emit("bcm")
        )

    # ────────────────────────────── Helpers Matching FpkeScreen ──────────────────────────────

    @staticmethod
    def _compact_section(sec: Section) -> Section:
        sec.head.setContentsMargins(14, 8, 14, 2)
        sec.body.setContentsMargins(14, 4, 14, 10)
        sec.body.setSpacing(8)
        return sec

    @staticmethod
    def _bind_hex_validator(ed: QLineEdit, badge: QLabel, expected_bytes: int, *, allow_empty: bool = True) -> None:
        def _check(txt: str) -> None:
            raw = "".join(txt.split()).replace("0x", "").replace("0X", "")
            if not raw:
                set_tone(ed, "")
                badge.setText(tr("common.empty") if allow_empty else f"0/{expected_bytes * 2}")
                set_tone(badge, "muted" if allow_empty else "err")
                badge.setVisible(True)
                return
            hex_ok = all(c in "0123456789abcdefABCDEF" for c in raw)
            exact = hex_ok and len(raw) == expected_bytes * 2
            set_tone(ed, "" if exact else "err")
            badge.setText(f"{len(raw) // 2}/{expected_bytes} B" if len(raw) % 2 == 0 else f"{len(raw)}/{expected_bytes * 2}")
            set_tone(badge, "ok" if exact else "err")
            badge.setVisible(True)

        ed.textChanged.connect(_check)
        _check(ed.text())

    def _copy_hex(self, hex_value: str, label: str) -> None:
        cleaned = hex_value.strip().upper()
        if not cleaned or cleaned == "—":
            return
        cb = QGuiApplication.clipboard()
        if cb is not None:
            cb.setText(cleaned)
            self.note.emit(tr("ui.ars4b.fields.copied_clipboard_label", label=label))

    # ────────────────────────────── Refresh & Rendering ──────────────────────────────

    def _on_conn_or_busy(self, *, check_adapter: bool = True) -> None:
        if not _qt_valid(self):
            return
        adapter = (self.conn.port, self.conn.interface)
        if check_adapter and adapter != self._adapter:
            self._session_gen += 1
        self._adapter = adapter
        if self._is_open:
            self.refresh()

    def refresh(self) -> None:
        if not _qt_valid(self):
            return
        self._discard_stale_cluster()
        self._refresh_identity()
        self._refresh_nav()
        self._render_page()

    # Keep aliases used by main_window / tests
    def _refresh_banner(self) -> None:
        self._refresh_identity()
        self._refresh_nav()

    def _render_current_page(self) -> None:
        self._render_page()

    def _refresh_identity(self) -> None:
        busy = self.runner.is_busy
        self.lbl_pn.setText(self.part_number)
        sys_txt = self._passport.get("system_name") or tr("ui.bcm.central_electrics_bcm_09")
        self.lbl_sys.set_path(sys_txt)

        if self._via_gateway:
            if self._gateway_bridge:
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
        else:
            self.pill_source.setText(tr("ui.bcm.direct_komfort_can"))
            set_tone(self.pill_source, "info")

        self.btn_poll_top.setText(tr("ui.bcm.poll_bcm"))
        self.btn_poll_top.setEnabled(not busy)
        self.btn_export_top.setText(tr("common.save_data_as_json"))
        self.btn_export_top.setEnabled(bool(self._ika_hex or self._gfa_hex or self._status))
        self.btn_term_top.setText(tr("common.open_can_terminal"))
        self.btn_term_top.setEnabled(not busy)
        self.btn_close_top.setEnabled(not busy)

        top_fields: list[tuple[str, str]] = []
        if self._passport.get("sw_version"):
            top_fields.append((tr("common.software"), str(self._passport["sw_version"])))
        hw_pn = self._passport.get("hw_part_number") or ""
        hw_v = self._passport.get("hw_version") or ""
        if hw_pn:
            top_fields.append((tr("common.hardware"), f"{hw_pn} / {hw_v}" if hw_v else hw_pn))
        if self._passport.get("fazit"):
            top_fields.append(("FAZIT", str(self._passport["fazit"])))
        if self._passport.get("vin"):
            top_fields.append(("VIN", str(self._passport["vin"])))
        prof_id = self._profile.get("id", "ea_0511")
        if self._passport and not self._profile.get("matched", True) and not self._profile_override:
            prof_short = tr("common.unverified")
        else:
            prof_short = {
                "ea_0511": "EA / SW 0511",
                "dg_0312": "DG / SW 0312",
                "dd_0273": "DD / SW 0273",
                "cq_0253": "CQ / SW 0253",
                "cg_0236": "CG / SW 0236",
                "bq_0212": "BQ / SW 0212",
                "bl_0175": "BL / SW 0173/0175",
                "ac_0137": "AC / SW 0137",
                "s_0112": "S / SW 0112",
            }.get(prof_id, prof_id)
        top_fields.append((tr("ui.bcm.ram_profile"), prof_short))
        if self._status.get("rf_0a65_hex"):
            top_fields.append((tr("ui.bcm.ffb_rf"), str(self._status.get("freq_label") or "—")))
        else:
            top_fields.append(("CAN UDS", "0x70E → 0x778"))

        self._set_passport(top_fields)

    def _refresh_nav(self) -> None:
        self._group_labels["main"].setText(tr("common.main"))
        self._group_labels["service"].setText(tr("common.service"))

        for key, nav_row in self.nav_rows.items():
            nav_row.lbl_name.setText(_bcm_nav_title(key))
            nav_row.set_active(key == self._key)

        # CP / Keys status pill
        if self._status.get("cp_active_fault"):
            set_pill(self.nav_rows["cp_keys"].pill, "SAFE CP", "err")
        elif self._ika_hex and self._gfa_hex:
            set_pill(self.nav_rows["cp_keys"].pill, "IKA + GFA", "ok")
        elif self._gfa_hex:
            set_pill(self.nav_rows["cp_keys"].pill, "GFA", "info")
        elif self._ika_virgin or self._status.get("ika_virgin"):
            set_pill(self.nav_rows["cp_keys"].pill, tr("common.virgin"), "warn")
        else:
            set_pill(self.nav_rows["cp_keys"].pill, "—", "muted")

        # FFB status pill
        slots = self._status.get("ffb_slots") or []
        pop_slots = sum(1 for s in slots if s.get("populated"))
        learned = self._status.get("ffb_learned_count")
        eff_learned = pop_slots if (slots and (learned is None or pop_slots > 0)) else learned
        if eff_learned is not None:
            set_pill(
                self.nav_rows["ffb"].pill,
                tr("ui.bcm.eff_learned_keys", eff_learned=eff_learned),
                "ok" if eff_learned else "muted",
            )
        elif self._cluster_material and self._cluster_material.get("kc_hex"):
            set_pill(self.nav_rows["ffb"].pill, "17 FPK_E", "info")
        else:
            set_pill(self.nav_rows["ffb"].pill, "—", "muted")

        # Status pill
        cp_cnt = self._status.get("cp_mismatch_counter")
        if cp_cnt is not None:
            if self._status.get("cp_active_fault"):
                set_pill(self.nav_rows["status"].pill, f"03DE={cp_cnt}", "err")
            else:
                set_pill(self.nav_rows["status"].pill, tr("common.ok_3"), "ok")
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

        # Bottom ledger (matching EcuScreen / FpkeScreen NavDumps)
        self.ledger_title.setText(tr("ui.bcm.09_bcm_data"))
        clear_layout(self.ledger)
        self.ledger.addWidget(
            ledger_row(
                "IKA (00BE)",
                tr("common.read") if self._ika_hex else tr("common.none"),
                "ok" if self._ika_hex else "muted",
                self._ika_hex.upper() if self._ika_hex else "",
            )
        )
        self.ledger.addWidget(
            ledger_row(
                "GFA (00BD)",
                tr("common.read") if self._gfa_hex else tr("common.none"),
                "ok" if self._gfa_hex else "muted",
                self._gfa_hex.upper() if self._gfa_hex else "",
            )
        )
        rf_lbl = str(self._status.get("freq_label") or tr("ui.bcm.not_polled"))
        self.ledger.addWidget(
            ledger_row(
                tr("ui.bcm.ffb_freq"),
                rf_lbl,
                "info" if self._status.get("rf_0a65_hex") else "muted",
            )
        )
        has_cluster = bool(self._cluster_material and self._cluster_material.get("kc_hex"))
        self.ledger.addWidget(
            ledger_row(
                tr("ui.bcm.17_cluster"),
                tr("ui.bcm.loaded") if has_cluster else tr("common.not_open"),
                "ok" if has_cluster else "muted",
            )
        )

    def _render_page(self) -> None:
        page, lay = self._new_page()

        head_row = QHBoxLayout()
        head_row.setContentsMargins(0, 0, 0, 0)
        head_row.setSpacing(8)
        title = QLabel(_bcm_nav_title(self._key))
        title.setObjectName("PageTitle")
        head_row.addWidget(title)
        head_row.addStretch(1)

        if self._key == "ffb":
            btn_open_17 = button(
                tr("common.open_17_fpk_e"),
                "InlineBtn",
                slot=lambda: self._sync_cluster_material_if_available(silent=False, force=True),
            )
            btn_file_17 = button(
                tr("common.load_dflash_bin"),
                "InlineBtn",
                slot=self.action_load_cluster_dflash_file,
            )
            head_row.addWidget(btn_open_17)
            head_row.addWidget(btn_file_17)
        elif self._key == "status":
            lbl_p = QLabel(tr("ui.bcm.ram_profile_2"))
            lbl_p.setObjectName("Hint")
            self.cmb_profile = QComboBox()
            self.cmb_profile.setMinimumWidth(220)
            self.cmb_profile.addItem(tr("ui.bcm.auto_profile"), "")
            automatic_profiles = tr("ui.bcm.auto_0112_0137_0173_0175_0212_0273")
            self.cmb_profile.setItemData(0, automatic_profiles, Qt.ItemDataRole.ToolTipRole)
            self.cmb_profile.setToolTip(automatic_profiles)
            self.cmb_profile.addItem("EA / BH — SW 0511", "ea_0511")
            self.cmb_profile.addItem("DG / DH — SW 0312", "dg_0312")
            self.cmb_profile.addItem("DD / CG — SW 0273", "dd_0273")
            self.cmb_profile.addItem("CQ / BN — SW 0253", "cq_0253")
            self.cmb_profile.addItem("CG / CE — SW 0236", "cg_0236")
            self.cmb_profile.addItem("BQ / BC — SW 0212", "bq_0212")
            self.cmb_profile.addItem("BL / CJ — SW 0173 / 0175", "bl_0175")
            self.cmb_profile.addItem("AC / BD / F — SW 0137", "ac_0137")
            self.cmb_profile.addItem("S / N / J / E — SW 0112", "s_0112")
            idx_p = self.cmb_profile.findData(self._profile_override)
            if idx_p >= 0:
                self.cmb_profile.setCurrentIndex(idx_p)
            self.cmb_profile.currentIndexChanged.connect(self._on_profile_changed)
            head_row.addWidget(lbl_p)
            head_row.addWidget(self.cmb_profile)

        lay.addLayout(head_row)

        sup_info = bcm_support_info(self._passport)
        if sup_info["warning"]:
            sup_box = Callout("warn")
            msg = sup_info["warning"]
            if self._profile_override:
                msg += " " + tr(
                    "ui.bcm.manual_ram_profile_override_active_profile_override",
                    profile_override=self._profile_override,
                )
            sup_box.label.setText(msg)
            lay.addWidget(sup_box)

        if self._key == "cp_keys":
            self._build_cp_keys_page(lay)
        elif self._key == "ffb":
            self._build_ffb_page(lay)
        elif self._key == "status":
            self._build_status_page(lay)
        elif self._key == "dtc":
            self._build_dtc_page(lay)

        lay.addStretch(1)
        old_page = self.page_area.takeWidget()
        self.page_area.setWidget(page)
        if old_page is not None:
            old_page.hide()
            old_page.setParent(self)
            old_page.deleteLater()

    def _on_profile_changed(self, _idx: int) -> None:
        val = str(self.cmb_profile.currentData() or "")
        if val != self._profile_override:
            self._session_gen += 1
        self._profile_override = val
        self._profile = bcm_detect_profile(self._passport, sw_profile=val or None)
        self._refresh_identity()
        self._render_page()

    # ────────────────────────────── Page 1: Component Protection (IKA / GFA) ──────────────────────────────

    def _bridge_blocked_tip(self) -> str:
        return tr("ui.bcm.requires_direct_komfort_can_connection_continental")

    def _build_cp_keys_page(self, lay: QVBoxLayout) -> None:
        busy = self.runner.is_busy
        bridge_blocked = self._via_gateway and not self._gateway_bridge

        # Card 1: Read keys via WFS Ch 3 + XCP (zero flash writes)
        sec_read = self._compact_section(Section())
        sec_read.set_text(
            tr("ui.bcm.read_ika_gfa_keys_wfs_ch_3"),
            tr("ui.bcm.extracts_gfa_ika_keys_bcm_sram_zero"),
        )
        cp_cnt = self._status.get("cp_mismatch_counter")
        is_ika_virgin = bool(self._ika_virgin or self._status.get("ika_virgin"))
        if self._status.get("cp_active_fault"):
            st_txt, st_tone = tr("ui.bcm.safe_cp_03de_cp_cnt", cp_cnt=cp_cnt), "err"
        elif self._ika_hex and self._gfa_hex:
            st_txt, st_tone = tr("ui.bcm.ika_gfa_read"), "ok"
        elif self._ika_hex and self._gfa_virgin:
            st_txt, st_tone = tr("ui.bcm.virgin_ika_read"), "warn"
        elif is_ika_virgin and not self._ika_hex:
            st_txt, st_tone = tr("ui.bcm.virgin_factory"), "warn"
        elif self._gfa_hex:
            st_txt, st_tone = tr("ui.bcm.gfa_read"), "info"
        else:
            st_txt, st_tone = tr("common.not_read_yet"), "muted"
        sec_read.head.addWidget(status_readout(st_txt, st_tone), 0, Qt.AlignmentFlag.AlignVCenter)

        self.ed_read_ika = QLineEdit(self._ika_hex.upper())
        self.ed_read_ika.setFont(mono_font(12, bold=True))
        self.ed_read_ika.setReadOnly(True)
        self.ed_read_ika.setCursorPosition(0)
        self.ed_read_ika.setPlaceholderText(
            tr("ui.bcm.ika_virgin_shadow_flash_protected")
            if is_ika_virgin and not self._ika_hex
            else tr("ui.bcm.click_read_ika_gfa")
        )
        btn_cp_ika = copy_button(slot=lambda: self._copy_hex(self.ed_read_ika.text(), "IKA"))
        c_ika, _ = field_box(
            tr("ui.bcm.individual_key_ika_16_b_did_0x00be"),
            self.ed_read_ika,
            badge_text="16 B" if self._ika_hex else ("VIRGIN" if is_ika_virgin else ""),
            badge_tone="ok" if self._ika_hex else ("warn" if is_ika_virgin else "muted"),
            trailing=(btn_cp_ika,),
            tip=f"RAM working IKA @ 0x{int(self._profile['ika_working_addr']):08X}",
        )
        sec_read.body.addWidget(c_ika)

        self.ed_read_gfa = QLineEdit(self._gfa_hex.upper())
        self.ed_read_gfa.setFont(mono_font(12))
        self.ed_read_gfa.setReadOnly(True)
        self.ed_read_gfa.setCursorPosition(0)
        self.ed_read_gfa.setPlaceholderText(
            tr("ui.bcm.gfa_not_programmed_virgin")
            if self._gfa_virgin and not self._gfa_hex
            else tr("ui.bcm.click_read_ika_gfa_gfa_only")
        )
        btn_cp_gfa = copy_button(slot=lambda: self._copy_hex(self.ed_read_gfa.text(), "GFA"))
        c_gfa, _ = field_box(
            tr("ui.bcm.vehicle_group_key_gfa_16_b_did"),
            self.ed_read_gfa,
            badge_text="16 B" if self._gfa_hex else ("VIRGIN" if self._gfa_virgin else ""),
            badge_tone="ok" if self._gfa_hex else ("warn" if self._gfa_virgin else "muted"),
            trailing=(btn_cp_gfa,),
            tip=f"RAM AES GFA buf @ 0x{int(self._profile['gfa_aes_buf']):08X}",
        )
        sec_read.body.addWidget(c_gfa)

        self.ed_read_kffb = QLineEdit(self._k_ffb_hex.upper())
        self.ed_read_kffb.setFont(mono_font(12))
        self.ed_read_kffb.setReadOnly(True)
        self.ed_read_kffb.setCursorPosition(0)
        self.ed_read_kffb.setPlaceholderText(tr("ui.bcm.read_automatically_during_ika_gfa_extraction"))
        btn_cp_kffb = copy_button(slot=lambda: self._copy_hex(self.ed_read_kffb.text(), "K_ffb"))
        c_kffb, _ = field_box(
            tr("ui.bcm.ffb_channel_secret_k_ffb_16_b"),
            self.ed_read_kffb,
            badge_text="16 B" if self._k_ffb_hex else "",
            badge_tone="ok" if self._k_ffb_hex else "muted",
            trailing=(btn_cp_kffb,),
            tip=tr("ui.bcm.full_16_byte_ffb_remote_key_secret"),
        )
        sec_read.body.addWidget(c_kffb)

        btn_read_both = button(tr("ui.bcm.read_ika_gfa"), "PrimaryBtn", slot=self.action_read_keys)
        btn_read_gfa = button(tr("ui.bcm.gfa_only_job_5"), slot=self.action_read_gfa)
        bridge_tip = self._bridge_blocked_tip() if bridge_blocked else ""
        for b in (btn_read_both, btn_read_gfa):
            b.setEnabled(not busy and not bridge_blocked)
            b.setToolTip(bridge_tip)
            b.setCursor(Qt.CursorShape.PointingHandCursor)
        sec_read.add_footer(btn_read_both, btn_read_gfa)
        lay.addWidget(sec_read)

        # Card 2: Standard UDS write (22 02F9 -> 2E 00BE / 2E 00BD)
        sec_write = self._compact_section(Section())
        sec_write.set_text(
            tr("ui.bcm.write_keys_over_uds_2e_00be_2e"),
            tr("ui.bcm.standard_odis_container_over_uds_0x70e_0x778"),
        )

        from contitool.core.bcm import BCM_CONTINENTAL_VIRGIN_IKA

        cur_ika_val = (self._draft_cur_ika if self._draft_cur_ika is not None else self._ika_hex).upper()
        self.ed_write_cur_ika = QLineEdit(cur_ika_val)
        self.ed_write_cur_ika.setFont(mono_font(12))
        self.ed_write_cur_ika.setPlaceholderText(
            tr("ui.bcm.enter_virgin_ika_shadow_or_test_vag")
            if is_ika_virgin and not self._ika_hex
            else "32 HEX (16 B)"
        )
        self.ed_write_cur_ika.textChanged.connect(lambda t: setattr(self, "_draft_cur_ika", t))
        cur_ika_trailing: tuple[Any, ...] = ()
        self.btn_fill_vag_virgin_ika: Any = None
        if is_ika_virgin:
            btn_vag_virgin = button(
                tr("ui.bcm.vag_virgin_ika_btn"),
                "InlineBtn",
                slot=lambda: self.ed_write_cur_ika.setText(BCM_CONTINENTAL_VIRGIN_IKA.hex().upper()),
            )
            btn_vag_virgin.setToolTip(tr("ui.bcm.vag_virgin_ika_btn_tip"))
            self.btn_fill_vag_virgin_ika = btn_vag_virgin
            cur_ika_trailing = (btn_vag_virgin,)
        c_cur, b_cur = field_box(
            tr("ui.bcm.current_bcm_ika_encrypts_container"),
            self.ed_write_cur_ika,
            trailing=cur_ika_trailing,
            tip=tr("ui.bcm.current_working_ika_bcm_used_authenticate_2e"),
        )
        self._bind_hex_validator(self.ed_write_cur_ika, b_cur, 16, allow_empty=False)
        sec_write.body.addWidget(c_cur)

        self.ed_write_new_ika = QLineEdit(self._draft_new_ika.upper())
        self.ed_write_new_ika.setFont(mono_font(12))
        self.ed_write_new_ika.setPlaceholderText(tr("common.blank_keep_current_ika_write_gfa_only"))
        self.ed_write_new_ika.textChanged.connect(lambda t: setattr(self, "_draft_new_ika", t))
        btn_gen_ika = button(
            tr("common.generate"),
            "InlineBtn",
            slot=lambda: self.ed_write_new_ika.setText(_py_secrets.token_hex(16).upper()),
        )
        btn_same_ika = button(
            tr("common.current_ika"),
            "InlineBtn",
            slot=lambda: self.ed_write_new_ika.setText(self.ed_write_cur_ika.text().strip()),
        )
        new_ika_trailing: tuple[Any, ...] = (btn_gen_ika,) if is_ika_virgin else (btn_gen_ika, btn_same_ika)
        c_new_ika, b_new_ika = field_box(
            tr("common.new_ika_did_0x00be_optional"),
            self.ed_write_new_ika,
            trailing=new_ika_trailing,
            tip=tr("ui.bcm.writing_2e_00be_erases_gfa_ff_16"),
        )
        self._bind_hex_validator(self.ed_write_new_ika, b_new_ika, 16, allow_empty=True)
        sec_write.body.addWidget(c_new_ika)

        new_gfa_val = (self._draft_new_gfa if self._draft_new_gfa is not None else self._gfa_hex).upper()
        self.ed_write_new_gfa = QLineEdit(new_gfa_val)
        self.ed_write_new_gfa.setFont(mono_font(12))
        self.ed_write_new_gfa.setPlaceholderText("32 HEX (16 B)")
        self.ed_write_new_gfa.textChanged.connect(lambda t: setattr(self, "_draft_new_gfa", t))
        btn_gfa_17 = button(
            tr("common.17_fpk_e_1"),
            "InlineBtn",
            slot=self._fill_gfa_from_cluster,
        )
        c_new_gfa, b_new_gfa = field_box(
            tr("common.target_vehicle_gfa_did_0x00bd"),
            self.ed_write_new_gfa,
            trailing=(btn_gfa_17,),
            tip=tr("ui.bcm.vehicle_group_key_gfa_matches_slot_1"),
        )
        self._bind_hex_validator(self.ed_write_new_gfa, b_new_gfa, 16, allow_empty=True)
        sec_write.body.addWidget(c_new_gfa)

        self.chk_write_reset = QCheckBox(
            tr("ui.bcm.hard_reset_bcm_after_write_uds_11")
        )
        self.chk_write_reset.setChecked(self._draft_write_reset)
        self.chk_write_reset.toggled.connect(lambda v: setattr(self, "_draft_write_reset", bool(v)))
        sec_write.body.addWidget(self.chk_write_reset)

        note = Callout("warn" if is_ika_virgin else "info")
        note.label.setText(
            tr("ui.bcm.virgin_bcm_write_both_00be_00bd_callout")
            if is_ika_virgin
            else tr("ui.bcm.writing_new_ika_00be_clears_gfa_write")
        )
        sec_write.body.addWidget(note)

        self.btn_write_gfa = button(
            tr("common.write_gfa_00bd"),
            "" if is_ika_virgin else "PrimaryBtn",
            slot=lambda: self.action_write_keys(include_ika=False),
        )
        self.btn_write_both = button(
            tr("common.write_ika_gfa_00be_00bd"),
            "PrimaryBtn" if is_ika_virgin else "",
            slot=lambda: self.action_write_keys(include_ika=True),
        )
        for b in (self.btn_write_gfa, self.btn_write_both):
            b.setEnabled(not busy)
            b.setCursor(Qt.CursorShape.PointingHandCursor)
        sec_write.add_footer(self.btn_write_gfa, self.btn_write_both)
        self._secondary_section(lay, "write", sec_write)

    # ────────────────────────────── Page 2: FFB Remote Keys (WFS Ch 3) ──────────────────────────────

    def _build_ffb_page(self, lay: QVBoxLayout) -> None:
        busy = self.runner.is_busy
        bridge_blocked = self._via_gateway and not self._gateway_bridge
        bridge_tip = self._bridge_blocked_tip() if bridge_blocked else ""
        if not self._cluster_source_manual and (self._cluster_material is None or self._cluster_source_digest is not None):
            self._sync_cluster_material_if_available(silent=True)
        cm = self._cluster_material or {}
        st = self._status
        slots = st.get("ffb_slots") or []
        pop_slots = [s for s in slots if s.get("populated")]
        n_learned_1983 = st.get("ffb_learned_count")
        n_learned = len(pop_slots) if (slots and (n_learned_1983 is None or len(pop_slots) > 0)) else n_learned_1983
        freq_lbl = str(st.get("freq_label") or "")

        # Card 1: Unified pre-populated Channel 3 parameters & 7 FFB remote key slots
        sec_cfg = self._compact_section(Section())
        sec_cfg.set_text(
            tr("ui.bcm.ffb_remote_key_slots_1_7"),
            tr("ui.bcm.populated_automatically_09_bcm_open_17_fpk"),
        )
        if not st:
            sec_cfg.head.addWidget(status_readout(tr("ui.bcm.not_read_yet"), "muted"), 0, Qt.AlignmentFlag.AlignVCenter)
        elif n_learned:
            hdr_txt = tr("ui.bcm.learned_bcm_n_learned", n_learned=n_learned)
            if freq_lbl:
                hdr_txt += f" · {freq_lbl}"
            sec_cfg.head.addWidget(status_readout(hdr_txt, "ok"), 0, Qt.AlignmentFlag.AlignVCenter)
        else:
            hdr_txt = tr("ui.bcm.no_keys_bcm_0")
            if freq_lbl:
                hdr_txt += f" · {freq_lbl}"
            sec_cfg.head.addWidget(status_readout(hdr_txt, "warn"), 0, Qt.AlignmentFlag.AlignVCenter)

        # Row 1: GFA + Frequency
        r1 = QHBoxLayout()
        r1.setSpacing(10)
        cp_active = bool(st.get("cp_active"))
        gfa_fallback = "" if cp_active else (cm.get("gfa_hex") or "")
        gfa_val = (
            self._draft_ffb_gfa
            if self._draft_ffb_gfa is not None
            else (self._gfa_hex or gfa_fallback)
        ).upper()
        self.ed_ffb_gfa = QLineEdit(gfa_val)
        self.ed_ffb_gfa.setFont(mono_font(12))
        self.ed_ffb_gfa.setPlaceholderText(tr("ui.bcm.blank_auto_read_gfa_via_xcp"))
        self.ed_ffb_gfa.textChanged.connect(self._on_ffb_gfa_changed)
        c_fgfa, b_fgfa = field_box(tr("ui.bcm.09_bcm_gfa_16_b"), self.ed_ffb_gfa)
        self._bind_hex_validator(self.ed_ffb_gfa, b_fgfa, 16, allow_empty=True)

        self.cmb_ffb_freq = WrappingComboBox()
        self.cmb_ffb_freq.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self.cmb_ffb_freq.wheelEvent = lambda event: event.ignore()  # type: ignore[method-assign]
        for f_code, f_label in BCM_FREQUENCIES.items():
            disp_lbl = tr("ui.bcm.no_rf") if f_code == 0 else f_label
            self.cmb_ffb_freq.addItem(f"0x{f_code:02X} — {disp_lbl}", f_code)
        eff_freq = int(self._draft_ffb_freq)
        idx_f = self.cmb_ffb_freq.findData(eff_freq)
        if idx_f >= 0:
            self.cmb_ffb_freq.setCurrentIndex(idx_f)
        self._draft_ffb_freq = int(self.cmb_ffb_freq.currentData() if self.cmb_ffb_freq.currentData() is not None else 0x03)
        self.cmb_ffb_freq.currentIndexChanged.connect(self._on_ffb_freq_changed)
        c_freq, _ = field_box(tr("ui.bcm.frequency_did_0x0a65"), self.cmb_ffb_freq)
        r1.addWidget(c_fgfa, 2)
        r1.addWidget(c_freq, 1)
        sec_cfg.body.addLayout(r1)

        # Row 2: K_c + K_ffb
        r2 = QHBoxLayout()
        r2.setSpacing(10)
        kc_val = (self._draft_ffb_kc if self._draft_ffb_kc is not None else (cm.get("kc_hex") or "")).upper()
        self.ed_ffb_kc = QLineEdit(kc_val)
        self.ed_ffb_kc.setFont(mono_font(12))
        self.ed_ffb_kc.setPlaceholderText("32 HEX (EEL 0x68)")
        self.ed_ffb_kc.textChanged.connect(self._on_kc_text_changed)
        c_kc, b_kc = field_box(tr("ui.bcm.immo_master_key_k_c_17_fpk"), self.ed_ffb_kc)
        self._bind_hex_validator(self.ed_ffb_kc, b_kc, 16, allow_empty=True)

        kffb_val = (self._draft_ffb_kffb if self._draft_ffb_kffb is not None else (cm.get("k_ffb_hex") or "")).upper()
        self.ed_ffb_kffb = QLineEdit(kffb_val)
        self.ed_ffb_kffb.setFont(mono_font(12))
        self.ed_ffb_kffb.setPlaceholderText("AES_Kc(C16)")
        self.ed_ffb_kffb.textChanged.connect(self._on_ffb_kffb_changed)
        c_kffb, b_kffb = field_box(tr("ui.bcm.ffb_secret_k_ffb"), self.ed_ffb_kffb)
        self._bind_hex_validator(self.ed_ffb_kffb, b_kffb, 16, allow_empty=True)
        r2.addWidget(c_kc, 1)
        r2.addWidget(c_kffb, 1)
        sec_cfg.body.addLayout(r2)

        sec_cfg.body.addWidget(divider())

        if st and not pop_slots and not cm.get("kc_hex"):
            empty_callout = Callout("info")
            empty_callout.label.setText(
                tr(
                    "ui.bcm.no_ffb_remote_keys_currently_stored_09",
                    state=n_learned_1983 if n_learned_1983 is not None else 0,
                    freq_lbl=freq_lbl or '—',
                )
            )
            sec_cfg.body.addWidget(empty_callout)
        elif (
            cm.get("kc_hex")
            and cm.get("keys_source") == "none"
            and not any(bool(r.get("enabled")) and bool(str(r.get("serial") or "").strip()) for r in self._draft_ffb_rows)
        ):
            no_6a_callout = Callout("warn")
            no_6a_callout.label.setText(tr("ui.bcm.no_uhf_ffb_in_cluster_6a_callout"))
            sec_cfg.body.addWidget(no_6a_callout)

        # 7 key slot rows
        k_grid = QGridLayout()
        k_grid.setHorizontalSpacing(10)
        k_grid.setVerticalSpacing(4)
        cnt_tip = tr("ui.bcm.24_bit_anti_replay_rolling_counter_nvm")
        for col, h_txt in enumerate(
            (
                tr("ui.bcm.slot"),
                tr("ui.bcm.key_serial_id_8_hex"),
                tr("ui.bcm.rolling_counter"),
                tr("ui.bcm.state_source"),
            )
        ):
            hl = group_label(h_txt)
            if col == 1:
                hl.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
            if col == 2:
                hl.setToolTip(cnt_tip)
            k_grid.addWidget(hl, 0, col)

        self._key_row_widgets: list[tuple[QCheckBox, QLineEdit, QSpinBox]] = []
        for idx in range(7):
            slot_num = idx + 1
            row_data = self._draft_ffb_rows[idx]
            chk = QCheckBox(f"#{slot_num}")
            chk.setFont(mono_font(11))
            chk.setChecked(bool(row_data["enabled"]))
            chk.toggled.connect(lambda v, i=idx: self._set_ffb_row_field(i, "enabled", bool(v)))

            ed_ser = QLineEdit(str(row_data["serial"]))
            ed_ser.setFont(mono_font(12))
            ed_ser.setPlaceholderText(tr("ui.bcm.8_hex_e_g_532b3512"))
            ed_ser.textChanged.connect(lambda t, i=idx: self._set_ffb_row_field(i, "serial", t))

            sp_cnt = QSpinBox()
            sp_cnt.setRange(0, 0x00FFFFFF)
            sp_cnt.setValue(int(row_data["counter"]))
            sp_cnt.setFont(mono_font(11))
            sp_cnt.setToolTip(cnt_tip)
            sp_cnt.valueChanged.connect(lambda v, i=idx: self._set_ffb_row_field(i, "counter", int(v)))

            src_kind = row_data.get("source") or ("cluster" if row_data.get("from_cluster") else "manual")
            if src_kind == "cluster":
                if row_data.get("in_bcm"):
                    src_lbl = status_readout(tr("ui.bcm.17_fpk_e_bcm"), "ok")
                else:
                    src_lbl = status_readout(tr("ui.bcm.17_fpk_e_eel_0x6a"), "info")
            elif src_kind == "bcm":
                if row_data.get("desynced"):
                    src_lbl = status_readout(tr("ui.bcm.09_bcm_desynced"), "warn")
                elif row_data.get("bcm_synced"):
                    src_lbl = status_readout(tr("ui.bcm.09_bcm_synced"), "ok")
                else:
                    src_lbl = status_readout(tr("ui.bcm.09_bcm_learned"), "info")
            else:
                has_txt = bool(str(row_data["serial"]).strip())
                src_lbl = status_readout(
                    tr("ui.bcm.manual") if has_txt else tr("common.empty"),
                    "muted",
                )
            k_grid.addWidget(chk, slot_num, 0)
            k_grid.addWidget(ed_ser, slot_num, 1)
            k_grid.addWidget(sp_cnt, slot_num, 2)
            k_grid.addWidget(src_lbl, slot_num, 3, Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
            self._key_row_widgets.append((chk, ed_ser, sp_cnt))
        k_grid.setColumnStretch(1, 2)
        sec_cfg.body.addLayout(k_grid)

        cnt_note = Callout("info")
        cnt_note.label.setText(
            tr("ui.bcm.rolling_counter_leave_0_fresh_adaptation_bcm")
        )
        sec_cfg.body.addWidget(cnt_note)

        btn_adapt = button(tr("ui.bcm.adapt_keys_80_01_80_02"), "PrimaryBtn", slot=self.action_adapt_selected_ffb)
        btn_clr = button(tr("ui.bcm.clear_slots_80_02_00"), "GhostBtn", slot=self.action_clear_all_ffb)
        for b in (btn_adapt, btn_clr):
            b.setEnabled(not busy and not bridge_blocked)
            b.setToolTip(bridge_tip)
            b.setCursor(Qt.CursorShape.PointingHandCursor)
        sec_cfg.add_footer(btn_adapt, btn_clr)
        lay.addWidget(sec_cfg)

        # Card 2: One-click cluster-driven stock protocol sync over CAN
        sec_auto = self._compact_section(Section())
        sec_auto.set_text(
            tr("ui.bcm.adaptation_17_fpk_e_cluster"),
            tr("ui.bcm.stock_wfs_channel_3_protocol_80_01"),
        )
        if cm.get("kc_hex"):
            c_txt = tr(
                "ui.bcm.17_dump_open_part_number_keys_learned",
                part_number=cm.get('part_number') or 'FPK_E',
                learned_keys=cm.get('learned_keys', 0),
            )
            sec_auto.head.addWidget(status_readout(c_txt, "info"), 0, Qt.AlignmentFlag.AlignVCenter)
        else:
            sec_auto.head.addWidget(
                status_readout(tr("ui.bcm.17_fpk_e_dump_not_open"), "muted"),
                0,
                Qt.AlignmentFlag.AlignVCenter,
            )

        self.chk_sync_gfa = WrapCheckBox(
            tr("ui.bcm.sync_bcm_gfa_cluster_gfa_1_via")
        )
        self.chk_sync_gfa.setChecked(self._draft_sync_gfa)
        self.chk_sync_gfa.toggled.connect(lambda v: setattr(self, "_draft_sync_gfa", bool(v)))
        sec_auto.body.addWidget(self.chk_sync_gfa)

        btn_auto_can = button(
            tr("ui.bcm.read_17_cluster_over_can_adapt_ffb"),
            "PrimaryBtn",
            slot=self.action_read_cluster_and_adapt_ffb,
        )
        btn_auto_can.setEnabled(not busy and not bridge_blocked)
        btn_auto_can.setToolTip(bridge_tip)
        btn_auto_can.setCursor(Qt.CursorShape.PointingHandCursor)
        sec_auto.add_footer(btn_auto_can)
        self._secondary_section(lay, "auto", sec_auto)

    # ────────────────────────────── Page 3: Passport & Status ──────────────────────────────

    def _build_status_page(self, lay: QVBoxLayout) -> None:
        busy = self.runner.is_busy

        sec_st = self._compact_section(Section())
        sec_st.set_text(
            tr("ui.bcm.component_protection_ks_ffb_status"),
            tr("ui.bcm.component_protection_diagnostics_0x03de_0x0440"),
        )
        cp_cnt = self._status.get("cp_mismatch_counter")
        if cp_cnt is not None:
            if self._status.get("cp_active_fault"):
                sec_st.head.addWidget(status_readout(tr("ui.bcm.cp_active_03de_cp_cnt", cp_cnt=cp_cnt), "err"))
            else:
                sec_st.head.addWidget(status_readout(tr("ui.bcm.cp_ok_03de_cp_cnt", cp_cnt=cp_cnt), "ok"))

        grid = QGridLayout()
        grid.setHorizontalSpacing(22)
        grid.setVerticalSpacing(6)
        last_slot = self._status.get("ffb_active_slot")
        last_slot_txt = (
            tr("ui.bcm.no_press")
            if last_slot in (None, 0xFF)
            else f"#{last_slot}"
        )
        pairs = [
            (
                tr("ui.bcm.cp_mismatch_0x03de"),
                f"{cp_cnt} " + (tr("ui.bcm.31_dtc_u110100") if self._status.get("cp_active_fault") else tr("ui.bcm.ok"))
                if cp_cnt is not None
                else "—",
            ),
            (
                tr("common.ika_state_0x0440"),
                (tr("ui.bcm.virgin_factory") if self._status.get("ika_virgin") else tr("common.personalized"))
                if self._status.get("ika_virgin") is not None
                else "—",
            ),
            (tr("ui.bcm.ks_challenge_0x02f9"), self._status.get("challenge_02f9") or "—"),
            (
                tr("ui.bcm.ffb_freq_0x0a65"),
                f"{self._status.get('freq_label')} (0x{int(self._status.get('freq_code', 3)):02X})" if self._status.get("rf_0a65_hex") else "—",
            ),
            (
                tr("ui.bcm.ffb_status_0x1983"),
                tr(
                    "ui.bcm.learned_ffb_learned_count_last_last_slot",
                    ffb_learned_count=self._status.get('ffb_learned_count'),
                    last_slot_txt=last_slot_txt,
                )
                if self._status.get("ffb_1983_hex")
                else "—",
            ),
            (tr("ui.bcm.ram_profile"), str(self._profile.get("label") or self._profile.get("id") or "—")),
        ]
        for idx, (k_txt, v_txt) in enumerate(pairs):
            r, c = divmod(idx, 3)
            lk = group_label(k_txt)
            lk.setWordWrap(True)
            lv = QLabel(v_txt)
            lv.setWordWrap(True)
            lv.setFont(mono_font(12))
            lv.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            grid.addWidget(lk, r * 2, c)
            grid.addWidget(lv, r * 2 + 1, c)
        sec_st.body.addLayout(grid)

        if self._status.get("rf_0a65_hex") or self._status.get("ffb_24a6_hex"):
            strip = QFrame()
            strip.setObjectName("ResultStrip")
            sl = QHBoxLayout(strip)
            sl.setContentsMargins(10, 5, 10, 5)
            sl.setSpacing(16)
            for tag, raw_val in (
                ("0A65", self._status.get("rf_0a65_hex") or "—"),
                ("1983", self._status.get("ffb_1983_hex") or "—"),
                ("24A6", self._status.get("ffb_24a6_hex") or "—"),
            ):
                lbl = QLabel(f"{tag}: {raw_val}")
                lbl.setFont(mono_font(11))
                set_tone(lbl, "muted")
                sl.addWidget(lbl)
            sl.addStretch(1)
            sec_st.body.addWidget(strip)

        btn_poll = button(tr("ui.bcm.poll_09_bcm_status"), "PrimaryBtn", slot=self.action_read_status)
        btn_nvm = button(tr("ui.bcm.backup_nvm_23_12"), "GhostBtn", slot=self.action_backup_nvm)
        btn_restore_nvm = button(tr("ui.bcm.restore_nvm_3d_12"), "GhostBtn", slot=self.action_restore_nvm)
        btn_repair_nvm = button(tr("ui.bcm.repair_nvm_b2000_btn"), "GhostBtn", slot=self.action_repair_b2000)
        for b in (btn_poll, btn_nvm, btn_restore_nvm, btn_repair_nvm):
            b.setEnabled(not busy)
            b.setCursor(Qt.CursorShape.PointingHandCursor)
        sec_st.add_footer(btn_poll, btn_nvm, btn_restore_nvm, btn_repair_nvm)
        lay.addWidget(sec_st)

        # Learned FFB slots from NvM 0x05..0x19
        sec_slots = self._compact_section(Section())
        sec_slots.set_text(
            tr("ui.bcm.ffb_key_slots_nvm_0x05_0x19"),
            tr("ui.bcm.key_serial_ids_0x13_0x19_rolling_counters"),
        )
        slots = self._status.get("ffb_slots") or []
        if slots:
            s_grid = QGridLayout()
            s_grid.setHorizontalSpacing(18)
            s_grid.setVerticalSpacing(4)
            for col, h_txt in enumerate(
                (tr("ui.bcm.slot"), tr("ui.bcm.serial_id_be"), tr("ui.bcm.rolling_counter"), tr("common.state_2"))
            ):
                s_grid.addWidget(group_label(h_txt), 0, col)
            for r_idx, sl_item in enumerate(slots, start=1):
                c0 = QLabel(f"#{sl_item['slot']}")
                c0.setFont(mono_font(11))
                c1 = QLabel(str(sl_item["display_id"]))
                c1.setFont(mono_font(12))
                c1.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
                c2 = QLabel(f"{sl_item['rolling_counter']} (0x{sl_item['counter_hex']})" if sl_item["populated"] else "—")
                c2.setFont(mono_font(11))
                if sl_item.get("desynced"):
                    st_lbl = status_readout(tr("ui.bcm.desynced"), "warn")
                elif sl_item["populated"] and sl_item.get("mask_synced"):
                    st_lbl = status_readout(tr("ui.bcm.synced"), "ok")
                elif sl_item["populated"]:
                    st_lbl = status_readout(tr("common.learned"), "info")
                else:
                    st_lbl = status_readout(tr("common.empty"), "muted")
                s_grid.addWidget(c0, r_idx, 0, Qt.AlignmentFlag.AlignVCenter)
                s_grid.addWidget(c1, r_idx, 1, Qt.AlignmentFlag.AlignVCenter)
                s_grid.addWidget(c2, r_idx, 2, Qt.AlignmentFlag.AlignVCenter)
                s_grid.addWidget(st_lbl, r_idx, 3, Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
            s_grid.setColumnStretch(3, 1)
            sec_slots.body.addLayout(s_grid)
        else:
            lbl_e = QLabel(
                tr("ui.bcm.click_poll_09_bcm_status_read_ffb")
            )
            lbl_e.setObjectName("Hint")
            sec_slots.body.addWidget(lbl_e)
        lay.addWidget(sec_slots)

    # ────────────────────────────── Page 4: Fault Codes (DTC) ──────────────────────────────

    def _build_dtc_page(self, lay: QVBoxLayout) -> None:
        busy = self.runner.is_busy
        sec = self._compact_section(Section())
        sec.set_text(
            tr("ui.bcm.09_bcm_fault_codes_uds_19_02"),
            tr("ui.bcm.decoded_via_odis_bv_centrelectuds_including"),
        )
        has_b2000 = any(bcm_is_b2000_or_checksum_dtc(d) for d in (self._dtcs or []))
        if self._dtcs is None:
            lbl = QLabel(tr("ui.bcm.fault_codes_have_not_been_read_yet"))
            lbl.setObjectName("Hint")
            sec.body.addWidget(lbl)
        elif not self._dtcs:
            sec.head.addWidget(status_readout(tr("common.no_faults"), "ok"))
            lbl = QLabel(tr("ui.bcm.no_active_stored_fault_codes_09_bcm"))
            lbl.setObjectName("Hint")
            sec.body.addWidget(lbl)
        else:
            sec.head.addWidget(fault_summary(self._dtcs))
            if has_b2000:
                b2000_box = Callout("warn")
                b2000_box.label.setText(tr("ui.bcm.b2000_detected_callout"))
                sec.body.addWidget(b2000_box)
            sec.body.addWidget(
                fault_table(self._dtcs, "bcm")
            )

        btn_rd = button(tr("common.read_fault_codes"), "PrimaryBtn", slot=self.action_read_dtc)
        btn_rep = button(
            tr("ui.bcm.repair_nvm_b2000_btn"),
            "PrimaryBtn" if has_b2000 else "GhostBtn",
            slot=self.action_repair_b2000,
        )
        btn_cl = button(tr("common.clear_fault_codes"), "DangerBtn", slot=self.action_clear_dtc)
        for b in (btn_rd, btn_rep, btn_cl):
            b.setEnabled(not busy)
            b.setCursor(Qt.CursorShape.PointingHandCursor)
        sec.add_footer(btn_rd, btn_rep, btn_cl)
        lay.addWidget(sec)

    # ────────────────────────────── Cluster Material Sync ──────────────────────────────

    def _on_ffb_gfa_changed(self, txt: str) -> None:
        self._draft_ffb_gfa = txt
        self._ffb_drafts_dirty = True

    def _on_ffb_freq_changed(self, _idx: int) -> None:
        if hasattr(self, "cmb_ffb_freq") and _qt_valid(self.cmb_ffb_freq):
            val = self.cmb_ffb_freq.currentData()
            self._draft_ffb_freq = int(val if val is not None else 0x03)
            self._ffb_drafts_dirty = True

    def _on_ffb_kffb_changed(self, txt: str) -> None:
        self._draft_ffb_kffb = txt
        if self._updating_kffb_from_kc:
            return
        self._ffb_drafts_dirty = True
        self._kffb_manual_override = bool(txt.strip())

    def _set_ffb_row_field(self, idx: int, field: str, value: Any) -> None:
        if 0 <= idx < len(self._draft_ffb_rows):
            self._draft_ffb_rows[idx][field] = value
            if field == "serial":
                self._draft_ffb_rows[idx]["source"] = "manual"
                self._draft_ffb_rows[idx].pop("flags_hex", None)
            self._ffb_drafts_dirty = True

    def _on_kc_text_changed(self, txt: str) -> None:
        self._draft_ffb_kc = txt
        self._ffb_drafts_dirty = True
        self._kffb_manual_override = False
        cleaned = "".join(txt.split()).replace("0x", "").replace("0X", "")
        if len(cleaned) == 32:
            try:
                k_ffb = bcm_derive_k_ffb(bytes.fromhex(cleaned)).hex().upper()
                self._draft_ffb_kffb = k_ffb
                if hasattr(self, "ed_ffb_kffb") and _qt_valid(self.ed_ffb_kffb):
                    self._updating_kffb_from_kc = True
                    try:
                        self.ed_ffb_kffb.setText(k_ffb)
                    finally:
                        self._updating_kffb_from_kc = False
            except ValueError:
                pass

    def _has_active_kc_draft(self) -> bool:
        kc_candidate = self._draft_ffb_kc or str((self._cluster_material or {}).get("kc_hex") or "")
        ok, cleaned = self._parse_hex_field(kc_candidate, 16, allow_empty=False)
        return bool(ok and cleaned)

    def _apply_cluster_material_to_drafts(self, mat: dict[str, Any]) -> None:
        self._cluster_material = mat
        if mat.get("kc_hex"):
            self._draft_ffb_kc = str(mat["kc_hex"]).upper()
            self._kffb_manual_override = False
        if mat.get("k_ffb_hex") and not self._kffb_manual_override:
            self._draft_ffb_kffb = str(mat["k_ffb_hex"]).upper()
        if mat.get("gfa_hex") and not self._gfa_hex:
            cm_gfa = str(mat["gfa_hex"]).upper()
            if self._status.get("cp_active"):
                if self._draft_ffb_gfa == cm_gfa:
                    self._draft_ffb_gfa = None
            elif self._draft_ffb_gfa is None:
                self._draft_ffb_gfa = cm_gfa
        merged_keys, merge_origin = bcm_merge_cluster_and_bcm_ffb_keys(
            mat,
            self._status.get("ffb_slots"),
            freq_code=int(self._status.get("freq_code", self._draft_ffb_freq)),
        )
        if not merged_keys and any(
            r.get("source") == "manual" and bool(str(r.get("serial") or "").strip()) for r in self._draft_ffb_rows
        ):
            return
        merged_by_slot = {int(k["slot_number"]): k for k in merged_keys}
        for idx in range(7):
            mk = merged_by_slot.get(idx + 1)
            if mk is not None:
                is_bcm_row = merge_origin == "bcm_preserved" or mk.get("source_kind") == "bcm"
                row_entry: dict[str, Any] = {
                    "enabled": True,
                    "serial": str(mk.get("display_id") or "").upper(),
                    "counter": int(mk.get("rolling_counter", 0)),
                    "source": "bcm" if is_bcm_row else "cluster",
                    "in_bcm": bool(mk.get("in_bcm")),
                    "flags_hex": str(mk.get("flags_hex") or "000000"),
                }
                if is_bcm_row:
                    row_entry["bcm_synced"] = bool(mk.get("bcm_synced"))
                    row_entry["desynced"] = bool(mk.get("desynced"))
                self._draft_ffb_rows[idx] = row_entry
            else:
                self._draft_ffb_rows[idx] = {
                    "enabled": False,
                    "serial": "",
                    "counter": 0,
                    "source": "manual",
                }

    def _apply_bcm_slots_to_drafts(self, *, refresh_ui: bool = True) -> None:
        slots = {int(s["slot"]): s for s in (self._status.get("ffb_slots") or [])}
        if not slots:
            return
        for idx in range(7):
            sl = slots.get(idx + 1)
            if sl and sl.get("populated"):
                self._draft_ffb_rows[idx] = {
                    "enabled": True,
                    "serial": str(sl.get("display_id") or ""),
                    "counter": int(sl.get("rolling_counter", 0)),
                    "source": "bcm",
                    "bcm_synced": bool(sl.get("mask_synced")),
                    "desynced": bool(sl.get("desynced")),
                }
            else:
                self._draft_ffb_rows[idx] = {
                    "enabled": False,
                    "serial": "",
                    "counter": 0,
                    "source": "manual",
                }
        if refresh_ui:
            self.refresh()

    def _sync_ffb_drafts_from_state(self) -> None:
        """Auto-populate FFB key slots directly from BCM NvM (or merge with open 17 FPK_E cluster material)."""
        if self._ffb_drafts_dirty:
            return
        if self._cluster_material and self._cluster_material.get("kc_hex"):
            self._apply_cluster_material_to_drafts(self._cluster_material)
        elif self._status.get("ffb_slots"):
            self._apply_bcm_slots_to_drafts(refresh_ui=False)

    @staticmethod
    def _cluster_digest(info: dict[str, Any] | None) -> tuple[bytes, bytes | None] | None:
        if not info or not info.get("dflash_bytes"):
            return None
        cf = info.get("cflash_bytes")
        return hashlib.sha256(info["dflash_bytes"]).digest(), hashlib.sha256(cf).digest() if cf is not None else None

    def _forget_cluster_source(self) -> None:
        """Invalidate inherited values without discarding unrelated manual edits or BCM observations."""
        old = self._cluster_material or {}
        self._cluster_material = None
        self._cluster_source_digest = None
        for attr, field in (
            ("_draft_ffb_kc", "kc_hex"),
            ("_draft_ffb_kffb", "k_ffb_hex"),
            ("_draft_ffb_gfa", "gfa_hex"),
            ("_draft_new_gfa", "gfa_hex"),
        ):
            if attr == "_draft_ffb_kffb" and self._kffb_manual_override:
                continue
            value = getattr(self, attr)
            if value and old.get(field) and str(value).upper() == str(old[field]).upper():
                setattr(self, attr, None)
        for i, row in enumerate(self._draft_ffb_rows):
            if row.get("source") == "cluster":
                self._draft_ffb_rows[i] = {"enabled": False, "serial": "", "counter": 0, "source": "manual"}

    def _discard_stale_cluster(self) -> bool:
        if self._cluster_source_manual or self._cluster_source_digest is None:
            return False
        current = self._cluster_provider() if self._cluster_provider is not None else None
        if self._cluster_digest(current) == self._cluster_source_digest:
            return False
        self._forget_cluster_source()
        self.note.emit(tr("ui.bcm.cluster_source_changed"))
        return True

    def _sync_cluster_material_if_available(self, *, silent: bool = True, force: bool = False) -> None:
        if self._cluster_provider is None:
            return
        if not force and self._cluster_source_manual:
            return
        cluster_info = self._cluster_provider()
        if not cluster_info or not cluster_info.get("dflash_bytes"):
            if not self._cluster_source_manual and self._cluster_material is not None:
                self._forget_cluster_source()
                if not silent:
                    self.refresh()
            if not silent:
                QMessageBox.information(
                    self,
                    "ContiTool",
                    tr("ui.bcm.no_17_fpk_e_cluster_dataflash_open"),
                )
            return
        digest = self._cluster_digest(cluster_info)
        if not force and digest == self._cluster_source_digest:
            return
        if self._cluster_source_digest is not None and digest != self._cluster_source_digest:
            self._forget_cluster_source()
        if force:
            self._cluster_source_manual = False
            self._ffb_drafts_dirty = False
            self._kffb_manual_override = False
        freq = int(self._status.get("freq_code", self._draft_ffb_freq))
        mat = bcm_extract_cluster_ffb_material(
            cluster_info["dflash_bytes"],
            cluster_info.get("cflash_bytes"),
            freq_code=freq,
        )
        self._cluster_source_digest = digest
        if not self._ffb_drafts_dirty or force:
            self._apply_cluster_material_to_drafts(mat)
        else:
            self._cluster_material = mat
            if not (self._draft_ffb_kc or "").strip() and mat.get("kc_hex"):
                self._draft_ffb_kc = str(mat["kc_hex"]).upper()
                if not self._kffb_manual_override and mat.get("k_ffb_hex"):
                    self._draft_ffb_kffb = str(mat["k_ffb_hex"]).upper()
            elif not self._kffb_manual_override and not (self._draft_ffb_kffb or "").strip() and mat.get("k_ffb_hex"):
                self._draft_ffb_kffb = str(mat["k_ffb_hex"]).upper()
        if not silent:
            self.refresh()

    def _fill_gfa_from_cluster(self) -> None:
        if self._discard_stale_cluster():
            self.refresh()
        gfa_hex = (self._cluster_material or {}).get("gfa_hex", "")
        if not gfa_hex and self._cluster_provider is not None:
            cluster_info = self._cluster_provider()
            if cluster_info and cluster_info.get("dflash_bytes"):
                freq = int(self._status.get("freq_code", self._draft_ffb_freq))
                mat = bcm_extract_cluster_ffb_material(
                    cluster_info["dflash_bytes"],
                    cluster_info.get("cflash_bytes"),
                    freq_code=freq,
                )
                gfa_hex = str(mat.get("gfa_hex") or "")
        if not gfa_hex:
            QMessageBox.information(
                self,
                "ContiTool",
                tr("ui.bcm.no_17_fpk_e_dataflash_dump_containing"),
            )
            return
        self._draft_new_gfa = gfa_hex.upper()
        if hasattr(self, "ed_write_new_gfa") and _qt_valid(self.ed_write_new_gfa):
            self.ed_write_new_gfa.setText(self._draft_new_gfa)

    def action_load_cluster_dflash_file(self) -> None:
        path_str, _ = QFileDialog.getOpenFileName(
            self,
            tr("ui.bcm.select_17_fpk_e_kombi_dataflash_dflash"),
            str(Path.cwd()),
            "Binary (*.bin *.raw);;All Files (*)",
        )
        if not path_str:
            return
        try:
            raw = Path(path_str).read_bytes()
            if not (is_kombi_dflash(raw) or is_fpke_dflash(raw)):
                QMessageBox.warning(
                    self,
                    "ContiTool",
                    tr("ui.bcm.selected_file_not_recognised_17_fpk_e"),
                )
                return
            freq = int(self._status.get("freq_code", self._draft_ffb_freq))
            mat = bcm_extract_cluster_ffb_material(raw, freq_code=freq)
            self._forget_cluster_source()
            self._cluster_source_manual = True
            self._ffb_drafts_dirty = False
            self._kffb_manual_override = False
            self._apply_cluster_material_to_drafts(mat)
            self.refresh()
        except Exception as exc:
            QMessageBox.warning(self, "ContiTool", str(exc))

    # ────────────────────────────── Live CAN Actions ──────────────────────────────

    @staticmethod
    def _parse_hex_field(raw_txt: str, expected_bytes: int, *, allow_empty: bool = False) -> tuple[bool, str]:
        cleaned = "".join(raw_txt.split()).replace("0x", "").replace("0X", "")
        if not cleaned:
            return allow_empty, ""
        if len(cleaned) != expected_bytes * 2:
            return False, cleaned
        try:
            bytes.fromhex(cleaned)
        except ValueError:
            return False, cleaned
        return True, cleaned.upper()

    def _callback_valid(self, expected_gen: int | None) -> bool:
        if not _qt_valid(self) or not self._is_open:
            return False
        if expected_gen is not None and self._session_gen != expected_gen:
            return False
        return True

    def _apply_result_identity(self, res: dict[str, Any]) -> None:
        """A new unit on the same adapter must not inherit previous observations."""
        incoming = res.get("passport") if isinstance(res.get("passport"), dict) else {}
        changed = False
        for field in ("part_number", "sw_version", "hw_part_number", "hw_version", "fazit", "serial", "vin"):
            old = "".join(str(self._passport.get(field) or "").split()).upper()
            new = "".join(str(incoming.get(field) or "").split()).upper()
            if old.strip("-") and new.strip("-") and old != new:
                changed = True
                break
        if changed:
            routing = self._via_gateway, self._gateway_bridge, self._gateway_channel
            self._reset_session_state()
            self._via_gateway, self._gateway_bridge, self._gateway_channel = routing
        self._passport.update(incoming)
        if changed:
            self._profile = bcm_detect_profile(self._passport)
        elif isinstance(res.get("profile"), dict):
            self._profile = res["profile"]

    def _record_session_report(self, res: dict[str, Any]) -> None:
        txt_path = str(res.get("report_txt_path") or "")
        if txt_path:
            self._last_report_path = txt_path
            self.note.emit(tr("can.bcm.09_bcm_report_saved_txt_path", txt_path=txt_path))

    def action_read_all(self) -> None:
        if self.runner.is_busy or not ensure_ready(self.conn, self):
            return
        port, iface = self.conn.port, self.conn.interface
        out_root = self.conn.out_dir
        sw_prof = self._selected_sw_profile()
        via_gw, gw_br, gw_ch = self._via_gateway, self._gateway_bridge, self._gateway_channel
        gen = self._session_gen
        # The runner refreshes the screen on busy_changed. Invalidate the old
        # read first so that a failed task cannot leave a green indication.
        self._dtcs = None
        self.runner.run_task(
            tr("ui.bcm.polling_09_bcm_passport_status_ffb_keys"),
            lambda rep: can_bcm_read_all(
                port,
                interface=iface,
                via_gateway=via_gw,
                gateway_bridge=gw_br,
                gateway_channel=gw_ch,
                sw_profile=sw_prof,
                include_keys=False,
                out_root=out_root,
                reporter=rep,
            ),
            on_success=lambda res, g=gen: self._on_all_read(res, expected_gen=g),
        )

    def _on_all_read(self, res: dict[str, Any], *, expected_gen: int | None = None) -> None:
        if not self._callback_valid(expected_gen):
            return
        self._apply_result_identity(res)
        if isinstance(res.get("status"), dict):
            self._status = res["status"]
            if self._status.get("rf_0a65_hex") and "freq_code" in self._status:
                self._draft_ffb_freq = int(self._status["freq_code"])
        self._dtcs = confirmed_dtcs(res)

        def _as_virgin_flag(val: Any) -> bool:
            if isinstance(val, str):
                return val.strip().lower() in ("true", "1", "yes")
            return bool(val)

        self._ika_virgin = _as_virgin_flag(res.get("ika_virgin")) or _as_virgin_flag(self._status.get("ika_virgin"))
        if res.get("ika_hex"):
            self._ika_hex = str(res["ika_hex"])
            self._draft_cur_ika = self._ika_hex.upper()
        elif self._ika_virgin:
            self._ika_hex = ""
            if self._draft_cur_ika == "03020304050607080807060504030201":
                self._draft_cur_ika = None
        self._gfa_virgin = _as_virgin_flag(res.get("gfa_virgin"))
        if res.get("gfa_working_hex"):
            self._gfa_hex = str(res["gfa_working_hex"])
            if self._draft_new_gfa is None:
                self._draft_new_gfa = self._gfa_hex.upper()
            if not self._ffb_drafts_dirty:
                self._draft_ffb_gfa = self._gfa_hex.upper()
        elif self._gfa_virgin:
            self._gfa_hex = ""
        if res.get("k_ffb_hex"):
            self._k_ffb_hex = str(res["k_ffb_hex"])
            if not self._ffb_drafts_dirty and not self._kffb_manual_override and not self._has_active_kc_draft():
                self._draft_ffb_kffb = self._k_ffb_hex.upper()
        self._sync_ffb_drafts_from_state()
        self._record_session_report(res)
        self.refresh()
        self.changed.emit()

    def action_read_status(self) -> None:
        if self.runner.is_busy or not ensure_ready(self.conn, self):
            return
        port, iface = self.conn.port, self.conn.interface
        out_root = self.conn.out_dir
        sw_prof = self._selected_sw_profile()
        via_gw, gw_br, gw_ch = self._via_gateway, self._gateway_bridge, self._gateway_channel
        gen = self._session_gen
        self.runner.run_task(
            tr("ui.bcm.polling_09_bcm_passport_status_uds_0x70e"),
            lambda rep: can_bcm_status(
                port,
                interface=iface,
                via_gateway=via_gw,
                gateway_bridge=gw_br,
                gateway_channel=gw_ch,
                sw_profile=sw_prof,
                include_nvm_slots=True,
                out_root=out_root,
                reporter=rep,
            ),
            on_success=lambda res, g=gen: self._on_status_read(res, expected_gen=g),
        )

    def action_backup_nvm(self) -> None:
        if self.runner.is_busy or not ensure_ready(self.conn, self):
            return
        port, iface = self.conn.port, self.conn.interface
        out_root = self.conn.out_dir
        sw_prof = self._selected_sw_profile()
        via_gw, gw_br, gw_ch = self._via_gateway, self._gateway_bridge, self._gateway_channel
        want_xcp = bool(
            not via_gw
            and (iface or "slcan") not in ("j2534", "dpdu")
            and bool(self._profile.get("matched", True))
        )
        gen = self._session_gen
        self.runner.run_task(
            tr("ui.bcm.backing_up_09_bcm_nvm_23_12"),
            lambda rep: can_bcm_read_nvm_backup(
                port,
                include_xcp_sram=want_xcp,
                interface=iface,
                via_gateway=via_gw,
                gateway_bridge=gw_br,
                gateway_channel=gw_ch,
                sw_profile=sw_prof,
                out_root=out_root,
                reporter=rep,
            ),
            on_success=lambda res, g=gen: self._on_status_read(res, expected_gen=g),
        )

    def action_restore_nvm(self) -> None:
        if self.runner.is_busy or not ensure_ready(self.conn, self):
            return
        path_str, _ = QFileDialog.getOpenFileName(
            self,
            tr("ui.bcm.select_bcm_nvm_backup_file"),
            str(self.conn.out_dir),
            "BCM NvM Backup (*.json *.bin);;All files (*)",
        )
        if not path_str:
            return
        file_path = Path(path_str)
        try:
            parsed = bcm_parse_nvm_backup_payload(file_path.read_bytes())
        except Exception as exc:
            QMessageBox.warning(
                self,
                tr("ui.bcm.invalid_bcm_nvm_backup_title"),
                str(exc),
            )
            return
        ds_set = frozenset(BCM_DATASET_NVM_IDS)
        ds_count = sum(1 for nid in parsed if nid in ds_set)
        dlg = BcmWriteNvmDialog(
            file_path,
            block_count=len(parsed),
            dataset_count=ds_count,
            parent=self,
        )
        if not run_dialog(dlg) or self.runner.is_busy or not ensure_ready(self.conn, self):
            return
        only_ds = dlg.chk_only_datasets.isChecked()
        keep_ffb = dlg.chk_keep_ffb.isChecked()
        do_reset = dlg.chk_hard_reset.isChecked()
        port, iface = self.conn.port, self.conn.interface
        out_root = self.conn.out_dir
        sw_prof = self._selected_sw_profile()
        via_gw = self._via_gateway
        gen = self._session_gen
        self._dtcs = None
        self.runner.run_task(
            tr("ui.bcm.writing_09_bcm_nvm_3d_12"),
            lambda rep: can_bcm_write_nvm_backup(
                port,
                file_path,
                only_datasets=only_ds,
                skip_ffb_slots=keep_ffb,
                hard_reset=do_reset,
                interface=iface,
                via_gateway=via_gw,
                sw_profile=sw_prof,
                out_root=out_root,
                reporter=rep,
            ),
            on_success=lambda res, g=gen: self._on_nvm_repair_or_write_done(res, expected_gen=g),
        )

    def action_repair_b2000(self) -> None:
        if self.runner.is_busy or not ensure_ready(self.conn, self):
            return
        dlg = BcmRepairNvmDialog(
            cp_active=bool(self._status.get("cp_active_fault")),
            parent=self,
        )
        if not run_dialog(dlg) or self.runner.is_busy or not ensure_ready(self.conn, self):
            return
        all_nvm = dlg.chk_all_nvm.isChecked()
        reset_cp = dlg.chk_reset_cp.isChecked()
        do_reset = dlg.chk_hard_reset.isChecked()
        port, iface = self.conn.port, self.conn.interface
        out_root = self.conn.out_dir
        sw_prof = self._selected_sw_profile()
        via_gw = self._via_gateway
        gen = self._session_gen
        self._dtcs = None
        self.runner.run_task(
            tr("ui.bcm.repairing_09_bcm_nvm_and_b2000"),
            lambda rep: can_bcm_repair_nvm_and_b2000(
                port,
                rewrite_all_nvm=all_nvm,
                reset_cp_counter=reset_cp,
                hard_reset=do_reset,
                interface=iface,
                via_gateway=via_gw,
                sw_profile=sw_prof,
                out_root=out_root,
                reporter=rep,
            ),
            on_success=lambda res, g=gen: self._on_nvm_repair_or_write_done(res, expected_gen=g),
        )

    def _on_nvm_repair_or_write_done(self, res: dict[str, Any], *, expected_gen: int | None = None) -> None:
        if not self._callback_valid(expected_gen):
            return
        self._apply_result_identity(res)
        st = res.get("status_after") if isinstance(res.get("status_after"), dict) else res.get("status")
        if isinstance(st, dict):
            self._status = st
            self._ika_virgin = bool(self._status.get("ika_virgin"))
            if self._status.get("rf_0a65_hex") and "freq_code" in self._status and not self._ffb_drafts_dirty:
                self._draft_ffb_freq = int(self._status["freq_code"])
        self._dtcs = confirmed_dtcs(res, "dtcs_after")
        self._sync_ffb_drafts_from_state()
        self._record_session_report(res)
        self.refresh()
        self.changed.emit()

    def _on_status_read(self, res: dict[str, Any], *, expected_gen: int | None = None) -> None:
        if not self._callback_valid(expected_gen):
            return
        self._apply_result_identity(res)
        if isinstance(res.get("status"), dict):
            self._status = res["status"]
            self._ika_virgin = bool(self._status.get("ika_virgin"))
            if self._status.get("rf_0a65_hex") and "freq_code" in self._status and not self._ffb_drafts_dirty:
                self._draft_ffb_freq = int(self._status["freq_code"])
        self._sync_ffb_drafts_from_state()
        self._record_session_report(res)
        self.refresh()
        self.changed.emit()

    def action_read_gfa(self) -> None:
        if self.runner.is_busy or not ensure_ready(self.conn, self):
            return
        if not run_dialog(BcmReadKeysDialog(include_ika=False, via_gateway=self._via_gateway, status=self._status, parent=self)):
            return
        if self.runner.is_busy or not ensure_ready(self.conn, self):
            return
        port, iface = self.conn.port, self.conn.interface
        out_root = self.conn.out_dir
        sw_prof = self._selected_sw_profile()
        via_gw, gw_br, gw_ch = self._via_gateway, self._gateway_bridge, self._gateway_channel
        gen = self._session_gen
        self.runner.run_task(
            tr("ui.bcm.reading_gfa_09_bcm_wfs_job_5"),
            lambda rep: can_bcm_read_gfa(
                port,
                interface=iface,
                via_gateway=via_gw,
                gateway_bridge=gw_br,
                gateway_channel=gw_ch,
                sw_profile=sw_prof,
                out_root=out_root,
                reporter=rep,
            ),
            on_success=lambda res, g=gen: self._on_keys_read(res, expected_gen=g),
        )

    def action_read_keys(self) -> None:
        if self.runner.is_busy or not ensure_ready(self.conn, self):
            return
        if not run_dialog(BcmReadKeysDialog(include_ika=True, via_gateway=self._via_gateway, status=self._status, parent=self)):
            return
        if self.runner.is_busy or not ensure_ready(self.conn, self):
            return
        port, iface = self.conn.port, self.conn.interface
        out_root = self.conn.out_dir
        sw_prof = self._selected_sw_profile()
        via_gw, gw_br, gw_ch = self._via_gateway, self._gateway_bridge, self._gateway_channel
        gen = self._session_gen
        self.runner.run_task(
            tr("ui.bcm.reading_ika_gfa_09_bcm_wfs_ch"),
            lambda rep: can_bcm_read_keys(
                port,
                interface=iface,
                via_gateway=via_gw,
                gateway_bridge=gw_br,
                gateway_channel=gw_ch,
                sw_profile=sw_prof,
                out_root=out_root,
                reporter=rep,
            ),
            on_success=lambda res, g=gen: self._on_keys_read(res, expected_gen=g),
        )

    def _on_keys_read(self, res: dict[str, Any], *, expected_gen: int | None = None) -> None:
        if not self._callback_valid(expected_gen):
            return
        self._apply_result_identity(res)
        if isinstance(res.get("status"), dict):
            self._status = res["status"]
            self._ika_virgin = bool(self._status.get("ika_virgin"))
            if self._status.get("rf_0a65_hex") and "freq_code" in self._status and not self._ffb_drafts_dirty:
                self._draft_ffb_freq = int(self._status["freq_code"])
        def _as_virgin_flag(val: Any) -> bool:
            if isinstance(val, str):
                return val.strip().lower() in ("true", "1", "yes")
            return bool(val)

        self._ika_virgin = _as_virgin_flag(res.get("ika_virgin")) or _as_virgin_flag(self._status.get("ika_virgin"))
        if res.get("ika_hex"):
            self._ika_hex = str(res["ika_hex"])
            self._draft_cur_ika = self._ika_hex.upper()
        elif self._ika_virgin:
            self._ika_hex = ""
            if self._draft_cur_ika == "03020304050607080807060504030201":
                self._draft_cur_ika = None
        self._gfa_virgin = _as_virgin_flag(res.get("gfa_virgin"))
        if res.get("gfa_working_hex"):
            self._gfa_hex = str(res["gfa_working_hex"])
            if self._draft_new_gfa is None:
                self._draft_new_gfa = self._gfa_hex.upper()
            if not self._ffb_drafts_dirty:
                self._draft_ffb_gfa = self._gfa_hex.upper()
        elif self._gfa_virgin:
            self._gfa_hex = ""
        if res.get("k_ffb_hex"):
            self._k_ffb_hex = str(res["k_ffb_hex"])
            if not self._ffb_drafts_dirty and not self._kffb_manual_override and not self._has_active_kc_draft():
                self._draft_ffb_kffb = self._k_ffb_hex.upper()
        self._sync_ffb_drafts_from_state()
        self._record_session_report(res)
        self.refresh()
        self.changed.emit()

    def action_export_keys_json(self) -> None:
        path_str, _ = QFileDialog.getSaveFileName(
            self,
            tr("ui.bcm.save_09_bcm_data_json"),
            str(self.conn.out_dir / f"bcm_{self.part_number.replace(' ', '_')}_keys.json"),
            "JSON (*.json)",
        )
        if not path_str:
            return
        payload = {
            "ecu_kind": "bcm",
            "passport": self._passport,
            "profile": self._profile.get("id"),
            "ika_hex": self._ika_hex,
            "gfa_working_hex": self._gfa_hex,
            "k_ffb_hex": self._k_ffb_hex,
            "status": self._status,
            "dtcs": self._dtcs,
        }
        try:
            Path(path_str).write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        except OSError as exc:
            QMessageBox.warning(self, tr("common.save_error"), str(exc))
            return
        self.note.emit(tr("ui.bcm.09_bcm_data_saved_path_str", path_str=path_str))

    def action_write_keys(self, *, include_ika: bool) -> None:
        if self.runner.is_busy or not ensure_ready(self.conn, self):
            return
        if self._discard_stale_cluster():
            self.refresh()
            return
        cur_ika_raw = (
            self.ed_write_cur_ika.text()
            if hasattr(self, "ed_write_cur_ika") and _qt_valid(self.ed_write_cur_ika)
            else (self._draft_cur_ika if self._draft_cur_ika is not None else self._ika_hex)
        ).strip()
        new_ika_raw = (
            (
                self.ed_write_new_ika.text()
                if hasattr(self, "ed_write_new_ika") and _qt_valid(self.ed_write_new_ika)
                else self._draft_new_ika
            ).strip()
            if include_ika
            else ""
        )
        new_gfa_raw = (
            self.ed_write_new_gfa.text()
            if hasattr(self, "ed_write_new_gfa") and _qt_valid(self.ed_write_new_gfa)
            else (self._draft_new_gfa if self._draft_new_gfa is not None else self._gfa_hex)
        ).strip()
        hard_reset = self._draft_write_reset

        if not cur_ika_raw:
            QMessageBox.warning(
                self,
                "ContiTool",
                tr("ui.bcm.enter_current_09_bcm_ika_click_read"),
            )
            return
        cur_ok, cur_ika = self._parse_hex_field(cur_ika_raw, 16, allow_empty=False)
        if not cur_ok:
            QMessageBox.warning(
                self,
                tr("common.invalid_current_ika"),
                tr("ui.bcm.current_ika_must_contain_exactly_32_hex"),
            )
            return
        if not include_ika and (self._ika_virgin or self._status.get("ika_virgin")):
            QMessageBox.warning(
                self,
                "ContiTool",
                tr("can.bcm.virgin_bcm_requires_00be_before_00bd"),
            )
            return
        if include_ika:
            if not new_ika_raw:
                QMessageBox.warning(
                    self,
                    "ContiTool",
                    tr("ui.bcm.enter_new_ika_32_hex_did_0x00be"),
                )
                return
            new_ika_ok, new_ika = self._parse_hex_field(new_ika_raw, 16, allow_empty=False)
            if not new_ika_ok:
                QMessageBox.warning(
                    self,
                    tr("common.invalid_new_ika"),
                    tr("ui.bcm.new_ika_did_0x00be_must_contain_exactly"),
                )
                return
            from contitool.core.bcm import BCM_CP_AES_CHECK_PT, BCM_KNOWN_VIRGIN_IKAS

            new_ika_bytes = bytes.fromhex(new_ika)
            if new_ika_bytes in BCM_KNOWN_VIRGIN_IKAS or new_ika_bytes == BCM_CP_AES_CHECK_PT:
                QMessageBox.warning(
                    self,
                    tr("common.invalid_new_ika"),
                    tr("can.bcm.refusing_virgin_ika_as_new_ika"),
                )
                return
        else:
            new_ika = ""
        if not new_gfa_raw:
            QMessageBox.warning(
                self,
                "ContiTool",
                tr("ui.bcm.enter_target_gfa_32_hex_did_0x00bd"),
            )
            return
        gfa_ok, new_gfa = self._parse_hex_field(new_gfa_raw, 16, allow_empty=False)
        if not gfa_ok:
            QMessageBox.warning(
                self,
                tr("common.invalid_gfa"),
                tr("ui.bcm.target_gfa_did_0x00bd_must_contain_exactly"),
            )
            return

        confirm_body = (
            tr("ui.bcm.write_new_ika_2e_00be_group_key", new_ika=new_ika, new_gfa=new_gfa)
            if include_ika
            else tr("ui.bcm.write_group_key_gfa_2e_00bd_09", new_gfa=new_gfa)
        )
        if (
            QMessageBox.question(
                self,
                tr("ui.bcm.confirm_09_bcm_nvm_write"),
                confirm_body,
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            != QMessageBox.StandardButton.Yes
        ):
            return
        if self.runner.is_busy or not ensure_ready(self.conn, self):
            return

        port, iface = self.conn.port, self.conn.interface
        out_root = self.conn.out_dir
        sw_prof = self._selected_sw_profile()
        via_gw, gw_br, gw_ch = self._via_gateway, self._gateway_bridge, self._gateway_channel
        gen = self._session_gen
        self.runner.run_task(
            tr("ui.bcm.writing_cp_keys_2e_00be_00bd_09"),
            lambda rep: can_bcm_write_keys(
                port,
                current_ika=cur_ika,
                new_ika=new_ika or None,
                new_gfa=new_gfa or None,
                hard_reset=hard_reset,
                interface=iface,
                via_gateway=via_gw,
                gateway_bridge=gw_br,
                gateway_channel=gw_ch,
                sw_profile=sw_prof,
                out_root=out_root,
                reporter=rep,
            ),
            on_success=lambda res, g=gen: self._on_keys_written(res, expected_gen=g),
        )

    def _on_keys_written(self, res: dict[str, Any], *, expected_gen: int | None = None) -> None:
        if not self._callback_valid(expected_gen):
            return
        prev_ffb_slots = self._status.get("ffb_slots") if isinstance(self._status, dict) else None
        prev_ffb_count = self._status.get("ffb_learned_count") if isinstance(self._status, dict) else None
        if res.get("active_ika_hex"):
            self._ika_hex = str(res["active_ika_hex"])
            self._draft_cur_ika = self._ika_hex.upper()
        if res.get("new_gfa_hex"):
            self._gfa_hex = str(res["new_gfa_hex"])
            self._draft_new_gfa = self._gfa_hex.upper()
            self._draft_ffb_gfa = self._gfa_hex.upper()
        if isinstance(res.get("status_after"), dict):
            new_st = dict(res["status_after"])
            if not new_st.get("ffb_slots") and prev_ffb_slots:
                new_st["ffb_slots"] = prev_ffb_slots
                if new_st.get("ffb_learned_count") is None and prev_ffb_count is not None:
                    new_st["ffb_learned_count"] = prev_ffb_count
            self._status = new_st
        if res.get("ika_written"):
            self._ika_virgin = False
            if isinstance(self._status, dict) and self._status.get("ika_virgin"):
                self._status["ika_virgin"] = False
        elif isinstance(self._status, dict) and "ika_virgin" in self._status and self._status["ika_virgin"] is not None:
            self._ika_virgin = bool(self._status["ika_virgin"])
        if res.get("gfa_written"):
            self._gfa_virgin = False
        elif res.get("ika_written"):
            self._gfa_virgin = True
        self._record_session_report(res)
        self.refresh()
        self.changed.emit()

    def action_adapt_selected_ffb(self) -> None:
        if self.runner.is_busy or not ensure_ready(self.conn, self):
            return
        if self._discard_stale_cluster():
            self.refresh()
            return
        cm = self._cluster_material or {}
        gfa_fallback = "" if self._status.get("cp_active") else (cm.get("gfa_hex") or "")
        gfa_raw = (
            self.ed_ffb_gfa.text()
            if hasattr(self, "ed_ffb_gfa") and _qt_valid(self.ed_ffb_gfa)
            else (self._draft_ffb_gfa if self._draft_ffb_gfa is not None else (self._gfa_hex or gfa_fallback))
        ).strip()
        kc_raw = (
            self.ed_ffb_kc.text()
            if hasattr(self, "ed_ffb_kc") and _qt_valid(self.ed_ffb_kc)
            else (self._draft_ffb_kc if self._draft_ffb_kc is not None else (cm.get("kc_hex") or ""))
        ).strip()
        kffb_raw = (
            self.ed_ffb_kffb.text()
            if hasattr(self, "ed_ffb_kffb") and _qt_valid(self.ed_ffb_kffb)
            else (self._draft_ffb_kffb if self._draft_ffb_kffb is not None else (cm.get("k_ffb_hex") or ""))
        ).strip()
        if hasattr(self, "cmb_ffb_freq") and _qt_valid(self.cmb_ffb_freq) and self.cmb_ffb_freq.currentData() is not None:
            self._draft_ffb_freq = int(self.cmb_ffb_freq.currentData())
        freq_code = int(self._draft_ffb_freq)

        gfa_ok, gfa_txt = self._parse_hex_field(gfa_raw, 16, allow_empty=True)
        if not gfa_ok:
            QMessageBox.warning(
                self,
                tr("common.invalid_gfa"),
                tr("ui.bcm.09_bcm_gfa_must_contain_exactly_32"),
            )
            return
        kc_ok, kc_txt = self._parse_hex_field(kc_raw, 16, allow_empty=True)
        if not kc_ok:
            QMessageBox.warning(
                self,
                tr("ui.bcm.invalid_k_c"),
                tr("ui.bcm.master_key_k_c_must_contain_exactly"),
            )
            return
        kffb_ok, kffb_txt = self._parse_hex_field(kffb_raw, 16, allow_empty=True)
        if not kffb_ok:
            QMessageBox.warning(
                self,
                tr("ui.bcm.invalid_k_ffb"),
                tr("ui.bcm.ffb_secret_k_ffb_must_contain_exactly"),
            )
            return

        if kc_txt and not self._kffb_manual_override:
            kffb_txt = bcm_derive_k_ffb(bytes.fromhex(kc_txt)).hex().upper()
            self._draft_ffb_kffb = kffb_txt

        if not kffb_txt and not kc_txt:
            QMessageBox.warning(
                self,
                "ContiTool",
                tr("ui.bcm.enter_k_c_k_ffb_click_read"),
            )
            return

        keys_list: list[dict[str, Any]] = []
        for idx, row_data in enumerate(self._draft_ffb_rows, start=1):
            if not row_data["enabled"]:
                continue
            ser_ok, ser_hex = self._parse_hex_field(str(row_data["serial"]), 4, allow_empty=True)
            if not ser_ok:
                QMessageBox.warning(
                    self,
                    "ContiTool",
                    tr("ui.bcm.slot_idx_serial_id_must_be_exactly", idx=idx),
                )
                return
            if not ser_hex:
                continue
            key_item: dict[str, Any] = {
                "slot_number": idx,
                "serial_id": ser_hex,
                "rolling_counter": int(row_data["counter"]),
                "freq_code": freq_code,
            }
            if row_data.get("flags_hex"):
                key_item["flags_hex"] = str(row_data["flags_hex"])
            keys_list.append(key_item)

        if not keys_list:
            QMessageBox.warning(
                self,
                "ContiTool",
                tr("ui.bcm.select_least_one_key_slot_serial_id"),
            )
            return

        serial_summary = ", ".join(f"#{k['slot_number']} ({k['serial_id']})" for k in keys_list)
        if (
            QMessageBox.question(
                self,
                tr("ui.bcm.adapt_ffb_remote_keys"),
                tr(
                    "ui.bcm.overwrite_ffb_remote_key_slots_09_bcm",
                    keys_list_count=len(keys_list),
                    serial_summary=serial_summary,
                ),
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            != QMessageBox.StandardButton.Yes
        ):
            return
        if self.runner.is_busy or not ensure_ready(self.conn, self):
            return

        port, iface = self.conn.port, self.conn.interface
        out_root = self.conn.out_dir
        sw_prof = self._selected_sw_profile()
        via_gw, gw_br, gw_ch = self._via_gateway, self._gateway_bridge, self._gateway_channel
        gen = self._session_gen
        self.runner.run_task(
            tr("ui.bcm.adapting_ffb_remote_keys_wfs_ch_3"),
            lambda rep: can_bcm_adapt_ffb(
                port,
                gfa=gfa_txt or None,
                kc=kc_txt or None,
                k_ffb=kffb_txt or None,
                keys=keys_list,
                freq_code=freq_code,
                verify_after=True,
                interface=iface,
                via_gateway=via_gw,
                gateway_bridge=gw_br,
                gateway_channel=gw_ch,
                sw_profile=sw_prof,
                out_root=out_root,
                reporter=rep,
            ),
            on_success=lambda res, g=gen: self._on_ffb_adapted(res, expected_gen=g),
        )

    def action_clear_all_ffb(self) -> None:
        if self.runner.is_busy or not ensure_ready(self.conn, self):
            return
        cm = self._cluster_material or {}
        gfa_fallback = "" if self._status.get("cp_active") else (cm.get("gfa_hex") or "")
        gfa_raw = (
            self.ed_ffb_gfa.text()
            if hasattr(self, "ed_ffb_gfa") and _qt_valid(self.ed_ffb_gfa)
            else (self._draft_ffb_gfa if self._draft_ffb_gfa is not None else (self._gfa_hex or gfa_fallback))
        ).strip()
        kc_raw = (
            self.ed_ffb_kc.text()
            if hasattr(self, "ed_ffb_kc") and _qt_valid(self.ed_ffb_kc)
            else (self._draft_ffb_kc if self._draft_ffb_kc is not None else (cm.get("kc_hex") or ""))
        ).strip()
        kffb_raw = (
            self.ed_ffb_kffb.text()
            if hasattr(self, "ed_ffb_kffb") and _qt_valid(self.ed_ffb_kffb)
            else (self._draft_ffb_kffb if self._draft_ffb_kffb is not None else (cm.get("k_ffb_hex") or ""))
        ).strip()

        gfa_ok, gfa_txt = self._parse_hex_field(gfa_raw, 16, allow_empty=True)
        if not gfa_ok:
            QMessageBox.warning(
                self,
                tr("common.invalid_gfa"),
                tr("ui.bcm.09_bcm_gfa_must_contain_exactly_32"),
            )
            return
        kc_ok, kc_txt = self._parse_hex_field(kc_raw, 16, allow_empty=True)
        if not kc_ok:
            QMessageBox.warning(
                self,
                tr("ui.bcm.invalid_k_c"),
                tr("ui.bcm.master_key_k_c_must_contain_exactly"),
            )
            return
        kffb_ok, kffb_clean = self._parse_hex_field(kffb_raw, 16, allow_empty=True)
        if not kffb_ok:
            QMessageBox.warning(
                self,
                tr("ui.bcm.invalid_k_ffb"),
                tr("ui.bcm.ffb_secret_k_ffb_must_contain_exactly"),
            )
            return

        if (
            QMessageBox.question(
                self,
                tr("ui.bcm.clear_all_ffb_remote_keys"),
                tr("ui.bcm.erase_all_learned_ffb_remote_keys_09"),
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            != QMessageBox.StandardButton.Yes
        ):
            return
        if self.runner.is_busy or not ensure_ready(self.conn, self):
            return
        if kc_txt and not self._kffb_manual_override:
            kffb_clean = bcm_derive_k_ffb(bytes.fromhex(kc_txt)).hex().upper()
            self._draft_ffb_kffb = kffb_clean
        kffb_txt = kffb_clean or ("" if kc_txt else ("00" * 16))
        port, iface = self.conn.port, self.conn.interface
        out_root = self.conn.out_dir
        sw_prof = self._selected_sw_profile()
        via_gw, gw_br, gw_ch = self._via_gateway, self._gateway_bridge, self._gateway_channel
        gen = self._session_gen
        self.runner.run_task(
            tr("ui.bcm.clearing_all_ffb_remote_key_slots_80"),
            lambda rep: can_bcm_adapt_ffb(
                port,
                gfa=gfa_txt or None,
                kc=kc_txt or None,
                k_ffb=kffb_txt or None,
                clear_all=True,
                verify_after=True,
                interface=iface,
                via_gateway=via_gw,
                gateway_bridge=gw_br,
                gateway_channel=gw_ch,
                sw_profile=sw_prof,
                out_root=out_root,
                reporter=rep,
            ),
            on_success=lambda res, g=gen: self._on_ffb_adapted(res, expected_gen=g),
        )

    def action_read_cluster_and_adapt_ffb(self) -> None:
        if self.runner.is_busy or not ensure_ready(self.conn, self):
            return
        sync_gfa = self._draft_sync_gfa
        sync_note = (tr("ui.bcm.bcm_gfa_will_also_be_synchronized_cluster") if sync_gfa else '')
        if (
            QMessageBox.question(
                self,
                tr("ui.bcm.read_17_cluster_adapt_ffb"),
                tr(
                    "ui.bcm.read_keys_transponders_instrument_cluster_17_over",
                    sync_note=sync_note,
                ),
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            != QMessageBox.StandardButton.Yes
        ):
            return
        if self.runner.is_busy or not ensure_ready(self.conn, self):
            return
        port, iface = self.conn.port, self.conn.interface
        out_root = self.conn.out_dir
        sw_prof = self._selected_sw_profile()
        cur_ika = self._ika_hex or None
        via_gw, gw_br, gw_ch = self._via_gateway, self._gateway_bridge, self._gateway_channel
        gen = self._session_gen
        self.runner.run_task(
            tr("ui.bcm.reading_17_fpk_e_over_can_adapting"),
            lambda rep: can_bcm_adapt_ffb_from_cluster(
                port,
                fpke_dflash=None,
                sync_bcm_gfa_to_cluster=sync_gfa,
                current_bcm_ika=cur_ika,
                interface=iface,
                via_gateway=via_gw,
                gateway_bridge=gw_br,
                gateway_channel=gw_ch,
                sw_profile=sw_prof,
                out_root=out_root,
                reporter=rep,
            ),
            on_success=lambda res, g=gen: self._on_ffb_adapted(res, expected_gen=g),
        )

    def _on_ffb_adapted(self, res: dict[str, Any], *, expected_gen: int | None = None) -> None:
        if not self._callback_valid(expected_gen):
            return
        self._ffb_drafts_dirty = False
        self._kffb_manual_override = False
        if res.get("gfa_hex"):
            self._gfa_hex = str(res["gfa_hex"])
            self._draft_ffb_gfa = self._gfa_hex.upper()
        if res.get("k_ffb_hex"):
            self._k_ffb_hex = str(res["k_ffb_hex"])
            self._draft_ffb_kffb = self._k_ffb_hex.upper()
        if isinstance(res.get("status_after"), dict):
            self._status = res["status_after"]
        if isinstance(res.get("cluster_material"), dict):
            self._cluster_source_digest = None
            self._apply_cluster_material_to_drafts(res["cluster_material"])
            if self._status.get("ffb_slots"):
                self._apply_bcm_slots_to_drafts(refresh_ui=False)
        else:
            adapted_kffb = str(res.get("k_ffb_hex") or "").strip().upper()
            self._sync_ffb_drafts_from_state()
            if adapted_kffb:
                self._draft_ffb_kffb = adapted_kffb
        self._record_session_report(res)
        self.refresh()
        self.changed.emit()

    def action_read_dtc(self) -> None:
        if self.runner.is_busy or not ensure_ready(self.conn, self):
            return
        port, iface = self.conn.port, self.conn.interface
        via_gw = self._via_gateway
        gen = self._session_gen
        self._dtcs = None
        self.runner.run_task(
            tr("ui.bcm.reading_09_bcm_fault_codes_19_02"),
            lambda rep: can_uds_read_dtc(
                port,
                tx_id=BCM_UDS_TX_ID,
                rx_id=BCM_UDS_RX_ID,
                ecu_kind="bcm",
                via_gateway=via_gw,
                interface=iface,
                reporter=rep,
            ),
            on_success=lambda res, g=gen: self._on_dtc_read(res, expected_gen=g),
        )

    def action_clear_dtc(self) -> None:
        if self.runner.is_busy or not ensure_ready(self.conn, self):
            return
        port, iface = self.conn.port, self.conn.interface
        sw_prof = self._selected_sw_profile()
        via_gw = self._via_gateway
        gen = self._session_gen
        self._dtcs = None
        self.runner.run_task(
            tr("ui.bcm.clearing_09_bcm_fault_codes_14_ff"),
            lambda rep: can_bcm_clear_dtcs(
                port,
                via_gateway=via_gw,
                sw_profile=sw_prof,
                interface=iface,
                reporter=rep,
            ),
            on_success=lambda res, g=gen: self._on_dtc_read(res, expected_gen=g),
        )

    def _on_dtc_read(self, res: dict[str, Any], *, expected_gen: int | None = None) -> None:
        if not self._callback_valid(expected_gen):
            return
        self._dtcs = confirmed_dtcs(res)
        self.refresh()
