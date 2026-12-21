"""Working screen for VAG MQB 2B ELV / ESCL / J764 (Marquardt 3Q0 905 861): DFLASH 32/64 KB, WFS5, Virgin, IDac, DTC."""

from __future__ import annotations

from collections.abc import Callable
import hashlib
import html
import json
from pathlib import Path
from typing import Any

from PySide6.QtCore import Qt, QTimer, Signal
from PySide6.QtGui import QGuiApplication
from PySide6.QtWidgets import (
    QCheckBox,
    QFileDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidgetItem,
    QMessageBox,
    QPushButton,
    QVBoxLayout,
    QWidget,
)
from shiboken6 import isValid as _qt_valid

from contitool.can.ecus import DiscoveredEcu
from contitool.can.elv import (
    can_elv_adapt,
    can_elv_check_bootloader,
    can_elv_clear_dtc,
    can_elv_read_dflash,
    can_elv_read_dflash_spc,
    can_elv_read_idp,
    can_elv_reset_b2000,
    can_elv_reset_idac,
    can_elv_status,
    can_elv_virginize,
    can_elv_write_coding,
)
from contitool.core.dtc import describe_elv, status_text as dtc_status_text
from contitool.core.elv import (
    ELV_DFLASH_COMPACT_SIZE,
    ELV_DFLASH_RAW64K_SIZE,
    ELV_PFLASH_SIZE,
    ELV_UDS_RX_ID,
    ELV_UDS_TX_ID,
    elv_adapt_dflash,
    elv_bolt_state_label,
    elv_detect_profile,
    elv_extract_cluster_material,
    elv_extract_seed10_from_pflash,
    elv_idac_state_label,
    elv_is_dflash_bytes,
    elv_is_pflash_bytes,
    elv_mode_label,
    elv_parse_dflash,
    elv_virginize_dflash,
)
from contitool.core.elv_spc import (
    ELV_SPC_CLEAN_BLK33_SAFETY_64B,
    ELV_SPC_DFLASH_BASE_ADDR,
    ELV_SPC_DFLASH_FILENAMES,
    ELV_SPC_DFLASH_SIZE,
    ELV_SPC_PFLASH_SIZE,
    ELV_SPC_REPORT_FILENAMES,
    ELV_SPC_SHADOW_FLASH_BLOCK_SIZE,
    ELV_SPC_SYSTEM_NAME,
    ELV_VARIANT_SPC560D,
    ELV_VARIANT_V850,
    elv_is_spc_dflash_bytes,
    elv_is_spc_pflash_bytes,
    elv_spc_analyze_dflash,
    elv_spc_decode_block33,
    elv_spc_detect_variant,
    elv_spc_repair_b2000_dflash,
)
from contitool.core.fpke import is_fpke_dflash
from contitool.core.kombi import is_kombi_dflash
from contitool.gui.connection import CanConnection, ensure_ready
from contitool.gui.diagnostics import confirmed_dtcs
from contitool.gui.theme import mono_font, set_tone
from contitool.gui.widgets.page import (
    copy_button,
    Callout,
    Dialog,
    Section,
    button,
    clear_layout,
    divider,
    group_label,
    hint,
    run_dialog,
    set_pill,
    status_readout,
)
from contitool.gui.widgets.action_row import ActionRow
from contitool.gui.widgets.fields import field_box, ledger_row, metric_strip
from contitool.gui.widgets.commands import CommandMenu
from contitool.gui.widgets.unit_screen import UnitScreen
from contitool.gui.worker import OperationRunner
from contitool.i18n import subscribe_lang_change, tr
from contitool.storage import new_session, unit_name

ELV_GROUPS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("main", ("immo", "adapt")),
    ("service", ("status", "dtc")),
)

_SIBLING_DFLASH_NAMES: tuple[str, ...] = (
    "elv_dflash_32k.bin",
    "elv_dflash_64k.bin",
    "elv_dflash_32k_backup.bin",
    *ELV_SPC_DFLASH_FILENAMES,
    "elv_dflash.bin",
)


def _elv_identity_conflict(first: dict[str, Any], second: dict[str, Any]) -> bool:
    """Compare only identifiers present on both sides of a partial status read."""
    for field in ("part_number", "sw_version", "hw_part_number", "hw_version", "serial", "fazit", "vin", "asam_odx"):
        old = "".join(str(first.get(field) or "").split()).upper()
        new = "".join(str(second.get(field) or "").split()).upper()
        if old.strip("-") and new.strip("-") and old != new:
            return True
    return False


def _elv_report_matches(
    report: dict[str, Any],
    raw: bytes,
    variant: str,
    identity: dict[str, Any] | None,
) -> bool:
    """A neighbouring filename alone does not establish a common origin."""
    if report.get("ecu_kind") not in (None, "elv") or report.get("variant") not in (None, variant):
        return False
    if report.get("dflash_size") not in (None, len(raw)):
        return False
    hashes = [report.get("dflash_sha256")]
    for field in ("dflash_parsed", "dflash_analysis"):
        section = report.get(field)
        if isinstance(section, dict):
            hashes.append(section.get("sha256"))
    expected = {str(value).strip().lower() for value in hashes if value}
    if expected != {hashlib.sha256(raw).hexdigest()}:
        return False
    passport = report.get("passport")
    return not (identity and isinstance(passport, dict) and _elv_identity_conflict(identity, passport))


def _elv_nav_title(key: str) -> str:
    return {
        "immo": tr("ui.elv.immobilizer_keys"),
        "adapt": tr("ui.elv.adaptation_reset"),
        "status": tr("ui.elv.passport_memory"),
        "dtc": tr("common.fault_codes_dtc"),
    }[key]


def _clean_hex(txt: str) -> str:
    return "".join(txt.split()).replace("0x", "").replace("0X", "")


def _validate_hex_exact(txt: str, expected_bytes: int, label: str) -> str:
    cleaned = _clean_hex(txt)
    if len(cleaned) != expected_bytes * 2:
        raise ValueError(
            tr(
                "ui.elv.label_must_be_exactly_expected_bytes_hex",
                label=label,
                expected_bytes=expected_bytes * 2,
                expected_bytes_2=expected_bytes,
            )
        )
    try:
        bytes.fromhex(cleaned)
    except ValueError as exc:
        raise ValueError(
            tr("ui.elv.label_contains_invalid_characters_only_0_9", label=label)
        ) from exc
    return cleaned.upper()


def _parse_hex_byte(txt: str, label: str) -> int:
    cleaned = _clean_hex(txt)
    if not cleaned or len(cleaned) > 2:
        raise ValueError(
            tr("ui.elv.label_must_be_single_hex_byte_between", label=label)
        )
    try:
        val = int(cleaned, 16)
    except ValueError as exc:
        raise ValueError(
            tr("ui.elv.label_must_be_valid_hex_byte_00", label=label)
        ) from exc
    if not (0 <= val <= 0xFF):
        raise ValueError(
            tr("ui.elv.label_must_be_range_0x00_0xff", label=label)
        )
    return val


def _short_mode_badge(mode: int | None) -> tuple[str, str]:
    if mode == 0x01:
        return tr("ui.elv.new_virgin"), "ok"
    if mode == 0x02:
        return tr("ui.elv.adapted"), "info"
    if mode == 0xFF:
        return tr("ui.elv.plant_0xff"), "warn"
    return tr("common.unknown"), "muted"


def _is_dtc_active(item: dict[str, Any]) -> bool:
    if "active" in item:
        return bool(item["active"])
    return str(item.get("group") or "").lower() == "active"


def _localize_elv_dtc(item: dict[str, Any]) -> tuple[str, str, str]:
    """Return `(display_code, description, status_text)` in the current UI language."""
    disp = str(item.get("display") or item.get("code_hex") or item.get("code") or "—")
    desc = str(item.get("description") or "—")
    code_raw = item.get("code")
    if isinstance(code_raw, int) and code_raw > 0:
        d_disp, d_desc = describe_elv(code_raw)
        if d_disp:
            disp = d_disp
        if d_desc:
            desc = d_desc
    st_detail = str(item.get("status_text") or "")
    st_raw = item.get("status")
    if isinstance(st_raw, int):
        st_detail = dtc_status_text(st_raw)
    return disp, desc, st_detail


_ELV_BLOCK34_VADDRS: tuple[int, ...] = (0x07D1, 0x0809, 0x0841)
_ELV_BLOCK04_VADDRS: tuple[int, ...] = (0x0201, 0x0219, 0x0231)
_ELV_BLOCK02_VADDRS: tuple[int, ...] = (0x0181, 0x0199, 0x01B1)
_ELV_SPC_BLOCK34_VADDRS: tuple[int, ...] = (0x01C9, 0x0201, 0x0239)
_ELV_SPC_BLOCK04_VADDRS: tuple[int, ...] = (0x0271, 0x0289, 0x02A1)


def _rec_vaddr(rec: dict[str, Any]) -> int | None:
    va = rec.get("vaddr")
    if isinstance(va, int):
        return va
    va_hex = rec.get("vaddr_hex")
    if isinstance(va_hex, str) and va_hex.strip():
        try:
            return int(va_hex.strip(), 16)
        except ValueError:
            return None
    return None


def _records_block_crc_failed(records: Any, vaddrs: tuple[int, ...]) -> bool | None:
    if not isinstance(records, list) or not records:
        return None
    matched = [r for r in records if isinstance(r, dict) and _rec_vaddr(r) in vaddrs]
    if not matched:
        return None
    if any(r.get("crc_ok") is True for r in matched):
        return False
    if all(r.get("crc_ok") is False for r in matched):
        return True
    return None


def _is_ram_k5_confirmed(
    parsed: dict[str, Any] | None,
    verify_02f9: dict[str, Any] | None = None,
) -> bool:
    if not isinstance(parsed, dict):
        return False
    b34 = parsed.get("block34")
    if not isinstance(b34, dict) or not str(b34.get("slot_a_hex") or "").strip():
        return False
    ram_rec = parsed.get("ram_recovery")
    ram_flagged = (
        bool(b34.get("ram_recovered"))
        or (
            isinstance(ram_rec, dict)
            and bool(
                ram_rec.get("k5_verified_02f9")
                or ram_rec.get("match")
                or ram_rec.get("recovered")
                or ram_rec.get("ok")
            )
        )
        or (isinstance(verify_02f9, dict) and bool(verify_02f9.get("ram_recovered")))
    )
    if not ram_flagged:
        return False
    if isinstance(ram_rec, dict):
        if ram_rec.get("verified") is False or ram_rec.get("match") is False or ram_rec.get("ok") is False:
            return False
    if isinstance(verify_02f9, dict) and verify_02f9.get("verified"):
        return bool(verify_02f9.get("match"))
    return True


def _is_wfs5_idp_confirmed(parsed: dict[str, Any] | None) -> bool:
    if not isinstance(parsed, dict):
        return False
    b04 = parsed.get("block04")
    if not isinstance(b04, dict) or len(str(b04.get("idp_hex") or "").strip()) != 4:
        return False
    wfs_rec = parsed.get("wfs5_idp_recovery")
    flagged = bool(b04.get("wfs5_recovered")) or (
        isinstance(wfs_rec, dict) and bool(wfs_rec.get("ok") and wfs_rec.get("verified"))
    )
    if not flagged:
        return False
    if isinstance(wfs_rec, dict):
        if wfs_rec.get("ok") is False or wfs_rec.get("verified") is False:
            return False
    return True


def _is_ram_b04_confirmed(parsed: dict[str, Any] | None) -> bool:
    """Return True when Block 4 (`IDp` / `IDac`) was captured from RAM and verified against its CRC-32 trailer."""
    if not isinstance(parsed, dict):
        return False
    b04 = parsed.get("block04")
    return isinstance(b04, dict) and bool(b04.get("ram_recovered")) and len(str(b04.get("idp_hex") or "").strip()) == 4


def _is_ram_b02_confirmed(parsed: dict[str, Any] | None) -> bool:
    """Return True when Block 2 (lockouts / virgin opens) was captured from RAM and verified against its CRC-32 trailer."""
    if not isinstance(parsed, dict):
        return False
    b02 = parsed.get("block02")
    return isinstance(b02, dict) and bool(b02.get("ram_recovered"))


def _is_parsed_block_crc_valid(
    parsed: dict[str, Any] | None,
    block_key: str,
    vaddrs: tuple[int, ...],
) -> bool:
    if not isinstance(parsed, dict) or not parsed:
        return False
    blk = parsed.get(block_key)
    if isinstance(blk, dict) and "crc_ok" in blk and blk["crc_ok"] is not None:
        return bool(blk["crc_ok"])

    records = parsed.get("records")
    if isinstance(records, list) and records:
        rec_failed = _records_block_crc_failed(records, vaddrs)
        if rec_failed is not None:
            return not rec_failed
        return True

    enc_total = parsed.get("encrypted_crc_total_count")
    if enc_total:
        if parsed.get("encrypted_crc_ok") is False:
            return False
        enc_valid = parsed.get("encrypted_crc_valid_count")
        if enc_valid is not None and int(enc_valid) == 0:
            return False

    t_cnt = parsed.get("crc_total_count")
    if t_cnt:
        t_int = int(t_cnt)
        v_cnt = parsed.get("crc_valid_count")
        all_ok = parsed.get("all_crc_ok")
        if all_ok is False or (v_cnt is not None and int(v_cnt) < t_int):
            if v_cnt is None or int(v_cnt) == 0 or (t_int - int(v_cnt)) >= 3:
                return False

    return True


def _sanitize_dflash_parsed(
    parsed: dict[str, Any],
    *,
    verify_02f9: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Clear garbled Block 34 / 4 / 2 fields in parsed dicts or legacy JSON reports when CRC-32 failed."""
    out = dict(parsed)
    ram_ok = _is_ram_k5_confirmed(out, verify_02f9)
    wfs5_idp_ok = _is_wfs5_idp_confirmed(out)
    ram_b04_ok = _is_ram_b04_confirmed(out)
    ram_b02_ok = _is_ram_b02_confirmed(out)
    is_spc_parsed = (
        out.get("variant") == ELV_VARIANT_SPC560D
        or str(out.get("format") or "").startswith("spc560d")
    )
    b34_vaddrs = _ELV_SPC_BLOCK34_VADDRS if is_spc_parsed else _ELV_BLOCK34_VADDRS
    b04_vaddrs = _ELV_SPC_BLOCK04_VADDRS if is_spc_parsed else _ELV_BLOCK04_VADDRS

    if isinstance(out.get("block34"), dict) and not _is_parsed_block_crc_valid(out, "block34", b34_vaddrs):
        b34 = dict(out["block34"])
        b34["crc_ok"] = False
        if not ram_ok:
            b34["vin"] = ""
            b34["slot_a_hex"] = ""
            b34["power_class"] = None
            b34["power_class_hex"] = None
            b34["config"] = None
            b34["config_hex"] = None
            b34["brand"] = None
            b34["brand_hex"] = None
            b34["mode"] = None
            b34["mode_hex"] = None
            b34["mode_label"] = elv_mode_label(None)
        out["block34"] = b34

    if isinstance(out.get("block04"), dict) and not _is_parsed_block_crc_valid(out, "block04", b04_vaddrs):
        b04 = dict(out["block04"])
        b04["crc_ok"] = False
        if not ram_b04_ok:
            b04["last_r_hex"] = ""
        if not (wfs5_idp_ok or ram_b04_ok):
            b04["idp_hex"] = ""
            b04["idac_hex"] = ""
            b04["idac_state"] = None
            b04["idac_state_hex"] = None
            b04["idac_state_label"] = elv_idac_state_label(None)
        out["block04"] = b04

    if isinstance(out.get("block02"), dict) and not _is_parsed_block_crc_valid(out, "block02", _ELV_BLOCK02_VADDRS):
        b02 = dict(out["block02"])
        b02["crc_ok"] = False
        if not ram_b02_ok:
            b02["lockout_timers_hex"] = ""
            b02["error_counters_hex"] = ""
            b02["virgin_opens_left"] = None
        out["block02"] = b02

    return out


class ElvConfirmWriteDialog(Dialog):
    """Confirmation dialog before a mutating CAN write on 2B ELV (`2E 02E2` or `2E 02E1`)."""

    def __init__(
        self,
        *,
        title: str,
        subtitle: str,
        summary_html: str,
        action_label: str,
        via_gateway: bool = False,
        uses_bridge: bool = False,
        is_02e2: bool = True,
        danger: bool = False,
        support_warning: str | None = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent, title, subtitle, width=600)
        self.body.setSpacing(10)

        if support_warning:
            sup_box = Callout("warn")
            sup_box.label.setText(support_warning)
            self.body.addWidget(sup_box)

        lbl = hint(summary_html)
        lbl.setTextFormat(Qt.TextFormat.RichText)
        self.body.addWidget(lbl)

        safe = Callout("info")
        if via_gateway and not uses_bridge:
            safe.label.setText(
                tr("ui.elv.pre_write_key_check_contitool_verifies_entered")
            )
        else:
            safe.label.setText(
                tr("ui.elv.automatic_backup_verification_before_writing")
            )
        self.body.addWidget(safe)

        if uses_bridge:
            br_warn = Callout("warn")
            br_warn.label.setText(
                tr("ui.elv.via_j533_ram_bridge_gateway_temporarily_pauses")
            )
            self.body.addWidget(br_warn)

        if is_02e2:
            if via_gateway:
                eng_warn = Callout("warn")
                eng_warn.label.setText(
                    tr("ui.elv.write_precondition_2e_02e2_vehicle_engine_must")
                )
                self.body.addWidget(eng_warn)
        else:
            idac_note = Callout("info")
            idac_note.label.setText(
                tr("ui.elv.non_destructive_reset_2e_02e1_vin_k")
            )
            self.body.addWidget(idac_note)

        self.btn_ok = button(action_label, "DangerBtn" if danger else "PrimaryBtn", slot=self.accept)
        self.btn_ok.setCursor(Qt.CursorShape.PointingHandCursor)
        self.finish(ok=self.btn_ok)


class ElvReadIdpDialog(Dialog):
    """Dialog to read ELV partner MAC `IDp` over Komfort CAN via WFS5 `0x01B` `'casc'` → `0x01A` Type 3."""

    def __init__(
        self,
        *,
        idac_locked: bool | None,
        initial_idac: str = "",
        has_k5: bool = False,
        uses_bridge: bool = False,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(
            parent,
            tr("ui.elv.read_idp_elv_mac_via_wfs5_0x01b"),
            tr("ui.elv.reads_elvs_2_byte_partner_idp_elv"),
            width=600,
        )
        self.body.setSpacing(10)
        self._idac_locked = idac_locked

        info = Callout("info")
        if idac_locked is False:
            info.label.setText(
                tr("ui.elv.cluster_pairing_currently_unlearned_idac_0x00")
            )
        else:
            info.label.setText(
                tr("ui.elv.read_only_mode_0_writes_if_you")
            )
        self.body.addWidget(info)

        bolt_note = Callout("warn")
        bolt_note.label.setText(
            tr("ui.elv.precondition_steering_lock_bolt_must_be_locked")
        )
        self.body.addWidget(bolt_note)

        if uses_bridge:
            br_box = Callout("warn")
            br_box.label.setText(
                tr("ui.elv.via_j533_ram_bridge_gateway_temporarily_bridges")
            )
            self.body.addWidget(br_box)

        if not has_k5:
            k5_note = hint(
                tr("ui.elv.current_k_5_not_loaded_yet_it")
            )
            self.body.addWidget(k5_note)

        self.ed_idac = QLineEdit(initial_idac.strip().upper())
        self.ed_idac.setFont(mono_font(12))
        self.ed_idac.setPlaceholderText(
            tr("ui.elv.4_hex_e_g_a1b2_optional_if")
        )
        cell_idac, lbl_badge = field_box(
            tr("ui.elv.cluster_id_idac_2_bytes_hex"),
            self.ed_idac,
        )
        ElvScreen._bind_hex_validator(
            self.ed_idac,
            lbl_badge,
            2,
            allow_empty=True,
            empty_label=tr("ui.elv.opt"),
        )
        self.body.addWidget(cell_idac)

        self.cb_reset_idac = QCheckBox(
            tr("ui.elv.allow_idac_reset_2e_02e1_auto_restore")
        )
        self.cb_reset_idac.setChecked(idac_locked is True and not initial_idac.strip())
        if idac_locked is False:
            self.cb_reset_idac.setVisible(False)
        self.body.addWidget(self.cb_reset_idac)

        self.btn_ok = button(tr("ui.elv.read_idp"), "PrimaryBtn", slot=self._try_accept)
        self.btn_ok.setCursor(Qt.CursorShape.PointingHandCursor)
        self.finish(ok=self.btn_ok)

        self.ed_idac.textChanged.connect(self._update_btn_state)
        self.cb_reset_idac.toggled.connect(self._update_btn_state)
        self._update_btn_state()

    @property
    def selected_idac_hex(self) -> str | None:
        raw = _clean_hex(self.ed_idac.text()).upper()
        return raw if len(raw) == 4 else None

    @property
    def allow_reset_idac(self) -> bool:
        return bool(self.cb_reset_idac.isChecked()) if self._idac_locked is not False else False

    def _update_btn_state(self) -> None:
        raw = _clean_hex(self.ed_idac.text())
        hex_valid = len(raw) == 4 and all(c in "0123456789abcdefABCDEF" for c in raw)
        if raw and not hex_valid:
            self.btn_ok.setEnabled(False)
            return
        if self._idac_locked is False:
            self.btn_ok.setEnabled(True)
            return
        self.btn_ok.setEnabled(hex_valid or self.cb_reset_idac.isChecked())

    def _try_accept(self) -> None:
        raw = _clean_hex(self.ed_idac.text())
        if raw:
            try:
                _validate_hex_exact(raw, 2, "IDac")
            except ValueError as exc:
                QMessageBox.warning(self, tr("ui.elv.check_idac"), str(exc))
                return
        elif self._idac_locked is not False and not self.cb_reset_idac.isChecked():
            QMessageBox.warning(
                self,
                tr("ui.elv.enter_idac_allow_reset"),
                tr("ui.elv.enter_known_cluster_idac_4_hex_read"),
            )
            return
        self.accept()


class ElvScreen(UnitScreen):
    """Unified workspace for 2B ELV / J764 (Marquardt 3Q0 905 861) matching BcmScreen and MrrScreen."""

    changed = Signal()
    open_terminal_requested = Signal(str)
    note = Signal(str)
    _k5_switched = Signal(int, str)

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
        self._k5_switched.connect(self._on_verified_k5_switched)

        self._session_gen: int = 0
        self._is_open: bool = False
        self._offline_mode: bool = False
        self._via_gateway: bool = False
        self._gateway_bridge: bool = False
        self._gateway_channel: int = 0

        self._passport: dict[str, Any] = {}
        self._status: dict[str, Any] = {}
        self._dflash_bytes: bytes | None = None
        self._dflash_parsed: dict[str, Any] | None = None
        self._spc_dflash_analysis: dict[str, Any] | None = None
        self._dflash_path: Path | None = None
        self._active_seed10: bytes | None = None
        self._pflash_path: Path | None = None
        self._report_path: Path | None = None
        self._verify_02f9: dict[str, Any] | None = None
        self._recovered_k5_hex: str = ""
        self._recovered_k5_source: str = ""
        self._last_live_k5_cache: dict[str, Any] | None = None
        self._recovered_idp_hex: str = ""
        self._recovered_idp_source: str = ""
        self._bootloader_check: dict[str, Any] | None = None
        self._dtcs: list[dict[str, Any]] | None = None

        self._cluster_material: dict[str, Any] | None = None
        self._cluster_source_manual: bool = False
        self._cluster_dflash_sha: str = ""

        self._key: str = "immo"
        self._last_rendered_key: str = ""
        self._show_eeelib_records: bool = False
        self._eeelib_table: QFrame | None = None
        self._btn_eeelib_toggle: QPushButton | None = None
        self._eeelib_count: int = 0

        # Persistent drafts across page re-renders
        self._draft_vin: str = ""
        self._draft_new_k5: str = ""
        self._draft_power_class: str = ""
        self._draft_cfg: str = "80"
        self._draft_brand: str = "01"
        self._draft_cur_k5: str = ""
        self._draft_offline_idac: str = ""
        self._draft_virgin_k5: str = ""

        # Live line-edit references synced before rebuilds
        self._ed_vin: QLineEdit | None = None
        self._ed_new_k5: QLineEdit | None = None
        self._ed_pc: QLineEdit | None = None
        self._ed_cfg: QLineEdit | None = None
        self._ed_brand: QLineEdit | None = None
        self._ed_cur_k5: QLineEdit | None = None
        self._ed_offline_idac: QLineEdit | None = None
        self._ed_virgin_k5: QLineEdit | None = None
        self.btn_read_df: QPushButton | None = None
        self.btn_read_df_spc: QPushButton | None = None

        self._build_workspace("2B", ELV_GROUPS, self._workspace_actions())

        self.conn.changed.connect(self._on_conn_or_busy)
        self.runner.busy_changed.connect(lambda _b: self._on_conn_or_busy(check_adapter=False))
        self._unsub = subscribe_lang_change(lambda _l: self._refresh_all())
        self.destroyed.connect(lambda *_a, u=self._unsub: u())
        self.select("immo")
        self._refresh_all()

    # ────────────────────────────── Properties & Lifecycle ──────────────────────────────

    @property
    def is_open(self) -> bool:
        return self._is_open

    @property
    def part_number(self) -> str:
        ident = (self._dflash_parsed or {}).get("identity") or {}
        file_ident = (self._spc_dflash_analysis or {}).get("file_identity") if self._offline_mode else None
        return str(
            self._passport.get("part_number")
            or ident.get("part_number")
            or self._passport.get("hw_part_number")
            or (file_ident.get("part_number") if isinstance(file_ident, dict) else None)
            or "3Q0905861"
        )

    def _b34_vaddrs(self) -> tuple[int, ...]:
        is_spc = (
            self._detected_variant() == ELV_VARIANT_SPC560D
            or str((self._dflash_parsed or {}).get("format") or "").startswith("spc560d")
        )
        return _ELV_SPC_BLOCK34_VADDRS if is_spc else _ELV_BLOCK34_VADDRS

    def _b04_vaddrs(self) -> tuple[int, ...]:
        is_spc = (
            self._detected_variant() == ELV_VARIANT_SPC560D
            or str((self._dflash_parsed or {}).get("format") or "").startswith("spc560d")
        )
        return _ELV_SPC_BLOCK04_VADDRS if is_spc else _ELV_BLOCK04_VADDRS

    def _is_block34_crc_valid(self) -> bool:
        return _is_parsed_block_crc_valid(self._dflash_parsed, "block34", self._b34_vaddrs())

    def _is_block34_k5_valid(self) -> bool:
        return self._is_block34_crc_valid() or _is_ram_k5_confirmed(self._dflash_parsed, self._verify_02f9)

    def _is_block04_valid(self) -> bool:
        return _is_parsed_block_crc_valid(self._dflash_parsed, "block04", self._b04_vaddrs())

    def _is_block04_idp_valid(self) -> bool:
        return (
            self._is_block04_valid()
            or _is_wfs5_idp_confirmed(self._dflash_parsed)
            or _is_ram_b04_confirmed(self._dflash_parsed)
        )

    def _is_block02_valid(self) -> bool:
        return (
            _is_parsed_block_crc_valid(self._dflash_parsed, "block02", _ELV_BLOCK02_VADDRS)
            or _is_ram_b02_confirmed(self._dflash_parsed)
        )

    @property
    def current_k5_hex(self) -> str:
        if self._is_block34_k5_valid():
            b34 = (self._dflash_parsed or {}).get("block34") or {}
            val = str(b34.get("slot_a_hex") or "").upper()
            if len(val) == 32:
                return val
        return self._recovered_k5_hex

    @property
    def current_idp_hex(self) -> str:
        if self._is_block04_idp_valid():
            b04 = (self._dflash_parsed or {}).get("block04") or {}
            val = str(b04.get("idp_hex") or "").upper()
            if val:
                return val
        return self._recovered_idp_hex

    def _current_mode(self) -> int | None:
        if "mode" in self._status and self._status["mode"] is not None:
            return int(self._status["mode"])
        if not self._is_block34_k5_valid():
            return None
        b34 = (self._dflash_parsed or {}).get("block34") or {}
        return b34.get("mode")

    def _detected_variant(self) -> str | None:
        det = elv_spc_detect_variant(self._passport)
        if det["variant"] in (ELV_VARIANT_SPC560D, ELV_VARIANT_V850):
            return str(det["variant"])
        if not det.get("conflict") and self._spc_dflash_analysis is not None:
            return ELV_VARIANT_SPC560D
        return None

    def _elv_unit_name(self) -> str:
        ident = (self._dflash_parsed or {}).get("identity") or {}
        fazit = str(self._passport.get("fazit") or ident.get("fazit") or "ELV")
        u_name = unit_name(self.part_number, fazit)
        return "elv_3q0905861" if u_name == "unknown" else u_name

    def _reset_drafts(self, *, keep_cur_k5: str = "") -> None:
        # A refresh first syncs editor text. Never read it back from the previous document.
        self._detach_draft_editors()
        self._draft_vin = ""
        self._draft_new_k5 = ""
        self._draft_power_class = ""
        self._draft_cfg = "80"
        self._draft_brand = "01"
        self._draft_cur_k5 = keep_cur_k5
        self._draft_offline_idac = ""
        self._draft_virgin_k5 = ""

    def _clear_elv_data(self) -> None:
        self._passport = {}
        self._status = {}
        self._dflash_bytes = None
        self._dflash_parsed = None
        self._spc_dflash_analysis = None
        self._dflash_path = None
        self._active_seed10 = None
        self._pflash_path = None
        self._report_path = None
        self._verify_02f9 = None
        self._recovered_k5_hex = ""
        self._recovered_k5_source = ""
        self._recovered_idp_hex = ""
        self._recovered_idp_source = ""
        self._dtcs = None
        self._bootloader_check = None
        self._show_eeelib_records = False
        self._cluster_material = None
        self._cluster_source_manual = False
        self._cluster_dflash_sha = ""
        self._reset_drafts()

    def select(self, key: str) -> None:
        if key in self._nav_items:
            self.nav.setCurrentItem(self._nav_items[key])

    def open_from_discovered(self, ecu: DiscoveredEcu) -> None:
        """Open the ELV screen from a bus scan card (`2B ELV`)."""
        self._session_gen += 1
        self._clear_elv_data()
        self._is_open = True
        self._offline_mode = False
        self._via_gateway = bool(ecu.via_gateway)
        self._gateway_bridge = bool(ecu.bridge_available)
        self._gateway_channel = 0 if ecu.gateway_channel is None else int(ecu.gateway_channel)
        self._passport = {
            "part_number": ecu.part_number,
            "sw_version": ecu.sw_version,
            "hw_part_number": ecu.hw_number,
            "hw_version": ecu.hw_version,
            "fazit": ecu.fazit,
            "vin": ecu.vin,
            "system_name": ecu.system_name,
            "asam_odx": ecu.did_value("F19E"),
            "asam_version": ecu.did_value("F1A2"),
            "in_bootloader": ecu.in_fbl,
        }
        self._maybe_restore_cached_live_k5()
        self._refresh_cluster_from_provider()
        self._refresh_all()
        self.changed.emit()

    def _cache_live_k5(self, k5_hex: str, source: str, passport: dict[str, Any] | None = None) -> None:
        ref_pp = dict(self._passport)
        if isinstance(passport, dict):
            for k, v in passport.items():
                if v not in (None, ""):
                    ref_pp[k] = v
        self._last_live_k5_cache = {
            "k5_hex": k5_hex.upper(),
            "source": source,
            "passport": ref_pp,
        }

    def _has_positive_unit_match(pp_a: dict[str, Any], pp_b: dict[str, Any]) -> bool:
        if _elv_identity_conflict(pp_a, pp_b):
            return False
        for f in ("fazit", "serial", "vin"):
            va = "".join(str(pp_a.get(f) or "").split()).upper()
            vb = "".join(str(pp_b.get(f) or "").split()).upper()
            if not va or va != vb or not va.strip("-F0"):
                continue
            if f == "vin" and len(va) != 17:
                continue
            return True
        return False

    def _maybe_restore_cached_live_k5(self) -> None:
        if self._offline_mode or self.current_k5_hex or not isinstance(self._last_live_k5_cache, dict):
            return
        cached_k5 = str(self._last_live_k5_cache.get("k5_hex") or "").upper()
        cached_pp = self._last_live_k5_cache.get("passport")
        if len(cached_k5) != 32 or not isinstance(cached_pp, dict):
            return
        if not ElvScreen._has_positive_unit_match(self._passport, cached_pp):
            return
        self._recovered_k5_hex = cached_k5
        self._recovered_k5_source = str(self._last_live_k5_cache.get("source") or "02f9")
        if not self._draft_cur_k5:
            self._draft_cur_k5 = cached_k5

    def set_recovered_k5(
        self,
        k5_hex: str,
        *,
        source: str = "02f9",
        passport: dict[str, Any] | None = None,
        status: dict[str, Any] | None = None,
    ) -> bool:
        """Record a cryptographically verified `K_5` (e.g. from `22 02F9` Sync Calculator or `Read IDp`) for CAN Virginize/Adapt."""
        cleaned = _clean_hex(k5_hex).upper()
        if len(cleaned) != 32 or not all(c in "0123456789ABCDEF" for c in cleaned):
            return False
        self._cache_live_k5(cleaned, source, passport)
        if self._offline_mode:
            return False
        if self._is_open and isinstance(passport, dict) and _elv_identity_conflict(self._passport, passport):
            return False
        if self._is_open:
            self._sync_drafts()
            if isinstance(passport, dict):
                for k, v in passport.items():
                    if v not in (None, ""):
                        self._passport[k] = v
            if isinstance(status, dict):
                for k, v in status.items():
                    if v is not None:
                        self._status[k] = v
            prev_k5 = self.current_k5_hex
            self._recovered_k5_hex = cleaned
            self._recovered_k5_source = source
            if not self._draft_cur_k5 or self._draft_cur_k5.upper() == prev_k5:
                self._draft_cur_k5 = cleaned
            if not (isinstance(self._verify_02f9, dict) and self._verify_02f9.get("match") is True):
                self._verify_02f9 = {"verified": True, "match": True, "source": source}
            self._refresh_all(sync_drafts=False)
            self.changed.emit()
        return True

    def set_routing(
        self,
        *,
        via_gateway: bool = False,
        gateway_bridge: bool = False,
        gateway_channel: int = 0,
    ) -> None:
        if (self._via_gateway, self._gateway_bridge, self._gateway_channel) != (
            bool(via_gateway), bool(gateway_bridge), int(gateway_channel)
        ):
            self._session_gen += 1
        self._offline_mode = False
        self._via_gateway = bool(via_gateway)
        self._gateway_bridge = bool(gateway_bridge)
        self._gateway_channel = int(gateway_channel)
        self._refresh_all()

    def _on_verified_k5_switched(self, expected_gen: int, new_k5: str) -> None:
        if not _qt_valid(self) or not self._is_open or self._session_gen != expected_gen:
            return
        self._sync_drafts()
        self._dflash_bytes = None
        self._dflash_parsed = None
        self._spc_dflash_analysis = None
        self._dflash_path = None
        if new_k5:
            self._recovered_k5_hex = new_k5.upper()
            self._recovered_k5_source = "02f9"
            self._cache_live_k5(new_k5.upper(), "02f9")
            self._draft_cur_k5 = new_k5.upper()
        self._refresh_all(sync_drafts=False)

    def open_from_read_result(
        self,
        res: dict[str, Any],
        *,
        via_gateway: bool = False,
        gateway_bridge: bool = False,
        gateway_channel: int = 0,
        dflash_path: Path | None = None,
    ) -> None:
        """Open or update ELV workspace from `can_elv_status` or `can_elv_read_dflash` result."""
        passport = res.get("passport") if isinstance(res.get("passport"), dict) else {}
        incoming = res.get("dflash_bytes")
        diff_dflash = incoming is not None and self._dflash_bytes is not None and bytes(incoming) != self._dflash_bytes
        same_open_unit = (
            self._is_open
            and not self._offline_mode
            and not _elv_identity_conflict(self._passport, passport)
            and (
                not diff_dflash
                or ElvScreen._has_positive_unit_match(self._passport, passport)
                or not any("".join(str(passport.get(f) or "").split()).strip("-F0") for f in ("fazit", "serial", "vin"))
                and not any("".join(str(self._passport.get(f) or "").split()).strip("-F0") for f in ("fazit", "serial", "vin"))
            )
        )
        prev_rec_k5 = (self._recovered_k5_hex or self.current_k5_hex) if same_open_unit else ""
        prev_rec_src = (self._recovered_k5_source or "ram_02f9") if same_open_unit else ""
        prev_draft_cur_k5 = ""
        if same_open_unit:
            self._sync_drafts()
            prev_draft_cur_k5 = self._draft_cur_k5
        if (
            not self._is_open
            or _elv_identity_conflict(self._passport, passport)
            or (incoming is not None and self._dflash_bytes is not None and incoming != self._dflash_bytes)
        ):
            self._clear_elv_data()
            if same_open_unit:
                self._draft_cur_k5 = prev_draft_cur_k5
        else:
            self._sync_drafts()
        self._session_gen += 1
        self._is_open = True
        self._offline_mode = False
        self._via_gateway = bool(via_gateway)
        self._gateway_bridge = bool(gateway_bridge)
        self._gateway_channel = int(gateway_channel)
        self._report_path = None

        for k, v in passport.items():
            if v is not None and v != "":
                self._passport[k] = v
        if isinstance(res.get("status"), dict):
            self._status = dict(res["status"])
        if incoming is not None:
            self._dflash_bytes = bytes(incoming)
        if isinstance(res.get("verify_02f9"), dict):
            self._verify_02f9 = dict(res["verify_02f9"])
        elif isinstance(res.get("dflash_parsed"), dict):
            self._verify_02f9 = None
        parsed_from_res = res.get("dflash_parsed")
        an_from_res = res.get("dflash_analysis")
        if parsed_from_res is None and isinstance(an_from_res, dict) and isinstance(an_from_res.get("dflash_parsed"), dict):
            parsed_from_res = an_from_res["dflash_parsed"]
        if isinstance(an_from_res, dict):
            self._spc_dflash_analysis = {k: v for k, v in an_from_res.items() if k not in ("dflash_parsed", "records")}
        elif isinstance(parsed_from_res, dict) and res.get("variant") != ELV_VARIANT_SPC560D:
            self._spc_dflash_analysis = None

        if isinstance(parsed_from_res, dict):
            self._dflash_parsed = _sanitize_dflash_parsed(
                dict(parsed_from_res),
                verify_02f9=self._verify_02f9,
            )
            if self._is_block04_idp_valid():
                self._recovered_idp_hex = ""
                self._recovered_idp_source = ""
            if not self._draft_cur_k5 and self.current_k5_hex:
                self._draft_cur_k5 = self.current_k5_hex
        elif isinstance(an_from_res, dict):
            self._dflash_parsed = None
        if self.current_k5_hex:
            self._cache_live_k5(self.current_k5_hex, "dflash")
        elif prev_rec_k5:
            self._recovered_k5_hex = prev_rec_k5
            self._recovered_k5_source = prev_rec_src
            if not self._draft_cur_k5:
                self._draft_cur_k5 = prev_rec_k5
        else:
            self._maybe_restore_cached_live_k5()
        if dflash_path is not None:
            self._dflash_path = dflash_path
        elif (res.get("saved_files") or {}).get("dflash"):
            self._dflash_path = Path(res["saved_files"]["dflash"])
        if "dtcs" in res:
            self._dtcs = confirmed_dtcs(res)

        self._refresh_cluster_from_provider()
        self._refresh_all(sync_drafts=False)
        self.changed.emit()

    @staticmethod
    def _find_sibling_pflash_seed10(folder: Path, dflash_bytes: bytes) -> tuple[bytes, Path, dict[str, Any]] | None:
        """Look for a matching ELV PFLASH / SPC560D Shadow Flash in `folder` to decrypt custom `seed10` DFLASH."""
        if not folder.is_dir():
            return None
        allowed_sizes = (
            ELV_PFLASH_SIZE,
            ELV_SPC_SHADOW_FLASH_BLOCK_SIZE,
            1024,
            ELV_SPC_PFLASH_SIZE + ELV_SPC_SHADOW_FLASH_BLOCK_SIZE,
        )
        for cand in sorted(folder.iterdir()):
            if not cand.is_file() or cand.suffix.lower() not in (".bin", ".raw"):
                continue
            try:
                fsize = cand.stat().st_size
                if fsize not in allowed_sizes:
                    continue
                pf_raw = cand.read_bytes()
                if fsize == ELV_PFLASH_SIZE and not (
                    elv_is_pflash_bytes(pf_raw) or elv_is_spc_pflash_bytes(pf_raw)
                ):
                    continue
                seed10 = elv_extract_seed10_from_pflash(pf_raw)
                re_parsed = elv_parse_dflash(dflash_bytes, seed10=seed10)
                if re_parsed.get("encrypted_crc_ok"):
                    return seed10, cand, re_parsed
            except (OSError, ValueError):
                continue
        return None

    def open_from_dflash_file(
        self,
        path: Path,
        raw: bytes | None = None,
        *,
        seed10: bytes | None = None,
        pflash_path: Path | None = None,
    ) -> None:
        """Open an offline 32 KiB or 64 KiB ELV Data Flash dump file (V850 or SPC560D)."""
        data = path.read_bytes() if raw is None else bytes(raw)
        if not elv_is_dflash_bytes(data) and elv_is_spc_dflash_bytes(data, filename=path.name):
            eff_seed10 = seed10
            eff_pflash = pflash_path
            raw_spc_analysis = elv_spc_analyze_dflash(data, seed10=eff_seed10)
            spc_parsed_raw = (
                dict(raw_spc_analysis["dflash_parsed"])
                if isinstance(raw_spc_analysis.get("dflash_parsed"), dict)
                else None
            )
            if spc_parsed_raw is not None and eff_seed10 is None and not spc_parsed_raw.get("encrypted_crc_ok", True):
                sib = self._find_sibling_pflash_seed10(path.parent, data)
                if sib is not None:
                    eff_seed10, eff_pflash, spc_parsed_raw = sib
            spc_analysis = {k: v for k, v in raw_spc_analysis.items() if k not in ("dflash_parsed", "records")}
            sib_report: Path | None = None
            sib_data: dict[str, Any] = {}
            unmatched = False
            identity = spc_analysis.get("file_identity") or (spc_parsed_raw or {}).get("identity")
            if path.parent.is_dir():
                for rname in ELV_SPC_REPORT_FILENAMES:
                    cand_r = path.parent / rname
                    if cand_r.is_file():
                        try:
                            loaded = json.loads(cand_r.read_text(encoding="utf-8"))
                            if isinstance(loaded, dict) and _elv_report_matches(loaded, data, ELV_VARIANT_SPC560D, identity):
                                sib_data = loaded
                                sib_report = cand_r
                                break
                            unmatched = True
                        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
                            continue

            if unmatched and sib_report is None:
                self.note.emit(tr("ui.elv.sibling_unconfirmed"))
            self._session_gen += 1
            self._clear_elv_data()
            self._is_open = True
            self._offline_mode = True
            self._via_gateway = False
            self._gateway_bridge = False
            self._gateway_channel = 0
            self._dflash_bytes = data
            self._spc_dflash_analysis = spc_analysis
            self._dflash_path = path
            self._active_seed10 = eff_seed10
            self._pflash_path = eff_pflash
            self._report_path = sib_report
            self._verify_02f9 = dict(sib_data["verify_02f9"]) if isinstance(sib_data.get("verify_02f9"), dict) else None
            self._recovered_idp_hex = ""
            self._recovered_idp_source = ""
            self._bootloader_check = None
            self._dtcs = confirmed_dtcs(sib_data)
            self._show_eeelib_records = False

            if spc_parsed_raw is not None:
                parsed = _sanitize_dflash_parsed(spc_parsed_raw, verify_02f9=self._verify_02f9)
                self._dflash_parsed = parsed
                ident = parsed["identity"]
                b34 = parsed["block34"]
                b04 = parsed["block04"]
                b31 = parsed["block31"]
                b34_crc_ok = _is_parsed_block_crc_valid(parsed, "block34", _ELV_BLOCK34_VADDRS)
                b04_crc_ok = _is_parsed_block_crc_valid(parsed, "block04", _ELV_BLOCK04_VADDRS)
                b31_crc_ok = b31.get("crc_ok") is not False

                passport_in: dict[str, Any] = {
                    "part_number": ident.get("part_number", ""),
                    "sw_version": ident.get("sw_version", ""),
                    "hw_part_number": ident.get("hw_part_number", ""),
                    "hw_version": ident.get("hw_version", ""),
                    "asam_odx": ident.get("asam_odx", "") or ELV_SPC_SYSTEM_NAME,
                    "asam_version": ident.get("asam_version", ""),
                    "fazit": ident.get("fazit", ""),
                    "serial": ident.get("serial", ""),
                    "coding_hex": ident.get("coding_hex", ""),
                }
                if b34_crc_ok and b34.get("vin"):
                    passport_in["vin"] = b34["vin"]
                if isinstance(sib_data.get("passport"), dict):
                    for k, v in sib_data["passport"].items():
                        if v not in (None, ""):
                            passport_in[k] = v
                self._passport = passport_in

                status_in: dict[str, Any] = {}
                if b34_crc_ok:
                    if b34.get("mode") is not None:
                        status_in["mode"] = b34["mode"]
                        status_in["mode_hex"] = b34.get("mode_hex")
                        status_in["mode_label"] = b34.get("mode_label")
                    if b34.get("power_class") is not None:
                        status_in["power_class"] = b34["power_class"]
                        status_in["power_class_hex"] = b34.get("power_class_hex")
                    if b34.get("brand") is not None:
                        status_in["brand"] = b34["brand"]
                        status_in["brand_hex"] = b34.get("brand_hex")
                if b04_crc_ok and b04.get("idac_state") is not None:
                    status_in["idac_locked"] = b04.get("idac_state") == 0xAA
                if b31_crc_ok and b31.get("lock_cycles") is not None:
                    status_in["lock_cycles"] = b31["lock_cycles"]
                if isinstance(sib_data.get("status"), dict):
                    for k, v in sib_data["status"].items():
                        if v is not None and v != "":
                            status_in[k] = v
                self._status = status_in
                self._reset_drafts(keep_cur_k5=self.current_k5_hex)
            else:
                self._dflash_parsed = None
                self._passport = (
                    dict(sib_data["passport"])
                    if isinstance(sib_data.get("passport"), dict)
                    else {"asam_odx": ELV_SPC_SYSTEM_NAME}
                )
                self._status = dict(sib_data["status"]) if isinstance(sib_data.get("status"), dict) else {}
                self._reset_drafts()

            self._refresh_cluster_from_provider()
            self._refresh_all()
            self.changed.emit()
            return

        eff_seed10 = seed10
        eff_pflash = pflash_path
        parsed_raw = elv_parse_dflash(data, seed10=eff_seed10)
        if eff_seed10 is None and not parsed_raw.get("encrypted_crc_ok", True):
            sib = self._find_sibling_pflash_seed10(path.parent, data)
            if sib is not None:
                eff_seed10, eff_pflash, parsed_raw = sib
        parsed = _sanitize_dflash_parsed(parsed_raw)

        self._session_gen += 1
        self._clear_elv_data()
        self._is_open = True
        self._offline_mode = True
        self._via_gateway = False
        self._gateway_bridge = False
        self._gateway_channel = 0
        self._dflash_bytes = data
        self._dflash_parsed = parsed
        self._spc_dflash_analysis = None
        self._dflash_path = path
        self._active_seed10 = eff_seed10
        self._pflash_path = eff_pflash
        self._report_path = None
        self._verify_02f9 = None
        self._recovered_k5_hex = ""
        self._recovered_k5_source = ""
        self._recovered_idp_hex = ""
        self._recovered_idp_source = ""
        self._bootloader_check = None
        self._dtcs = None
        self._show_eeelib_records = False

        ident = parsed["identity"]
        b34 = parsed["block34"]
        b04 = parsed["block04"]
        b31 = parsed["block31"]
        b34_crc_ok = _is_parsed_block_crc_valid(parsed, "block34", _ELV_BLOCK34_VADDRS)
        b04_crc_ok = _is_parsed_block_crc_valid(parsed, "block04", _ELV_BLOCK04_VADDRS)
        b31_crc_ok = b31.get("crc_ok") is not False

        passport_in: dict[str, Any] = {
            "part_number": ident.get("part_number", ""),
            "sw_version": ident.get("sw_version", ""),
            "hw_part_number": ident.get("hw_part_number", ""),
            "hw_version": ident.get("hw_version", ""),
            "asam_odx": ident.get("asam_odx", ""),
            "asam_version": ident.get("asam_version", ""),
            "fazit": ident.get("fazit", ""),
            "serial": ident.get("serial", ""),
            "coding_hex": ident.get("coding_hex", ""),
        }
        if b34_crc_ok and b34.get("vin"):
            passport_in["vin"] = b34["vin"]
        self._passport = passport_in

        status_in: dict[str, Any] = {}
        if b34_crc_ok:
            if b34.get("mode") is not None:
                status_in["mode"] = b34["mode"]
                status_in["mode_hex"] = b34.get("mode_hex")
                status_in["mode_label"] = b34.get("mode_label")
            if b34.get("power_class") is not None:
                status_in["power_class"] = b34["power_class"]
                status_in["power_class_hex"] = b34.get("power_class_hex")
            if b34.get("brand") is not None:
                status_in["brand"] = b34["brand"]
                status_in["brand_hex"] = b34.get("brand_hex")
        if b04_crc_ok and b04.get("idac_state") is not None:
            status_in["idac_locked"] = b04.get("idac_state") == 0xAA
        if b31_crc_ok and b31.get("lock_cycles") is not None:
            status_in["lock_cycles"] = b31["lock_cycles"]
        self._status = status_in

        self._reset_drafts(keep_cur_k5=self.current_k5_hex)
        self._refresh_cluster_from_provider()
        self._refresh_all()
        self.changed.emit()

    def open_from_report_file(self, path: Path) -> None:
        """Open an offline ELV JSON report (`elv_report.json` / `elv_backup_report.json`), plus sibling DFLASH if present."""
        raw_text = path.read_text(encoding="utf-8")
        try:
            data = json.loads(raw_text)
        except json.JSONDecodeError as exc:
            raise ValueError(
                tr("ui.elv.invalid_elv_json_report_exc", exc=exc)
            ) from exc
        if not isinstance(data, dict):
            raise ValueError(
                tr("ui.elv.elv_json_report_must_contain_json_object")
            )

        # Look for a sibling DFLASH binary (and matching PFLASH if needed) in the same session folder
        sibling_bytes: bytes | None = None
        sibling_parsed: dict[str, Any] | None = None
        sibling_spc_analysis: dict[str, Any] | None = None
        sibling_path: Path | None = None
        sibling_seed10: bytes | None = None
        sibling_pflash_path: Path | None = None
        parent_dir = path.parent
        rep_known_pt: dict[int, bytes] | None = None
        raw_ram_pt = data.get("ram_captured_plaintext")
        if isinstance(raw_ram_pt, dict):
            parsed_pt: dict[int, bytes] = {}
            for k_did, v_hex in raw_ram_pt.items():
                try:
                    did_i = int(k_did)
                    pt_b = bytes.fromhex(str(v_hex))
                except (ValueError, TypeError):
                    continue
                if pt_b:
                    parsed_pt[did_i] = pt_b
            if parsed_pt:
                rep_known_pt = parsed_pt

        unmatched = False
        if parent_dir.is_dir():
            for fname in _SIBLING_DFLASH_NAMES:
                cand = parent_dir / fname
                if not cand.is_file():
                    continue
                try:
                    raw_bin = cand.read_bytes()
                    if elv_is_dflash_bytes(raw_bin):
                        candidate = elv_parse_dflash(raw_bin)
                        if not _elv_report_matches(data, raw_bin, ELV_VARIANT_V850, candidate.get("identity")):
                            unmatched = True
                            continue
                        sibling_parsed = candidate
                        if not sibling_parsed.get("encrypted_crc_ok", True):
                            sib_pf = self._find_sibling_pflash_seed10(parent_dir, raw_bin)
                            if sib_pf is not None:
                                sibling_seed10, sibling_pflash_path, sibling_parsed = sib_pf
                        sibling_bytes = raw_bin
                        sibling_path = cand
                        break
                    if elv_is_spc_dflash_bytes(raw_bin, filename=cand.name) or (
                        data.get("variant") == ELV_VARIANT_SPC560D and len(raw_bin) == ELV_SPC_DFLASH_SIZE
                    ):
                        raw_spc_an = elv_spc_analyze_dflash(raw_bin, known_plaintext=rep_known_pt)
                        identity = raw_spc_an.get("file_identity") or (raw_spc_an.get("dflash_parsed") or {}).get("identity")
                        if not _elv_report_matches(data, raw_bin, ELV_VARIANT_SPC560D, identity):
                            unmatched = True
                            continue
                        if isinstance(raw_spc_an.get("dflash_parsed"), dict):
                            sibling_parsed = dict(raw_spc_an["dflash_parsed"])
                        sibling_spc_analysis = {
                            k: v for k, v in raw_spc_an.items() if k not in ("dflash_parsed", "records")
                        }
                        sibling_bytes = raw_bin
                        sibling_path = cand
                        break
                except (OSError, ValueError):
                    continue

        if unmatched and sibling_path is None:
            self.note.emit(tr("ui.elv.sibling_unconfirmed"))
        self._session_gen += 1
        self._clear_elv_data()
        self._is_open = True
        self._offline_mode = True
        self._via_gateway = False
        self._gateway_bridge = False
        self._gateway_channel = 0
        self._bootloader_check = None
        self._recovered_idp_hex = ""
        self._recovered_idp_source = ""
        self._show_eeelib_records = False
        self._report_path = path

        self._dflash_bytes = sibling_bytes
        self._dflash_path = sibling_path
        self._active_seed10 = sibling_seed10
        self._pflash_path = sibling_pflash_path

        verify_02f9_in = dict(data["verify_02f9"]) if isinstance(data.get("verify_02f9"), dict) else None

        report_parsed: dict[str, Any] | None = None
        if isinstance(data.get("dflash_parsed"), dict):
            report_parsed = dict(data["dflash_parsed"])
        elif any(isinstance(data.get(k), dict) for k in ("block34", "block04", "block02", "block31", "identity")):
            report_parsed = {
                "format": "programmer_64k" if data.get("dflash_size") == ELV_DFLASH_RAW64K_SIZE else "compact_32k",
                "size": data.get("dflash_size"),
                "sha256": data.get("dflash_sha256") or "",
                "active_pool": data.get("active_pool"),
                "pool0_counter": data.get("pool0_counter"),
                "pool1_counter": data.get("pool1_counter"),
                "crc_valid_count": data.get("crc_valid_count"),
                "crc_total_count": data.get("crc_total_count"),
                "all_crc_ok": data.get("all_crc_ok"),
                "triple_copy_ok": data.get("triple_copy_ok"),
                "identity": dict(data.get("identity") or {}),
                "block34": dict(data.get("block34") or {}),
                "block04": dict(data.get("block04") or {}),
                "block02": dict(data.get("block02") or {}),
                "block31": dict(data.get("block31") or {}),
                "block32": dict(data.get("block32") or {}),
                "block33": dict(data.get("block33") or {}),
                "stored_dtcs": list(data.get("stored_dtcs") or []),
                "records": list(data.get("records") or []),
            }
            for opt_k in (
                "seed10_hex",
                "seed10_detected",
                "encrypted_crc_valid_count",
                "encrypted_crc_total_count",
                "encrypted_crc_ok",
                "ram_captured_count",
                "ram_captured_blocks",
                "ram_captured_plaintext",
            ):
                if opt_k in data:
                    report_parsed[opt_k] = data[opt_k]
            if isinstance(data.get("ram_recovery"), dict):
                report_parsed["ram_recovery"] = dict(data["ram_recovery"])
            if isinstance(data.get("ram_block_capture_diag"), dict):
                report_parsed["ram_block_capture_diag"] = dict(data["ram_block_capture_diag"])
            if isinstance(data.get("wfs5_idp_recovery"), dict):
                report_parsed["wfs5_idp_recovery"] = dict(data["wfs5_idp_recovery"])

        report_spc_analysis = (
            sibling_spc_analysis
            if sibling_spc_analysis is not None
            else (
                {k: v for k, v in data["dflash_analysis"].items() if k not in ("dflash_parsed", "records")}
                if isinstance(data.get("dflash_analysis"), dict)
                else None
            )
        )
        if report_parsed is not None and (report_spc_analysis is not None or data.get("variant") == ELV_VARIANT_SPC560D):
            report_parsed.setdefault("format", "spc560d_raw64k")

        if sibling_parsed is not None:
            self._spc_dflash_analysis = report_spc_analysis
            sanitized_sibling = _sanitize_dflash_parsed(sibling_parsed, verify_02f9=verify_02f9_in)
            rep_sha = str((report_parsed or {}).get("sha256") or "")
            sib_sha = str(sanitized_sibling.get("sha256") or "")
            sha_ok = not rep_sha or not sib_sha or rep_sha == sib_sha
            is_spc_rep = report_spc_analysis is not None or data.get("variant") == ELV_VARIANT_SPC560D
            rep_b34_vaddrs = _ELV_SPC_BLOCK34_VADDRS if is_spc_rep else _ELV_BLOCK34_VADDRS
            rep_b04_vaddrs = _ELV_SPC_BLOCK04_VADDRS if is_spc_rep else _ELV_BLOCK04_VADDRS
            if (
                report_parsed is not None
                and sha_ok
                and not _is_parsed_block_crc_valid(sanitized_sibling, "block34", rep_b34_vaddrs)
                and _is_ram_k5_confirmed(report_parsed, verify_02f9_in)
            ):
                sib_b34 = dict(sanitized_sibling.get("block34") or {})
                rep_b34 = report_parsed.get("block34") or {}
                for k_b34 in (
                    "vin",
                    "slot_a_hex",
                    "power_class",
                    "power_class_hex",
                    "config",
                    "config_hex",
                    "brand",
                    "brand_hex",
                    "mode",
                    "mode_hex",
                    "mode_label",
                ):
                    if k_b34 in rep_b34 and rep_b34[k_b34] not in (None, ""):
                        sib_b34[k_b34] = rep_b34[k_b34]
                sib_b34["slot_a_hex"] = str(sib_b34.get("slot_a_hex") or "").upper()
                sib_b34["ram_recovered"] = True
                sib_b34["crc_ok"] = False
                sanitized_sibling["block34"] = sib_b34
                if isinstance(report_parsed.get("ram_recovery"), dict):
                    sanitized_sibling["ram_recovery"] = dict(report_parsed["ram_recovery"])
            if (
                report_parsed is not None
                and sha_ok
                and not _is_parsed_block_crc_valid(sanitized_sibling, "block04", rep_b04_vaddrs)
                and _is_wfs5_idp_confirmed(report_parsed)
            ):
                sib_b04 = dict(sanitized_sibling.get("block04") or {})
                rep_b04 = report_parsed.get("block04") or {}
                for k_b04 in (
                    "idp_hex",
                    "idac_hex",
                    "idac_state",
                    "idac_state_hex",
                    "idac_state_label",
                ):
                    if k_b04 in rep_b04 and rep_b04[k_b04] not in (None, ""):
                        sib_b04[k_b04] = rep_b04[k_b04]
                sib_b04["idp_hex"] = str(sib_b04.get("idp_hex") or "").upper()
                if sib_b04.get("idac_hex"):
                    sib_b04["idac_hex"] = str(sib_b04["idac_hex"]).upper()
                sib_b04["wfs5_recovered"] = True
                sib_b04["crc_ok"] = False
                sanitized_sibling["block04"] = sib_b04
                if isinstance(report_parsed.get("wfs5_idp_recovery"), dict):
                    sanitized_sibling["wfs5_idp_recovery"] = dict(report_parsed["wfs5_idp_recovery"])
            if report_parsed is not None and sha_ok and isinstance(report_parsed.get("ram_block_capture_diag"), dict):
                sanitized_sibling["ram_block_capture_diag"] = dict(report_parsed["ram_block_capture_diag"])
            self._dflash_parsed = sanitized_sibling
        elif report_parsed is not None:
            self._spc_dflash_analysis = report_spc_analysis
            self._dflash_parsed = _sanitize_dflash_parsed(report_parsed, verify_02f9=verify_02f9_in)
        else:
            self._dflash_parsed = None
            self._spc_dflash_analysis = report_spc_analysis

        parsed_ident = (self._dflash_parsed or {}).get("identity") or {}
        parsed_b34 = (self._dflash_parsed or {}).get("block34") or {}
        parsed_b04 = (self._dflash_parsed or {}).get("block04") or {}
        parsed_b31 = (self._dflash_parsed or {}).get("block31") or {}
        b34_crc_ok = _is_parsed_block_crc_valid(self._dflash_parsed, "block34", _ELV_BLOCK34_VADDRS) or _is_ram_k5_confirmed(self._dflash_parsed, verify_02f9_in)
        b04_crc_ok = (
            _is_parsed_block_crc_valid(self._dflash_parsed, "block04", _ELV_BLOCK04_VADDRS)
            or _is_wfs5_idp_confirmed(self._dflash_parsed)
            or _is_ram_b04_confirmed(self._dflash_parsed)
        )
        b31_crc_ok = parsed_b31.get("crc_ok") is not False

        passport_in = dict(data.get("passport") or {}) if isinstance(data.get("passport"), dict) else {}
        for k_field in (
            "part_number",
            "sw_version",
            "hw_part_number",
            "hw_version",
            "asam_odx",
            "asam_version",
            "fazit",
            "serial",
            "coding_hex",
        ):
            if not passport_in.get(k_field) and parsed_ident.get(k_field):
                passport_in[k_field] = parsed_ident[k_field]
        if not passport_in.get("vin") and b34_crc_ok and parsed_b34.get("vin"):
            passport_in["vin"] = parsed_b34["vin"]
        self._passport = passport_in

        status_in = dict(data.get("status") or {}) if isinstance(data.get("status"), dict) else {}
        if b34_crc_ok:
            if status_in.get("mode") is None and parsed_b34.get("mode") is not None:
                status_in["mode"] = parsed_b34.get("mode")
                status_in["mode_hex"] = parsed_b34.get("mode_hex")
                status_in["mode_label"] = parsed_b34.get("mode_label")
            if status_in.get("power_class") is None and parsed_b34.get("power_class") is not None:
                status_in["power_class"] = parsed_b34.get("power_class")
                status_in["power_class_hex"] = parsed_b34.get("power_class_hex")
        if b04_crc_ok and "idac_locked" not in status_in and parsed_b04.get("idac_state") is not None:
            status_in["idac_locked"] = parsed_b04.get("idac_state") == 0xAA
        if b31_crc_ok and status_in.get("lock_cycles") is None and parsed_b31.get("lock_cycles") is not None:
            status_in["lock_cycles"] = parsed_b31.get("lock_cycles")
        self._status = status_in

        self._verify_02f9 = verify_02f9_in
        self._dtcs = confirmed_dtcs(data)

        self._reset_drafts(keep_cur_k5=self.current_k5_hex)
        self._refresh_cluster_from_provider()
        self._refresh_all()
        self.changed.emit()

    def close_elv(self) -> None:
        self._session_gen += 1
        self._is_open = False
        self._offline_mode = False
        self._via_gateway = False
        self._gateway_bridge = False
        self._gateway_channel = 0

        self._clear_elv_data()

        self._key = "immo"
        self._last_rendered_key = ""
        if "immo" in self._nav_items:
            self.nav.blockSignals(True)
            self.nav.setCurrentItem(self._nav_items["immo"])
            self.nav.blockSignals(False)

        self._refresh_all()
        self.changed.emit()

    # ────────────────────────────── Layout Builders (Unified IdentityBar + NavPane + PageArea) ──────────────────────────────

    def _workspace_actions(self) -> CommandMenu:
        return self._device_commands(
            self.action_read_status, self.action_export_json, lambda: self.open_terminal_requested.emit("elv")
        )

    def _on_nav(self, item: QListWidgetItem | None, prev: QListWidgetItem | None) -> None:
        if item is not None and item.data(Qt.ItemDataRole.UserRole) in self.nav_rows:
            self._sync_drafts()
        super()._on_nav(item, prev)

    def _on_conn_or_busy(self, *, check_adapter: bool = True) -> None:
        if not _qt_valid(self):
            return
        adapter = (self.conn.port, self.conn.interface)
        if check_adapter and adapter != self._adapter:
            self._session_gen += 1
        self._adapter = adapter
        if self._is_open:
            self._refresh_all()

    # ────────────────────────────── Architectural UI Helpers ──────────────────────────────

    @staticmethod
    def _compact_section(title: str, desc: str = "") -> Section:
        sec = Section()
        sec.set_text(title, desc)
        sec.head.setContentsMargins(16, 10, 16, 2)
        sec.body.setContentsMargins(16, 4, 16, 12)
        sec.body.setSpacing(9)
        return sec

    @staticmethod
    def _bind_hex_validator(
        ed: QLineEdit,
        badge: QLabel,
        expected_bytes: int,
        *,
        allow_empty: bool = True,
        empty_label: str = "",
    ) -> None:
        def _check(txt: str) -> None:
            raw = _clean_hex(txt)
            if not raw:
                set_tone(ed, "")
                badge.setText(empty_label or (tr("ui.elv.opt") if allow_empty else f"0/{expected_bytes} B"))
                set_tone(badge, "muted")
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
            badge.setVisible(True)

        ed.textChanged.connect(_check)
        _check(ed.text())

    @staticmethod
    def _bind_vin_validator(ed: QLineEdit, badge: QLabel) -> None:
        def _check(txt: str) -> None:
            v = txt.strip()
            if not v:
                set_tone(ed, "")
                badge.setText("0/17")
                set_tone(badge, "muted")
                badge.setVisible(True)
                return
            ascii_ok = all(0x20 <= ord(c) < 0x7F for c in v)
            exact = ascii_ok and len(v) == 17
            set_tone(ed, "" if exact else "err")
            badge.setText(f"{len(v)}/17")
            set_tone(badge, "ok" if exact else "err")
            badge.setVisible(True)

        ed.textChanged.connect(_check)
        _check(ed.text())

    @staticmethod
    def _kv_cell(k_txt: str, v_txt: str, tone: str = "", tip: str = "") -> QWidget:
        """Compact vertical label+value pair matching MrrScreen."""
        w = QWidget()
        if tip:
            w.setToolTip(tip)
        v = QVBoxLayout(w)
        v.setContentsMargins(0, 0, 0, 0)
        v.setSpacing(2)
        lk = group_label(k_txt)
        lk.setWordWrap(True)
        lv = QLabel(str(v_txt))
        lv.setFont(mono_font(12, bold=(tone in ("ok", "warn", "err"))))
        if tone in ("ok", "warn", "err", "info", "muted"):
            set_tone(lv, tone)
        lv.setWordWrap(True)
        lv.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        v.addWidget(lk)
        v.addWidget(lv)
        return w

    def _bridge_blocked_tip(self) -> str:
        return tr("ui.elv.requires_direct_4_wire_komfort_can_connection")

    def _copy_text(self, value: str, label: str) -> None:
        cleaned = value.strip()
        if not cleaned or cleaned == "—":
            return
        cb = QGuiApplication.clipboard()
        if cb is not None:
            cb.setText(cleaned)
            self.note.emit(tr("ui.elv.copied_clipboard_label", label=label))

    # ────────────────────────────── Draft Sync & Cluster Cache (M2) ──────────────────────────────

    def _sync_drafts(self) -> None:
        for attr, w in (
            ("_draft_vin", self._ed_vin),
            ("_draft_new_k5", self._ed_new_k5),
            ("_draft_power_class", self._ed_pc),
            ("_draft_cfg", self._ed_cfg),
            ("_draft_brand", self._ed_brand),
            ("_draft_cur_k5", self._ed_cur_k5),
            ("_draft_offline_idac", self._ed_offline_idac),
            ("_draft_virgin_k5", self._ed_virgin_k5),
        ):
            if w is not None and _qt_valid(w):
                setattr(self, attr, w.text().strip())

    def _refresh_cluster_from_provider(self, *, force: bool = False) -> bool:
        """Sync 17 FPK_E material from the open cluster workspace, cached by SHA-256 of DFLASH bytes."""
        if self._cluster_provider is None:
            return False
        if self._cluster_source_manual and not force:
            return self._cluster_material is not None

        mat = self._cluster_provider()
        if not mat or not mat.get("dflash_bytes"):
            if not self._cluster_source_manual or force:
                self._cluster_material = None
                self._cluster_dflash_sha = ""
            return False

        df_bytes = bytes(mat["dflash_bytes"])
        cf_bytes = bytes(mat["cflash_bytes"]) if mat.get("cflash_bytes") is not None else None
        s0_hex = str(mat.get("s0_hex") or "")
        s1_hex = str(mat.get("s1_hex") or "")
        cf_hash = hashlib.sha256(cf_bytes).hexdigest() if cf_bytes is not None else ""
        cache_key = f"{hashlib.sha256(df_bytes).hexdigest()}:{s0_hex}:{s1_hex}:{cf_hash}"

        if not force and cache_key == self._cluster_dflash_sha and self._cluster_material is not None:
            return True

        try:
            extracted = elv_extract_cluster_material(
                df_bytes,
                cf_bytes,
                s0_hex=s0_hex or None,
                s1_hex=s1_hex or None,
            )
        except Exception:
            self._cluster_material = None
            self._cluster_dflash_sha = ""
            return False

        self._cluster_material = extracted
        self._cluster_dflash_sha = cache_key
        if force:
            self._cluster_source_manual = False
        return True

    # ────────────────────────────── Refresh & Rendering ──────────────────────────────

    def _refresh_all(self, *, sync_drafts: bool = True) -> None:
        if not _qt_valid(self):
            return
        if sync_drafts:
            self._sync_drafts()
        if self._is_open:
            self._refresh_cluster_from_provider()
        self._refresh_identity()
        self._refresh_nav()
        self._render_page()

    def _refresh_identity(self) -> None:
        busy = self.runner.is_busy
        ident = (self._dflash_parsed or {}).get("identity") or {}
        b34 = (self._dflash_parsed or {}).get("block34") or {}

        self.lbl_pn.setText(self.part_number)
        self.lbl_sys.set_path(tr("ui.elv.steering_lock_elv_2b"))

        if self._offline_mode:
            src_name = (
                self._dflash_path.name
                if self._dflash_path is not None
                else (self._report_path.name if self._report_path is not None else "")
            )
            self.pill_source.setText(tr("ui.elv.local_file_offline"))
            self.pill_source.setToolTip(
                str(self._dflash_path or self._report_path or src_name)
            )
            set_tone(self.pill_source, "muted")
        elif self._via_gateway:
            if self._gateway_bridge:
                self.pill_source.setText(
                    tr(
                        "ui.cluster.navigation.via_j533_gateway_ram_bridge_ch_gateway",
                        gateway_channel=self._gateway_channel,
                    )
                )
                self.pill_source.setToolTip("")
                set_tone(self.pill_source, "ok")
            else:
                self.pill_source.setText(tr("common.via_j533_gateway_uds_only"))
                self.pill_source.setToolTip(self._bridge_blocked_tip())
                set_tone(self.pill_source, "warn")
        else:
            self.pill_source.setText(tr("ui.elv.direct_komfort_can"))
            self.pill_source.setToolTip("")
            set_tone(self.pill_source, "info")

        self.btn_poll_top.setText(tr("ui.elv.poll_elv"))
        self.btn_poll_top.setEnabled(not busy)
        self.btn_export_top.setText(tr("common.save_data_as_json"))
        self.btn_export_top.setEnabled(
            not busy and bool(self._dflash_parsed or self._spc_dflash_analysis or self._passport or self._status)
        )
        self.btn_term_top.setText(tr("common.open_can_terminal"))
        self.btn_term_top.setEnabled(not busy)
        self.btn_close_top.setEnabled(not busy)

        sw = str(self._passport.get("sw_version") or ident.get("sw_version") or "")
        hw_pn = str(self._passport.get("hw_part_number") or ident.get("hw_part_number") or "")
        hw_v = str(self._passport.get("hw_version") or ident.get("hw_version") or "")
        fazit = str(self._passport.get("fazit") or ident.get("fazit") or "")
        vin = str(self._passport.get("vin") or (b34.get("vin") if self._is_block34_k5_valid() else "") or "")
        mode_txt, mode_tone = _short_mode_badge(self._current_mode())

        tx_id = str(self._passport.get("uds_tx_id") or f"0x{ELV_UDS_TX_ID:03X}")
        rx_id = str(self._passport.get("uds_rx_id") or f"0x{ELV_UDS_RX_ID:03X}")

        top_fields: list[tuple[str, str, str]] = []
        if sw:
            top_fields.append((tr("common.software"), sw, ""))
        if hw_pn or hw_v:
            hw_disp = f"{hw_pn} / {hw_v}" if (hw_pn and hw_v) else (hw_pn or hw_v)
            top_fields.append((tr("common.hardware"), hw_disp, ""))
        if fazit:
            top_fields.append(("FAZIT", fazit, ""))
        if vin:
            top_fields.append(("VIN", vin, ""))
        top_fields.append((tr("ui.elv.mode"), mode_txt, mode_tone))
        top_fields.append(("CAN UDS", f"{tx_id} → {rx_id}", ""))

        self._set_passport(top_fields)

    def _refresh_nav(self) -> None:
        self._group_labels["main"].setText(tr("common.main"))
        self._group_labels["service"].setText(tr("common.service"))

        for key, row_w in self.nav_rows.items():
            row_w.lbl_name.setText(_elv_nav_title(key))
            row_w.set_active(key == self._key)

        # Page 1: Immobilizer & Keys pill
        if self._dflash_parsed:
            v_cnt = self._dflash_parsed.get("crc_valid_count")
            t_cnt = self._dflash_parsed.get("crc_total_count")
            if v_cnt is not None and t_cnt:
                ok = bool(self._dflash_parsed.get("all_crc_ok"))
                set_pill(self.nav_rows["immo"].pill, f"{v_cnt}/{t_cnt}", "ok" if ok else "err")
            elif self.current_k5_hex:
                set_pill(self.nav_rows["immo"].pill, "K_5", "info")
            else:
                set_pill(self.nav_rows["immo"].pill, tr("ui.elv.report_2"), "info")
        else:
            set_pill(self.nav_rows["immo"].pill, tr("ui.elv.no_dump"), "muted")

        # Page 2: Adaptation & Reset pill
        mode = self._current_mode()
        if mode == 0x01:
            set_pill(self.nav_rows["adapt"].pill, tr("ui.elv.virgin"), "ok")
        elif mode == 0x02:
            set_pill(self.nav_rows["adapt"].pill, tr("ui.elv.adapted_2"), "info")
        elif mode == 0xFF:
            set_pill(self.nav_rows["adapt"].pill, tr("ui.elv.plant"), "warn")
        else:
            set_pill(self.nav_rows["adapt"].pill, "—", "muted")

        # Page 3: Passport & Memory pill
        recs = (self._dflash_parsed or {}).get("records") or []
        if recs:
            set_pill(
                self.nav_rows["status"].pill,
                tr("ui.elv.recs_count_rec", recs_count=len(recs)),
                "info",
            )
        elif self._passport:
            sw = str(self._passport.get("sw_version") or "UDS")
            set_pill(self.nav_rows["status"].pill, sw, "info")
        else:
            set_pill(self.nav_rows["status"].pill, "—", "muted")

        # Page 4: DTC pill
        b33_latched = bool(((self._dflash_parsed or {}).get("block33") or {}).get("b2000_latched"))
        if self._dtcs is None:
            n_stored = len((self._dflash_parsed or {}).get("stored_dtcs") or [])
            if b33_latched:
                set_pill(self.nav_rows["dtc"].pill, "B2000", "err")
            else:
                set_pill(
                    self.nav_rows["dtc"].pill,
                    tr("ui.elv.n_stored_dump", n_stored=n_stored) if n_stored else "—",
                    "warn" if n_stored else "muted",
                )
        elif len(self._dtcs) == 0:
            set_pill(self.nav_rows["dtc"].pill, tr("common.none"), "ok")
        else:
            n_act = sum(1 for d in self._dtcs if _is_dtc_active(d))
            set_pill(
                self.nav_rows["dtc"].pill,
                tr("ui.ars4b.navigation.dtcs_count", dtcs_count=len(self._dtcs)),
                "err" if n_act else "warn",
            )

        # Bottom summary ledger (`NavDumps`)
        self.ledger_title.setText(tr("ui.elv.2b_elv_data"))
        clear_layout(self.ledger)

        if self._dflash_bytes is not None and self._dflash_parsed:
            sz_kb = 64 if len(self._dflash_bytes) == ELV_DFLASH_RAW64K_SIZE else 32
            v_cnt = self._dflash_parsed.get("crc_valid_count", 0)
            t_cnt = self._dflash_parsed.get("crc_total_count", 47)
            crc_ok = bool(self._dflash_parsed.get("all_crc_ok"))
            df_txt = (
                tr("ui.elv.sz_kb_kb_v_cnt_t_cnt", sz_kb=sz_kb, v_cnt=v_cnt, t_cnt=t_cnt)
                if crc_ok
                else tr("ui.elv.sz_kb_kb_v_cnt_t_cnt_2", sz_kb=sz_kb, v_cnt=v_cnt, t_cnt=t_cnt)
            )
            df_tone = "ok" if crc_ok else "err"
            df_tip = str(self._dflash_path) if self._dflash_path else ""
        elif self._dflash_parsed:
            t_cnt = self._dflash_parsed.get("crc_total_count")
            if t_cnt and not self._dflash_parsed.get("all_crc_ok"):
                v_cnt = self._dflash_parsed.get("crc_valid_count", 0)
                df_txt, df_tone = tr("ui.elv.report_v_cnt_t_cnt_err", v_cnt=v_cnt, t_cnt=t_cnt), "err"
            else:
                df_txt, df_tone = tr("ui.elv.report_3"), "info"
            df_tip = str(self._report_path) if self._report_path else ""
        elif self._spc_dflash_analysis:
            used_cnt = len(self._spc_dflash_analysis.get("used_blocks") or [])
            tot_cnt = len(self._spc_dflash_analysis.get("blocks") or []) or 4
            df_txt = tr("ui.elv.64_kb_spc_used_cnt_tot_cnt", used_cnt=used_cnt, tot_cnt=tot_cnt)
            df_tone = "ok" if not self._spc_dflash_analysis.get("all_blank") else "warn"
            df_tip = str(self._dflash_path or self._report_path or "")
        else:
            df_txt, df_tone, df_tip = tr("common.not_read"), "muted", ""
        self.ledger.addWidget(ledger_row("Data Flash", df_txt, df_tone, df_tip))

        k5_hex = self.current_k5_hex
        k5_ram = bool(k5_hex and _is_ram_k5_confirmed(self._dflash_parsed, self._verify_02f9))
        k5_crc_err = bool(
            not k5_hex
            and self._dflash_parsed
            and self._dflash_parsed.get("crc_total_count")
            and not self._is_block34_k5_valid()
        )
        if k5_hex and k5_ram:
            k5_txt, k5_tone = tr("ui.elv.ram_02f9"), "ok"
        elif k5_hex:
            k5_txt, k5_tone = tr("common.read"), "ok"
        elif k5_crc_err:
            k5_txt, k5_tone = tr("common.crc_error"), "err"
        else:
            k5_txt, k5_tone = tr("common.none"), "muted"
        self.ledger.addWidget(
            ledger_row(
                tr("ui.elv.key_k_5"),
                k5_txt,
                k5_tone,
                k5_hex,
            )
        )

        idp_hex = self.current_idp_hex
        idp_wfs5 = bool(
            idp_hex
            and not self._is_block04_valid()
            and (_is_wfs5_idp_confirmed(self._dflash_parsed) or bool(self._recovered_idp_hex))
        )
        idp_ram = bool(
            idp_hex
            and not self._is_block04_valid()
            and not idp_wfs5
            and _is_ram_b04_confirmed(self._dflash_parsed)
        )
        idp_crc_err = bool(
            not idp_hex
            and self._dflash_parsed
            and self._dflash_parsed.get("crc_total_count")
            and not self._is_block04_idp_valid()
        )
        if idp_hex and idp_wfs5:
            idp_txt, idp_tone = f"{idp_hex} (WFS5)", "ok"
        elif idp_hex and idp_ram:
            idp_txt, idp_tone = f"{idp_hex} (RAM)", "ok"
        elif idp_hex:
            idp_txt, idp_tone = idp_hex, "info"
        elif idp_crc_err:
            idp_txt, idp_tone = tr("common.crc_error"), "err"
        else:
            idp_txt, idp_tone = "—", "muted"
        self.ledger.addWidget(
            ledger_row(
                tr("ui.elv.partner_idp"),
                idp_txt,
                idp_tone,
            )
        )

        if self._cluster_material:
            cm = self._cluster_material
            if cm.get("slot_a_crc_ok") is False:
                cl_txt, cl_tone = tr("common.crc_error"), "err"
            else:
                cl_txt, cl_tone = tr("ui.elv.loaded"), "ok"
            cl_tip = f"{cm.get('part_number') or '17 FPK_E'} · {cm.get('vin') or ''}".strip(" ·")
        else:
            cl_txt, cl_tone, cl_tip = tr("common.not_open"), "muted", ""
        self.ledger.addWidget(
            ledger_row(tr("ui.elv.17_fpk_e_cluster"), cl_txt, cl_tone, cl_tip)
        )

    def _detach_draft_editors(self) -> None:
        self._ed_vin = None
        self._ed_new_k5 = None
        self._ed_pc = None
        self._ed_cfg = None
        self._ed_brand = None
        self._ed_cur_k5 = None
        self._ed_offline_idac = None
        self._ed_virgin_k5 = None

    def _render_page(self) -> None:
        self._detach_draft_editors()
        self._eeelib_table = None
        self._btn_eeelib_toggle = None
        self._eeelib_count = 0
        self.btn_read_df = None
        self.btn_read_df_spc = None

        vbar = self.page_area.verticalScrollBar()
        saved_scroll = vbar.value() if self._last_rendered_key == self._key else 0

        busy = self.runner.is_busy
        page, lay = self._new_page()

        head_row = ActionRow()
        head_row.setContentsMargins(0, 0, 0, 2)
        head_row.setSpacing(8)
        title = QLabel(_elv_nav_title(self._key))
        title.setObjectName("PageTitle")
        head_row.addWidget(title)
        head_row.align_remaining_right()

        if self._key == "immo":
            files = CommandMenu(tr("common.memory_files"))
            files.add("folder", self.action_open_dflash_file, tr("ui.elv.open_dflash"), enabled=not busy)
            files.add(
                "files", self.action_load_pflash_file, tr("ui.elv.load_pflash"), enabled=not busy,
                tip=tr("ui.elv.full_pflash_256_kb_sector_0x3fc00_0x3ffff"),
            )
            files.separate()
            files.add(
                "save", self.action_save_dflash, tr("ui.elv.save_dflash"),
                enabled=not busy and self._dflash_bytes is not None,
            )
            head_row.addWidget(files)
        elif self._key == "adapt":
            btn_from_17 = button(
                tr("common.open_17_fpk_e"),
                "InlineBtn",
                slot=self._sync_cluster_from_open_workspace,
            )
            btn_file_17 = button(
                tr("common.load_dflash_bin"),
                "InlineBtn",
                slot=self.action_load_cluster_dflash,
            )
            for b in (btn_from_17, btn_file_17):
                b.setEnabled(not busy)
                b.setCursor(Qt.CursorShape.PointingHandCursor)
                head_row.addWidget(b)
        elif self._key == "dtc":
            btn_read_dtc = button(tr("common.read_fault_codes"), "PrimaryBtn", slot=self.action_read_status)
            btn_clear_dtc = button(tr("common.clear_fault_codes"), "DangerBtn", slot=self.action_clear_dtc)
            btn_reset_b2000 = button(tr("ui.elv.reset_b2000_can_10_4f"), "DangerBtn", slot=self.action_can_reset_b2000)
            for b in (btn_read_dtc, btn_clear_dtc, btn_reset_b2000):
                b.setEnabled(not busy)
                b.setCursor(Qt.CursorShape.PointingHandCursor)
                head_row.addWidget(b)

        lay.addLayout(head_row)

        prof_passport = dict(self._passport)
        if self._spc_dflash_analysis is not None and not prof_passport.get("asam_odx"):
            prof_passport["asam_odx"] = ELV_SPC_SYSTEM_NAME
        elv_prof = elv_detect_profile(prof_passport)
        if elv_prof["warning"]:
            co_tone = str(elv_prof.get("tone") or "warn")
            sup_box = Callout(co_tone if co_tone in ("info", "ok", "warn", "err") else "warn")
            sup_box.label.setText(elv_prof["warning"])
            lay.addWidget(sup_box)

        if self._key == "immo":
            self._build_page_immo(lay)
        elif self._key == "adapt":
            self._build_page_adapt(lay)
        elif self._key == "status":
            self._build_page_status(lay)
        elif self._key == "dtc":
            self._build_page_dtc(lay)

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

    # ────────────────────────────── Page 1: Immobilizer & Keys ──────────────────────────────

    def _build_page_immo(self, lay: QVBoxLayout) -> None:
        busy = self.runner.is_busy
        bridge_blocked = self._via_gateway and not self._gateway_bridge
        parsed = self._dflash_parsed
        b34 = (parsed or {}).get("block34") or {}
        b04 = (parsed or {}).get("block04") or {}
        b02 = (parsed or {}).get("block02") or {}
        b31 = (parsed or {}).get("block31") or {}

        b34_k5_ok = self._is_block34_k5_valid()
        b34_ram_ok = _is_ram_k5_confirmed(parsed, self._verify_02f9)
        b04_crc_ok = self._is_block04_valid()
        b04_wfs5_ok = _is_wfs5_idp_confirmed(parsed)
        b04_ram_ok = _is_ram_b04_confirmed(parsed)
        b04_ok = b04_crc_ok or b04_wfs5_ok or b04_ram_ok
        b02_ok = self._is_block02_valid()
        b31_ok = b31.get("crc_ok") is not False

        mode_val = self._current_mode()
        mode_txt, mode_tone = _short_mode_badge(mode_val)

        idac_val = str(b04.get("idac_hex") or "").upper() if b04_ok else ""
        idac_state = b04.get("idac_state") if b04_ok else None
        if idac_state == 0xAA or (idac_state is None and self._status.get("idac_locked")):
            link_txt = tr("ui.elv.linked_idac_val", idac_val=idac_val) if idac_val else tr("ui.elv.linked_0xaa")
            link_tone = "ok"
        elif idac_state == 0x55:
            link_txt, link_tone = tr("ui.elv.learning_0x55"), "warn"
        elif idac_state == 0x00 or (idac_state is None and "idac_locked" in self._status and not self._status["idac_locked"]):
            link_txt, link_tone = tr("ui.elv.auto_learn"), "info"
        else:
            link_txt, link_tone = "—", "muted"

        bolt = b31.get("bolt_state") if b31_ok else None
        cycles = (
            b31.get("lock_cycles")
            if (b31_ok and b31.get("lock_cycles") is not None)
            else self._status.get("lock_cycles")
        )
        bolt_short = (
            tr("ui.elv.unlocked")
            if bolt == 0xC3
            else (tr("ui.elv.locked") if bolt == 0x5A else "")
        )
        cyc_short = tr("ui.elv.cycles_cycles", cycles=cycles) if cycles is not None else ""
        bolt_parts = [p for p in (bolt_short, cyc_short) if p]
        bolt_kpi = " · ".join(bolt_parts) if bolt_parts else "—"
        bolt_tone = "ok" if bolt == 0xC3 else ("info" if bolt_parts else "muted")

        if parsed and parsed.get("crc_total_count"):
            v_cnt = int(parsed.get("crc_valid_count") or 0)
            t_cnt = int(parsed.get("crc_total_count") or 47)
            crc_ok = bool(parsed.get("all_crc_ok"))
            tc_ok = parsed.get("triple_copy_ok", True)
            df_kpi = f"{v_cnt}/{t_cnt} CRC · {'OK' if (crc_ok and tc_ok) else 'ERR'}"
            if self._verify_02f9 and self._verify_02f9.get("verified"):
                df_kpi += " · 02F9 OK" if self._verify_02f9.get("match") else " · 02F9 ERR"
            skipped_crc_err = bool(
                self._verify_02f9 and self._verify_02f9.get("skipped_reason") == "block34_crc_failed"
            )
            df_tone = (
                "ok"
                if (
                    crc_ok
                    and tc_ok
                    and not skipped_crc_err
                    and (not self._verify_02f9 or not self._verify_02f9.get("verified") or self._verify_02f9.get("match"))
                )
                else "err"
            )
        elif parsed:
            df_kpi, df_tone = tr("ui.elv.report"), "info"
        elif self._spc_dflash_analysis:
            used_cnt = len(self._spc_dflash_analysis.get("used_blocks") or [])
            tot_cnt = len(self._spc_dflash_analysis.get("blocks") or []) or 4
            df_kpi = tr("ui.elv.64_kb_spc560d_used_cnt_tot_cnt", used_cnt=used_cnt, tot_cnt=tot_cnt)
            df_tone = "ok" if not self._spc_dflash_analysis.get("all_blank") else "warn"
        else:
            df_kpi, df_tone = tr("common.not_read_4"), "muted"

        # ── Card 1: Status & Memory Read ──
        sec_read = self._compact_section(
            tr("ui.elv.status_memory_read"),
            tr("ui.elv.32_kb_data_flash_read_4_s"),
        )
        if self._verify_02f9 and self._verify_02f9.get("verified"):
            m_ok = bool(self._verify_02f9.get("match"))
            sec_read.head.addWidget(
                status_readout(
                    tr("ui.elv.k_5_verified_02f9")
                    if m_ok
                    else tr("ui.elv.02f9_mac_mismatch"),
                    "ok" if m_ok else "err",
                ),
                0,
                Qt.AlignmentFlag.AlignVCenter,
            )
        elif parsed and parsed.get("crc_total_count"):
            ok_all = bool(parsed.get("all_crc_ok")) and bool(parsed.get("triple_copy_ok", True))
            sec_read.head.addWidget(
                status_readout(
                    tr("ui.elv.dump_intact") if ok_all else tr("ui.elv.dump_aes_crc_error"),
                    "ok" if ok_all else "err",
                ),
                0,
                Qt.AlignmentFlag.AlignVCenter,
            )
        elif self._spc_dflash_analysis:
            sec_read.head.addWidget(
                status_readout(
                    tr("ui.elv.spc560d_dump_read_64_kb"),
                    "ok" if not self._spc_dflash_analysis.get("all_blank") else "warn",
                ),
                0,
                Qt.AlignmentFlag.AlignVCenter,
            )
        elif self._status:
            sec_read.head.addWidget(
                status_readout(tr("ui.elv.uds_status_read"), "info"),
                0,
                Qt.AlignmentFlag.AlignVCenter,
            )

        sec_read.body.addWidget(
            metric_strip(
                [
                    (tr("ui.elv.elv_mode"), mode_txt, mode_tone),
                    (tr("ui.elv.cluster_link"), link_txt, link_tone),
                    (tr("ui.elv.bolt_cycles"), bolt_kpi, bolt_tone),
                    (tr("ui.elv.dflash_memory"), df_kpi, df_tone),
                ]
            )
        )

        unit_variant = self._detected_variant()
        is_spc = unit_variant == ELV_VARIANT_SPC560D
        is_v850 = unit_variant == ELV_VARIANT_V850

        btn_read_df = button(
            tr("ui.elv.read_dflash_32_kb"),
            "" if is_spc else "PrimaryBtn",
            slot=self.action_read_dflash,
        )
        btn_read_df.setEnabled(not busy and not bridge_blocked and not is_spc)
        if is_spc:
            btn_read_df.setToolTip(
                tr("ui.elv.elv_unit_st_spc560d_marquardt_ev_elvmarqmqba0")
            )
        elif bridge_blocked:
            btn_read_df.setToolTip(self._bridge_blocked_tip())
        else:
            btn_read_df.setToolTip("")
        btn_read_df.setCursor(Qt.CursorShape.PointingHandCursor)

        btn_read_df_spc = button(
            tr("ui.elv.read_spc560d_dflash_64_kb"),
            "PrimaryBtn" if is_spc else "",
            slot=self.action_read_dflash_spc,
        )
        btn_read_df_spc.setEnabled(not busy and not bridge_blocked and not is_v850)
        if is_v850:
            btn_read_df_spc.setToolTip(
                tr("ui.elv.elv_unit_renesas_v850_marquardt_ev_elvmarqumqbb")
            )
        elif bridge_blocked:
            btn_read_df_spc.setToolTip(self._bridge_blocked_tip())
        else:
            btn_read_df_spc.setToolTip(
                tr("ui.elv.read_64_kb_data_flash_st_spc560d")
            )
        btn_read_df_spc.setCursor(Qt.CursorShape.PointingHandCursor)

        self.btn_read_df = btn_read_df
        self.btn_read_df_spc = btn_read_df_spc

        btn_status = button(tr("ui.elv.refresh_uds_status"), slot=self.action_read_status)
        btn_status.setEnabled(not busy)
        btn_status.setCursor(Qt.CursorShape.PointingHandCursor)

        sec_read.add_footer(btn_read_df, btn_read_df_spc, btn_status)
        lay.addWidget(sec_read)

        # Actionable Callout when encrypted EEH blocks failed CRC-32 (non-standard PFLASH seed10)
        ram_rec_meta = (parsed or {}).get("ram_recovery") if isinstance(parsed, dict) else None
        ram_is_1102 = isinstance(ram_rec_meta, dict) and ram_rec_meta.get("source") in (
            "ram_boot_window_1102",
            "ram_staging_capture",
        )
        enc_crc_failed = bool(
            parsed
            and parsed.get("crc_total_count")
            and (
                (parsed.get("encrypted_crc_total_count") and not parsed.get("encrypted_crc_ok"))
                or (not b34_k5_ok and not b04_ok)
            )
        )
        if enc_crc_failed:
            is_spc_enc = bool(
                is_spc
                or str(parsed.get("format") or "").startswith("spc560d")
                or self._spc_dflash_analysis is not None
            )
            is_64k = (
                is_spc_enc
                or parsed.get("format") == "programmer_64k"
                or parsed.get("size") == ELV_DFLASH_RAW64K_SIZE
            )
            transfer_label = (
                tr("ui.elv.64_kb_data_flash_dump")
                if is_64k
                else tr("ui.elv.32_kb_can_data_flash_transfer")
            )
            co_enc = Callout("warn" if b34_ram_ok else "err")
            if b34_ram_ok:
                source_label = (
                    tr("ui.elv.during_post_uds_11_02_startup_window")
                    if ram_is_1102
                    else tr("ui.elv.ecu_ram")
                )
                if b04_wfs5_ok or b04_ram_ok:
                    idp_tail = tr("ui.elv.partner_idp_elv_mac_was_also_recovered")
                else:
                    idp_tail = tr("ui.elv.partner_idp_elv_mac_can_be_read")
                co_enc.label.setText(
                    tr(
                        "ui.elv.encrypted_eeh_blocks_2_4_5_34",
                        xfer=transfer_label,
                        src=source_label,
                        idp_tail=idp_tail,
                    )
                )
            elif is_spc_enc:
                co_enc.label.setText(
                    tr("ui.elv.encrypted_eeh_blocks_spc560d_shadow", xfer=transfer_label)
                )
            else:
                co_enc.label.setText(
                    tr("ui.elv.encrypted_eeh_blocks_2_4_5_34_2", xfer=transfer_label)
                )
            co_enc_lay = co_enc.layout()
            if co_enc_lay is not None and (
                self._dflash_bytes is not None
                or (not self._offline_mode and (not self.current_idp_hex or not self.current_k5_hex))
            ):
                pf_row = QHBoxLayout()
                pf_row.setContentsMargins(0, 4, 0, 0)
                pf_row.setSpacing(8)
                if not self._offline_mode and not self.current_k5_hex:
                    btn_co_02f9 = button(
                        tr("ui.elv.recover_k5_via_02f9_btn"),
                        "PrimaryBtn",
                        slot=self.action_open_sync_calculator_02f9,
                    )
                    btn_co_02f9.setEnabled(not busy)
                    btn_co_02f9.setCursor(Qt.CursorShape.PointingHandCursor)
                    pf_row.addWidget(btn_co_02f9)
                if not self._offline_mode and not self.current_idp_hex:
                    btn_co_idp = button(
                        tr("ui.elv.read_idp_over_can_wfs5"),
                        "PrimaryBtn" if b34_ram_ok else "InlineBtn",
                        slot=self.action_read_idp,
                    )
                    btn_co_idp.setEnabled(not busy and not bridge_blocked)
                    btn_co_idp.setToolTip(self._bridge_blocked_tip() if bridge_blocked else "")
                    btn_co_idp.setCursor(Qt.CursorShape.PointingHandCursor)
                    pf_row.addWidget(btn_co_idp)
                if self._dflash_bytes is not None:
                    btn_co_pflash = button(
                        tr("ui.elv.load_shadow_flash_seed10")
                        if is_spc_enc
                        else tr("ui.elv.load_pflash_seed10"),
                        "InlineBtn",
                        slot=self.action_load_pflash_file,
                    )
                    btn_co_pflash.setEnabled(not busy)
                    btn_co_pflash.setCursor(Qt.CursorShape.PointingHandCursor)
                    pf_row.addWidget(btn_co_pflash)
                pf_row.addStretch(1)
                co_enc_lay.addLayout(pf_row)  # type: ignore[attr-defined]
            lay.addWidget(co_enc)

        # ── Card 2: WFS5 Immobilizer Data ──
        sec_wfs = self._compact_section(
            tr("ui.elv.immobilizer_data_wfs5"),
            tr("ui.elv.core_steering_lock_crypto_data_partner_ids"),
        )

        vin_val = str(self._passport.get("vin") or (b34.get("vin") if b34_k5_ok else "") or "")
        slot_a = self.current_k5_hex
        pc_val = self._status.get("power_class_hex") or (b34.get("power_class_hex") if b34_k5_ok else None) or "—"
        cfg_val = (b34.get("config_hex") if b34_k5_ok else None) or "—"
        brand_val = self._status.get("brand_hex") or (b34.get("brand_hex") if b34_k5_ok else None) or "—"
        idp_val = self.current_idp_hex

        wfs_grid = QGridLayout()
        wfs_grid.setHorizontalSpacing(14)
        wfs_grid.setVerticalSpacing(10)
        wfs_grid.setColumnStretch(0, 1)
        wfs_grid.setColumnStretch(1, 1)

        def _ro_line(val: str, placeholder: str, *, bold: bool = False) -> QLineEdit:
            ed = QLineEdit(val)
            ed.setReadOnly(True)
            ed.setFont(mono_font(12, bold=bold))
            ed.setPlaceholderText(placeholder)
            ed.setCursorPosition(0)
            return ed

        # Row 0: VIN | PowerClass / Config / Brand
        ed_vin = _ro_line(vin_val, "—")
        btn_cp_vin = copy_button(slot=lambda v=vin_val: self._copy_text(v, "VIN"))
        btn_cp_vin.setEnabled(bool(vin_val))
        c_vin, _ = field_box(
            tr("common.vehicle_vin"),
            ed_vin,
            badge_text="F190",
            badge_tone="muted",
            trailing=(btn_cp_vin,),
        )
        wfs_grid.addWidget(c_vin, 0, 0)

        pcb_disp = f"{pc_val} / {cfg_val} / {brand_val}"
        ed_pcb = _ro_line(pcb_disp if pcb_disp != "— / — / —" else "", "—")
        c_pcb, _ = field_box(
            "POWERCLASS / CONFIG / BRAND",
            ed_pcb,
            badge_text="02ED",
            badge_tone="muted",
            tip=tr("ui.elv.vehicle_powerclass_config_byte_brand_byte"),
        )
        wfs_grid.addWidget(c_pcb, 0, 1)

        # Row 1 (full width): Key K_5 / Slot A
        k5_via_02f9 = bool(slot_a and not b34_k5_ok and bool(self._recovered_k5_hex))
        k5_crc_err = (not slot_a) and bool(parsed and parsed.get("crc_total_count")) and not b34_k5_ok
        if slot_a:
            k5_ph = ""
            if k5_via_02f9:
                k5_badge = "16 B · 02F9"
            elif b34_ram_ok:
                k5_badge = "16 B · RAM (11 02)" if ram_is_1102 else "16 B · RAM"
            else:
                k5_badge = "16 B"
            k5_btone = "ok"
        elif k5_crc_err:
            k5_ph = tr("ui.elv.not_decrypted_crc_error_custom_seed10")
            k5_badge = tr("ui.elv.crc_err")
            k5_btone = "err"
        else:
            k5_ph = (
                tr("ui.elv.read_dflash_64_kb_spc560d_open_bin")
                if self._detected_variant() == ELV_VARIANT_SPC560D
                else tr("ui.elv.read_dflash_32_kb_open_bin_dump")
            )
            k5_badge = tr("ui.elv.no_dump")
            k5_btone = "muted"

        ed_k5 = _ro_line(slot_a, k5_ph, bold=True)
        btn_cp_k5 = copy_button(slot=lambda v=slot_a: self._copy_text(v, "K_5"))
        btn_cp_k5.setEnabled(bool(slot_a))
        c_k5, _ = field_box(
            tr("ui.elv.immobilizer_key_k_5_slot"),
            ed_k5,
            badge_text=k5_badge,
            badge_tone=k5_btone,
            trailing=(btn_cp_k5,),
            tip=(
                tr("ui.elv.16_byte_immobilizer_key_recovered_ecu_ram")
                if b34_ram_ok
                else tr("ui.elv.16_byte_immobilizer_key_stored_block_34")
            ),
        )
        wfs_grid.addWidget(c_k5, 1, 0, 1, 2)

        # Row 2: IDp | IDac
        idp_via_wfs5 = bool(idp_val and not b04_crc_ok and (b04_wfs5_ok or bool(self._recovered_idp_hex)))
        idp_crc_err = (not idp_val) and bool(parsed and parsed.get("crc_total_count")) and not b04_ok
        if idp_val and idp_via_wfs5:
            idp_badge, idp_btone = "2 B · WFS5", "ok"
        elif idp_val:
            idp_badge, idp_btone = "2 B", "info"
        elif idp_crc_err:
            idp_badge, idp_btone = tr("ui.elv.crc_err"), "err"
        else:
            idp_badge, idp_btone = "", "muted"

        ed_idp = _ro_line(idp_val, "—", bold=True)
        btn_cp_idp = copy_button(slot=lambda v=idp_val: self._copy_text(v, "IDp"))
        btn_cp_idp.setEnabled(bool(idp_val))
        idp_trailing: list[QWidget] = [btn_cp_idp]
        if not self._offline_mode and not idp_val:
            btn_rd_idp = button(tr("ui.elv.read_idp_2"), "InlineBtn", slot=self.action_read_idp)
            btn_rd_idp.setEnabled(not busy and not bridge_blocked)
            btn_rd_idp.setToolTip(
                self._bridge_blocked_tip()
                if bridge_blocked
                else tr("ui.elv.read_idp_elv_mac_directly_via_wfs5")
            )
            idp_trailing.append(btn_rd_idp)
        c_idp, _ = field_box(
            tr("ui.elv.elv_partner_id_idp_cluster"),
            ed_idp,
            badge_text=idp_badge,
            badge_tone=idp_btone,
            trailing=tuple(idp_trailing),
            tip=(
                tr("ui.elv.2_byte_id_elv_verified_across_two")
                if idp_via_wfs5
                else tr("ui.elv.unique_2_byte_id_elv_register_17")
            ),
        )
        wfs_grid.addWidget(c_idp, 2, 0)

        if idac_state is not None:
            idac_disp = f"{idac_val or '0000'} · {elv_idac_state_label(idac_state)}"
            idac_badge = f"0x{idac_state:02X}"
            idac_btone = "ok" if idac_state == 0xAA else ("warn" if idac_state == 0x55 else "info")
        elif "idac_locked" in self._status:
            locked = bool(self._status["idac_locked"])
            idac_disp = tr("ui.elv.locked_cluster_0xaa") if locked else tr("ui.elv.auto_learn_0x00")
            idac_badge = "0xAA" if locked else "0x00"
            idac_btone = "ok" if locked else "info"
        elif parsed and parsed.get("crc_total_count") and not b04_ok:
            idac_disp, idac_badge, idac_btone = "", tr("ui.elv.crc_err"), "err"
        else:
            idac_disp, idac_badge, idac_btone = "", "", "muted"

        ed_idac = _ro_line(idac_disp, "—")
        btn_cp_idac = copy_button(slot=lambda v=idac_val: self._copy_text(v, "IDac"))
        btn_cp_idac.setEnabled(bool(idac_val))
        c_idac, _ = field_box(
            tr("ui.elv.linked_cluster_idac"),
            ed_idac,
            badge_text=idac_badge,
            badge_tone=idac_btone,
            trailing=(btn_cp_idac,),
        )
        wfs_grid.addWidget(c_idac, 2, 1)

        sec_wfs.body.addLayout(wfs_grid)

        # Actionable 17 FPK_E IDp match/mismatch callout
        if self._is_open:
            self._refresh_cluster_from_provider()
        if self._cluster_material and idp_val:
            cl_idp = str(self._cluster_material.get("cluster_elv_idp") or "").upper()
            cl_pn = html.escape(str(self._cluster_material.get("part_number") or "17 FPK_E"))
            idp_esc = html.escape(idp_val)
            cl_idp_esc = html.escape(cl_idp) if cl_idp else tr("common.empty")
            if cl_idp and cl_idp == idp_val:
                co = Callout("ok")
                co.label.setText(
                    tr("ui.elv.idp_matches_cluster_cl_pn_elv_idp", cl_pn=cl_pn, idp_esc=idp_esc)
                )
            else:
                co = Callout("warn")
                co.label.setText(
                    tr(
                        "ui.elv.idp_does_not_match_cluster_cl_pn",
                        cl_pn=cl_pn,
                        idp_esc=idp_esc,
                        cl_idp_esc=cl_idp_esc,
                    )
                )
            sec_wfs.body.addWidget(co)

        # Compact technical verification footer strip
        show_02f9_verified = bool(self._verify_02f9 and self._verify_02f9.get("verified"))
        show_02f9_skipped = bool(
            not show_02f9_verified
            and (
                (self._verify_02f9 and self._verify_02f9.get("skipped_reason") == "block34_crc_failed")
                or (parsed and not b34_k5_ok)
            )
        )
        show_seed10 = bool((parsed and parsed.get("seed10_detected")) or self._active_seed10 is not None)
        if parsed or show_02f9_verified or show_02f9_skipped or show_seed10 or idp_via_wfs5:
            strip = QFrame()
            strip.setObjectName("ResultStrip")
            sl = QHBoxLayout(strip)
            sl.setContentsMargins(12, 6, 12, 6)
            sl.setSpacing(14)
            if parsed and parsed.get("crc_total_count"):
                is_spc_fmt = str(parsed.get("format") or "").startswith("spc560d") or self._spc_dflash_analysis is not None
                fmt_lbl = (
                    tr("ui.elv.64_kb_spc560d")
                    if is_spc_fmt
                    else (
                        tr("ui.elv.32_kb_can")
                        if parsed.get("format") == "compact_32k"
                        else tr("ui.elv.64_kb_programmer")
                    )
                )
                pool_s = f"{tr("ui.elv.pool")} {parsed.get('active_pool')}" if parsed.get("active_pool") is not None else ""
                tc_ok = bool(parsed.get("triple_copy_ok", True))
                df_meta = QLabel(
                    " · ".join(
                        p
                        for p in (
                            fmt_lbl,
                            pool_s,
                            f"CRC {parsed.get('crc_valid_count')}/{parsed.get('crc_total_count')}",
                            (tr("ui.elv.3_copies_ok") if tc_ok else tr("ui.elv.3_copies_diff")),
                        )
                        if p
                    )
                )
                df_meta.setFont(mono_font(10))
                set_tone(df_meta, "ok" if (parsed.get("all_crc_ok") and tc_ok) else "err")
                sl.addWidget(df_meta)
            if show_02f9_verified:
                m_ok = bool(self._verify_02f9.get("match"))
                mac_hex = str(self._verify_02f9.get("actual_mac_hex") or "")
                ram_note = (
                    (" (RAM K_5 · 11 02)" if ram_is_1102 else " (RAM K_5)")
                    if self._verify_02f9.get("ram_recovered")
                    else ""
                )
                lbl_mac = QLabel(
                    tr(
                        "ui.elv.02f9_mac_mac_hex_m_ok_ram",
                        mac_hex=mac_hex,
                        m_ok=(tr("ui.elv.match") if m_ok else tr("ui.elv.mismatch")),
                        ram_note=ram_note,
                    )
                )
                lbl_mac.setFont(mono_font(10))
                set_tone(lbl_mac, "ok" if m_ok else "err")
                sl.addWidget(lbl_mac)
            elif show_02f9_skipped:
                lbl_mac = QLabel(
                    tr("ui.elv.02f9_mac_skipped_no_valid_k_5")
                )
                lbl_mac.setFont(mono_font(10))
                set_tone(lbl_mac, "warn")
                sl.addWidget(lbl_mac)
            if show_seed10:
                if self._active_seed10 is not None:
                    s10_hex = self._active_seed10.hex().upper()
                    lbl_s10 = QLabel(f"seed10 PFLASH: {s10_hex}")
                    if self._pflash_path is not None:
                        lbl_s10.setToolTip(str(self._pflash_path))
                else:
                    s10_hex = str((parsed or {}).get("seed10_hex") or "")
                    lbl_s10 = QLabel(f"seed10 auto: {s10_hex}" if s10_hex else "seed10 auto")
                lbl_s10.setFont(mono_font(10))
                set_tone(lbl_s10, "info")
                sl.addWidget(lbl_s10)
            if idp_via_wfs5:
                lbl_idp_wfs = QLabel(f"IDp WFS5: {idp_val} (0x01B/0x01A)")
                lbl_idp_wfs.setFont(mono_font(10))
                set_tone(lbl_idp_wfs, "ok")
                sl.addWidget(lbl_idp_wfs)
            sl.addStretch(1)
            sec_wfs.body.addWidget(strip)

        lay.addWidget(sec_wfs)

        # ── Card 3: Bolt Mechanics & Security Counters ──
        sec_mech = self._compact_section(
            tr("ui.elv.bolt_mechanics_security_counters"),
        )
        mg = QGridLayout()
        mg.setHorizontalSpacing(22)
        mg.setVerticalSpacing(10)
        mg.setColumnStretch(0, 1)
        mg.setColumnStretch(1, 1)
        mg.setColumnStretch(2, 1)

        if "lockout_02e2_timer" in self._status or "lockout_02e1_timer" in self._status:
            t_e2 = int(self._status.get("lockout_02e2_timer", 0))
            t_e1 = int(self._status.get("lockout_02e1_timer", 0))
            lockout_txt = f"02E2={t_e2} / 02E1={t_e1}"
            lockout_tone = "err" if (t_e2 or t_e1) else "ok"
        elif b02_ok and b02.get("lockout_timers_hex"):
            lh = str(b02["lockout_timers_hex"])
            lockout_txt = lh + (tr("ui.elv.clear") if lh == "000000" else "")
            lockout_tone = "ok" if lh == "000000" else "warn"
        else:
            lockout_txt, lockout_tone = "—", "muted"

        err_cnt = str((b02.get("error_counters_hex") if b02_ok else None) or "—")
        v_opens = (
            b02.get("virgin_opens_left")
            if (b02_ok and b02.get("virgin_opens_left") is not None)
            else self._status.get("virgin_opens_left")
        )
        v_opens_txt = str(v_opens) if v_opens is not None else "—"

        if "unlock_time_ms" in self._status and "lock_time_ms" in self._status:
            bolt_time_txt = tr(
                "ui.elv.unlock_unlock_time_ms_ms_lock_lock",
                unlock_time_ms=self._status['unlock_time_ms'],
                lock_time_ms=self._status['lock_time_ms'],
            )
        else:
            bolt_time_txt = "—"

        mech_items = (
            (tr("ui.elv.bolt_position"), elv_bolt_state_label(bolt), "ok" if bolt == 0xC3 else ""),
            (tr("ui.elv.lock_cycles_2c8b"), str(cycles) if cycles is not None else "—", ""),
            (tr("ui.elv.virgin_test_unlocks_1108"), v_opens_txt, ""),
            (tr("ui.elv.security_timers_02ef"), lockout_txt, lockout_tone),
            (tr("ui.elv.error_counters_block_2"), err_cnt, ""),
            (tr("ui.elv.bolt_travel_time_1109"), bolt_time_txt, ""),
        )
        for idx, (k_txt, v_txt, tone) in enumerate(mech_items):
            r, c = divmod(idx, 3)
            mg.addWidget(self._kv_cell(k_txt, v_txt, tone), r, c)
        sec_mech.body.addLayout(mg)
        self._secondary_section(lay, "mech", sec_mech)

    # ────────────────────────────── Page 2: Adaptation & Reset ──────────────────────────────

    def _build_page_adapt(self, lay: QVBoxLayout) -> None:
        busy = self.runner.is_busy
        if self._is_open:
            self._refresh_cluster_from_provider()

        # Optional 17 FPK_E cluster summary Callout
        if self._cluster_material:
            cm = self._cluster_material
            cl_pn = html.escape(str(cm.get("part_number") or "17 FPK_E"))
            cl_vin = html.escape(str(cm.get("vin") or "—"))
            cl_pc = html.escape(str(cm.get("power_class_hex") or "—"))
            cl_idac = html.escape(str(cm.get("cluster_mac_id") or "—"))
            cl_idp = html.escape(str(cm.get("cluster_elv_idp") or "—"))
            crc_invalid = cm.get("slot_a_crc_ok") is False

            co = Callout("err" if crc_invalid else "info")
            if crc_invalid:
                co.label.setText(
                    tr("ui.elv.invalid_slot_k_5_crc_cluster_dump", cl_pn=cl_pn, cl_vin=cl_vin, cl_pc=cl_pc)
                )
            else:
                co.label.setText(
                    tr(
                        "ui.elv.17_fpk_e_cluster_loaded_cl_pn",
                        cl_pn=cl_pn,
                        cl_vin=cl_vin,
                        cl_pc=cl_pc,
                        cl_idac=cl_idac,
                        cl_idp=cl_idp,
                    )
                )

            co_lay = co.layout()
            if co_lay is not None:
                act_row = QHBoxLayout()
                act_row.setContentsMargins(0, 4, 0, 0)
                btn_fill = button(
                    tr("ui.elv.fill_vin_powerclass")
                    if crc_invalid
                    else tr("ui.elv.fill_form"),
                    "InlineBtn",
                    slot=self._apply_cluster_material_to_form,
                )
                btn_fill.setEnabled(not busy)
                btn_fill.setCursor(Qt.CursorShape.PointingHandCursor)
                act_row.addWidget(btn_fill)
                act_row.addStretch(1)
                co_lay.addLayout(act_row)  # type: ignore[attr-defined]
            lay.addWidget(co)

        # ── Card 1: Vehicle Adaptation ──
        sec_ad = self._compact_section(
            tr("ui.elv.adapt_elv_vehicle"),
            tr("ui.elv.write_vehicle_vin_immobilizer_key_k_5"),
        )

        fg = QGridLayout()
        fg.setHorizontalSpacing(14)
        fg.setVerticalSpacing(10)
        fg.setColumnStretch(0, 1)
        fg.setColumnStretch(1, 1)

        def _make_edit(val: str, placeholder: str, draft_attr: str) -> QLineEdit:
            ed = QLineEdit(val)
            ed.setFont(mono_font(12))
            ed.setPlaceholderText(placeholder)
            ed.textChanged.connect(lambda t, a=draft_attr: setattr(self, a, t.strip()))
            return ed

        # Row 0: VIN | PowerClass
        self._ed_vin = _make_edit(
            self._draft_vin,
            tr("ui.elv.17_characters_e_g_wvwzzzauzjw000001"),
            "_draft_vin",
        )
        c_vin, b_vin = field_box(tr("ui.elv.vehicle_vin_17_chars"), self._ed_vin)
        self._bind_vin_validator(self._ed_vin, b_vin)
        fg.addWidget(c_vin, 0, 0)

        self._ed_pc = _make_edit(
            self._draft_power_class,
            tr("ui.elv.1_hex_byte_e_g_6f_76"),
            "_draft_power_class",
        )
        c_pc, b_pc = field_box(tr("ui.elv.powerclass_hex"), self._ed_pc)
        self._bind_hex_validator(self._ed_pc, b_pc, 1, allow_empty=False)
        fg.addWidget(c_pc, 0, 1)

        # Row 1 (full width): New K_5
        self._ed_new_k5 = _make_edit(
            self._draft_new_k5,
            tr("ui.elv.32_hex_chars_16_byte_slot_key"),
            "_draft_new_k5",
        )
        c_nk5, b_nk5 = field_box(
            tr("ui.elv.new_immobilizer_key_k_5_slot"),
            self._ed_new_k5,
        )
        self._bind_hex_validator(self._ed_new_k5, b_nk5, 16, allow_empty=False)
        fg.addWidget(c_nk5, 1, 0, 1, 2)

        # Row 2: Current K_5 (optional) | Offline IDac (optional)
        cur_k5_init = self._draft_cur_k5 or self.current_k5_hex
        self._ed_cur_k5 = _make_edit(
            cur_k5_init,
            tr("ui.elv.empty_auto_read_over_can"),
            "_draft_cur_k5",
        )
        c_ck5, b_ck5 = field_box(
            tr("ui.elv.current_elv_key_k_5"),
            self._ed_cur_k5,
            tip=tr("ui.elv.required_encrypt_2e_02e2_if_empty_contitool"),
        )
        self._bind_hex_validator(
            self._ed_cur_k5,
            b_ck5,
            16,
            allow_empty=True,
            empty_label=tr("ui.elv.auto"),
        )
        fg.addWidget(c_ck5, 2, 0)

        self._ed_offline_idac = _make_edit(
            self._draft_offline_idac,
            tr("ui.elv.empty_auto_learn"),
            "_draft_offline_idac",
        )
        c_idac, b_idac = field_box(
            tr("ui.elv.cluster_id_offline_dump_idac"),
            self._ed_offline_idac,
            tip=tr("ui.elv.used_only_when_saving_offline_bin_leave"),
        )
        self._bind_hex_validator(
            self._ed_offline_idac,
            b_idac,
            2,
            allow_empty=True,
            empty_label=tr("ui.elv.auto"),
        )
        fg.addWidget(c_idac, 2, 1)

        # Row 3: Config | Brand
        self._ed_cfg = _make_edit(self._draft_cfg, "80", "_draft_cfg")
        c_cfg, b_cfg = field_box(
            tr("ui.elv.config_byte_default_80"),
            self._ed_cfg,
        )
        self._bind_hex_validator(self._ed_cfg, b_cfg, 1, allow_empty=True, empty_label="80")
        fg.addWidget(c_cfg, 3, 0)

        self._ed_brand = _make_edit(self._draft_brand, "01", "_draft_brand")
        c_br, b_br = field_box(
            tr("ui.elv.brand_byte_default_01"),
            self._ed_brand,
        )
        self._bind_hex_validator(self._ed_brand, b_br, 1, allow_empty=True, empty_label="01")
        fg.addWidget(c_br, 3, 1)

        sec_ad.body.addLayout(fg)
        sec_ad.body.addWidget(
            hint(
                tr("ui.elv.before_writing_contitool_verifies_current_k_5")
            )
        )

        btn_can_adapt = button(tr("ui.elv.adapt_over_can"), "PrimaryBtn", slot=self.action_can_adapt)
        btn_off_adapt = button(tr("ui.elv.save_bin_file"), slot=self.action_offline_adapt)
        btn_can_adapt.setEnabled(not busy)
        btn_off_adapt.setEnabled(not busy and self._dflash_bytes is not None and self._dflash_parsed is not None)
        for b in (btn_can_adapt, btn_off_adapt):
            b.setCursor(Qt.CursorShape.PointingHandCursor)
        sec_ad.add_footer(btn_can_adapt, btn_off_adapt)
        lay.addWidget(sec_ad)

        # ── Card 2: Reset Steering Lock (Virgin / Unlink Cluster) ──
        sec_rst = self._compact_section(
            tr("ui.elv.reset_steering_lock_virgin_unlink_cluster"),
        )

        # Sub-block A: Virgin reset
        lbl_vir_hdr = QLabel(tr("ui.elv.factory_virgin_reset_mode_2_mode_1"))
        lbl_vir_hdr.setObjectName("FieldLabel")
        sec_rst.body.addWidget(lbl_vir_hdr)
        sec_rst.body.addWidget(
            hint(
                tr("ui.elv.clears_vin_powerclass_cluster_link_returning")
            )
        )

        self._ed_virgin_k5 = _make_edit(
            self._draft_virgin_k5,
            tr("ui.elv.empty_keep_current_k_5"),
            "_draft_virgin_k5",
        )
        c_vk5, b_vk5 = field_box(
            tr("ui.elv.virgin_transport_key_k_5_optional"),
            self._ed_virgin_k5,
        )
        self._bind_hex_validator(
            self._ed_virgin_k5,
            b_vk5,
            16,
            allow_empty=True,
            empty_label=tr("ui.elv.keep"),
        )
        sec_rst.body.addWidget(c_vk5)

        vrow = QHBoxLayout()
        vrow.setSpacing(8)
        btn_can_vir = button(tr("ui.elv.virginize_over_can"), "DangerBtn", slot=self.action_can_virginize)
        btn_off_vir = button(tr("ui.elv.save_virgin_bin"), slot=self.action_offline_virginize)
        btn_can_vir.setEnabled(not busy)
        btn_off_vir.setEnabled(not busy and self._dflash_bytes is not None and self._dflash_parsed is not None)
        for b in (btn_can_vir, btn_off_vir):
            b.setCursor(Qt.CursorShape.PointingHandCursor)
            vrow.addWidget(b)
        vrow.addStretch(1)
        sec_rst.body.addLayout(vrow)

        sec_rst.body.addWidget(divider())

        # Sub-block B: Unlink from cluster (Reset IDac)
        lbl_idac_hdr = QLabel(tr("ui.elv.unlink_instrument_cluster_reset_idac"))
        lbl_idac_hdr.setObjectName("FieldLabel")
        sec_rst.body.addWidget(lbl_idac_hdr)
        sec_rst.body.addWidget(
            hint(
                tr("ui.elv.clears_only_old_cluster_pairing_0xaa_0x00")
            )
        )

        irow = QHBoxLayout()
        btn_reset_idac = button(tr("ui.elv.reset_cluster_link"), slot=self.action_can_reset_idac)
        btn_reset_idac.setEnabled(not busy)
        btn_reset_idac.setToolTip("UDS 2E 02E1 (cmd=04, arg=80)")
        btn_reset_idac.setCursor(Qt.CursorShape.PointingHandCursor)
        irow.addWidget(btn_reset_idac)
        irow.addStretch(1)
        sec_rst.body.addLayout(irow)

        self._secondary_section(lay, "rst", sec_rst)

    # ────────────────────────────── Page 3: Passport & Memory ──────────────────────────────

    def _build_page_status(self, lay: QVBoxLayout) -> None:
        busy = self.runner.is_busy
        bridge_blocked = self._via_gateway and not self._gateway_bridge
        ident = (self._dflash_parsed or {}).get("identity") or {}
        p = self._passport

        # ── Card 1: Control Unit Passport ──
        sec_id = self._compact_section(
            tr("ui.elv.control_unit_passport"),
            tr("ui.elv.2b_elv_identification_data_marquardt_3q0_905"),
        )

        g = QGridLayout()
        g.setHorizontalSpacing(24)
        g.setVerticalSpacing(10)
        g.setColumnStretch(0, 1)
        g.setColumnStretch(1, 1)

        hw_pn = p.get("hw_part_number") or ident.get("hw_part_number") or ""
        hw_ver = p.get("hw_version") or ident.get("hw_version") or ""
        hw_disp = f"{hw_pn} / {hw_ver}" if (hw_pn and hw_ver) else (hw_pn or hw_ver or "—")

        asam_odx = p.get("asam_odx") or ident.get("asam_odx") or ""
        asam_ver = p.get("asam_version") or ident.get("asam_version") or ""
        asam_disp = f"{asam_odx} {asam_ver}".strip() or "—"

        if "unlock_time_ms" in self._status and "lock_time_ms" in self._status:
            bolt_t = tr(
                "ui.elv.unlock_unlock_time_ms_ms_lock_lock_2",
                unlock_time_ms=self._status['unlock_time_ms'],
                lock_time_ms=self._status['lock_time_ms'],
            )
        else:
            bolt_t = "—"

        pp_items = (
            (tr("common.part_number_f187"), p.get("part_number") or ident.get("part_number") or "—"),
            (tr("common.sw_version_f189"), p.get("sw_version") or ident.get("sw_version") or "—"),
            (tr("common.hardware_f191_f1a3"), hw_disp),
            ("ASAM / ODX (F19E / F1A2)", asam_disp),
            ("FAZIT (F17C)", p.get("fazit") or ident.get("fazit") or "—"),
            (tr("ui.elv.serial_number_f18c"), p.get("serial") or ident.get("serial") or "—"),
            (tr("ui.elv.coding_0600"), p.get("coding_hex") or ident.get("coding_hex") or "—"),
            (tr("ui.elv.bolt_timing_1109"), bolt_t),
        )
        for idx, (k_txt, v_txt) in enumerate(pp_items):
            r, c = divmod(idx, 2)
            g.addWidget(self._kv_cell(k_txt, str(v_txt)), r, c)
        sec_id.body.addLayout(g)

        btn_wr_coding = button(
            tr("ui.elv.write_coding_0600"),
            slot=self.action_write_coding,
        )
        btn_wr_coding.setEnabled(not busy)
        btn_wr_coding.setToolTip("UDS 10 03 -> 2E F198 -> 2E 0600")
        btn_wr_coding.setCursor(Qt.CursorShape.PointingHandCursor)
        sec_id.add_footer(btn_wr_coding)
        lay.addWidget(sec_id)

        # ── Card 2: Bootloader (FBL) Check ──
        sec_bl = self._compact_section(
            tr("ui.elv.bootloader_check_fbl"),
            tr("ui.elv.checks_programming_preconditions_optionally_tests"),
        )
        if self._bootloader_check:
            bc = self._bootloader_check
            all_ok = bool(bc.get("security_access_ok")) if bc.get("security_access_ok") is not None else bool(bc.get("preconditions_ok"))
            co = Callout("ok" if all_ok else "warn")

            parts: list[str] = []
            if bc.get("preconditions_ok"):
                parts.append(tr("ui.elv.preconditions_31_01_02_03_ok"))
            else:
                err_s = html.escape(str(bc.get("preconditions_error") or bc.get("preconditions_raw_hex") or "—"))
                parts.append(
                    tr("ui.elv.preconditions_31_01_02_03_err_s", err_s=err_s)
                )

            if bc.get("wfs5_handshake_ok") is not None:
                ok_w = bool(bc["wfs5_handshake_ok"])
                parts.append(
                    tr(
                        "ui.elv.wfs5_handshake_01a_01b_ok_w",
                        ok_w=(tr("common.ok_4") if ok_w else tr("ui.elv.failed")),
                    )
                )
            if bc.get("programming_session_ok") is not None:
                ok_p = bool(bc["programming_session_ok"])
                parts.append(
                    tr(
                        "ui.elv.programming_session_10_02_ok_p",
                        ok_p=(tr("common.ok_4") if ok_p else tr("ui.elv.failed")),
                    )
                )
            if bc.get("security_access_ok") is not None:
                ok_s = bool(bc["security_access_ok"])
                seed_h = html.escape(str(bc.get("bootloader_seed_hex") or ""))
                seed_s = f" (seed <code>{seed_h}</code>)" if seed_h else ""
                parts.append(
                    tr(
                        "ui.elv.securityaccess_27_11_12_ok_s_seed",
                        ok_s=(tr("ui.elv.unlocked_2") if ok_s else tr("ui.elv.rejected")),
                        seed_s=seed_s,
                    )
                )
            co.label.setText("<br>".join(parts))
            sec_bl.body.addWidget(co)

        btn_pre = button(
            tr("ui.elv.check_flashing_preconditions"),
            slot=lambda: self.action_check_bootloader(False),
        )
        btn_pre.setEnabled(not busy)
        btn_pre.setToolTip("UDS 31 01 02 03")
        btn_pre.setCursor(Qt.CursorShape.PointingHandCursor)

        btn_bl = button(
            tr("ui.elv.test_bootloader_entry_fbl"),
            slot=lambda: self.action_check_bootloader(True),
        )
        btn_bl.setEnabled(not busy and not bridge_blocked)
        btn_bl.setToolTip(
            self._bridge_blocked_tip()
            if bridge_blocked
            else tr("ui.elv.runs_10_02_27_11_12_resets")
        )
        btn_bl.setCursor(Qt.CursorShape.PointingHandCursor)

        sec_bl.add_footer(btn_pre, btn_bl)
        lay.addWidget(sec_bl)

        # ── Card 3: Collapsible EEELib Data Flash Records (47 blocks) ──
        recs = (self._dflash_parsed or {}).get("records") or []
        if self._dflash_parsed and recs:
            v_cnt = int(self._dflash_parsed.get("crc_valid_count") or 0)
            t_cnt = int(self._dflash_parsed.get("crc_total_count") or len(recs))
            crc_ok = bool(self._dflash_parsed.get("all_crc_ok"))

            sec_rec = self._compact_section(
                tr("ui.elv.data_flash_memory_records_recs_count_eeelib", recs_count=len(recs)),
                tr("ui.elv.decrypted_records_active_eeelib_pool_per_record"),
            )
            sec_rec.head.addWidget(
                status_readout(f"{v_cnt}/{t_cnt} CRC {'OK' if crc_ok else 'ERR'}", "ok" if crc_ok else "err"),
                0,
                Qt.AlignmentFlag.AlignVCenter,
            )

            tbl = self._build_eeelib_table(recs)
            tbl.setVisible(self._show_eeelib_records)
            sec_rec.body.addWidget(tbl)

            self._eeelib_table = tbl
            self._eeelib_count = len(recs)
            self._btn_eeelib_toggle = button(
                self._eeelib_toggle_label(),
                "InlineBtn",
                slot=self._toggle_eeelib_records,
            )
            self._btn_eeelib_toggle.setCursor(Qt.CursorShape.PointingHandCursor)
            sec_rec.add_footer(self._btn_eeelib_toggle)
            lay.addWidget(sec_rec)

    def _eeelib_toggle_label(self) -> str:
        n = self._eeelib_count
        if self._show_eeelib_records:
            return tr("ui.elv.hide_n_records", n=n)
        return tr("ui.elv.show_all_n_records", n=n)

    def _toggle_eeelib_records(self) -> None:
        self._show_eeelib_records = not self._show_eeelib_records
        if self._eeelib_table is not None and _qt_valid(self._eeelib_table):
            self._eeelib_table.setVisible(self._show_eeelib_records)
        if self._btn_eeelib_toggle is not None and _qt_valid(self._btn_eeelib_toggle):
            self._btn_eeelib_toggle.setText(self._eeelib_toggle_label())

    @staticmethod
    def _build_eeelib_table(recs: list[dict[str, Any]]) -> QFrame:
        wrap = QFrame()
        wrap.setObjectName("ResultStrip")
        vlay = QVBoxLayout(wrap)
        vlay.setContentsMargins(0, 4, 0, 4)
        vlay.setSpacing(0)

        hdr = QFrame()
        hdr.setObjectName("TableHead")
        hl = QHBoxLayout(hdr)
        hl.setContentsMargins(12, 5, 12, 5)
        hl.setSpacing(10)
        for text_h, stretch, fix_w in (
            ("ID", 0, 28),
            (tr("ui.elv.vaddr"), 0, 62),
            (tr("ui.elv.offset"), 0, 68),
            (tr("ui.elv.flags"), 0, 108),
            ("CRC-32", 0, 118),
            (tr("ui.elv.data_hex"), 1, 0),
        ):
            lbl = group_label(text_h)
            if fix_w:
                lbl.setFixedWidth(fix_w)
            hl.addWidget(lbl, stretch)
        vlay.addWidget(hdr)

        for idx, rec in enumerate(recs):
            row_f = QFrame()
            row_f.setObjectName("TableRow")
            if idx == len(recs) - 1:
                row_f.setProperty("last", True)
            rl = QHBoxLayout(row_f)
            rl.setContentsMargins(12, 4, 12, 4)
            rl.setSpacing(10)

            c_id = QLabel(f"{int(rec.get('id', idx)):02d}")
            c_id.setFont(mono_font(10))
            c_id.setFixedWidth(28)
            set_tone(c_id, "muted")

            c_va = QLabel(str(rec.get("vaddr_hex") or "—"))
            c_va.setFont(mono_font(10, bold=True))
            c_va.setFixedWidth(62)

            c_off = QLabel(str(rec.get("compact_offset_hex") or "—"))
            c_off.setFont(mono_font(10))
            c_off.setFixedWidth(68)
            set_tone(c_off, "muted")

            fl_txt = str(rec.get("flags_label") or tr("ui.elv.missing"))
            c_fl = QLabel(fl_txt)
            c_fl.setFont(mono_font(10))
            c_fl.setFixedWidth(108)
            set_tone(c_fl, "muted")

            crc_ok = bool(rec.get("crc_ok"))
            crc_hex = str(rec.get("crc_hex") or "")
            c_crc = QLabel(f"{'OK' if crc_ok else tr("ui.elv.fail")} {crc_hex}".strip())
            c_crc.setFont(mono_font(10))
            c_crc.setFixedWidth(118)
            set_tone(c_crc, "ok" if crc_ok else "err")

            full_hex = str(rec.get("data_hex") or "")
            short_hex = full_hex if len(full_hex) <= 44 else (full_hex[:42] + "…")
            c_data = QLabel(short_hex or "—")
            c_data.setFont(mono_font(10))
            c_data.setToolTip(full_hex)
            set_tone(c_data, "muted")
            c_data.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)

            rl.addWidget(c_id)
            rl.addWidget(c_va)
            rl.addWidget(c_off)
            rl.addWidget(c_fl)
            rl.addWidget(c_crc)
            rl.addWidget(c_data, 1)
            vlay.addWidget(row_f)

        return wrap

    # ────────────────────────────── Page 4: Fault Codes (DTC) ──────────────────────────────

    def _build_page_dtc(self, lay: QVBoxLayout) -> None:
        # ── Card 1: Live UDS DTCs ──
        sec = self._compact_section(
            tr("ui.elv.2b_elv_fault_memory_uds"),
            tr("ui.elv.active_stored_control_unit_faults_via_uds"),
        )

        if self._dtcs is None:
            sec.head.addWidget(status_readout(tr("ui.elv.not_polled"), "muted"))
            sec.body.addWidget(
                hint(
                    tr("ui.elv.fault_codes_have_not_been_read_yet")
                )
            )
        elif not self._dtcs:
            sec.head.addWidget(status_readout(tr("common.no_faults"), "ok"))
            ok_box = Callout("ok")
            ok_box.label.setText(
                tr("ui.elv.no_active_stored_fault_codes_2b_elv")
            )
            sec.body.addWidget(ok_box)
        else:
            n_active = sum(1 for d in self._dtcs if _is_dtc_active(d))
            n_stored = len(self._dtcs) - n_active
            summary_txt = tr(
                "ui.ars4b.diagnostics.found_dtcs_count_n_active_active_n",
                dtcs_count=len(self._dtcs),
                n_active=n_active,
                n_stored=n_stored,
            )
            sec.head.addWidget(status_readout(summary_txt, "err" if n_active else "warn"))

            table_wrap = QFrame()
            table_wrap.setObjectName("ResultStrip")
            tlay = QVBoxLayout(table_wrap)
            tlay.setContentsMargins(0, 4, 0, 4)
            tlay.setSpacing(0)

            hdr = QFrame()
            hdr.setObjectName("TableHead")
            hl = QHBoxLayout(hdr)
            hl.setContentsMargins(14, 5, 14, 6)
            hl.setSpacing(12)
            for h_txt, stretch, fix_w in (
                (tr("common.odis_code"), 0, 88),
                ("UDS", 0, 74),
                (tr("common.status"), 0, 142),
                (tr("common.description"), 1, 0),
            ):
                lbl_h = group_label(h_txt)
                if fix_w:
                    lbl_h.setFixedWidth(fix_w)
                hl.addWidget(lbl_h, stretch)
            tlay.addWidget(hdr)

            for idx, item in enumerate(self._dtcs):
                row_f = QFrame()
                row_f.setObjectName("TableRow")
                if idx == len(self._dtcs) - 1:
                    row_f.setProperty("last", True)
                rl = QHBoxLayout(row_f)
                rl.setContentsMargins(14, 8, 14, 8)
                rl.setSpacing(12)

                disp_code, desc_txt, st_detail = _localize_elv_dtc(item)
                raw_code = str(item.get("code_hex") or item.get("code") or "")
                st_hex = str(item.get("status_hex") or "")
                active = _is_dtc_active(item)

                c0 = QLabel(disp_code)
                c0.setFont(mono_font(12, bold=True))
                c0.setFixedWidth(88)
                c0.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)

                c1 = QLabel(raw_code)
                c1.setFont(mono_font(11))
                c1.setFixedWidth(74)
                set_tone(c1, "muted")
                c1.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)

                st_txt = (tr("common.active_2") if active else tr("common.stored_2")) + (f" · {st_hex}" if st_hex else "")
                c2 = status_readout(st_txt, "err" if active else "warn")
                c2.setFixedWidth(142)
                c2.setAlignment(Qt.AlignmentFlag.AlignCenter)
                if st_detail:
                    c2.setToolTip(st_detail)

                desc_box = QVBoxLayout()
                desc_box.setContentsMargins(0, 0, 0, 0)
                desc_box.setSpacing(2)
                c3 = QLabel(desc_txt)
                c3.setWordWrap(True)
                c3.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
                desc_box.addWidget(c3)
                if st_detail:
                    c3_sub = QLabel(st_detail)
                    c3_sub.setObjectName("Hint")
                    c3_sub.setWordWrap(True)
                    desc_box.addWidget(c3_sub)

                rl.addWidget(c0, 0, Qt.AlignmentFlag.AlignTop)
                rl.addWidget(c1, 0, Qt.AlignmentFlag.AlignTop)
                rl.addWidget(c2, 0, Qt.AlignmentFlag.AlignTop)
                rl.addLayout(desc_box, 1)
                tlay.addWidget(row_f)

            sec.body.addWidget(table_wrap)

        lay.addWidget(sec)

        # ── Card 2: ASIL-D Safety Latch & B2000 Recovery (2Q0 / 3Q0 B-C SPC560D Block 33) ──
        busy = self.runner.is_busy
        b33 = (self._dflash_parsed or {}).get("block33")
        has_spc_dump = bool(
            self._dflash_bytes is not None
            and len(self._dflash_bytes) == ELV_SPC_DFLASH_SIZE
            and self._spc_dflash_analysis is not None
        )
        sec_b33 = self._compact_section(
            tr("ui.elv.b2000_safety_latch_section_title"),
            tr("ui.elv.b2000_safety_latch_section_desc"),
        )
        if isinstance(b33, dict) and b33.get("present"):
            latched = bool(b33.get("b2000_latched"))
            latched_ids = [f"#{int(i)}" for i in (b33.get("latched_monitor_ids") or [])]
            nonzero_ids = [f"#{int(i)}" for i in (b33.get("nonzero_monitor_ids") or [])]
            lr_hex = str(b33.get("last_caller_lr_hex") or "")
            if latched:
                sec_b33.head.addWidget(status_readout(tr("ui.elv.b2000_badge_latched"), "err"))
                box_b33 = Callout("err")
                mon_txt = ", ".join(latched_ids or nonzero_ids) or "—"
                lr_suffix = f" · LR {lr_hex}" if lr_hex else ""
                integ_ok = bool(b33.get("integrity_ok"))
                if integ_ok:
                    box_b33.label.setText(
                        tr("ui.elv.b2000_callout_latched_monitors", monitors=mon_txt, lr_suffix=lr_suffix)
                    )
                else:
                    box_b33.label.setText(tr("ui.elv.b2000_callout_corrupt_block33"))
                sec_b33.body.addWidget(box_b33)
            else:
                sec_b33.head.addWidget(status_readout(tr("ui.elv.b2000_badge_clean"), "ok"))
                box_b33 = Callout("ok")
                mon_note = (
                    tr("ui.elv.b2000_callout_clean_with_minor", monitors=", ".join(nonzero_ids))
                    if nonzero_ids
                    else tr("ui.elv.b2000_callout_clean")
                )
                box_b33.label.setText(mon_note)
                sec_b33.body.addWidget(box_b33)
        else:
            sec_b33.head.addWidget(status_readout("UDS 10 4F · Block 33", "info"))
            sec_b33.body.addWidget(hint(tr("ui.elv.b2000_hint_no_spc_dump")))

        b33_btns = ActionRow()
        b33_btns.setSpacing(8)
        btn_b2000_can = button(
            tr("ui.elv.reset_b2000_over_can_btn"),
            "DangerBtn",
            slot=self.action_can_reset_b2000,
        )
        btn_b2000_can.setEnabled(not busy)
        btn_b2000_can.setCursor(Qt.CursorShape.PointingHandCursor)
        b33_btns.addWidget(btn_b2000_can)

        btn_b2000_off = button(
            tr("ui.elv.save_b2000_repaired_bin_btn"),
            "InlineBtn",
            slot=self.action_offline_repair_b2000,
        )
        btn_b2000_off.setEnabled(not busy and has_spc_dump)
        btn_b2000_off.setCursor(Qt.CursorShape.PointingHandCursor)
        b33_btns.addWidget(btn_b2000_off)
        sec_b33.body.addLayout(b33_btns)
        lay.addWidget(sec_b33)

        # ── Card 3: Stored DTC Slots from Data Flash (Blocks 9..28) ──
        stored = (self._dflash_parsed or {}).get("stored_dtcs") or []
        if stored:
            sec_st = self._compact_section(
                tr("ui.elv.stored_fault_history_data_flash_blocks_9"),
                tr("ui.elv.fault_entries_stored_inside_non_volatile_dflash"),
            )
            sec_st.head.addWidget(
                status_readout(tr("ui.elv.entries_stored_count", stored_count=len(stored)), "warn"),
                0,
                Qt.AlignmentFlag.AlignVCenter,
            )

            s_wrap = QFrame()
            s_wrap.setObjectName("ResultStrip")
            slay = QVBoxLayout(s_wrap)
            slay.setContentsMargins(0, 4, 0, 4)
            slay.setSpacing(0)

            shdr = QFrame()
            shdr.setObjectName("TableHead")
            shl = QHBoxLayout(shdr)
            shl.setContentsMargins(14, 5, 14, 6)
            shl.setSpacing(12)
            for h_txt, stretch, fix_w in (
                (tr("ui.elv.slot_vaddr"), 0, 108),
                (tr("common.odis_code"), 0, 88),
                ("UDS · ST", 0, 114),
                (tr("common.description"), 1, 0),
            ):
                lbl_h = group_label(h_txt)
                if fix_w:
                    lbl_h.setFixedWidth(fix_w)
                shl.addWidget(lbl_h, stretch)
            slay.addWidget(shdr)

            for idx, d in enumerate(stored):
                row_f = QFrame()
                row_f.setObjectName("TableRow")
                if idx == len(stored) - 1:
                    row_f.setProperty("last", True)
                rl = QHBoxLayout(row_f)
                rl.setContentsMargins(14, 7, 14, 7)
                rl.setSpacing(12)

                s_disp, s_desc, _s_st = _localize_elv_dtc(d)

                c_sl = QLabel(f"#{int(d.get('slot', idx)):02d} · {d.get('vaddr_hex', '—')}")
                c_sl.setFont(mono_font(10))
                c_sl.setFixedWidth(108)
                set_tone(c_sl, "muted")

                c_disp = QLabel(s_disp)
                c_disp.setFont(mono_font(12, bold=True))
                c_disp.setFixedWidth(88)
                c_disp.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)

                c_code = QLabel(f"{d.get('code_hex', '')} · {d.get('status_hex', '')}".strip(" ·"))
                c_code.setFont(mono_font(11))
                c_code.setFixedWidth(114)
                set_tone(c_code, "muted")

                c_desc = QLabel(s_desc)
                c_desc.setWordWrap(True)
                c_desc.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)

                rl.addWidget(c_sl, 0, Qt.AlignmentFlag.AlignTop)
                rl.addWidget(c_disp, 0, Qt.AlignmentFlag.AlignTop)
                rl.addWidget(c_code, 0, Qt.AlignmentFlag.AlignTop)
                rl.addWidget(c_desc, 1)
                slay.addWidget(row_f)

            sec_st.body.addWidget(s_wrap)
            lay.addWidget(sec_st)

    # ────────────────────────────── Cluster Helpers & Offline Actions ──────────────────────────────

    def _sync_cluster_from_open_workspace(self) -> None:
        self._sync_drafts()
        if not self._refresh_cluster_from_provider(force=True):
            QMessageBox.information(
                self,
                "ContiTool",
                tr("ui.elv.no_17_fpk_e_cluster_dump_currently"),
            )
            return
        self._apply_cluster_material_to_form()

    def _apply_cluster_material_to_form(self) -> None:
        self._sync_drafts()
        if not self._cluster_material:
            return
        cm = self._cluster_material
        if cm.get("vin"):
            self._draft_vin = str(cm["vin"]).strip().upper()
        if cm.get("power_class") is not None:
            self._draft_power_class = f"{int(cm['power_class']):02X}"

        slot_a_crc_bad = cm.get("slot_a_crc_ok") is False
        if cm.get("slot_a_hex") and not slot_a_crc_bad:
            slot_a_up = str(cm["slot_a_hex"]).upper()
            self._draft_new_k5 = slot_a_up
            elv_vin_now = str(self._passport.get("vin") or "").strip().upper()
            cm_vin_now = str(cm.get("vin") or "").strip().upper()
            if (
                not self.current_k5_hex
                and not self._draft_cur_k5
                and len(elv_vin_now) == 17
                and elv_vin_now == cm_vin_now
            ):
                self._draft_cur_k5 = slot_a_up

        self._refresh_all(sync_drafts=False)

        if slot_a_crc_bad:
            QMessageBox.warning(
                self,
                tr("ui.elv.cluster_key_crc_error"),
                tr("ui.elv.17_fpk_e_dump_has_invalid_slot"),
            )
            self.note.emit(
                tr("ui.elv.filled_vin_powerclass_17_fpk_e_k")
            )
        else:
            self.note.emit(
                tr("ui.elv.adaptation_fields_populated_17_fpk_e_cluster")
            )

    def action_load_cluster_dflash(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self,
            tr("ui.elv.select_17_fpk_e_kombi_instrument_cluster"),
            "",
            "Binary (*.bin *.raw);;All (*)",
        )
        if not path:
            return
        try:
            raw = Path(path).read_bytes()
            if not (is_kombi_dflash(raw) or is_fpke_dflash(raw)):
                QMessageBox.warning(
                    self,
                    tr("ui.elv.17_fpk_e_kombi_parse_error"),
                    tr("ui.bcm.selected_file_not_recognised_17_fpk_e"),
                )
                return
            mat = elv_extract_cluster_material(raw)
        except OSError as exc:
            QMessageBox.warning(
                self,
                tr("ui.elv.file_read_error"),
                tr("ui.elv.failed_read_file_exc", exc=exc),
            )
            return
        except Exception as exc:
            QMessageBox.warning(self, tr("ui.elv.17_fpk_e_kombi_parse_error"), str(exc))
            return

        self._cluster_material = mat
        self._cluster_source_manual = True
        self._cluster_dflash_sha = hashlib.sha256(raw).hexdigest()
        self._apply_cluster_material_to_form()

    def load_pflash_file(self, path: Path, raw: bytes | None = None) -> bool:
        """Load an ELV PFLASH (256 KiB / 1 KiB) or SPC560D Shadow Flash (16 KiB / 1 KiB) to derive `seed10` and re-parse DFLASH."""
        pf_bytes = path.read_bytes() if raw is None else bytes(raw)
        seed10 = elv_extract_seed10_from_pflash(pf_bytes)

        if self._dflash_bytes is not None and (self._dflash_parsed is not None or self._spc_dflash_analysis is not None):
            new_parsed_raw = elv_parse_dflash(self._dflash_bytes, seed10=seed10)
            if not new_parsed_raw.get("encrypted_crc_ok"):
                return False
            self._active_seed10 = seed10
            self._pflash_path = path
            if self._spc_dflash_analysis is not None:
                raw_spc = elv_spc_analyze_dflash(self._dflash_bytes, seed10=seed10)
                self._spc_dflash_analysis = {
                    k: v for k, v in raw_spc.items() if k not in ("dflash_parsed", "records")
                }
            if isinstance(self._verify_02f9, dict) and self._verify_02f9.get("skipped_reason") == "block34_crc_failed":
                self._verify_02f9 = None
            self._dflash_parsed = _sanitize_dflash_parsed(new_parsed_raw, verify_02f9=self._verify_02f9)
            b34 = self._dflash_parsed.get("block34") or {}
            b04 = self._dflash_parsed.get("block04") or {}
            if b34.get("vin") and (self._offline_mode or not self._passport.get("vin")):
                self._passport["vin"] = b34["vin"]
            if self._offline_mode:
                if b34.get("mode") is not None:
                    self._status["mode"] = b34["mode"]
                    self._status["mode_hex"] = b34.get("mode_hex")
                    self._status["mode_label"] = b34.get("mode_label")
                if b34.get("power_class") is not None:
                    self._status["power_class"] = b34["power_class"]
                    self._status["power_class_hex"] = b34.get("power_class_hex")
                if b34.get("brand") is not None:
                    self._status["brand"] = b34["brand"]
                    self._status["brand_hex"] = b34.get("brand_hex")
                if b04.get("idac_state") is not None:
                    self._status["idac_locked"] = b04.get("idac_state") == 0xAA
            self._sync_drafts()
            if self.current_k5_hex:
                self._draft_cur_k5 = self.current_k5_hex
            self._refresh_all(sync_drafts=False)
            self.changed.emit()
            return True

        self._active_seed10 = seed10
        self._pflash_path = path
        self._refresh_all()
        self.changed.emit()
        return True

    def action_load_pflash_file(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self,
            tr("ui.elv.load_elv_pflash_256_kb_1_kb"),
            "",
            "Binary (*.bin *.raw);;All (*)",
        )
        if not path:
            return
        p = Path(path)
        pf_raw: bytes | None = None
        try:
            pf_raw = p.read_bytes()
            matched = self.load_pflash_file(p, raw=pf_raw)
        except OSError as exc:
            QMessageBox.warning(
                self,
                tr("ui.elv.pflash_read_error"),
                tr("ui.elv.could_not_open_pflash_file_exc", exc=exc),
            )
            return
        except Exception as exc:
            QMessageBox.warning(self, tr("ui.elv.elv_pflash_parse_error"), str(exc))
            return

        if not matched:
            if pf_raw is not None and elv_is_spc_pflash_bytes(pf_raw) and self._spc_dflash_analysis is not None:
                QMessageBox.warning(
                    self,
                    tr("ui.elv.pflash_does_not_match_dflash"),
                    tr("ui.elv.spc560d_cflash_lacks_shadow_flash_p_name", p_name=p.name),
                )
                return
            QMessageBox.warning(
                self,
                tr("ui.elv.pflash_does_not_match_dflash"),
                tr("ui.elv.seed10_derived_p_name_failed_crc_32", p_name=p.name),
            )
            return

        s10_hex = self._active_seed10.hex().upper() if self._active_seed10 else ""
        self.note.emit(
            tr("ui.elv.loaded_pflash_p_name_seed10_s10_hex", p_name=p.name, s10_hex=s10_hex)
        )

    def action_open_dflash_file(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self,
            tr("ui.elv.open_elv_data_flash_dump_32_kb"),
            "",
            "Binary (*.bin *.raw);;All (*)",
        )
        if not path:
            return
        p = Path(path)
        try:
            self.open_from_dflash_file(p)
        except OSError as exc:
            QMessageBox.warning(
                self,
                tr("ui.elv.file_read_error"),
                tr("ui.elv.could_not_open_file_exc", exc=exc),
            )
            return
        except Exception as exc:
            QMessageBox.warning(self, tr("ui.elv.elv_dflash_parse_error"), str(exc))
            return
        self.note.emit(tr("ui.elv.loaded_elv_dflash_p_name", p_name=p.name))

    def action_save_dflash(self) -> None:
        if self._dflash_bytes is None:
            return
        default_name = (
            "elv_dflash_spc64k.bin"
            if self._spc_dflash_analysis is not None
            else f"elv_dflash_{'32k' if len(self._dflash_bytes) == ELV_DFLASH_COMPACT_SIZE else '64k'}.bin"
        )
        out, _ = QFileDialog.getSaveFileName(
            self,
            tr("ui.elv.save_elv_data_flash"),
            default_name,
            "Binary (*.bin)",
        )
        if not out:
            return
        try:
            Path(out).write_bytes(self._dflash_bytes)
        except OSError as exc:
            QMessageBox.warning(
                self,
                tr("ui.elv.file_save_error"),
                tr("ui.elv.could_not_save_data_flash_exc", exc=exc),
            )
            return
        self.note.emit(tr("ui.elv.data_flash_saved_out", out=out))

    def action_export_json(self) -> None:
        out, _ = QFileDialog.getSaveFileName(
            self,
            tr("ui.elv.export_elv_report_json"),
            "elv_report.json",
            "JSON (*.json)",
        )
        if not out:
            return
        payload: dict[str, Any] = {
            "ecu_kind": "elv",
            "diag_addr": "2B",
            "passport": self._passport,
            "status": self._status,
            "dflash_parsed": self._dflash_parsed,
            "verify_02f9": self._verify_02f9,
            "dtcs": self._dtcs,
        }
        if self._spc_dflash_analysis is not None:
            payload["variant"] = ELV_VARIANT_SPC560D
            payload["dflash_analysis"] = self._spc_dflash_analysis
        if self._recovered_idp_hex:
            payload["recovered_idp_hex"] = self._recovered_idp_hex
            payload["recovered_idp_source"] = self._recovered_idp_source
        try:
            Path(out).write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        except OSError as exc:
            QMessageBox.warning(
                self,
                tr("ui.elv.report_save_error"),
                tr("ui.elv.could_not_write_json_report_exc", exc=exc),
            )
            return
        self.note.emit(tr("ui.elv.elv_report_saved_out", out=out))

    # ────────────────────────────── Form Validation & Session Creation ──────────────────────────────

    def _create_session_dir(self, kind: str, *, dumps: bool) -> Path | None:
        try:
            return new_session(self.conn.out_dir, self._elv_unit_name(), kind, dumps=dumps)
        except OSError as exc:
            QMessageBox.warning(
                self,
                tr("ui.elv.session_folder_error"),
                tr("ui.elv.could_not_create_folder_backup_report_exc", exc=exc),
            )
            return None

    def _resolve_current_k5(self) -> str | None:
        cur_k5_raw = _clean_hex(self._draft_cur_k5)
        if cur_k5_raw:
            return _validate_hex_exact(cur_k5_raw, 16, tr("ui.elv.current_elv_k_5_key"))
        return self.current_k5_hex or None

    def _parse_adapt_form(self, *, require_idac_check: bool = True) -> tuple[str, str, int, int, int, str | None, str | None]:
        self._sync_drafts()
        vin = self._draft_vin.strip().upper()
        if len(vin) != 17 or not all(0x20 <= ord(c) < 0x7F for c in vin):
            raise ValueError(
                tr("ui.elv.vin_must_be_exactly_17_printable_ascii")
            )
        new_k5 = _validate_hex_exact(
            self._draft_new_k5,
            16,
            tr("ui.elv.new_k_5_slot_key"),
        )
        pc_txt = self._draft_power_class.strip()
        if not pc_txt:
            raise ValueError(
                tr("ui.elv.enter_powerclass_hex_e_g_6f_76")
            )
        pc = _parse_hex_byte(pc_txt, "PowerClass")
        cfg = _parse_hex_byte(self._draft_cfg.strip() or "80", "Config")
        brand = _parse_hex_byte(self._draft_brand.strip() or "01", "Brand")

        cur_k5 = self._resolve_current_k5()

        off_idac_raw = _clean_hex(self._draft_offline_idac)
        if off_idac_raw and require_idac_check:
            off_idac = _validate_hex_exact(off_idac_raw, 2, tr("ui.elv.cluster_id_idac"))
        else:
            off_idac = off_idac_raw.upper() or None

        return vin, new_k5, pc, cfg, brand, cur_k5, off_idac

    def _check_gateway_cur_k5_available(self, cur_k5: str | None) -> bool:
        if self._via_gateway and not self._gateway_bridge and cur_k5 is None:
            QMessageBox.warning(
                self,
                tr("ui.elv.current_k_5_key_required"),
                tr("ui.elv.via_j533_gateway_without_ram_bridge_contitool"),
            )
            return False
        return True

    # ────────────────────────────── Live CAN & Offline Write Actions ──────────────────────────────

    def action_read_status(self) -> None:
        if self.runner.is_busy or not ensure_ready(self.conn, self):
            return
        port, iface = self.conn.port, self.conn.interface
        via_gw, gw_br, gw_ch = self._via_gateway, self._gateway_bridge, self._gateway_channel
        gen = self._session_gen

        def _done(res: dict[str, Any]) -> None:
            if not _qt_valid(self) or not self._is_open or self._session_gen != gen:
                return
            self.open_from_read_result(
                res,
                via_gateway=via_gw,
                gateway_bridge=gw_br,
                gateway_channel=gw_ch,
            )

        # Clear the previous live reading before busy_changed refreshes the page.
        self._dtcs = None
        self.runner.run_task(
            tr("ui.elv.poll_elv_2b_status"),
            lambda rep: can_elv_status(
                port,
                interface=iface,
                via_gateway=via_gw,
                gateway_bridge=gw_br,
                gateway_channel=gw_ch,
                reporter=rep,
            ),
            on_success=_done,
        )

    def action_read_dflash(self) -> None:
        if self.runner.is_busy or not ensure_ready(self.conn, self):
            return
        if self._via_gateway and not self._gateway_bridge:
            QMessageBox.warning(
                self,
                tr("ui.elv.dflash_read_unavailable"),
                self._bridge_blocked_tip(),
            )
            return
        port, iface = self.conn.port, self.conn.interface
        via_gw, gw_br, gw_ch = self._via_gateway, self._gateway_bridge, self._gateway_channel
        s_dir = self._create_session_dir("elv_dflash", dumps=True)
        if s_dir is None:
            return
        gen = self._session_gen
        active_seed10 = self._active_seed10
        if self._is_open:
            self._refresh_cluster_from_provider()
        cluster_idac = str((self._cluster_material or {}).get("cluster_mac_id") or "").strip() or None

        def _task(rep: Any) -> dict[str, Any]:
            res = can_elv_read_dflash(
                port,
                out_dir=s_dir,
                seed10=active_seed10,
                cluster_idac=cluster_idac,
                interface=iface,
                via_gateway=via_gw,
                gateway_bridge=gw_br,
                gateway_channel=gw_ch,
                reporter=rep,
            )
            res["session_dir"] = str(s_dir)
            return res

        def _done(res: dict[str, Any]) -> None:
            if not _qt_valid(self) or not self._is_open or self._session_gen != gen:
                return
            self.open_from_read_result(
                res,
                via_gateway=via_gw,
                gateway_bridge=gw_br,
                gateway_channel=gw_ch,
            )

        self._dtcs = None
        self.runner.run_task(
            tr("ui.elv.read_32_kb_elv_data_flash"),
            _task,
            on_success=_done,
        )

    def action_read_dflash_spc(self) -> None:
        """Read the 64 KiB Data Flash of an ST SPC560D ELV (Marquardt EV_ELVMarqMQBA0)."""
        if self.runner.is_busy or not ensure_ready(self.conn, self):
            return
        if self._via_gateway and not self._gateway_bridge:
            QMessageBox.warning(
                self,
                tr("ui.elv.dflash_read_unavailable"),
                self._bridge_blocked_tip(),
            )
            return
        port, iface = self.conn.port, self.conn.interface
        via_gw, gw_br, gw_ch = self._via_gateway, self._gateway_bridge, self._gateway_channel
        s_dir = self._create_session_dir("elv_dflash_spc", dumps=True)
        if s_dir is None:
            return
        gen = self._session_gen
        active_seed10 = self._active_seed10
        if self._is_open:
            self._refresh_cluster_from_provider()
        cluster_idac = str((self._cluster_material or {}).get("cluster_mac_id") or "").strip() or None

        def _task(rep: Any) -> dict[str, Any]:
            res = can_elv_read_dflash_spc(
                port,
                out_dir=s_dir,
                seed10=active_seed10,
                cluster_idac=cluster_idac,
                interface=iface,
                via_gateway=via_gw,
                gateway_bridge=gw_br,
                gateway_channel=gw_ch,
                reporter=rep,
            )
            res["session_dir"] = str(s_dir)
            return res

        def _done(res: dict[str, Any]) -> None:
            if not _qt_valid(self) or not self._is_open or self._session_gen != gen:
                return
            self.open_from_read_result(
                res,
                via_gateway=via_gw,
                gateway_bridge=gw_br,
                gateway_channel=gw_ch,
            )
            if isinstance(res.get("dflash_parsed"), dict):
                self.note.emit(tr("ui.elv.spc560d_elv_data_flash_saved"))
                return
            an = res.get("dflash_analysis") or {}
            blocks = an.get("blocks") or []
            used = an.get("used_blocks") or []
            saved = res.get("saved_files") or {}
            used_txt = ", ".join(str(i) for i in used) or tr("common.none")
            lines = [
                tr(
                    "ui.elv.read_size_b_data_flash_st_spc560d",
                    size=an.get("size", 0),
                    elv_spc_system_name=ELV_SPC_SYSTEM_NAME,
                    elv_spc_dflash_base_addr=f"{ELV_SPC_DFLASH_BASE_ADDR:08X}",
                ),
                f"SHA-256: {an.get('sha256', '')}",
                tr("ui.elv.used_blocks_used_txt_blocks_count", used_txt=used_txt, blocks_count=len(blocks)),
            ]
            if saved.get("dflash"):
                lines.append(tr("ui.elv.dump_dflash", dflash=saved["dflash"]))
            if saved.get("report"):
                lines.append(tr("ui.elv.report_report", report=saved["report"]))
            note_txt = str(an.get("note") or "")
            if note_txt:
                lines.append(note_txt)
            QMessageBox.information(
                self,
                tr("ui.elv.spc560d_elv_data_flash_read"),
                "\n\n".join(lines),
            )
            self.note.emit(tr("ui.elv.spc560d_elv_data_flash_saved"))

        self._dtcs = None
        self.runner.run_task(
            tr("ui.elv.read_64_kb_spc560d_elv_data_flash"),
            _task,
            on_success=_done,
        )

    def action_open_sync_calculator_02f9(self) -> None:
        """Open the WFS5 Sync Calculator to recover `2B ELV CS` (`K_5`) via read-only `UDS 22 02F9`."""
        if self.runner.is_busy:
            return
        from contitool.gui.dialogs.sync_calculator import ClusterSyncCalculatorDialog

        df_bytes: bytes | None = None
        cf_bytes: bytes | None = None
        if self._cluster_provider is not None:
            mat = self._cluster_provider()
            if isinstance(mat, dict) and mat.get("dflash_bytes"):
                df_bytes = bytes(mat["dflash_bytes"])
                if mat.get("cflash_bytes") is not None:
                    cf_bytes = bytes(mat["cflash_bytes"])
        dlg = ClusterSyncCalculatorDialog(
            self.window(),
            conn=self.conn,
            runner=self.runner,
            dflash_bytes=df_bytes,
            cflash_bytes=cf_bytes,
            initial_elv_cs_hex=self.current_k5_hex,
            via_gateway=self._via_gateway,
            on_elv_cs_recovered=lambda elv_hex, res: self.set_recovered_k5(
                elv_hex,
                source="02f9",
                passport=res.get("passport") if isinstance(res.get("passport"), dict) else None,
                status=res.get("status") if isinstance(res.get("status"), dict) else None,
            ),
        )
        dlg.note.connect(self.note.emit)
        run_dialog(dlg)

    def action_read_idp(self) -> None:
        if self.runner.is_busy:
            return
        self._sync_drafts()
        if self._via_gateway and not self._gateway_bridge:
            QMessageBox.warning(
                self,
                tr("ui.elv.idp_read_unavailable"),
                self._bridge_blocked_tip(),
            )
            return

        cur_k5: str | None = self.current_k5_hex or None
        if cur_k5 is None:
            cur_k5_raw = _clean_hex(self._draft_cur_k5)
            if cur_k5_raw:
                try:
                    cur_k5 = _validate_hex_exact(cur_k5_raw, 16, tr("ui.elv.current_elv_k_5_key"))
                except ValueError as exc:
                    QMessageBox.warning(self, tr("ui.elv.check_k_5_key"), str(exc))
                    return

        if not ensure_ready(self.conn, self):
            return

        if self._is_open:
            self._refresh_cluster_from_provider()
        init_idac = str((self._cluster_material or {}).get("cluster_mac_id") or "").strip().upper()
        idac_locked = self._status.get("idac_locked")
        uses_bridge = bool(self._via_gateway and self._gateway_bridge)

        dlg = ElvReadIdpDialog(
            idac_locked=idac_locked if isinstance(idac_locked, bool) else None,
            initial_idac=init_idac,
            has_k5=bool(cur_k5),
            uses_bridge=uses_bridge,
            parent=self,
        )
        if not run_dialog(dlg) or self.runner.is_busy:
            return

        cand_idac = dlg.selected_idac_hex
        allow_reset = dlg.allow_reset_idac
        port, iface = self.conn.port, self.conn.interface
        via_gw, gw_br, gw_ch = self._via_gateway, self._gateway_bridge, self._gateway_channel
        active_seed10 = self._active_seed10
        b34 = (self._dflash_parsed or {}).get("block34") or {}
        pc = self._status.get("power_class")
        if pc is None and self._is_block34_k5_valid():
            pc = b34.get("power_class")
        gen = self._session_gen

        def _done(res: dict[str, Any]) -> None:
            if not _qt_valid(self) or not self._is_open or self._session_gen != gen:
                return
            if isinstance(res.get("passport"), dict):
                for k, v in res["passport"].items():
                    if v is not None and v != "":
                        self._passport[k] = v
            if isinstance(res.get("status"), dict):
                for k, v in res["status"].items():
                    if v is not None and v != "":
                        self._status[k] = v
            idp_val = str(res.get("idp_hex") or "").upper()
            if idp_val:
                self._recovered_idp_hex = idp_val
                self._recovered_idp_source = str(res.get("source") or "wfs5")
                if isinstance(self._dflash_parsed, dict) and not self._is_block04_valid():
                    self._dflash_parsed["wfs5_idp_recovery"] = {
                        k: v for k, v in res.items() if k not in ("passport", "status", "profile")
                    }
                    b04 = dict(self._dflash_parsed.get("block04") or {})
                    b04["idp_hex"] = idp_val
                    b04["wfs5_recovered"] = True
                    b04["crc_ok"] = False
                    if res.get("idac_hex"):
                        b04["idac_hex"] = str(res["idac_hex"]).upper()
                    if res.get("idac_state") is not None:
                        st_i = int(res["idac_state"])
                        b04["idac_state"] = st_i
                        b04["idac_state_hex"] = f"0x{st_i:02X}"
                        b04["idac_state_label"] = elv_idac_state_label(st_i)
                    self._dflash_parsed["block04"] = b04
            k5_from_idp = str(res.get("k5_hex") or "").upper()
            if len(k5_from_idp) == 32:
                self.set_recovered_k5(
                    k5_from_idp,
                    source=str(res.get("source") or "ram_02f9"),
                    passport=res.get("passport") if isinstance(res.get("passport"), dict) else None,
                    status=res.get("status") if isinstance(res.get("status"), dict) else None,
                )
            else:
                self._refresh_all()
                self.changed.emit()
            if idp_val:
                self.note.emit(
                    tr("ui.elv.idp_elv_mac_idp_val_read_verified", idp_val=idp_val)
                )

        self.runner.run_task(
            tr("ui.elv.read_idp_elv_mac_via_wfs5"),
            lambda rep: can_elv_read_idp(
                port,
                current_k5=cur_k5,
                power_class=pc,
                cluster_idac=cand_idac,
                allow_reset_idac=allow_reset,
                seed10=active_seed10,
                interface=iface,
                via_gateway=via_gw,
                gateway_bridge=gw_br,
                gateway_channel=gw_ch,
                reporter=rep,
            ),
            on_success=_done,
        )

    def action_can_adapt(self) -> None:
        if self.runner.is_busy:
            return
        try:
            vin, new_k5, pc, cfg, brand, cur_k5, _ = self._parse_adapt_form(require_idac_check=False)
        except ValueError as exc:
            QMessageBox.warning(self, tr("ui.elv.check_adaptation_fields"), str(exc))
            return
        if not self._check_gateway_cur_k5_available(cur_k5):
            return
        if not ensure_ready(self.conn, self):
            return

        uses_bridge = bool(self._via_gateway and self._gateway_bridge and cur_k5 is None)
        dlg = ElvConfirmWriteDialog(
            title=tr("ui.elv.adapt_elv_vehicle_2e_02e2"),
            subtitle=tr("ui.elv.write_new_vin_k_5_key_powerclass"),
            summary_html=(
                f"<b>VIN:</b> <code>{html.escape(vin)}</code><br>"
                f"<b>{tr("ui.elv.new_k_5_slot")}:</b> <code>{html.escape(new_k5)}</code><br>"
                f"<b>PowerClass / Config / Brand:</b> <code>0x{pc:02X}</code> / <code>0x{cfg:02X}</code> / <code>0x{brand:02X}</code>"
            ),
            action_label=tr("ui.elv.adapt_over_can"),
            via_gateway=self._via_gateway,
            uses_bridge=uses_bridge,
            is_02e2=True,
            support_warning=elv_detect_profile(self._passport)["warning"],
            parent=self,
        )
        if not run_dialog(dlg) or self.runner.is_busy:
            return

        port, iface = self.conn.port, self.conn.interface
        via_gw, gw_br, gw_ch = self._via_gateway, self._gateway_bridge, self._gateway_channel
        s_dir = self._create_session_dir("elv_adapt", dumps=False)
        if s_dir is None:
            return
        gen = self._session_gen
        active_seed10 = self._active_seed10

        def _task(rep: Any) -> dict[str, Any]:
            res = can_elv_adapt(
                port,
                new_vin=vin,
                new_k5=new_k5,
                new_power_class=pc,
                current_k5=cur_k5,
                seed10=active_seed10,
                cfg_byte=cfg,
                brand_byte=brand,
                backup_dir=s_dir,
                interface=iface,
                via_gateway=via_gw,
                gateway_bridge=gw_br,
                gateway_channel=gw_ch,
                reporter=rep,
            )
            if res.get("ok") is not True:
                if isinstance(res.get("verify_02f9"), dict) and res["verify_02f9"].get("match") is True:
                    # 02F9 cryptographically proved the ELV already switched to new_k5 before verification failed.
                    self._k5_switched.emit(gen, new_k5)
                mode_after = elv_mode_label((res.get("post_status") or {}).get("mode"))
                msg = tr("ui.elv.2e_02e2_write_finished_but_post_write", mode_after=mode_after)
                raise RuntimeError(tr("ui.elv.post_adaptation_verification_failed") + "\n" + msg)
            res["session_dir"] = str(s_dir)
            return res

        def _done(res: dict[str, Any]) -> None:
            if not _qt_valid(self) or not self._is_open or self._session_gen != gen:
                return
            if isinstance(res.get("post_passport"), dict):
                self._passport = dict(res["post_passport"])
            if isinstance(res.get("post_status"), dict):
                self._status = dict(res["post_status"])
            if isinstance(res.get("verify_02f9"), dict):
                self._verify_02f9 = dict(res["verify_02f9"])

            self._sync_drafts()
            self._dflash_bytes = None
            self._dflash_parsed = None
            self._spc_dflash_analysis = None
            self._dflash_path = None
            if res.get("idp_hex"):
                self._recovered_idp_hex = str(res["idp_hex"]).upper()
                self._recovered_idp_source = str(res.get("idp_source") or "wfs5")
            self._recovered_k5_hex = new_k5
            self._recovered_k5_source = "02f9"
            self._cache_live_k5(new_k5, "02f9")
            self._draft_cur_k5 = new_k5
            self._refresh_all(sync_drafts=False)
            self.changed.emit()
            idp_note = f" (IDp: {self._recovered_idp_hex})" if self._recovered_idp_hex else ""
            self.note.emit(
                tr("ui.elv.elv_adapted_vehicle_successfully_2e_02e2_idp", idp_note=idp_note)
            )

        self.runner.run_task(
            tr("ui.elv.adapt_elv_2e_02e2"),
            _task,
            on_success=_done,
        )

    def action_offline_adapt(self) -> None:
        if self._dflash_bytes is None:
            return
        try:
            vin, new_k5, pc, cfg, brand, _, off_idac = self._parse_adapt_form(require_idac_check=True)
            rebuilt = elv_adapt_dflash(
                self._dflash_bytes,
                vin=vin,
                k5=new_k5,
                power_class=pc,
                idac=off_idac,
                config_byte=cfg,
                brand_byte=brand,
                seed10=self._active_seed10,
            )
        except Exception as exc:
            QMessageBox.warning(self, tr("ui.elv.dflash_rebuild_error"), str(exc))
            return

        suffix = (
            "spc64k"
            if self._spc_dflash_analysis is not None
            else ("64k" if len(rebuilt) == ELV_DFLASH_RAW64K_SIZE else "32k")
        )
        out, _ = QFileDialog.getSaveFileName(
            self,
            tr("ui.elv.save_adapted_elv_dflash"),
            f"elv_adapted_{vin}_{suffix}.bin",
            "Binary (*.bin)",
        )
        if not out:
            return
        try:
            Path(out).write_bytes(rebuilt)
        except OSError as exc:
            QMessageBox.warning(
                self,
                tr("ui.elv.file_save_error"),
                tr("ui.elv.could_not_save_file_exc", exc=exc),
            )
            return
        self.note.emit(tr("ui.elv.adapted_dflash_saved_out", out=out))

    def action_can_virginize(self) -> None:
        if self.runner.is_busy:
            return
        self._sync_drafts()
        try:
            cur_k5 = self._resolve_current_k5()
            vir_k5_raw = _clean_hex(self._draft_virgin_k5)
            vir_k5 = (
                _validate_hex_exact(vir_k5_raw, 16, tr("ui.elv.virgin_transport_k_5"))
                if vir_k5_raw
                else None
            )
        except ValueError as exc:
            QMessageBox.warning(self, tr("ui.elv.check_key_fields"), str(exc))
            return

        if not self._check_gateway_cur_k5_available(cur_k5):
            return
        if not ensure_ready(self.conn, self):
            return

        uses_bridge = bool(self._via_gateway and self._gateway_bridge and cur_k5 is None)
        vir_disp = html.escape(vir_k5) if vir_k5 else tr("ui.elv.keep_current_k_5")
        dlg = ElvConfirmWriteDialog(
            title=tr("ui.elv.virginize_elv_mode_2_mode_1"),
            subtitle=tr("ui.elv.factory_reset_over_can_2e_02e2_vin"),
            summary_html=tr("ui.elv.virgin_transport_k_5_vir_disp", vir_disp=vir_disp),
            action_label=tr("ui.elv.virginize_elv"),
            via_gateway=self._via_gateway,
            uses_bridge=uses_bridge,
            is_02e2=True,
            danger=True,
            support_warning=elv_detect_profile(self._passport)["warning"],
            parent=self,
        )
        if not run_dialog(dlg) or self.runner.is_busy:
            return

        port, iface = self.conn.port, self.conn.interface
        via_gw, gw_br, gw_ch = self._via_gateway, self._gateway_bridge, self._gateway_channel
        s_dir = self._create_session_dir("elv_virginize", dumps=False)
        if s_dir is None:
            return
        gen = self._session_gen
        active_seed10 = self._active_seed10

        def _task(rep: Any) -> dict[str, Any]:
            res = can_elv_virginize(
                port,
                current_k5=cur_k5,
                virgin_k5=vir_k5,
                seed10=active_seed10,
                backup_dir=s_dir,
                interface=iface,
                via_gateway=via_gw,
                gateway_bridge=gw_br,
                gateway_channel=gw_ch,
                reporter=rep,
            )
            if res.get("ok") is not True:
                if isinstance(res.get("verify_02f9"), dict) and res["verify_02f9"].get("match") is True:
                    switched_k5 = str(res.get("virgin_k5_hex") or vir_k5 or "").upper()
                    self._k5_switched.emit(gen, switched_k5)
                mode_after = elv_mode_label((res.get("post_status") or {}).get("mode"))
                msg = tr("ui.elv.virgin_reset_command_completed_but_post_write", mode_after=mode_after)
                raise RuntimeError(tr("ui.elv.virgin_verification_failed") + "\n" + msg)
            res["session_dir"] = str(s_dir)
            return res

        def _done(res: dict[str, Any]) -> None:
            if not _qt_valid(self) or not self._is_open or self._session_gen != gen:
                return
            if isinstance(res.get("post_passport"), dict):
                self._passport = dict(res["post_passport"])
            if isinstance(res.get("post_status"), dict):
                self._status = dict(res["post_status"])
            if isinstance(res.get("verify_02f9"), dict):
                self._verify_02f9 = dict(res["verify_02f9"])

            self._sync_drafts()
            self._dflash_bytes = None
            self._dflash_parsed = None
            self._spc_dflash_analysis = None
            self._dflash_path = None
            if res.get("virgin_k5_hex"):
                vk5_up = str(res["virgin_k5_hex"]).upper()
                self._recovered_k5_hex = vk5_up
                self._recovered_k5_source = "02f9"
                self._cache_live_k5(vk5_up, "02f9")
                self._draft_cur_k5 = vk5_up
            self._refresh_all(sync_drafts=False)
            self.changed.emit()
            self.note.emit(tr("ui.elv.elv_reset_virgin_state_mode_1"))

        self.runner.run_task(
            tr("ui.elv.virginize_elv_2e_02e2"),
            _task,
            on_success=_done,
        )

    def action_offline_virginize(self) -> None:
        if self._dflash_bytes is None:
            return
        self._sync_drafts()
        try:
            vir_k5_raw = _clean_hex(self._draft_virgin_k5)
            vir_k5 = (
                _validate_hex_exact(vir_k5_raw, 16, tr("ui.elv.virgin_transport_k_5"))
                if vir_k5_raw
                else None
            )
            rebuilt = elv_virginize_dflash(self._dflash_bytes, virgin_k5=vir_k5, seed10=self._active_seed10)
        except Exception as exc:
            QMessageBox.warning(self, tr("ui.elv.virgin_dflash_error"), str(exc))
            return

        suffix = (
            "spc64k"
            if self._spc_dflash_analysis is not None
            else ("64k" if len(rebuilt) == ELV_DFLASH_RAW64K_SIZE else "32k")
        )
        out, _ = QFileDialog.getSaveFileName(
            self,
            tr("ui.elv.save_virgin_elv_dflash"),
            f"elv_virgin_{suffix}.bin",
            "Binary (*.bin)",
        )
        if not out:
            return
        try:
            Path(out).write_bytes(rebuilt)
        except OSError as exc:
            QMessageBox.warning(
                self,
                tr("ui.elv.file_save_error"),
                tr("ui.elv.could_not_save_file_exc", exc=exc),
            )
            return
        self.note.emit(tr("ui.elv.virgin_dflash_saved_out", out=out))

    def action_can_reset_idac(self) -> None:
        if self.runner.is_busy:
            return
        self._sync_drafts()
        try:
            cur_k5 = self._resolve_current_k5()
        except ValueError as exc:
            QMessageBox.warning(self, tr("ui.elv.check_k_5_key"), str(exc))
            return

        if not self._check_gateway_cur_k5_available(cur_k5):
            return
        if not ensure_ready(self.conn, self):
            return

        uses_bridge = bool(self._via_gateway and self._gateway_bridge and cur_k5 is None)
        dlg = ElvConfirmWriteDialog(
            title=tr("ui.elv.unlink_elv_cluster_2e_02e1"),
            subtitle=tr("ui.elv.resets_cluster_learning_status_0xaa_0x00_without"),
            summary_html=tr("ui.elv.sends_22_02e0_2e_02e1_crc16_04"),
            action_label=tr("ui.elv.reset_cluster_link"),
            via_gateway=self._via_gateway,
            uses_bridge=uses_bridge,
            is_02e2=False,
            support_warning=elv_detect_profile(self._passport)["warning"],
            parent=self,
        )
        if not run_dialog(dlg) or self.runner.is_busy:
            return

        port, iface = self.conn.port, self.conn.interface
        via_gw, gw_br, gw_ch = self._via_gateway, self._gateway_bridge, self._gateway_channel
        s_dir = self._create_session_dir("elv_reset_idac", dumps=False)
        if s_dir is None:
            return
        gen = self._session_gen
        active_seed10 = self._active_seed10

        def _task(rep: Any) -> dict[str, Any]:
            res = can_elv_reset_idac(
                port,
                current_k5=cur_k5,
                seed10=active_seed10,
                backup_dir=s_dir,
                interface=iface,
                via_gateway=via_gw,
                gateway_bridge=gw_br,
                gateway_channel=gw_ch,
                reporter=rep,
            )
            if res.get("ok") is not True:
                msg = tr("ui.elv.idac_reset_verification_failed")
                if (res.get("post_status") or {}).get("idac_locked") is True:
                    msg += "\n" + tr("ui.elv.2e_02e1_command_completed_but_cluster_locked")
                raise RuntimeError(msg)
            res["session_dir"] = str(s_dir)
            return res

        def _done(res: dict[str, Any]) -> None:
            if not _qt_valid(self) or not self._is_open or self._session_gen != gen:
                return
            if isinstance(res.get("post_passport"), dict):
                self._passport = dict(res["post_passport"])
            if isinstance(res.get("post_status"), dict):
                self._status = dict(res["post_status"])
            idp_val = str(res.get("idp_hex") or "").upper()
            if idp_val:
                self._recovered_idp_hex = idp_val
                self._recovered_idp_source = str(res.get("idp_source") or "wfs5")
                if isinstance(self._dflash_parsed, dict) and not self._is_block04_valid():
                    self._dflash_parsed["wfs5_idp_recovery"] = {
                        "ok": True,
                        "verified": True,
                        "source": self._recovered_idp_source,
                        "idp_hex": idp_val,
                        "idac_hex": "0000",
                        "idac_state": 0x00,
                        "mutated": True,
                        "idac_restored_unlearned": True,
                    }
                    b04 = dict(self._dflash_parsed.get("block04") or {})
                    b04["idp_hex"] = idp_val
                    b04["idac_hex"] = "0000"
                    b04["idac_state"] = 0x00
                    b04["idac_state_hex"] = "0x00"
                    b04["idac_state_label"] = elv_idac_state_label(0x00)
                    b04["wfs5_recovered"] = True
                    b04["crc_ok"] = False
                    self._dflash_parsed["block04"] = b04
            self._refresh_all()
            self.changed.emit()

            idp_note = f" (IDp: {idp_val})" if idp_val else ""
            self.note.emit(
                tr("ui.elv.cluster_link_idac_reset_auto_learn_idp", idp_note=idp_note)
            )

        self.runner.run_task(
            tr("ui.elv.reset_elv_cluster_link_2e_02e1"),
            _task,
            on_success=_done,
        )

    def action_check_bootloader(self, enter_programming: bool = False) -> None:
        if self.runner.is_busy:
            return
        self._sync_drafts()

        if enter_programming and self._via_gateway and not self._gateway_bridge:
            QMessageBox.warning(
                self,
                tr("ui.elv.bootloader_test_unavailable"),
                self._bridge_blocked_tip(),
            )
            return

        cur_k5: str | None = self.current_k5_hex or None
        if cur_k5 is None:
            cur_k5_raw = _clean_hex(self._draft_cur_k5)
            if cur_k5_raw:
                try:
                    cur_k5 = _validate_hex_exact(cur_k5_raw, 16, tr("ui.elv.current_elv_k_5_key"))
                except ValueError as exc:
                    QMessageBox.warning(self, tr("ui.elv.check_k_5_key"), str(exc))
                    return

        if not ensure_ready(self.conn, self):
            return

        if enter_programming:
            ans = QMessageBox.question(
                self,
                tr("ui.elv.test_bootloader_entry_fbl_2"),
                tr("ui.elv.contitool_will_switch_elv_into_programming_session"),
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.Cancel,
                QMessageBox.StandardButton.Cancel,
            )
            if ans != QMessageBox.StandardButton.Yes or self.runner.is_busy:
                return

        port, iface = self.conn.port, self.conn.interface
        via_gw, gw_br, gw_ch = self._via_gateway, self._gateway_bridge, self._gateway_channel
        b34 = (self._dflash_parsed or {}).get("block34") or {}
        b04 = (self._dflash_parsed or {}).get("block04") or {}
        pc = b34.get("power_class") if self._is_block34_crc_valid() else None
        if pc is None:
            pc = self._status.get("power_class")
        if pc is None and self._is_block34_k5_valid():
            pc = b34.get("power_class")
        idac = (b04.get("idac_hex") or None) if self._is_block04_idp_valid() else None
        gen = self._session_gen

        def _done(res: dict[str, Any]) -> None:
            if not _qt_valid(self) or not self._is_open or self._session_gen != gen:
                return
            self._bootloader_check = dict(res)
            self._refresh_all()
            self.note.emit(tr("ui.elv.elv_bootloader_check_completed"))

        self.runner.run_task(
            tr("ui.elv.elv_bootloader_check"),
            lambda rep: can_elv_check_bootloader(
                port,
                current_k5=cur_k5,
                power_class=pc,
                idac=idac,
                enter_programming=enter_programming,
                interface=iface,
                via_gateway=via_gw,
                gateway_bridge=gw_br,
                gateway_channel=gw_ch,
                reporter=rep,
            ),
            on_success=_done,
        )

    def action_clear_dtc(self) -> None:
        if self.runner.is_busy or not ensure_ready(self.conn, self):
            return
        port, iface = self.conn.port, self.conn.interface
        via_gw, gw_br, gw_ch = self._via_gateway, self._gateway_bridge, self._gateway_channel
        gen = self._session_gen

        def _done(res: dict[str, Any]) -> None:
            if not _qt_valid(self) or not self._is_open or self._session_gen != gen:
                return
            self._dtcs = confirmed_dtcs(res)
            if self._dtcs is None:
                self.note.emit(tr("can.elv.dtc_unconfirmed"))
                return
            self._refresh_all()
            self.note.emit(tr("ui.elv.2b_elv_fault_codes_cleared"))

        self._dtcs = None
        self.runner.run_task(
            tr("ui.elv.clear_elv_dtcs"),
            lambda rep: can_elv_clear_dtc(
                port,
                interface=iface,
                via_gateway=via_gw,
                gateway_bridge=gw_br,
                gateway_channel=gw_ch,
                reporter=rep,
            ),
            on_success=_done,
        )

    def action_can_reset_b2000(self) -> None:
        if self.runner.is_busy or not ensure_ready(self.conn, self):
            return
        ans = QMessageBox.question(
            self,
            tr("ui.elv.confirm_b2000_can_title"),
            tr("ui.elv.confirm_b2000_can_body"),
            QMessageBox.StandardButton.Ok | QMessageBox.StandardButton.Cancel,
            QMessageBox.StandardButton.Ok,
        )
        if ans != QMessageBox.StandardButton.Ok or self.runner.is_busy:
            return

        s_dir = self._create_session_dir("elv_reset_b2000", dumps=False)
        log_p = (s_dir / "can.jsonl") if s_dir is not None else None
        port, iface = self.conn.port, self.conn.interface
        via_gw, gw_br, gw_ch = self._via_gateway, self._gateway_bridge, self._gateway_channel
        gen = self._session_gen

        def _done(res: dict[str, Any]) -> None:
            if not _qt_valid(self) or not self._is_open or self._session_gen != gen:
                return
            self._dtcs = confirmed_dtcs(res)
            if self._dtcs is None:
                self.note.emit(tr("can.elv.dtc_unconfirmed"))
                return
            if isinstance(res.get("passport"), dict):
                self._passport.update({k: v for k, v in res["passport"].items() if v not in (None, "")})
            if not res.get("b2000_remaining") and not self._offline_mode:
                self._sync_drafts()
                clean_b33 = elv_spc_decode_block33(ELV_SPC_CLEAN_BLK33_SAFETY_64B, crc_ok=True)
                if isinstance(self._dflash_parsed, dict):
                    if isinstance(self._dflash_parsed.get("block33"), dict) and self._dflash_parsed["block33"].get("present"):
                        self._dflash_parsed["block33"] = dict(clean_b33)
                    self._dflash_parsed["stored_dtcs"] = []
                if isinstance(self._spc_dflash_analysis, dict):
                    if isinstance(self._spc_dflash_analysis.get("block33"), dict) and self._spc_dflash_analysis["block33"].get("present"):
                        self._spc_dflash_analysis["block33"] = dict(clean_b33)
                    self._spc_dflash_analysis["stored_dtcs"] = []
                if self.current_k5_hex and not self._draft_cur_k5:
                    self._draft_cur_k5 = self.current_k5_hex.upper()
                self._dflash_bytes = None
                self._dflash_path = None
                self._refresh_all(sync_drafts=False)
            else:
                self._refresh_all()
            self.changed.emit()
            if res.get("b2000_remaining"):
                QMessageBox.warning(
                    self,
                    tr("ui.elv.confirm_b2000_can_title"),
                    tr("can.elv.b2000_still_present_hardware_fault_likely"),
                )
            self.note.emit(tr("ui.elv.b2000_can_reset_completed_note"))

        self._dtcs = None
        self.runner.run_task(
            tr("ui.elv.reset_b2000_task_title"),
            lambda rep: can_elv_reset_b2000(
                port,
                hard_reset=True,
                interface=iface,
                via_gateway=via_gw,
                gateway_bridge=gw_br,
                gateway_channel=gw_ch,
                log_path=log_p,
                reporter=rep,
            ),
            on_success=_done,
        )

    def action_offline_repair_b2000(self) -> None:
        if self._dflash_bytes is None:
            return
        self._sync_drafts()
        try:
            rebuilt = elv_spc_repair_b2000_dflash(self._dflash_bytes, seed10=self._active_seed10)
        except Exception as exc:  # noqa: BLE001
            QMessageBox.warning(self, tr("ui.elv.b2000_offline_repair_error_title"), str(exc))
            return

        out, _ = QFileDialog.getSaveFileName(
            self,
            tr("ui.elv.save_b2000_repaired_dflash_dialog_title"),
            "elv_b2000_repaired_spc64k.bin",
            "Binary (*.bin)",
        )
        if not out:
            return
        try:
            Path(out).write_bytes(rebuilt)
        except OSError as exc:
            QMessageBox.warning(
                self,
                tr("ui.elv.file_save_error"),
                tr("ui.elv.could_not_save_file_exc", exc=exc),
            )
            return
        self.note.emit(tr("ui.elv.b2000_repaired_dflash_saved_out", out=out))

    def action_write_coding(self) -> None:
        if self.runner.is_busy or not ensure_ready(self.conn, self):
            return
        ident = (self._dflash_parsed or {}).get("identity") or {}
        init_coding = str(self._passport.get("coding_hex") or ident.get("coding_hex") or "0800000000000000").upper()
        init_wsc = str(ident.get("wsc_hex") or "0002A8E614BF").upper()

        dlg = Dialog(
            self,
            tr("ui.elv.write_coding_0600"),
            tr("ui.elv.writes_8_byte_elv_coding_via_uds"),
            width=540,
        )
        dlg.body.setSpacing(10)

        ed_coding = QLineEdit(init_coding)
        ed_coding.setFont(mono_font(12))
        ed_coding.setPlaceholderText("0800000000000000")
        cell_cod, badge_cod = field_box(tr("ui.elv.coding_0600_8_bytes_16_hex"), ed_coding)
        self._bind_hex_validator(ed_coding, badge_cod, 8, allow_empty=False)
        dlg.body.addWidget(cell_cod)

        ed_wsc = QLineEdit(init_wsc)
        ed_wsc.setFont(mono_font(12))
        ed_wsc.setPlaceholderText("0002A8E614BF")
        cell_wsc, badge_wsc = field_box(tr("ui.elv.repair_shop_code_f198_6_bytes"), ed_wsc)
        self._bind_hex_validator(ed_wsc, badge_wsc, 6, allow_empty=True, empty_label=tr("ui.elv.opt"))
        dlg.body.addWidget(cell_wsc)

        chosen: dict[str, str | None] = {"coding": None, "wsc": None}

        def _accept() -> None:
            try:
                cod_hex = _validate_hex_exact(ed_coding.text(), 8, tr("ui.elv.coding_0600"))
                cod_b0 = int(cod_hex[:2], 16)
                if (cod_b0 & 0x88) == 0x80:
                    raise ValueError(tr("can.elv.invalid_elv_coding_byte0_bit7_requires_bit3"))
                wsc_raw = _clean_hex(ed_wsc.text())
                wsc_hex = _validate_hex_exact(wsc_raw, 6, "F198") if wsc_raw else None
            except ValueError as exc:
                QMessageBox.warning(dlg, tr("ui.elv.write_coding_0600"), str(exc))
                return
            chosen["coding"] = cod_hex
            chosen["wsc"] = wsc_hex
            dlg.accept()

        btn_ok = button(tr("ui.elv.write_coding_0600"), "PrimaryBtn", slot=_accept)
        btn_ok.setCursor(Qt.CursorShape.PointingHandCursor)
        dlg.finish(ok=btn_ok)
        if not run_dialog(dlg) or self.runner.is_busy or not chosen["coding"]:
            return

        coding_hex = chosen["coding"]
        wsc_hex = chosen["wsc"]
        port, iface = self.conn.port, self.conn.interface
        via_gw, gw_br, gw_ch = self._via_gateway, self._gateway_bridge, self._gateway_channel
        gen = self._session_gen

        def _done(res: dict[str, Any]) -> None:
            if not _qt_valid(self) or not self._is_open or self._session_gen != gen:
                return
            if isinstance(res.get("passport"), dict):
                self._passport.update({k: v for k, v in res["passport"].items() if v not in (None, "")})
            if res.get("coding_hex"):
                self._passport["coding_hex"] = str(res["coding_hex"]).upper()
            self._refresh_all()
            self.changed.emit()
            self.note.emit(tr("ui.elv.elv_coding_written_coding_hex", coding_hex=self._passport.get("coding_hex", "")))

        def _task(rep: Any) -> dict[str, Any]:
            res = can_elv_write_coding(
                port,
                coding=coding_hex,
                wsc=wsc_hex,
                interface=iface,
                via_gateway=via_gw,
                gateway_bridge=gw_br,
                gateway_channel=gw_ch,
                reporter=rep,
            )
            if res.get("ok") is not True:
                raise RuntimeError(tr("can.workflows.coding_0x0600_readback_mismatch_verify", verify=res.get("coding_hex") or "—"))
            return res

        self.runner.run_task(
            tr("ui.elv.write_coding_0600"),
            _task,
            on_success=_done,
        )
