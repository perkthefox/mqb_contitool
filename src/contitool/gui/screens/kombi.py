"""Kombi variants of the shared instrument cluster workspace."""

from __future__ import annotations

import contextlib
import json
from pathlib import Path
from typing import Any

from PySide6.QtWidgets import QVBoxLayout, QWidget

from contitool.can.ecus import cluster_support_info
from contitool.can.fpke import FPKE_NATIVE_INTERFACES
from contitool.can.kombi import can_kombi_full_read, can_kombi_write_dflash
from contitool.core.fpke import (
    detect_fpke_files,
    extract_fpke_immo_passport,
    extract_mqb_immo_passport,
    is_fpke_dflash,
    is_mqb_immo_bin,
)
from contitool.core.kombi import (
    KOMBI_EEL_2210_LOGICAL_SIZE,
    KOMBI_EEL_2220_LOGICAL_SIZE,
    KOMBI_EEL_LOGICAL_SIZE,
    analyze_kombi_b2000_dflash,
    analyze_kombi_dflash,
    apply_kombi_dflash_edits,
    detect_kombi_files,
    extract_kombi_immo_passport,
    format_kombi_report,
    format_kombi_transfer_plan,
    is_kombi_dflash,
    kombi_eel_count,
    normalize_kombi_dflash_input,
    plan_kombi_a_to_b_transfer,
    repair_kombi_b2000_dflash,
    summarize_kombi_dflash_changes,
    transfer_kombi_donor_to_target,
)
from contitool.gui.cluster.actions import kombi as kombi_actions
from contitool.gui.cluster.pages import kombi as kombi_pages
from contitool.gui.connection import CanConnection, ensure_ready
from contitool.gui.screens.fpke import FpkeScreen, _fpke_nav_title
from contitool.gui.widgets.fields import dump_size, ledger_row
from contitool.gui.widgets.page import clear_layout, set_pill
from contitool.gui.worker import OperationRunner
from contitool.i18n import grouped_number, tr

KOMBI_REQUIRED_DUMPS = (
    ("dflash", "DataFlash (EEL)"),
    ("eel_logical", "EelLogical"),
)

KOMBI_OPTIONAL_DUMPS = (("cflash", "CodeFlash (3 MB)"),)


def _kombi_nav_title(key: str) -> str:
    if key == "extra":
        return tr("ui.kombi.fd11_keys_sl_7")
    return _fpke_nav_title(key)


class KombiScreen(FpkeScreen):
    """Dedicated screen for Continental V850E2 `17 Kombi VDD` (`5NA 920 740 B`, `SW 0310`, Supplier Level 7)."""

    def __init__(
        self,
        conn: CanConnection,
        runner: OperationRunner,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(conn, runner, parent)
        # Hide the RH850-only Engineering Bootloader ('boot') nav item on V850E2 Kombi
        if "boot" in self._nav_items:
            self._nav_items["boot"].setHidden(True)

    def _is_kombi_mode(self) -> bool:
        return True

    def _edited_dflash_name(self) -> str:
        return "Dflash.bin"

    def _eel_total_ids(self) -> int:
        pool_tot = ((self.document.dflash_info or {}).get("pool") or {}).get("total_ids")
        if pool_tot:
            return int(pool_tot)
        eel_path = self.document.files.get("eel_logical")
        if eel_path is not None and eel_path.is_file():
            with contextlib.suppress(OSError):
                if eel_path.stat().st_size in (KOMBI_EEL_2210_LOGICAL_SIZE, KOMBI_EEL_2220_LOGICAL_SIZE):
                    return 130
        vals = {item.get("did", ""): item.get("value", "").strip() for item in self.document.ident_items}
        meta = (self.document.dflash_info or {}).get("metadata") or {}
        sw_v = vals.get("F189") or str(meta.get("sw_version_eel") or "")
        pn_v = vals.get("F187") or str(meta.get("part_number") or "")
        if sw_v or pn_v:
            return kombi_eel_count(sw_v, pn_v)
        return 132

    def _supports_coil_key_learn(self) -> bool:
        return True

    def _analyze_dflash(self, df_bytes: bytes, cf_bytes: bytes | None = None) -> dict[str, Any]:
        return analyze_kombi_dflash(df_bytes, cf_bytes)

    def _analyze_b2000_dflash(self, df_bytes: bytes, cf_bytes: bytes | None = None) -> dict[str, Any]:
        return analyze_kombi_b2000_dflash(df_bytes, cf_bytes)

    def _repair_b2000_dflash(
        self,
        df_bytes: bytes,
        cf_bytes: bytes | None = None,
        *,
        clear_all_dtcs: bool = False,
    ) -> tuple[bytes, dict[str, Any]]:
        return repair_kombi_b2000_dflash(df_bytes, cf_bytes, clear_all_dtcs=clear_all_dtcs)

    def _apply_dflash_edits(self, df_bytes: bytes, **kwargs: Any) -> bytes:
        return apply_kombi_dflash_edits(df_bytes, **kwargs)

    def _extract_immo_passport(self, df_bytes: bytes, cf_bytes: bytes | None = None) -> dict[str, Any]:
        return extract_kombi_immo_passport(df_bytes, cf_bytes)

    def _summarize_dflash_changes(
        self,
        before_bytes: bytes,
        after_bytes: bytes,
        cf_bytes: bytes | None = None,
    ) -> dict[str, Any]:
        return summarize_kombi_dflash_changes(before_bytes, after_bytes)

    def _transfer_donor(
        self,
        donor_passport: dict[str, Any],
        target_df: bytes,
        **kwargs: Any,
    ) -> tuple[bytes, dict[str, Any]]:
        return transfer_kombi_donor_to_target(donor_passport, target_df, **kwargs)

    def _format_transfer_plan(self, plan: dict[str, Any]) -> str:
        return format_kombi_transfer_plan(plan)

    def _format_report(self) -> str:
        return format_kombi_report(
            dflash_info=self.document.dflash_info,
            ident=self.document.ident_items,
        )

    def set_donor_source(self, path: Path) -> None:
        """Load a donor cluster source (Kombi `Dflash.bin` / `EelLogical.bin`, `FPK_E` `Dflash.bin`, or `immo_passport.json`)."""
        if path.suffix.lower() == ".json":
            data = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(data, dict) or "immo" not in data:
                raise ValueError(
                    tr("ui.cluster.transfer.file_path_name_not_contitool_immo_passport", path_name=path.name)
                )
            self.transfer.donor_path = path
            self.transfer.donor_dflash = None
            self.transfer.donor_cflash = None
            self.transfer.donor_passport = data
        else:
            raw = path.read_bytes()
            if is_mqb_immo_bin(raw):
                self.transfer.donor_path = path
                self.transfer.donor_dflash = None
                self.transfer.donor_cflash = None
                self.transfer.donor_passport = extract_mqb_immo_passport(raw)
                self.transfer.swap_ab = False
                self._refresh_nav()
                self._render_page()
                return
            if is_kombi_dflash(raw):
                norm = normalize_kombi_dflash_input(raw)
                sib = detect_kombi_files([path.parent])
                cf_path = sib.get("cflash")
                cf_bytes = cf_path.read_bytes() if (cf_path is not None and cf_path.is_file()) else None
                self.transfer.donor_path = path
                self.transfer.donor_dflash = norm
                self.transfer.donor_cflash = cf_bytes
                self.transfer.donor_passport = extract_kombi_immo_passport(norm, cf_bytes)
            elif is_fpke_dflash(raw):
                sib = detect_fpke_files([path.parent])
                cf_path = sib.get("cflash")
                cf_bytes = cf_path.read_bytes() if (cf_path is not None and cf_path.is_file()) else None
                self.transfer.donor_path = path
                self.transfer.donor_dflash = raw
                self.transfer.donor_cflash = cf_bytes
                self.transfer.donor_passport = extract_fpke_immo_passport(raw, cf_bytes)
            else:
                raise ValueError(
                    tr(
                        "ui.kombi.file_path_name_raw_count_b_not",
                        path_name=path.name,
                        raw_count=len(raw),
                        kombi_eel_logical_size=grouped_number(KOMBI_EEL_LOGICAL_SIZE),
                        kombi_eel_2220_logical_size=grouped_number(KOMBI_EEL_2220_LOGICAL_SIZE),
                    )
                )
            self.transfer.recipient_path = path
            self.transfer.recipient_dflash = self.transfer.donor_dflash
            self.transfer.recipient_cflash = self.transfer.donor_cflash
        self.transfer.swap_ab = False
        self._refresh_nav()
        self._render_page()

    def _current_transfer_plan(self) -> dict[str, Any] | None:
        df_open, cf_open = self._own_dflash_and_cflash()
        if df_open is None or self.transfer.donor_passport is None:
            return None
        target_passport = extract_kombi_immo_passport(df_open, cf_open)
        if self.transfer.swap_ab:
            return plan_kombi_a_to_b_transfer(target_passport, self.transfer.donor_passport)
        return plan_kombi_a_to_b_transfer(self.transfer.donor_passport, target_passport)

    def _support_info(self) -> dict[str, Any]:
        meta = (self.document.dflash_info or {}).get("metadata") or {}
        return cluster_support_info(
            "kombi",
            self.document.ident_items,
            f187=meta.get("part_number"),
            f189=meta.get("sw_version_eel"),
        )

    def _nav_title(self, key: str) -> str:
        return _kombi_nav_title(key)

    def _memory_blocker(self) -> str | None:
        """Kombi SL 7 uses pure 11-bit UDS (`0x714 -> 0x77E`) and works directly or via any gateway on native CAN, VAS 6154 / VNCI (D-PDU), and J2534."""
        iface = self.conn.interface or "slcan"
        if iface not in (*FPKE_NATIVE_INTERFACES, "dpdu", "j2534"):
            return "adapter"
        return None

    def _refresh_identity(self) -> None:
        super()._refresh_identity()
        support = self._support_info()
        if support.get("non_continental"):
            return
        vals = {item.get("did", ""): item.get("value", "").strip() for item in self.document.ident_items}
        sys_txt = vals.get("F197") or "KOMBI VDD (V850E2)"
        odx_txt = vals.get("F19E") or ""
        if "VDD" in odx_txt.upper() and "VDD" not in sys_txt.upper():
            sys_txt = f"{sys_txt} • {odx_txt}"
        self.lbl_sys.set_path(sys_txt)
        if self.document.via_gateway:
            self.pill_source.setText(
                tr("ui.kombi.via_j533_gateway_uds_sl_7")
                if support["verified"]
                else tr("common.via_j533_gateway_uds")
            )

    def _refresh_nav(self) -> None:
        super()._refresh_nav()
        for key, nav_row in self.nav_rows.items():
            nav_row.lbl_name.setText(_kombi_nav_title(key))
            nav_row.set_active(key == self._key)

        has_fd11 = bool(
            self.document.dflash_info
            and any(it["key_id"].startswith("fd11_") for it in self.document.dflash_info.get("items", []))
        )
        if has_fd11:
            set_pill(self.nav_rows["extra"].pill, "SL 7", "ok")
        else:
            set_pill(self.nav_rows["extra"].pill, "—", "muted")

        tot_ids = self._eel_total_ids()
        clear_layout(self.ledger)
        for kind, label in KOMBI_REQUIRED_DUMPS:
            disp_label = f"EelLogical ({tot_ids} blk)" if kind == "eel_logical" else label
            p = self.document.files.get(kind)
            if p is not None and p.is_file():
                is_edited = (
                    kind == "dflash"
                    and self.document.orig_dflash_bytes is not None
                    and self.document.working_dflash_bytes is not None
                    and self.document.working_dflash_bytes != self.document.orig_dflash_bytes
                )
                sz_lbl = dump_size(p)
                if is_edited:
                    val = tr("ui.kombi.sz_lbl_edited", sz_lbl=sz_lbl)
                    tone = "warn"
                else:
                    val = f"{sz_lbl} ✓"
                    tone = "ok"
                self.ledger.addWidget(ledger_row(disp_label, val, tone, str(p)))
            else:
                self.ledger.addWidget(ledger_row(disp_label, tr("common.not_read"), "muted"))
        for kind, label in KOMBI_OPTIONAL_DUMPS:
            p = self.document.files.get(kind)
            if p is not None and p.is_file():
                sz_lbl = dump_size(p)
                if kind == "cflash" and self.document.is_cflash_modified:
                    self.ledger.addWidget(
                        ledger_row(label, tr("ui.kombi.sz_lbl_edited", sz_lbl=sz_lbl), "warn", str(p))
                    )
                else:
                    self.ledger.addWidget(ledger_row(label, f"{sz_lbl} ✓", "ok", str(p)))

    def _build_read_page(self, lay: QVBoxLayout) -> None:
        kombi_pages.build_read_page(self, lay)

    def _build_extra_page(self, lay: QVBoxLayout) -> None:
        kombi_pages.build_extra_page(self, lay)

    def require_connection(self) -> bool:
        return ensure_ready(self.conn, self)

    def open_from_files(
        self,
        detected: dict[str, Path],
        *,
        folder: Path | None = None,
        source: str = "files",
        via_gateway: bool | None = None,
        gateway_bridge: bool | None = None,
        gateway_channel: int | None = None,
    ) -> None:
        kombi_actions.open_from_files(
            self,
            detected,
            folder=folder,
            source=source,
            via_gateway=via_gateway,
            gateway_bridge=gateway_bridge,
            gateway_channel=gateway_channel,
        )

    def _run_full_read(self) -> None:
        kombi_actions.read_cluster(self, task_fn=can_kombi_full_read)

    def write_dflash_to_ecu(self, *, confirm: bool = True) -> None:
        kombi_actions.write_dflash_to_ecu(self, confirm=confirm, task_fn=can_kombi_write_dflash)

    def restore_dflash_from_file(self, path: Path | None = None, *, confirm: bool = True) -> None:
        kombi_actions.restore_dflash_from_file(self, path, confirm=confirm, task_fn=can_kombi_write_dflash)
