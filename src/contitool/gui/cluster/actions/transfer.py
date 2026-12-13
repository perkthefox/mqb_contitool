"""Source and recipient selection and comparison commands."""

from __future__ import annotations

import json
from pathlib import Path
from typing import TYPE_CHECKING, Any

from PySide6.QtWidgets import QFileDialog, QMessageBox

from contitool.core.fpke import (
    detect_fpke_files,
    extract_fpke_immo_passport,
    extract_mqb_immo_passport,
    is_fpke_dflash,
    is_mqb_immo_bin,
    plan_fpke_a_to_b_transfer,
)
from contitool.gui.widgets.page import TextResultDialog
from contitool.i18n import tr

if TYPE_CHECKING:
    from contitool.gui.screens.fpke import FpkeScreen


def set_donor_source(screen: FpkeScreen, path: Path) -> None:
    """Load a donor cluster source (either a 64 KB `Dflash.bin` or an exported `immo_passport.json`)."""
    if path.suffix.lower() == ".json":
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or "immo" not in data:
            raise ValueError(
                tr("ui.cluster.transfer.file_path_name_not_contitool_immo_passport", path_name=path.name)
            )
        screen.transfer.donor_path = path
        screen.transfer.donor_dflash = None
        screen.transfer.donor_cflash = None
        screen.transfer.donor_passport = data
    else:
        raw = path.read_bytes()
        from contitool.core.kombi import (
            detect_kombi_files,
            extract_kombi_immo_passport,
            is_kombi_dflash,
            normalize_kombi_dflash_input,
        )

        if is_mqb_immo_bin(raw):
            screen.transfer.donor_path = path
            screen.transfer.donor_dflash = None
            screen.transfer.donor_cflash = None
            screen.transfer.donor_passport = extract_mqb_immo_passport(raw)
        elif is_kombi_dflash(raw):
            norm = normalize_kombi_dflash_input(raw)
            sib = detect_kombi_files([path.parent])
            cf_path = sib.get("cflash")
            cf_bytes = cf_path.read_bytes() if (cf_path is not None and cf_path.is_file()) else None
            screen.transfer.donor_path = path
            screen.transfer.donor_dflash = norm
            screen.transfer.donor_cflash = cf_bytes
            screen.transfer.donor_passport = extract_kombi_immo_passport(norm, cf_bytes)
            screen.transfer.recipient_path = path
            screen.transfer.recipient_dflash = norm
            screen.transfer.recipient_cflash = cf_bytes
        elif is_fpke_dflash(raw):
            sib = detect_fpke_files([path.parent])
            cf_path = sib.get("cflash")
            cf_bytes = cf_path.read_bytes() if (cf_path is not None and cf_path.is_file()) else None
            screen.transfer.donor_path = path
            screen.transfer.donor_dflash = raw
            screen.transfer.donor_cflash = cf_bytes
            screen.transfer.donor_passport = extract_fpke_immo_passport(raw, cf_bytes)
            screen.transfer.recipient_path = path
            screen.transfer.recipient_dflash = raw
            screen.transfer.recipient_cflash = cf_bytes
        else:
            raise ValueError(
                tr("ui.cluster.transfer.file_path_name_raw_count_b_not", path_name=path.name, raw_count=len(raw))
            )
    screen.transfer.swap_ab = False
    screen._refresh_nav()
    screen._render_page()


def set_recipient_dflash(screen: FpkeScreen, path: Path) -> None:
    """Backward-compatible helper that loads a partner 64 KB DataFlash dump."""
    screen.set_donor_source(path)


def pick_donor_source(screen: FpkeScreen) -> None:
    picked, _ = QFileDialog.getOpenFileName(
        screen,
        tr("ui.cluster.transfer.select_64_kb_dataflash_dump_immo_passport"),
        str(screen.document.folder.parent if screen.document.folder else Path.home()),
        "DataFlash / Immo JSON (*.bin *.json);;All files (*)",
    )
    if not picked:
        return
    try:
        screen.set_donor_source(Path(picked))
        screen.note.emit(tr("ui.cluster.transfer.loaded_donor_source_picked", picked=picked))
    except Exception as exc:
        QMessageBox.warning(screen, tr("ui.cluster.transfer.invalid_file"), str(exc))


def pick_recipient_dflash(screen: FpkeScreen) -> None:
    screen.pick_donor_source()


def swap_transfer_roles(screen: FpkeScreen) -> None:
    if screen.transfer.donor_dflash is None:
        return
    screen.transfer.swap_ab = not screen.transfer.swap_ab
    screen._render_page()


def _current_transfer_plan(screen: FpkeScreen) -> dict[str, Any] | None:
    df_open, cf_open = screen._own_dflash_and_cflash()
    if df_open is None or screen.transfer.donor_passport is None:
        return None
    from contitool.core.kombi import is_kombi_dflash, plan_kombi_a_to_b_transfer

    if screen.transfer.donor_dflash is None or is_kombi_dflash(screen.transfer.donor_dflash):
        target_passport = extract_fpke_immo_passport(df_open, cf_open)
        if screen.transfer.swap_ab and screen.transfer.donor_dflash is not None:
            return plan_kombi_a_to_b_transfer(target_passport, screen.transfer.donor_passport)
        return plan_kombi_a_to_b_transfer(screen.transfer.donor_passport, target_passport)
    if screen.transfer.swap_ab:
        return plan_fpke_a_to_b_transfer(
            df_open,
            screen.transfer.donor_dflash,
            donor_cflash=cf_open,
            recipient_cflash=screen.transfer.donor_cflash,
        )
    return plan_fpke_a_to_b_transfer(
        screen.transfer.donor_dflash,
        df_open,
        donor_cflash=screen.transfer.donor_cflash,
        recipient_cflash=cf_open,
    )


def apply_donor_transfer_to_current(screen: FpkeScreen) -> bool:
    """Apply checked donor transfer categories into the currently open DataFlash working copy."""
    df_open, cf_open = screen._own_dflash_and_cflash()
    if df_open is None or screen.transfer.donor_passport is None:
        return False
    if not any(
        (
            screen.options.transfer_immo,
            screen.options.transfer_keys,
            screen.options.transfer_odo,
            screen.options.transfer_cp,
        )
    ):
        QMessageBox.information(
            screen,
            tr("ui.cluster.transfer.nothing_selected"),
            tr("ui.cluster.transfer.select_least_one_data_group_transfer"),
        )
        return False
    try:
        new_df, summary = screen._transfer_donor(
            screen.transfer.donor_passport,
            df_open,
            copy_immo=screen.options.transfer_immo,
            copy_keys=screen.options.transfer_keys,
            copy_odometer=screen.options.transfer_odo,
            copy_cp=screen.options.transfer_cp,
            target_cflash=cf_open,
        )
    except Exception as exc:
        QMessageBox.warning(screen, tr("ui.cluster.transfer.transfer_error"), str(exc))
        return False

    parts: list[str] = []
    if summary["copied_sections"]["immo"]:
        parts.append(f"Immo (VIN {summary.get('vin') or '—'}, PC {summary.get('power_class_hex') or '—'})")
    if summary["copied_sections"]["keys"]:
        parts.append(tr("ui.cluster.transfer.keys_learned_keys", learned_keys=summary.get('learned_keys', 0)))
    if summary["copied_sections"]["odometer"]:
        parts.append(tr("ui.cluster.transfer.odometer_odometer_km_km", odometer_km=summary.get('odometer_km')))
    if summary["copied_sections"]["cp"]:
        parts.append("CP (IKA/GFA)")
    msg = tr("ui.cluster.transfer.donor_transfer_applied_items", items=', '.join(parts))
    screen._commit_dflash_bytes(new_df, msg)
    return True


def apply_and_write_donor_transfer(screen: FpkeScreen) -> None:
    """Transfer selected donor fields into the working dump and immediately write them to the cluster over CAN."""
    if screen.apply_donor_transfer_to_current():
        screen.write_dflash_to_ecu()


def show_transfer_plan_dialog(screen: FpkeScreen) -> None:
    plan = _current_transfer_plan(screen)
    if plan is None:
        return
    screen.show_dialog(
        TextResultDialog(
            screen,
            tr("ui.cluster.transfer.transfer_plan_report"),
            screen._format_transfer_plan(plan),
            screen.part_number,
        )
    )


def export_transfer_plan(screen: FpkeScreen) -> None:
    plan = _current_transfer_plan(screen)
    if plan is None:
        return
    da_pn = (plan.get("donor_a") or {}).get("part_number") or "Donor"
    rb_pn = (plan.get("recipient_b") or {}).get("part_number") or "Target"
    default_dir = screen.document.folder or Path.home()
    dest, _ = QFileDialog.getSaveFileName(
        screen,
        tr("ui.cluster.transfer.save_transfer_plan_json"),
        str(default_dir / f"{da_pn}_to_{rb_pn}_transfer_plan.json"),
        "JSON (*.json)",
    )
    if not dest:
        return
    out_path = Path(dest)
    try:
        out_path.write_text(json.dumps(plan, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    except OSError as exc:
        QMessageBox.warning(screen, tr("common.save_error"), str(exc))
        return
    screen.note.emit(tr("ui.cluster.transfer.transfer_plan_saved_out_path", out_path=out_path))
