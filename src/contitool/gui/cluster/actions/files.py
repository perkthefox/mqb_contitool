"""Open, edit, save and export local cluster files."""

from __future__ import annotations

import contextlib
import hashlib
import json
import shutil
from pathlib import Path
from typing import TYPE_CHECKING, Any

from PySide6.QtWidgets import QFileDialog, QMessageBox

from contitool.can.fpke import atomic_write
from contitool.cluster_files import read_immo_passport, require_separate_output
from contitool.core.fpke import (
    analyze_fpke_dflash,
    analyze_fpke_extra_area,
    compare_fpke_immo_passports,
    detect_fpke_files,
    export_mqb_immo_bin,
    extract_fpke_immo_passport,
    extract_mqb_immo_passport,
    format_fpke_immo_comparison,
    is_fpke_dflash,
    is_mqb_immo_bin,
)
from contitool.gui.cluster.state import ClusterDocument
from contitool.gui.widgets.page import TextResultDialog
from contitool.gui.workspace import _remember_recent
from contitool.i18n import tr

if TYPE_CHECKING:
    from contitool.gui.screens.fpke import FpkeScreen


def read_session_report(
    document: ClusterDocument,
    path: Path | None,
    *,
    via_gateway: bool | None,
) -> dict[str, Any]:
    """Restore shared metadata when available. Missing or invalid reports do not block opening files."""
    if path is None or not path.is_file():
        return {}
    try:
        report = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError):
        return {}
    if not isinstance(report, dict):
        return {}
    # A folder may contain the report from an earlier read. Match the bytes
    # that were actually selected, before applying any saved local edits.
    selected = document.files.get("dflash") or document.files.get("eel_logical")
    meta = report.get("dflash")
    if selected and isinstance(meta, dict):
        hashes = {
            str(meta[key]).lower()
            for key in ("sha256", "physical_sha256", "logical_sha256")
            if meta.get(key)
        }
        if hashes:
            try:
                if hashlib.sha256(selected.read_bytes()).hexdigest() not in hashes:
                    return {}
            except OSError:
                return {}

    if (
        not document.ident_items and isinstance(report.get("ident"), list)
        and all(isinstance(item, dict) for item in report["ident"])
    ):
        document.ident_items = list(report["ident"])
    if not document.dflash_info and isinstance(report.get("secrets"), dict):
        document.dflash_info = report["secrets"]
    if document.source == "can" and via_gateway is None and "via_gateway" in report:
        document.via_gateway = bool(report["via_gateway"])
    return report


def open_from_files(
    screen,
    detected: dict[str, Path],
    *,
    folder: Path | None = None,
    source: str = "disk",
    via_gateway: bool | None = None,
    gateway_bridge: bool | None = None,
    gateway_channel: int | None = None,
) -> None:
    screen._advance_cluster_session()
    screen.document = ClusterDocument.from_files(
        screen.document,
        detected,
        folder=folder,
        source=source,
        via_gateway=via_gateway,
        gateway_bridge=gateway_bridge,
        gateway_channel=gateway_channel,
    )
    if screen.document.folder is not None and screen.document.folder.is_dir():
        _remember_recent(screen.document.folder)

    if "cflash" in detected and detected["cflash"].is_file():
        try:
            orig_cf_path = detected["cflash"]
            orig_cf_raw = orig_cf_path.read_bytes()
            screen.document.orig_cflash_path = orig_cf_path
            screen.document.orig_cflash_bytes = orig_cf_raw
            screen.document.working_cflash_path = orig_cf_path
            cf_raw = orig_cf_raw
            edit_cf = orig_cf_path.parent / "ContiTool_edited" / orig_cf_path.name
            if edit_cf.is_file():
                with contextlib.suppress(OSError):
                    edit_raw = edit_cf.read_bytes()
                    if (
                        len(edit_raw) >= 0x00032000
                        and len(edit_raw) == len(orig_cf_raw)
                        and edit_raw != orig_cf_raw
                    ):
                        screen.document.working_cflash_path = edit_cf
                        screen.document.files["cflash"] = edit_cf
                        cf_raw = edit_raw
            screen._set_cflash_bytes(cf_raw)
        except OSError:
            screen.document.orig_cflash_path = None
            screen.document.orig_cflash_bytes = None
            screen.document.working_cflash_path = None
            screen._set_cflash_bytes(None)

    rep = read_session_report(screen.document, detected.get("report"), via_gateway=via_gateway)
    if isinstance(rep.get("idauth"), dict):
        screen.document.idauth_info = rep["idauth"]
    if not screen.document.extra_info and isinstance(rep.get("extra_analysis"), dict):
        screen.document.extra_info = rep["extra_analysis"]
    if source == "can" and gateway_bridge is None and "gateway_bridged" in rep:
        screen.document.gateway_bridge = bool(rep.get("gateway_bridged"))

    if "dflash" in detected and detected["dflash"].is_file():
        try:
            df_raw = detected["dflash"].read_bytes()
            screen.document.orig_dflash_path = detected["dflash"]
            screen.document.orig_dflash_bytes = df_raw
            screen.document.working_dflash_path = detected["dflash"]
            screen.document.working_dflash_bytes = df_raw
            edit_cand = detected["dflash"].parent / "ContiTool_edited" / detected["dflash"].name
            if edit_cand.is_file():
                with contextlib.suppress(Exception):
                    edit_raw = edit_cand.read_bytes()
                    if is_fpke_dflash(edit_raw) and edit_raw != df_raw:
                        screen.document.working_dflash_path = edit_cand
                        screen.document.working_dflash_bytes = edit_raw
                        screen.document.files["dflash"] = edit_cand
            screen.document.dflash_info = analyze_fpke_dflash(
                screen.document.working_dflash_bytes, screen.document.cflash_bytes
            )
        except Exception as exc:
            screen.note.emit(tr("ui.cluster.files.dataflash_parse_error_exc", exc=exc))

    if "extra" in detected and detected["extra"].is_file():
        try:
            ex_raw = detected["extra"].read_bytes()
            screen.document.extra_raw = ex_raw
            screen.document.extra_info = analyze_fpke_extra_area(ex_raw)
        except Exception as exc:
            screen.note.emit(tr("ui.cluster.files.extra_area_parse_error_exc", exc=exc))

    if screen.document.dflash_info is not None:
        screen._key = "secrets"
        screen.select("secrets")
    elif screen.document.extra_info is not None:
        screen._key = "extra"
        screen.select("extra")
    elif screen.document.cflash_boot_info is not None:
        screen._key = "boot"
        screen.select("boot")
    else:
        screen._key = "read"
        screen.select("read")

    screen.refresh()
    screen.changed.emit()


def commit_dflash_bytes(screen: FpkeScreen, new_df: bytes, log_msg: str) -> bool:
    """Save modified DataFlash into a non-destructive working copy (`ContiTool_edited/Dflash.bin`) and refresh UI."""
    info = screen._analyze_dflash(new_df, screen.document.cflash_bytes)
    # Both screen loaders look for edits next to the original DataFlash file.
    original = screen.document.orig_dflash_path
    base_dir = original.parent if original is not None else screen.document.folder
    if base_dir is not None:
        edit_dir = base_dir / "ContiTool_edited"
        out_name = screen._edited_dflash_name()
        work_path = edit_dir / out_name
        try:
            if original is not None and work_path.resolve() == original.resolve():
                raise OSError(tr("ui.cluster.files.same_dflash_target"))
            atomic_write(work_path, new_df)
        except OSError as exc:
            QMessageBox.warning(
                screen,
                tr("ui.cluster.files.failed_save_dflash_bin"),
                str(exc),
            )
            return False
        screen.document.working_dflash_path = work_path
        screen.document.files["dflash"] = work_path
    screen.document.working_dflash_bytes = new_df
    screen.document.dflash_info = info
    screen.refresh()
    screen.changed.emit()
    if log_msg:
        screen.note.emit(log_msg)
    return True


def revert_dflash_edits(screen: FpkeScreen) -> None:
    """Restore the original unmodified DataFlash dump."""
    if screen.document.orig_dflash_bytes is None:
        return
    old_work = screen.document.working_dflash_path
    original = screen.document.orig_dflash_path
    try:
        info = screen._analyze_dflash(screen.document.orig_dflash_bytes, screen.document.cflash_bytes)
        if (
            original is not None
            and old_work is not None
            and old_work != original
            and old_work.parent.name == "ContiTool_edited"
        ):
            require_separate_output(old_work, original)
            old_work.unlink(missing_ok=True)
    except (OSError, ValueError, RuntimeError) as exc:
        QMessageBox.warning(screen, tr("ui.cluster.files.revert_failed"), str(exc))
        return
    screen.document.working_dflash_bytes = screen.document.orig_dflash_bytes
    if original is not None:
        screen.document.working_dflash_path = original
        screen.document.files["dflash"] = original
    screen.document.dflash_info = info
    screen.refresh()
    screen.changed.emit()
    screen.note.emit(
        tr("ui.cluster.files.reverted_original_dataflash_dump")
    )


def check_cluster_export(screen: FpkeScreen, destination: Path) -> None:
    doc = screen.document
    require_separate_output(
        destination, doc.orig_dflash_path, doc.working_dflash_path, doc.orig_cflash_path,
        doc.working_cflash_path, screen.transfer.donor_path, screen.transfer.recipient_path,
        *doc.files.values(),
    )


def save_edited_dflash_as(screen: FpkeScreen) -> None:
    """Export the current working DataFlash dump to a user-chosen `.bin` file."""
    df_bytes, _ = screen._own_dflash_and_cflash()
    if df_bytes is None:
        return
    default_dir = screen.document.folder or Path.home()
    dest, _ = QFileDialog.getSaveFileName(
        screen,
        tr("ui.cluster.files.save_dataflash_dump_64_kb"),
        str(default_dir / f"{screen.part_number}_Dflash_edited.bin"),
        "DataFlash 64 KB (*.bin);;All files (*)",
    )
    if not dest:
        return
    out_path = Path(dest)
    try:
        check_cluster_export(screen, out_path)
        atomic_write(out_path, df_bytes)
    except (OSError, ValueError) as exc:
        QMessageBox.warning(
            screen,
            tr("ui.cluster.files.failed_save_dflash_bin"),
            str(exc),
        )
        return
    screen.note.emit(tr("ui.cluster.files.dataflash_dump_saved_out_path", out_path=out_path))


def export_backup(screen: FpkeScreen) -> None:
    if not screen.document.files:
        return
    dest = QFileDialog.getExistingDirectory(
        screen,
        tr("ui.cluster.files.save_backup_folder"),
        str(screen.document.folder.parent if screen.document.folder else Path.home()),
    )
    if not dest:
        return
    target_dir = Path(dest)
    copies: dict[Path, Path] = {}
    try:
        for kind in ("dflash", "eel_logical", "extra", "cflash", "uflash", "bflash", "report"):
            if kind == "dflash" and screen.document.orig_dflash_path:
                src = screen.document.orig_dflash_path
            elif kind == "cflash" and screen.document.orig_cflash_path:
                src = screen.document.orig_cflash_path
            else:
                src = screen.document.files.get(kind)
            if src is not None and src.is_file():
                target = target_dir / src.name
                check_cluster_export(screen, target)
                if target in copies:
                    if copies[target].samefile(src):
                        continue
                    raise ValueError(tr("ui.cluster.files.backup_duplicate_name", name=target.name))
                require_separate_output(target, *copies)
                copies[target] = src
        # Reject the entire selection before copying the first file.
        for target, src in copies.items():
            shutil.copy2(src, target)
    except (OSError, ValueError) as exc:
        QMessageBox.warning(screen, tr("ui.cluster.files.backup_export_error"), str(exc))
        return
    if copies:
        screen.note.emit(
            tr("ui.cluster.files.exported_copied_file_s_target_dir", copied=len(copies), target_dir=target_dir)
        )


def own_dflash_and_cflash(screen: FpkeScreen) -> tuple[bytes | None, bytes | None]:
    if screen.document.working_dflash_bytes is not None:
        return screen.document.working_dflash_bytes, screen.document.cflash_bytes
    df_path = screen.document.files.get("dflash")
    if df_path is None or not df_path.is_file():
        return None, None
    cf_path = screen.document.files.get("cflash")
    cf_bytes = cf_path.read_bytes() if (cf_path is not None and cf_path.is_file()) else None
    return df_path.read_bytes(), cf_bytes


def export_immo_passport(screen: FpkeScreen) -> None:
    df_bytes, cf_bytes = screen._own_dflash_and_cflash()
    if df_bytes is None:
        return
    default_dir = screen.document.folder or Path.home()
    dest, _ = QFileDialog.getSaveFileName(
        screen,
        tr("ui.cluster.files.export_immo_passport_json"),
        str(default_dir / f"{screen.part_number}_immo_passport.json"),
        "JSON (*.json)",
    )
    if not dest:
        return
    out_path = Path(dest)
    try:
        check_cluster_export(screen, out_path)
        passport = screen._extract_immo_passport(df_bytes, cf_bytes)
        atomic_write(out_path, (json.dumps(passport, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
    except (OSError, TypeError, ValueError, RuntimeError) as exc:
        QMessageBox.warning(screen, tr("common.save_error"), str(exc))
        return
    screen.note.emit(tr("ui.cluster.files.immo_passport_saved_out_path", out_path=out_path))


def export_mqb_immo_file(screen: FpkeScreen) -> None:
    df_bytes, cf_bytes = screen._own_dflash_and_cflash()
    if df_bytes is None:
        return
    try:
        blob, parsed = export_mqb_immo_bin(df_bytes, cf_bytes)
    except Exception as exc:
        QMessageBox.warning(screen, tr("common.save_error"), str(exc))
        return
    vin = str((parsed.get("metadata") or {}).get("vin") or "").strip().upper()
    default_dir = screen.document.folder or Path.home()
    default_name = f"MQB-IMMO-{vin}.bin" if vin else f"MQB-IMMO-{screen.part_number}.bin"
    dest, _ = QFileDialog.getSaveFileName(
        screen,
        tr(
            "Сохранить иммо-дату приборки (189 Б для VVDI2 / Key Tool / Autel)",
            "Save Cluster Immo Data (189 B for VVDI2 / Key Tool / Autel)",
        ),
        str(default_dir / default_name),
        tr(
            "Иммо-дата MQB 189 Б — VVDI / Autel (*.bin);;Все файлы (*)",
            "MQB Immo Data 189 B — VVDI / Autel (*.bin);;All files (*)",
        ),
    )
    if not dest:
        return
    out_path = Path(dest)
    try:
        check_cluster_export(screen, out_path)
        atomic_write(out_path, blob)
    except (OSError, ValueError) as exc:
        QMessageBox.warning(screen, tr("common.save_error"), str(exc))
        return
    screen.note.emit(
        tr(
            f"Сохранена иммо-дата приборки (189 Б, VVDI / Autel): {out_path}",
            f"Saved cluster immo data (189 B, VVDI / Autel): {out_path}",
        )
    )


def compare_immo_with_file(screen: FpkeScreen, other_path: Path | None = None) -> None:
    df_a, cf_a = screen._own_dflash_and_cflash()
    if df_a is None:
        return
    if other_path is None and screen.transfer.donor_passport is not None:
        try:
            passport_a = screen._extract_immo_passport(df_a, cf_a)
            cmp_res = compare_fpke_immo_passports(screen.transfer.donor_passport, passport_a)
            txt = format_fpke_immo_comparison(cmp_res, screen.transfer.donor_passport, passport_a)
        except Exception as exc:
            QMessageBox.warning(screen, tr("ui.cluster.files.comparison_error"), str(exc))
            return
        screen.show_dialog(
            TextResultDialog(
                screen,
                tr("ui.cluster.files.immobilizer_passport_comparison"),
                txt,
                screen.part_number,
            )
        )
        return
    if other_path is None:
        picked, _ = QFileDialog.getOpenFileName(
            screen,
            tr("ui.cluster.files.select_second_dataflash_dump_immo_passport_json"),
            str(screen.document.folder.parent if screen.document.folder else Path.home()),
            "DataFlash / Immo JSON (*.bin *.json);;All files (*)",
        )
        if not picked:
            return
        other_path = Path(picked)
    try:
        passport_a = screen._extract_immo_passport(df_a, cf_a)
        if other_path.suffix.lower() == ".json":
            passport_b = read_immo_passport(other_path)
        else:
            raw_b = other_path.read_bytes()
            from contitool.core.kombi import (
                extract_kombi_immo_passport,
                is_kombi_dflash,
            )

            if is_mqb_immo_bin(raw_b):
                passport_b = extract_mqb_immo_passport(raw_b)
            elif is_kombi_dflash(raw_b):
                passport_b = extract_kombi_immo_passport(raw_b)
            else:
                sib_cf = detect_fpke_files([other_path.parent]).get("cflash")
                cf_b = sib_cf.read_bytes() if (sib_cf is not None and sib_cf.is_file()) else None
                passport_b = extract_fpke_immo_passport(raw_b, cf_b)
        cmp_res = compare_fpke_immo_passports(passport_a, passport_b)
        txt = format_fpke_immo_comparison(cmp_res, passport_a, passport_b)
    except Exception as exc:
        QMessageBox.warning(screen, tr("ui.cluster.files.comparison_error"), str(exc))
        return
    screen.show_dialog(
        TextResultDialog(
            screen,
            tr("ui.cluster.files.immobilizer_passport_comparison"),
            txt,
            screen.part_number,
        )
    )
