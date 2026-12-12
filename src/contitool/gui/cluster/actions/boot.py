"""Cluster boot page commands and local output files."""

from __future__ import annotations

import contextlib
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any

from PySide6.QtCore import QTimer
from PySide6.QtWidgets import QFileDialog, QMessageBox
from shiboken6 import isValid as _qt_valid

from contitool.can.fpke import atomic_write
from contitool.core.crypto import (
    generate_rsa1024_e3_keypair,
    load_rsa1024_key_material,
    save_rsa1024_keypair_bundle,
)
from contitool.core.fpke import (
    analyze_fpke_cflash_bootloader,
    analyze_fpke_dflash,
    apply_fpke_cflash_rsa_patch,
    apply_fpke_dflash_fbl_rsa_key,
    sign_fpke_odx_datablock,
)
from contitool.gui.dialogs.cluster import _FpkeOdxSignDialog
from contitool.gui.widgets.page import TextResultDialog
from contitool.i18n import tr

if TYPE_CHECKING:
    from contitool.gui.screens.fpke import FpkeScreen


def generate_and_embed_fbl_rsa_key(screen: FpkeScreen) -> None:
    """Generate a new RSA-1024 (e=3) keypair, save key bundle, and embed its public modulus into DataFlash 0xFF20ED00."""
    df_bytes, _ = screen._own_dflash_and_cflash()
    if df_bytes is None or screen.runner.is_busy:
        return
    gen = screen._session_gen
    bundle_dir = (screen.document.folder or Path.cwd()) / "ContiTool_keys"
    stamp = time.strftime("%Y%m%d_%H%M%S")
    bundle_path = bundle_dir / f"fpke_fbl_{stamp}.json"
    idx = 1
    while bundle_path.exists():
        bundle_path = bundle_dir / f"fpke_fbl_{stamp}_{idx}.json"
        idx += 1

    def task(rep: Any) -> tuple[bytes, Path, str]:
        kp = generate_rsa1024_e3_keypair(reporter=rep)
        for p in save_rsa1024_keypair_bundle(bundle_path, kp):
            rep.success(tr(f"Ключ сохранён: {p}", f"Key saved: {p}"))
        modulus = bytes.fromhex(kp["n_hex"])
        patched_df = apply_fpke_dflash_fbl_rsa_key(df_bytes, modulus, input_little_endian=False)
        return patched_df, bundle_path, modulus.hex().upper()

    def done(res: tuple[bytes, Path, str]) -> None:
        if not (_qt_valid(screen) and screen.document.is_open and screen._session_gen == gen):
            return
        patched_df, saved_path, mod_be_hex = res
        screen.document.fbl_key_file = saved_path
        screen._commit_dflash_bytes(
            patched_df,
            tr(
                f"Свой ключ FBL RSA-1024 вшит в DataFlash (0xFF20ED00, N={mod_be_hex[:12]}…). Пара ключей: {saved_path}",
                f"Custom FBL RSA-1024 key embedded in DataFlash (0xFF20ED00, N={mod_be_hex[:12]}…). Keypair: {saved_path}",
            ),
        )

    screen.runner.run_task(
        tr("Генерация и вшивание ключа FBL RSA-1024 (e=3)", "Generating & embedding FBL RSA-1024 (e=3) key"),
        task,
        on_success=done,
    )


def embed_fbl_rsa_key_from_file(screen: FpkeScreen, path: Path | str | None = None) -> None:
    """Load an RSA-1024 (e=3) key from `.json`, `.pem`, `.bin`, or hex string and embed it into DataFlash `0xFF20ED00`."""
    df_bytes, _ = screen._own_dflash_and_cflash()
    if df_bytes is None:
        return
    if path is None:
        default_dir = (
            (screen.document.folder / "ContiTool_keys")
            if (screen.document.folder and (screen.document.folder / "ContiTool_keys").is_dir())
            else (screen.document.folder or Path.home())
        )
        picked, _ = QFileDialog.getOpenFileName(
            screen,
            tr("Выберите файл ключа RSA-1024 (e = 3)", "Select RSA-1024 (e = 3) key file"),
            str(default_dir),
            "RSA-1024 Key (*.json *.pem *.bin);;All files (*)",
        )
        if not picked:
            return
        path = Path(picked)
    try:
        modulus, d_int = load_rsa1024_key_material(path)
        patched_df = apply_fpke_dflash_fbl_rsa_key(df_bytes, modulus, input_little_endian=False)
    except Exception as exc:
        QMessageBox.warning(
            screen,
            tr("Ошибка загрузки ключа RSA-1024", "RSA-1024 key load error"),
            str(exc),
        )
        return
    if d_int is not None and isinstance(path, (Path, str)) and Path(path).is_file():
        screen.document.fbl_key_file = Path(path)
    screen._commit_dflash_bytes(
        patched_df,
        tr(
            f"Ключ FBL RSA-1024 вшит в DataFlash (0xFF20ED00, N={modulus.hex().upper()[:12]}…).",
            f"FBL RSA-1024 key embedded into DataFlash (0xFF20ED00, N={modulus.hex().upper()[:12]}…).",
        ),
    )


def sign_odx_datablock(screen: FpkeScreen) -> None:
    """Open a dialog to sign an FPK_E ODX `<FLASHDATA>` block with a private RSA-1024 (`e = 3`) key."""
    if screen.runner.is_busy:
        return
    gen = screen._session_gen
    dlg = _FpkeOdxSignDialog(
        key_path=screen.document.fbl_key_file,
        default_dir=screen.document.folder or Path.home(),
        parent=screen,
    )
    if not screen.show_dialog(dlg):
        return
    key_path = dlg.key_path
    data_path = dlg.data_path
    start_addr = dlg.source_start_address
    usize = dlg.uncompressed_size
    if key_path is None or data_path is None or start_addr is None or usize is None:
        return

    def task(_rep: Any) -> bytes:
        modulus, d_int = load_rsa1024_key_material(key_path)
        if d_int is None:
            raise ValueError(
                tr(
                    "В выбранном файле нет приватной части ключа RSA-1024 — подписать блок невозможно.",
                    "The selected key file has no private RSA-1024 component — cannot sign.",
                )
            )
        return sign_fpke_odx_datablock(
            data_path.read_bytes(),
            source_start_address=start_addr,
            uncompressed_size=usize,
            n_bytes=modulus,
            d_int=d_int,
        )

    def done(sig: bytes) -> None:
        if not (_qt_valid(screen) and screen.document.is_open and screen._session_gen == gen):
            return
        screen.document.fbl_key_file = key_path
        screen.show_dialog(
            TextResultDialog(
                screen,
                tr("Подпись блока ODX FPK_E", "FPK_E ODX datablock signature"),
                f'<FW-SIGNATURE TYPE="A_BYTEFIELD">{sig.hex().upper()}</FW-SIGNATURE>',
                tr(
                    f"Блок {data_path.name} (addr=0x{start_addr:08X}, usize=0x{usize:X}) — вставьте строку в .odx.",
                    f"Block {data_path.name} (addr=0x{start_addr:08X}, usize=0x{usize:X}) — paste into .odx.",
                ),
            )
        )

    # runner is still busy inside on_success: defer modal dialog until idle
    screen.runner.run_task(
        tr("Подпись блока ODX FPK_E (RSA-1024, e=3)", "Signing FPK_E ODX datablock (RSA-1024, e=3)"),
        task,
        on_success=lambda sig: QTimer.singleShot(0, lambda s=sig: done(s)),
    )


def restore_stock_fbl_rsa_key(screen: FpkeScreen) -> None:
    """Restore the stock VAG FBL RSA-1024 public modulus in DataFlash `0xFF20ED00`."""
    df_bytes, _ = screen._own_dflash_and_cflash()
    if df_bytes is None:
        return
    patched_df = apply_fpke_dflash_fbl_rsa_key(df_bytes, restore_stock=True)
    screen._commit_dflash_bytes(
        patched_df,
        tr(
            "Возвращён заводской ключ VAG FBL RSA-1024 в DataFlash (0xFF20ED00).",
            "Restored factory VAG FBL RSA-1024 key in DataFlash (0xFF20ED00).",
        ),
    )


def load_cflash_from_file(screen: FpkeScreen, path: Path | None = None) -> None:
    """Load a 2 MB `Cflash.bin` image from disk for `BOLO` bootloader analysis and patching."""
    if path is None:
        picked, _ = QFileDialog.getOpenFileName(
            screen,
            tr("Выберите дамп CodeFlash (Cflash.bin, 2 МБ)", "Select CodeFlash dump (Cflash.bin, 2 MB)"),
            str(screen.document.folder or Path.home()),
            "CodeFlash (*.bin);;All files (*)",
        )
        if not picked:
            return
        path = Path(picked)
    try:
        raw = path.read_bytes()
        b_info = analyze_fpke_cflash_bootloader(raw)
    except Exception as exc:
        QMessageBox.warning(
            screen,
            tr("Некорректный файл CodeFlash", "Invalid CodeFlash file"),
            str(exc),
        )
        return
    screen.document.orig_cflash_path = path
    screen.document.orig_cflash_bytes = raw
    screen.document.working_cflash_path = path
    screen.document.cflash_dirty = False
    screen._set_cflash_bytes(raw, precomputed_info=b_info)
    screen.document.files["cflash"] = path
    if screen.document.working_dflash_bytes is not None:
        screen.document.dflash_info = analyze_fpke_dflash(
            screen.document.working_dflash_bytes, screen.document.cflash_bytes
        )
    screen.refresh()
    screen.changed.emit()
    screen.note.emit(
        tr(
            f"Загружен CodeFlash: BOLO {b_info['bolo_version']} ({path.name})",
            f"Loaded CodeFlash: BOLO {b_info['bolo_version']} ({path.name})",
        )
    )


def apply_cflash_engineering_bootloader(screen: FpkeScreen, *, restore_stock: bool = False) -> None:
    """Patch (or restore) `BOLO` `.LoaderRAMCOPY` RSA verification in `Cflash.bin` and update `.MemCheckCrcTblApp[0]`."""
    if screen.document.cflash_bytes is None:
        return
    try:
        patched_cf, after_info = apply_fpke_cflash_rsa_patch(
            screen.document.cflash_bytes, restore_stock=restore_stock
        )
    except Exception as exc:
        QMessageBox.warning(
            screen,
            tr("Ошибка патча загрузчика BOLO", "BOLO bootloader patch error"),
            str(exc),
        )
        return

    out_path: Path | None = None
    needs_save_prompt = False
    reverted_to_orig = (
        screen.document.orig_cflash_bytes is not None and patched_cf == screen.document.orig_cflash_bytes
    )
    if reverted_to_orig:
        old_work = screen.document.working_cflash_path
        if (
            old_work is not None
            and old_work != screen.document.orig_cflash_path
            and old_work.parent.name == "ContiTool_edited"
        ):
            with contextlib.suppress(OSError):
                old_work.unlink()
        screen.document.working_cflash_path = screen.document.orig_cflash_path
        screen.document.cflash_dirty = False
        if screen.document.orig_cflash_path is not None:
            screen.document.files["cflash"] = screen.document.orig_cflash_path
            out_path = screen.document.orig_cflash_path
    elif screen.document.folder is not None and screen.document.folder.is_dir():
        edit_dir = screen.document.folder / "ContiTool_edited"
        base_cf = screen.document.orig_cflash_path or screen.document.files.get("cflash")
        out_name = base_cf.name if base_cf is not None else "Cflash.bin"
        out_path = edit_dir / out_name
        try:
            atomic_write(out_path, patched_cf)
        except OSError as exc:
            QMessageBox.warning(
                screen,
                tr("Ошибка сохранения Cflash.bin", "Failed to save Cflash.bin"),
                str(exc),
            )
            return
        screen.document.working_cflash_path = out_path
        screen.document.files["cflash"] = out_path
        screen.document.cflash_dirty = False
    else:
        screen.document.cflash_dirty = True
        needs_save_prompt = True

    screen._set_cflash_bytes(patched_cf, precomputed_info=after_info)
    screen.refresh()
    screen.changed.emit()
    if needs_save_prompt:
        saved = screen.save_cflash_as()
        if saved is not None:
            out_path = saved
    crc_str = after_info["memcheck_bolo_entry"]["stored_crc"]
    offs_str = ", ".join(after_info["patch_cflash_offsets"])
    if restore_stock:
        msg = tr(
            f"Заводской загрузчик BOLO {after_info['bolo_version']} восстановлен ({offs_str}; CRC-32 @ 0x03138C = {crc_str})"
            + (f": {out_path}" if out_path else ""),
            f"Factory bootloader BOLO {after_info['bolo_version']} restored ({offs_str}; CRC-32 @ 0x03138C = {crc_str})"
            + (f": {out_path}" if out_path else ""),
        )
    else:
        msg = tr(
            f"Инженерный загрузчик BOLO {after_info['bolo_version']} (RSA-Free) пропатчен ({offs_str}; CRC-32 @ 0x03138C = {crc_str})"
            + (f": {out_path}" if out_path else ""),
            f"Engineering bootloader BOLO {after_info['bolo_version']} (RSA-Free) patched ({offs_str}; CRC-32 @ 0x03138C = {crc_str})"
            + (f": {out_path}" if out_path else ""),
        )
    screen.note.emit(msg)


def save_cflash_as(screen: FpkeScreen) -> Path | None:
    """Export the current working `Cflash.bin` image to a user-chosen file."""
    if screen.document.cflash_bytes is None:
        return None
    default_dir = screen.document.folder or (
        screen.document.orig_cflash_path.parent if screen.document.orig_cflash_path else Path.home()
    )
    state = (screen.document.cflash_boot_info or {}).get("state")
    if state == "engineering":
        suffix = "Cflash_engineering.bin"
    elif state == "stock":
        suffix = "Cflash_stock.bin"
    else:
        suffix = "Cflash_opened.bin"
    dest, _ = QFileDialog.getSaveFileName(
        screen,
        tr("Сохранить дамп CodeFlash (2 МБ)", "Save CodeFlash dump (2 MB)"),
        str(default_dir / f"{screen.part_number}_{suffix}"),
        "CodeFlash 2 MB (*.bin);;All files (*)",
    )
    if not dest:
        return None
    out_path = Path(dest)
    try:
        atomic_write(out_path, screen.document.cflash_bytes)
    except OSError as exc:
        QMessageBox.warning(
            screen,
            tr("Ошибка сохранения Cflash.bin", "Failed to save Cflash.bin"),
            str(exc),
        )
        return None
    screen.document.cflash_dirty = False
    if screen.document.folder is None:
        screen.document.working_cflash_path = out_path
        screen.document.files["cflash"] = out_path
    screen.note.emit(tr(f"Дамп CodeFlash сохранён: {out_path}", f"CodeFlash dump saved: {out_path}"))
    return out_path
