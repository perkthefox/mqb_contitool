"""Cluster read and write commands and adoption of finished work."""

from __future__ import annotations

import contextlib
from pathlib import Path
from typing import TYPE_CHECKING, Any

from PySide6.QtCore import QTimer
from PySide6.QtWidgets import QFileDialog, QMessageBox
from shiboken6 import isValid as _qt_valid

from contitool.can.fpke import (
    can_fpke_full_read,
    can_fpke_read_region,
    can_fpke_write_dflash,
    fpke_infer_backup_sw_profile,
)
from contitool.core.fpke import (
    analyze_fpke_extra_area,
    detect_fpke_files,
    fpke_extract_dflash_ident,
    is_fpke_dflash,
    summarize_fpke_dflash_changes,
)
from contitool.i18n import tr
from contitool.storage import new_session, unit_of_ident

if TYPE_CHECKING:
    from contitool.gui.screens.fpke import FpkeScreen


def run_full_read(screen: FpkeScreen) -> None:
    if screen.runner.is_busy or not screen.require_connection():
        return
    gen = screen._session_gen
    port, iface = screen.conn.port, screen.conn.interface
    ident_list = list(screen.document.ident_items or [{"did": "F187", "value": screen.part_number}])
    try:
        sdir = new_session(
            screen.conn.out_dir,
            unit_of_ident(ident_list),
            "fpke_read",
            dumps=True,
        )
    except OSError as exc:
        QMessageBox.warning(screen, tr("Ошибка создания папки сессии", "Session directory error"), str(exc))
        return
    use_stream = screen.options.stream
    read_uf = screen.options.uflash
    read_bf = screen.options.bflash
    read_cf = screen.options.cflash

    via_gw = screen.document.via_gateway
    gw_bridge = screen.document.gateway_bridge
    gw_ch = screen.document.gateway_channel
    rec_prof = screen.document.recovery_sw_profile

    def task(rep: Any) -> dict[str, Any]:
        return can_fpke_full_read(
            port,
            interface=iface,
            session_dir=sdir,
            use_stream=use_stream,
            read_uflash=read_uf,
            read_bflash=read_bf,
            read_cflash=read_cf,
            ident=ident_list,
            sw_profile=rec_prof,
            keep_open=not via_gw,
            via_gateway=via_gw,
            gateway_bridge=gw_bridge,
            gateway_channel=gw_ch,
            reporter=rep,
        )

    def done(res: dict[str, Any]) -> None:
        if not _qt_valid(screen) or not screen.document.is_open or screen._session_gen != gen:
            return
        out_folder = Path(str(res.get("session_dir", sdir)))
        detected = detect_fpke_files([out_folder])
        screen.document.idauth_info = res.get("idauth")
        screen.open_from_files(
            detected,
            folder=out_folder,
            source="can",
            via_gateway=via_gw,
            gateway_bridge=gw_bridge,
            gateway_channel=gw_ch,
        )

    screen.runner.run_task(
        tr("Чтение памяти блока", "Reading the ECU memory"),
        task,
        on_success=lambda res: QTimer.singleShot(0, lambda r=res: done(r)),
    )


def run_region_read(screen: FpkeScreen, mode: str, *, use_stream: bool = False) -> None:
    if screen.runner.is_busy or not screen.require_connection():
        return
    gen = screen._session_gen
    port, iface = screen.conn.port, screen.conn.interface
    try:
        sdir = new_session(
            screen.conn.out_dir,
            unit_of_ident(screen.document.ident_items or [{"did": "F187", "value": screen.part_number}]),
            f"fpke_{mode}",
            dumps=True,
        )
    except OSError as exc:
        QMessageBox.warning(screen, tr("Ошибка создания папки сессии", "Session directory error"), str(exc))
        return
    via_gw = screen.document.via_gateway
    gw_bridge = screen.document.gateway_bridge
    gw_ch = screen.document.gateway_channel
    rec_prof = screen.document.recovery_sw_profile

    def task(rep: Any) -> dict[str, Any]:
        return can_fpke_read_region(
            port,
            mode=mode,
            interface=iface,
            session_dir=sdir,
            use_stream=use_stream,
            blank_check_dflash=(mode == "dflash"),
            sw_profile=rec_prof,
            keep_open=not via_gw,
            via_gateway=via_gw,
            gateway_bridge=gw_bridge,
            gateway_channel=gw_ch,
            reporter=rep,
        )

    def done(res: dict[str, Any]) -> None:
        if not _qt_valid(screen) or not screen.document.is_open or screen._session_gen != gen:
            return
        out_folder = Path(str(res.get("session_dir", sdir)))
        detected = detect_fpke_files([out_folder])
        merged = dict(screen.document.files)
        merged.update(detected)
        screen.open_from_files(
            merged,
            folder=out_folder,
            source="can",
            via_gateway=via_gw,
            gateway_bridge=gw_bridge,
            gateway_channel=gw_ch,
        )

    screen.runner.run_task(
        tr(f"Чтение области {mode.upper()}", f"Reading {mode.upper()} area"),
        task,
        on_success=lambda res: QTimer.singleShot(0, lambda r=res: done(r)),
    )


def adopt_written_session(
    screen,
    res: dict[str, Any],
    fallback_dir: Path,
    *,
    expected_gen: int | None = None,
) -> None:
    if not _qt_valid(screen) or not screen.document.is_open:
        return
    if expected_gen is not None and screen._session_gen != expected_gen:
        return
    old_work = screen.document.working_dflash_path
    if (
        old_work is not None
        and old_work != screen.document.orig_dflash_path
        and old_work.parent.name == "ContiTool_edited"
    ):
        with contextlib.suppress(OSError):
            old_work.unlink()
    out_folder = Path(str(res.get("session_dir", fallback_dir)))
    rb_path = out_folder / "Dflash.bin"
    if not rb_path.is_file():
        rb_path = out_folder / "Dflash_readback.bin"
    if rb_path.is_file():
        rb_bytes = rb_path.read_bytes()
        screen.document.orig_dflash_path = rb_path
        screen.document.orig_dflash_bytes = rb_bytes
        screen.document.working_dflash_path = rb_path
        screen.document.working_dflash_bytes = rb_bytes
        screen.document.files["dflash"] = rb_path
        screen.document.dflash_info = screen._analyze_dflash(rb_bytes, screen.document.cflash_bytes)
    lg_path = out_folder / "EelLogical.bin"
    if lg_path.is_file():
        screen.document.files["eel_logical"] = lg_path
    ex_path = out_folder / "ExtraArea.bin"
    if ex_path.is_file():
        ex_bytes = ex_path.read_bytes()
        screen.document.extra_raw = ex_bytes
        screen.document.extra_info = analyze_fpke_extra_area(ex_bytes)
        screen.document.files["extra"] = ex_path
    if isinstance(res.get("idauth"), dict):
        screen.document.idauth_info = res["idauth"]
    new_ident = res.get("ident")
    if isinstance(new_ident, list) and new_ident:
        by_did = {it.get("did"): dict(it) for it in screen.document.ident_items if it.get("did")}
        for it in new_ident:
            if isinstance(it, dict) and it.get("did"):
                by_did[it["did"]] = dict(it)
        if screen.document.ident_items:
            seen: set[str] = set()
            merged_ident: list[dict[str, str]] = []
            for it in screen.document.ident_items:
                d = it.get("did", "")
                if d in by_did:
                    merged_ident.append(by_did[d])
                    seen.add(d)
            for d, it in by_did.items():
                if d and d not in seen:
                    merged_ident.append(it)
            screen.document.ident_items = merged_ident
        else:
            screen.document.ident_items = list(new_ident)
    screen.document.folder = out_folder
    screen.document.source = "can"
    screen.refresh()
    screen.changed.emit()
    blks = int(res.get("blocks_written", 0))
    erased = int(res.get("blocks_erased", 0))
    short_s = res.get("short_summary") or "DataFlash"
    screen.note.emit(
        tr(
            f"Запись в приборную панель завершена и проверена: {short_s} ({blks} бл., стёрто {erased}).",
            f"Cluster write completed & verified: {short_s} ({blks} blocks, erased {erased}).",
        )
    )


def write_dflash_to_ecu(screen: FpkeScreen, *, confirm: bool = True) -> None:
    """Commit any pending form edits on the current tab and write the working DataFlash to the cluster over CAN."""
    if screen.runner.is_busy:
        return
    if screen._page_commit_fn is not None and not screen._page_commit_fn(True):
        return
    cand_bytes, cf_bytes = screen._own_dflash_and_cflash()
    if cand_bytes is None:
        QMessageBox.information(
            screen,
            tr("Нет данных для записи", "No DataFlash loaded"),
            tr(
                "Сначала считайте приборную панель или откройте дамп DataFlash.",
                "Read the cluster or open a DataFlash dump first.",
            ),
        )
        return

    orig_bytes = screen.document.orig_dflash_bytes if screen.document.orig_dflash_bytes is not None else cand_bytes
    chg = summarize_fpke_dflash_changes(orig_bytes, cand_bytes, cf_bytes)
    full_rewrite = not bool(chg.get("changed"))

    if not screen.require_connection():
        return
    if screen._write_blocked():
        return
    iface = screen.conn.interface or "slcan"

    if confirm:
        bullets = "\n".join(f"  • {line}" for line in (chg.get("lines") or []))
        if not bullets:
            bullets = tr(
                "  • Полная перезапись текущего образа DataFlash (64 КБ)",
                "  • Full rewrite of current DataFlash image (64 KB)",
            )
        prompt_txt = tr(
            f"Записать следующие изменения в приборную панель {screen.part_number} по CAN?\n\n"
            f"{bullets}\n\n"
            "Перед записью ContiTool автоматически сохранит резервную копию текущего DataFlash "
            "(Dflash_before.bin), выполнит побайтовую проверку и перезапустит панель. "
            "Не отключайте питание +12 В до завершения.",
            f"Write the following changes to instrument cluster {screen.part_number} over CAN?\n\n"
            f"{bullets}\n\n"
            "ContiTool will automatically save a live DataFlash backup (Dflash_before.bin) before writing, "
            "verify every written block, and reboot the cluster. Keep +12 V power connected.",
        )
        ans = QMessageBox.question(
            screen,
            tr("Запись в приборную панель", "Write to instrument cluster"),
            prompt_txt,
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.Yes,
        )
        if ans != QMessageBox.StandardButton.Yes:
            return

    gen = screen._session_gen
    port = screen.conn.port
    ident_list = list(screen.document.ident_items or [{"did": "F187", "value": screen.part_number}])
    try:
        sdir = new_session(
            screen.conn.out_dir,
            unit_of_ident(ident_list),
            "fpke_write",
            dumps=True,
        )
    except OSError as exc:
        QMessageBox.warning(screen, tr("Ошибка создания папки сессии", "Session directory error"), str(exc))
        return

    via_gw = screen.document.via_gateway
    gw_bridge = screen.document.gateway_bridge
    gw_ch = screen.document.gateway_channel
    rec_prof = screen.document.recovery_sw_profile

    def task(rep: Any) -> dict[str, Any]:
        return can_fpke_write_dflash(
            port,
            cand_bytes,
            interface=iface,
            base_dflash=None if full_rewrite else orig_bytes,
            cflash_bytes=cf_bytes,
            session_dir=sdir,
            wake_seconds=screen.options.wake_seconds,
            full_rewrite=full_rewrite,
            reset_after=True,
            sw_profile=rec_prof,
            keep_open=not via_gw,
            via_gateway=via_gw,
            gateway_bridge=gw_bridge,
            gateway_channel=gw_ch,
            reporter=rep,
        )

    screen.runner.run_task(
        tr("Запись изменений в приборную панель", "Writing changes to instrument cluster"),
        task,
        on_success=lambda res: QTimer.singleShot(
            0, lambda r=res: screen._adopt_written_session(r, sdir, expected_gen=gen)
        ),
    )


def restore_dflash_from_file(screen: FpkeScreen, path: Path | None = None, *, confirm: bool = True) -> None:
    """Write a saved 64 KiB DataFlash backup file to the cluster over CAN (`full_rewrite=True`)."""
    if screen.runner.is_busy:
        return
    if path is None:
        picked, _ = QFileDialog.getOpenFileName(
            screen,
            tr(
                "Выберите бэкап DataFlash (64 КБ) для записи в приборную панель",
                "Select DataFlash backup (64 KB) to write to cluster",
            ),
            str(screen.document.folder.parent if screen.document.folder else screen.conn.out_dir),
            "DataFlash 64 KB (*.bin);;All files (*)",
        )
        if not picked:
            return
        path = Path(picked)

    try:
        raw = path.read_bytes()
    except OSError as exc:
        QMessageBox.warning(screen, tr("Ошибка чтения файла", "File read error"), str(exc))
        return
    from contitool.core.kombi import is_kombi_dflash

    if is_kombi_dflash(raw) or not is_fpke_dflash(raw):
        QMessageBox.warning(
            screen,
            tr("Некорректный файл DataFlash", "Invalid DataFlash file"),
            tr(
                f"Файл «{path.name}» ({len(raw)} Б) является дампом Kombi VDD (V850E2) и несовместим с FPK_E (RH850).",
                f"File “{path.name}” ({len(raw)} B) is a Kombi VDD (V850E2) dump and cannot be written to FPK_E (RH850).",
            )
            if is_kombi_dflash(raw)
            else tr(
                f"Файл «{path.name}» ({len(raw)} Б) не является валидным 64 КБ дампом DataFlash FPK_E.",
                f"File “{path.name}” ({len(raw)} B) is not a valid 64 KB FPK_E DataFlash dump.",
            ),
        )
        return

    if not screen.require_connection():
        return
    if screen._write_blocked():
        return
    iface = screen.conn.interface or "slcan"

    _, cf_bytes = screen._own_dflash_and_cflash()
    sib_cf = detect_fpke_files([path.parent]).get("cflash")
    if cf_bytes is None and sib_cf is not None and sib_cf.is_file():
        with contextlib.suppress(OSError):
            cf_bytes = sib_cf.read_bytes()
    df_ident = fpke_extract_dflash_ident(raw, cf_bytes)
    inferred_prof = screen.document.recovery_sw_profile or fpke_infer_backup_sw_profile(
        raw, path=path, cflash_bytes=cf_bytes
    )
    bak_pn = df_ident.get("f187") or df_ident.get("f191") or ""
    bak_sw = df_ident.get("f189") or ""
    if confirm:
        bak_summary_parts = [p for p in (bak_pn, (tr(f"ПО {bak_sw}", f"SW {bak_sw}") if bak_sw else "")) if p]
        if inferred_prof:
            bak_summary_parts.append(tr(f"профиль {inferred_prof}", f"profile {inferred_prof}"))
        bak_line = (
            tr(
                f"\nРаспознан бэкап: {' · '.join(bak_summary_parts)}.",
                f"\nRecognized backup: {' · '.join(bak_summary_parts)}.",
            )
            if bak_summary_parts
            else ""
        )
        prompt_txt = tr(
            f"Записать бэкап DataFlash из файла «{path.name}» ({path.parent.name}) в приборную панель {bak_pn or screen.part_number}?{bak_line}\n\n"
            "Перед записью текущий DataFlash панели будет автоматически сохранён в Dflash_before.bin.",
            f"Write DataFlash backup from “{path.name}” ({path.parent.name}) to cluster {bak_pn or screen.part_number}?{bak_line}\n\n"
            "The cluster's current DataFlash will be backed up to Dflash_before.bin before writing.",
        )
        ans = QMessageBox.question(
            screen,
            tr("Записать резервную копию DataFlash", "Write DataFlash backup"),
            prompt_txt,
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.Yes,
        )
        if ans != QMessageBox.StandardButton.Yes:
            return

    gen = screen._session_gen
    port = screen.conn.port
    ident_list = list(screen.document.ident_items or [{"did": "F187", "value": bak_pn or screen.part_number}])
    try:
        sdir = new_session(
            screen.conn.out_dir,
            unit_of_ident(ident_list),
            "fpke_restore",
            dumps=True,
        )
    except OSError as exc:
        QMessageBox.warning(screen, tr("Ошибка создания папки сессии", "Session directory error"), str(exc))
        return

    via_gw = screen.document.via_gateway
    gw_bridge = screen.document.gateway_bridge
    gw_ch = screen.document.gateway_channel
    rec_prof = screen.document.recovery_sw_profile
    backup_path = path

    def task(rep: Any) -> dict[str, Any]:
        return can_fpke_write_dflash(
            port,
            backup_path,
            interface=iface,
            base_dflash=None,
            cflash_bytes=cf_bytes,
            session_dir=sdir,
            wake_seconds=screen.options.wake_seconds,
            full_rewrite=True,
            reset_after=True,
            sw_profile=rec_prof,
            keep_open=not via_gw,
            via_gateway=via_gw,
            gateway_bridge=gw_bridge,
            gateway_channel=gw_ch,
            reporter=rep,
        )

    screen.runner.run_task(
        tr("Запись бэкапа DataFlash в приборную панель", "Writing DataFlash backup to cluster"),
        task,
        on_success=lambda res: QTimer.singleShot(
            0, lambda r=res: screen._adopt_written_session(r, sdir, expected_gen=gen)
        ),
    )
