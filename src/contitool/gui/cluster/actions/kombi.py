"""Kombi-specific document loading and transfer of files to and from the worker."""

from __future__ import annotations

import contextlib
from collections.abc import Callable
import inspect
from pathlib import Path
from typing import TYPE_CHECKING, Any

from PySide6.QtCore import QTimer
from PySide6.QtWidgets import QFileDialog, QMessageBox
from shiboken6 import isValid as _qt_valid

from contitool.core.kombi import (
    KOMBI_DFLASH_POOL_SIZE,
    KOMBI_EEL_2210_LOGICAL_SIZE,
    KOMBI_EEL_2220_LOGICAL_SIZE,
    KOMBI_EEL_LOGICAL_SIZE,
    analyze_kombi_dflash,
    detect_kombi_files,
    is_kombi_dflash,
    normalize_kombi_dflash_input,
    summarize_kombi_dflash_changes,
)
from contitool.gui.cluster.actions.files import read_session_report
from contitool.gui.cluster.state import ClusterDocument
from contitool.gui.workspace import _remember_recent
from contitool.i18n import grouped_number, tr
from contitool.storage import new_session, unit_of_ident

if TYPE_CHECKING:
    from contitool.gui.screens.kombi import KombiScreen


def open_from_files(
    screen: KombiScreen,
    detected: dict[str, Path],
    *,
    folder: Path | None = None,
    source: str = "files",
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
        with contextlib.suppress(OSError):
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
                    if len(edit_raw) >= 0x40000 and len(edit_raw) == len(orig_cf_raw) and edit_raw != orig_cf_raw:
                        screen.document.working_cflash_path = edit_cf
                        screen.document.files["cflash"] = edit_cf
                        cf_raw = edit_raw
            screen._set_cflash_bytes(cf_raw)

    read_session_report(screen.document, detected.get("report"), via_gateway=via_gateway)

    df_file = detected.get("dflash") or detected.get("eel_logical")
    if df_file is not None and df_file.is_file():
        try:
            raw_in = df_file.read_bytes()
            df_raw = normalize_kombi_dflash_input(raw_in)
            screen.document.orig_dflash_path = df_file
            screen.document.orig_dflash_bytes = df_raw
            screen.document.working_dflash_path = df_file
            screen.document.working_dflash_bytes = df_raw
            edit_cand = df_file.parent / "ContiTool_edited" / "Dflash.bin"
            if edit_cand.is_file():
                with contextlib.suppress(Exception):
                    edit_raw = normalize_kombi_dflash_input(edit_cand.read_bytes())
                    if edit_raw != df_raw:
                        screen.document.working_dflash_path = edit_cand
                        screen.document.working_dflash_bytes = edit_raw
                        screen.document.files["dflash"] = edit_cand
            screen.document.dflash_info = analyze_kombi_dflash(
                screen.document.working_dflash_bytes, screen.document.cflash_bytes
            )
        except Exception as exc:
            screen.note.emit(tr("ui.cluster.kombi.kombi_dataflash_parse_error_exc", exc=exc))

    if screen.document.dflash_info is not None:
        screen._key = "secrets"
        screen.select("secrets")
    else:
        screen._key = "read"
        screen.select("read")

    screen.refresh()
    screen.changed.emit()


def read_cluster(screen: KombiScreen, *, task_fn: Callable[..., Any]) -> None:
    if screen.runner.is_busy or not screen.require_connection():
        return
    gen = screen._session_gen
    port, iface = screen.conn.port, screen.conn.interface
    ident_list = list(screen.document.ident_items or [{"did": "F187", "value": screen.part_number}])
    try:
        sdir = new_session(
            screen.conn.out_dir,
            unit_of_ident(ident_list),
            "kombi_read",
            dumps=True,
        )
    except OSError as exc:
        QMessageBox.warning(screen, tr("common.session_directory_error"), str(exc))
        return
    read_cf = screen.options.cflash
    via_gw = screen.document.via_gateway
    hint_df = screen.document.working_dflash_bytes or screen.document.orig_dflash_bytes

    def task(rep: Any) -> dict[str, Any]:
        kwargs: dict[str, Any] = {
            "interface": iface,
            "session_dir": sdir,
            "read_cflash": read_cf,
            "ident": ident_list,
            "keep_open": not via_gw,
            "via_gateway": via_gw,
            "reporter": rep,
        }
        if hint_df is not None:
            with contextlib.suppress(TypeError, ValueError):
                sig = inspect.signature(task_fn)
                if "dflash_for_sl7" in sig.parameters or any(
                    p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()
                ):
                    kwargs["dflash_for_sl7"] = hint_df
        return task_fn(port, **kwargs)

    def done(res: dict[str, Any]) -> None:
        if not _qt_valid(screen) or not screen.document.is_open or screen._session_gen != gen:
            return
        out_folder = Path(str(res.get("session_dir", sdir)))
        detected = detect_kombi_files([out_folder])
        screen.open_from_files(
            detected,
            folder=out_folder,
            source="can",
            via_gateway=via_gw,
            gateway_bridge=False,
            gateway_channel=screen.document.gateway_channel,
        )

    screen.runner.run_task(
        tr("ui.cluster.kombi.reading_kombi_dataflash_sl_7"),
        task,
        on_success=lambda res: QTimer.singleShot(0, lambda r=res: done(r)),
    )


def write_dflash_to_ecu(screen: KombiScreen, *, confirm: bool = True, task_fn: Callable[..., Any]) -> None:
    if screen.runner.is_busy:
        return
    if screen._page_commit_fn is not None and not screen._page_commit_fn(True):
        return
    cand_bytes, _cf_bytes = screen._own_dflash_and_cflash()
    if cand_bytes is None:
        QMessageBox.information(
            screen,
            tr("common.no_dataflash_loaded"),
            tr("ui.cluster.kombi.read_kombi_cluster_open_dataflash_dump_first"),
        )
        return

    orig_bytes = screen.document.orig_dflash_bytes if screen.document.orig_dflash_bytes is not None else cand_bytes
    chg = summarize_kombi_dflash_changes(orig_bytes, cand_bytes)
    if not screen.require_connection():
        return
    if screen._write_blocked():
        return
    iface = screen.conn.interface or "slcan"

    if confirm:
        tot_ids = int(((screen.document.dflash_info or {}).get("pool") or {}).get("total_ids", 132) or 132)
        bullets = "\n".join(f"  • {line}" for line in (chg.get("lines") or []))
        if not bullets:
            bullets = tr("ui.cluster.kombi.rewrite_modified_eel_dataflash_blocks_sl_7")
        prompt_txt = tr(
            "ui.cluster.kombi.write_following_changes_kombi_cluster_part_number",
            part_number=screen.part_number,
            bullets=bullets,
            tot_ids=tot_ids,
        )
        ans = QMessageBox.question(
            screen,
            tr("ui.cluster.kombi.write_kombi_cluster_sl_7"),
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
            "kombi_write",
            dumps=True,
        )
    except OSError as exc:
        QMessageBox.warning(screen, tr("common.session_directory_error"), str(exc))
        return

    via_gw = screen.document.via_gateway

    def task(rep: Any) -> dict[str, Any]:
        return task_fn(
            port,
            cand_bytes,
            interface=iface,
            base_dflash=orig_bytes,
            session_dir=sdir,
            wake_seconds=screen.options.wake_seconds,
            reset_after=True,
            keep_open=not via_gw,
            via_gateway=via_gw,
            reporter=rep,
        )

    screen.runner.run_task(
        tr("ui.cluster.kombi.writing_changes_kombi_sl_7"),
        task,
        on_success=lambda res: QTimer.singleShot(
            0, lambda r=res: screen._adopt_written_session(r, sdir, expected_gen=gen)
        ),
    )


def restore_dflash_from_file(
    screen: KombiScreen, path: Path | None = None, *, confirm: bool = True, task_fn: Callable[..., Any]
) -> None:
    if screen.runner.is_busy:
        return
    if path is None:
        picked, _ = QFileDialog.getOpenFileName(
            screen,
            tr("ui.cluster.kombi.select_kombi_dataflash_backup_dflash_bin_eellogical"),
            str(screen.document.folder.parent if screen.document.folder else screen.conn.out_dir),
            "Kombi DataFlash (*.bin);;All files (*)",
        )
        if not picked:
            return
        path = Path(picked)

    try:
        raw = path.read_bytes()
    except OSError as exc:
        QMessageBox.warning(screen, tr("common.file_read_error"), str(exc))
        return
    if not is_kombi_dflash(raw):
        QMessageBox.warning(
            screen,
            tr("ui.cluster.kombi.invalid_kombi_dataflash_file"),
            tr(
                "ui.cluster.kombi.file_path_name_raw_count_b_not",
                path_name=path.name,
                raw_count=len(raw),
                kombi_dflash_pool_size=grouped_number(KOMBI_DFLASH_POOL_SIZE),
                kombi_eel_logical_size=grouped_number(KOMBI_EEL_LOGICAL_SIZE),
                kombi_eel_2220_logical_size=grouped_number(KOMBI_EEL_2220_LOGICAL_SIZE),
                kombi_eel_2210_logical_size=grouped_number(KOMBI_EEL_2210_LOGICAL_SIZE),
            ),
        )
        return

    if not screen.require_connection():
        return
    if screen._write_blocked():
        return
    iface = screen.conn.interface or "slcan"

    if confirm:
        prompt_txt = tr(
            "ui.cluster.kombi.write_dataflash_backup_path_name_kombi_cluster",
            path_name=path.name,
            part_number=screen.part_number,
        )
        ans = QMessageBox.question(
            screen,
            tr("ui.cluster.kombi.write_kombi_dataflash_backup"),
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
            "kombi_restore",
            dumps=True,
        )
    except OSError as exc:
        QMessageBox.warning(screen, tr("common.session_directory_error"), str(exc))
        return

    via_gw = screen.document.via_gateway

    def task(rep: Any) -> dict[str, Any]:
        return task_fn(
            port,
            raw,
            interface=iface,
            base_dflash=None,
            session_dir=sdir,
            wake_seconds=screen.options.wake_seconds,
            reset_after=True,
            keep_open=not via_gw,
            via_gateway=via_gw,
            reporter=rep,
        )

    screen.runner.run_task(
        tr("ui.cluster.kombi.writing_dataflash_backup_kombi_sl_7"),
        task,
        on_success=lambda res: QTimer.singleShot(
            0, lambda r=res: screen._adopt_written_session(r, sdir, expected_gen=gen)
        ),
    )
