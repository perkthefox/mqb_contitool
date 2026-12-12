"""Local image commands and completion callbacks."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING, Any

from PySide6.QtWidgets import QFileDialog, QMessageBox

from contitool.core.ars4b import (
    apply_app_patch,
    extract_ars4b_odx_app_image,
    extract_ars4b_odx_db51_block,
    inspect_app_patch,
    is_ars4b_odx_or_frf_bytes,
    resolve_companion_db51_for_app_file,
    serialize_ars4b_db51_sidecar,
)
from contitool.gui.ars4b.actions.compat import call_ars4b
from contitool.gui.ars4b.reports import format_changes, format_inspection
from contitool.gui.dialogs.ars4b import Ars4bOdxPatchFlashDialog
from contitool.i18n import tr

if TYPE_CHECKING:
    from contitool.gui.screens.ars4b import Ars4bScreen


def choose_and_patch_flash_file(screen: Ars4bScreen) -> None:
    path = screen._pick_file(
        tr(
            "Выбрать контейнер .odx / .frf (или .bin) для патча и прошивки",
            "Select .odx / .frf container (or .bin) to patch and flash",
        ),
        tr(
            "Контейнеры и образы (*.odx *.frf *.bin);;Все файлы (*)",
            "Containers & firmware images (*.odx *.frf *.bin);;All Files (*)",
        ),
        str(screen.session.patch_source_path.parent)
        if screen.session.patch_source_path
        else (str(screen.session.app_image_path.parent) if screen.session.app_image_path else ""),
    )
    if path is None or not screen._validate_raw_binary_file(path):
        return
    screen.session.patch_source_path = path
    screen._render_page()
    screen._run_patch_and_flash_for_path(path)


def patch_and_flash_loaded_file(screen: Ars4bScreen) -> None:
    if screen.session.patch_source_path is None:
        return
    screen._run_patch_and_flash_for_path(screen.session.patch_source_path)


def patch_and_flash_selected_flash_image(screen: Ars4bScreen) -> None:
    if screen.session.app_image_path is None:
        return
    screen.session.patch_source_path = screen.session.app_image_path
    screen._run_patch_and_flash_for_path(screen.session.app_image_path)


def run_patch_and_flash_for_path(
    screen: Ars4bScreen, path: Path, *, patch_and_flash_image_task: Callable[..., Any]
) -> None:
    if not screen.require_connection():
        return
    cp_off = screen.options.cp_off
    suppress_cp_errors = screen.options.suppress_cp_errors
    swap_groups = screen._effective_swap_groups()
    if not cp_off and not suppress_cp_errors and swap_groups is None:
        QMessageBox.warning(
            screen,
            tr("Опции патча выключены", "No patch options selected"),
            tr(
                "Включите отключение защиты компонентов (CP OFF) и/или активацию SWaP.",
                "Enable Component Protection deactivation (CP OFF) and/or SWaP activation.",
            ),
        )
        return
    try:
        raw_src = path.read_bytes()
        is_cont = is_ars4b_odx_or_frf_bytes(raw_src)
        if is_cont:
            unpacked = extract_ars4b_odx_app_image(raw_src)
            app_preview = unpacked["app_image"]
            db51_blk = extract_ars4b_odx_db51_block(raw_src)
            odx_drv: bytes | None = unpacked["driver_image"]
            odx_chk: bytes | None = unpacked["check_payload"]
        else:
            app_preview = raw_src
            db51_blk = resolve_companion_db51_for_app_file(path, app_preview)
            odx_drv = None
            odx_chk = None
        insp = inspect_app_patch(app_preview)
    except (OSError, ValueError) as exc:
        QMessageBox.warning(screen, tr("Ошибка чтения файла", "File read error"), str(exc))
        return

    resolved = screen._resolve_driver_and_check(odx_driver=odx_drv, odx_check=odx_chk)
    if resolved is None:
        return
    driver, check, _driver_lbl = resolved
    sw_lbl = str((db51_blk or {}).get("sw_version") or insp.get("sw_profile") or "ARS4B")

    xcp_locked = bool(screen.session.status.get("xcp_gate_locked"))
    unlock_x_path: Path | None = None
    unlock_odx_bytes: bytes | None = None
    if xcp_locked:
        unlock_x_path = screen._pick_unlock_x_odx_path(start_hint=path)
        if unlock_x_path is None:
            return
        try:
            unlock_odx_bytes = unlock_x_path.read_bytes()
        except OSError as exc:
            QMessageBox.warning(screen, tr("Ошибка чтения X-ODX", "X-ODX read error"), str(exc))
            return

    if not screen.show_dialog(
        Ars4bOdxPatchFlashDialog(
            source_name=path.name,
            sw_label=f"SW {sw_lbl}",
            has_db51=db51_blk is not None,
            part_number=screen.part_number,
            cp_off=cp_off,
            swap_groups=swap_groups,
            suppress_cp_errors=suppress_cp_errors,
            unlock_x_name=unlock_x_path.name if unlock_x_path is not None else None,
            via_gateway=screen._via_gateway,
            parent=screen,
        )
    ):
        return

    port, iface, via_gw, gw_br, gw_ch = screen._snapshot_routing()
    s_dir = screen._ars4b_session_dir("ars4b_patch_flash", dumps=False)
    if s_dir is None:
        return
    bypass = screen.options.bypass_self_check
    unlock_first = unlock_odx_bytes is not None
    gen = screen._session_gen

    def task(rep: Any) -> dict[str, Any]:
        return call_ars4b(
            patch_and_flash_image_task,
            port,
            source_bytes=raw_src,
            unlock_odx_bytes=unlock_odx_bytes,
            unlock_first=unlock_first,
            db51_block=db51_blk,
            driver_image=driver if not is_cont else None,
            check_payload=check if not is_cont else None,
            cp_off=cp_off,
            swap_level=None if swap_groups is None else swap_groups[0],
            swap_groups=swap_groups,
            bypass_self_check=bypass,
            suppress_cp_errors=suppress_cp_errors,
            interface=iface,
            via_gateway=via_gw,
            gateway_bridge=gw_br,
            gateway_channel=gw_ch,
            session_dir=s_dir,
            reporter=rep,
        )

    screen.runner.run_task(
        tr(
            f"Патч CP/SWaP и прошивка {path.name}",
            f"Patching CP/SWaP and flashing {path.name}",
        ),
        task,
        on_success=lambda res, g=gen: _on_odx_patched_and_flashed(screen, res, source_path=path, expected_gen=g),
    )


def _on_odx_patched_and_flashed(
    screen,
    res: dict[str, Any],
    *,
    source_path: Path,
    expected_gen: int | None = None,
) -> None:
    if not screen._callback_valid(expected_gen):
        return
    screen.session.patch_report = dict(res.get("patch") or {})
    screen.session.last_flash_report = dict(res.get("flash") or {})
    if screen.session.status:
        screen.session.status["xcp_gate_locked"] = False
    cont_sw = str((res.get("container") or {}).get("sw_version") or "").strip()
    if cont_sw and screen.session.passport:
        screen.session.passport["sw_version"] = cont_sw
    patched = res.get("patched_file")
    if patched:
        screen.session.patched_image_path = Path(str(patched))
        screen.session.app_image_path = screen.session.patched_image_path
    screen.note.emit(
        tr(
            f"Образ {source_path.name} пропатчен и успешно прошит в радар.",
            f"Image {source_path.name} patched and flashed to the radar.",
        )
    )
    screen.refresh()
    screen.changed.emit()


def patch_selected_flash_image(screen: Ars4bScreen) -> None:
    if screen.session.app_image_path is None:
        return
    screen.session.patch_source_path = screen.session.app_image_path
    screen._cp_view = "file"
    screen.select("cp_keys")
    screen.action_apply_patch()


def inspect_patch(screen: Ars4bScreen) -> None:
    if screen.session.patch_source_path is None:
        return
    path = screen.session.patch_source_path
    gen = screen._session_gen

    def task(rep: Any) -> dict[str, Any]:
        rep.info(tr(f"Проверка патча в образе {path.name}", f"Inspecting the patch state in {path.name}"))
        app_bytes, _, _ = screen._load_app_bytes_from_file(path)
        return inspect_app_patch(app_bytes)

    screen.runner.run_task(
        tr("Проверка состояния патча в образе ARS4B", "Inspecting the ARS4B image patch state"),
        task,
        on_success=lambda res, g=gen: _on_patch_inspected(screen, res, expected_gen=g),
    )


def _on_patch_inspected(screen: Ars4bScreen, res: dict[str, Any], *, expected_gen: int | None = None) -> None:
    if not screen._callback_valid(expected_gen):
        return
    screen._show_text_dialog(
        tr("Отчёт: состояние патча", "Report: patch state"),
        format_inspection(res),
    )


def apply_patch(screen: Ars4bScreen) -> None:
    if screen.session.patch_source_path is None:
        return
    path = screen.session.patch_source_path
    default_out = path.with_name(f"{path.stem}_cp_swap.bin")
    out_str, _ = QFileDialog.getSaveFileName(
        screen,
        tr("Сохранить пропатченный образ", "Save the patched image"),
        str(default_out),
        tr("Бинарные образы (*.bin);;Все файлы (*)", "Binary images (*.bin);;All Files (*)"),
    )
    if not out_str:
        return
    out_path = Path(out_str)
    cp_off = screen.options.cp_off
    suppress_cp_errors = screen.options.suppress_cp_errors
    swap_groups = screen._effective_swap_groups()
    bypass = screen.options.bypass_self_check
    gen = screen._session_gen

    def task(rep: Any) -> dict[str, Any]:
        rep.info(tr(f"Патч образа {path.name}", f"Patching {path.name}"))
        raw_src = path.read_bytes()
        db51_blk = extract_ars4b_odx_db51_block(raw_src) if is_ars4b_odx_or_frf_bytes(raw_src) else None
        app_bytes, _, _ = screen._load_app_bytes_from_file(path)
        patched, report = apply_app_patch(
            app_bytes,
            cp_off=cp_off,
            swap_level=None if swap_groups is None else swap_groups[0],
            swap_groups=swap_groups,
            bypass_self_check=bypass,
            suppress_cp_errors=suppress_cp_errors,
        )
        if out_path.parent != Path(""):
            out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_bytes(patched)
        out = dict(report)
        out["source"] = str(path)
        out["output"] = str(out_path)
        out["bytes"] = len(patched)
        if db51_blk is not None:
            sidecar_path = out_path.with_name(out_path.name + ".db51.json")
            sidecar_path.write_text(
                json.dumps(serialize_ars4b_db51_sidecar(db51_blk), ensure_ascii=False, indent=2),
                encoding="utf-8",
            )
            out["db51_sidecar"] = str(sidecar_path)
        return out

    screen.runner.run_task(
        tr("Патч CP / SWaP в образе приложения ARS4B", "Patching CP / SWaP in the ARS4B application image"),
        task,
        on_success=lambda res, g=gen: _on_patch_applied(screen, res, expected_gen=g),
    )


def _on_patch_applied(screen: Ars4bScreen, res: dict[str, Any], *, expected_gen: int | None = None) -> None:
    if not screen._callback_valid(expected_gen):
        return
    screen.session.patch_report = dict(res)
    out = res.get("output")
    if out:
        screen.session.patched_image_path = Path(str(out))
        screen.session.app_image_path = screen.session.patched_image_path
        screen.note.emit(
            tr(
                f"Пропатченный образ сохранён: {screen.session.patched_image_path.name} — выбран для прошивки.",
                f"Patched image saved: {screen.session.patched_image_path.name} — selected for flashing.",
            )
        )
    screen._show_text_dialog(
        tr("Отчёт: патч CP / SWaP", "Report: CP / SWaP patch"),
        format_changes(res),
    )
    screen.refresh()
    screen.changed.emit()
