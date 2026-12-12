"""Radar firmware commands and completion callbacks."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING, Any

from PySide6.QtWidgets import QMessageBox

from contitool.core.ars4b import is_ars4b_odx_or_frf_bytes, resolve_companion_db51_for_app_file
from contitool.gui.ars4b.actions.compat import call_ars4b
from contitool.gui.ars4b.reports import format_result
from contitool.gui.dialogs.ars4b import Ars4bAutoPatchDialog, Ars4bFlashDialog
from contitool.i18n import tr

if TYPE_CHECKING:
    from contitool.gui.screens.ars4b import Ars4bScreen


def read_patch_flash(screen: Ars4bScreen, *, read_patch_flash_task: Callable[..., Any]) -> None:
    if not screen.require_connection():
        return
    if bool(screen.session.status.get("xcp_gate_locked")):
        sw_now = str(
            screen.session.passport.get("sw_version") or screen.session.status.get("sw_profile") or "ARS4B"
        )
        ans = QMessageBox.question(
            screen,
            tr("Стоковое не-X ПО: используйте патч из ODX / FRF", "Stock non-X SW: use ODX / FRF patch & flash"),
            tr(
                f"На стоковой серийной (не-X) прошивке {sw_now} XCP закрыт заводом (0x2345), поэтому считать "
                "текущий Application из радара по CAN нельзя.\n\n"
                "Выбрать заводской файл .odx / .frf нужной серийной прошивки, чтобы программа автоматически "
                "открыла XCP через инженерный X-ODX и сразу прошила пропатченное серийное ПО (~2.5 мин)?",
                f"On stock series (non-X) firmware {sw_now}, XCP is factory-locked (0x2345), so the live "
                "Application cannot be dumped over CAN.\n\n"
                "Select a signed .odx / .frf container for the target series firmware so ContiTool can "
                "automatically unlock XCP via X-ODX and flash the patched series SW (~2.5 min)?",
            ),
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.Cancel,
            QMessageBox.StandardButton.Yes,
        )
        if ans == QMessageBox.StandardButton.Yes:
            screen.action_choose_and_patch_flash_file()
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
    resolved = screen._resolve_driver_and_check()
    if resolved is None:
        return
    driver, check, driver_label = resolved
    resume_dir = screen._peek_resume_dir("ars4b_auto", dumps=True, state_file="app_state.json")
    if not screen.show_dialog(
        Ars4bAutoPatchDialog(
            driver_name=driver_label,
            part_number=screen.part_number,
            cp_off=cp_off,
            swap_groups=swap_groups,
            suppress_cp_errors=suppress_cp_errors,
            resume_dir=resume_dir,
            via_gateway=screen._via_gateway,
            parent=screen,
        )
    ):
        return
    port, iface, via_gw, gw_br, gw_ch = screen._snapshot_routing()
    s_dir = screen._resume_session_dir("ars4b_auto", dumps=True, state_file="app_state.json")
    if s_dir is None:
        return
    with_dflash = screen.options.with_dflash
    bypass = screen.options.bypass_self_check
    gen = screen._session_gen

    def task(rep: Any) -> dict[str, Any]:
        return call_ars4b(
            read_patch_flash_task,
            port,
            driver_image=driver,
            check_payload=check,
            cp_off=cp_off,
            swap_level=None if swap_groups is None else swap_groups[0],
            swap_groups=swap_groups,
            bypass_self_check=bypass,
            suppress_cp_errors=suppress_cp_errors,
            with_dflash=with_dflash,
            interface=iface,
            via_gateway=via_gw,
            gateway_bridge=gw_br,
            gateway_channel=gw_ch,
            session_dir=s_dir,
            reporter=rep,
        )

    screen.runner.run_task(
        tr(
            "Чтение, патч CP/SWaP и прошивка радара ARS4B",
            "Reading, patching CP/SWaP, and flashing the ARS4B radar",
        ),
        task,
        on_success=lambda res, g=gen: _on_auto_patched(screen, res, expected_gen=g),
    )


def _on_auto_patched(screen: Ars4bScreen, res: dict[str, Any], *, expected_gen: int | None = None) -> None:
    if not screen._callback_valid(expected_gen):
        return
    screen.session.last_app_report = dict(res.get("read") or {})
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
    screen.note.emit(
        tr(
            "Приложение радара считано, пропатчено и записано.",
            "The radar application was read, patched, and flashed back.",
        )
    )
    screen._show_text_dialog(
        tr("Отчёт: деактивация CP и активация SWaP", "Report: CP deactivation & SWaP activation"),
        format_result(res),
    )
    screen.refresh()
    screen.changed.emit()


def flash_app(screen: Ars4bScreen, *, flash_app_task: Callable[..., Any]) -> None:
    if not screen.require_connection():
        return
    if screen.session.app_image_path is None:
        QMessageBox.warning(
            screen,
            tr("Образ не выбран", "Image not selected"),
            tr(
                "Выберите файл прошивки приложения (.bin, .odx или .frf) перед прошивкой.",
                "Select an application firmware file (.bin, .odx, or .frf) before flashing.",
            ),
        )
        return
    try:
        raw_file = screen.session.app_image_path.read_bytes()
        odx_container = raw_file if is_ars4b_odx_or_frf_bytes(raw_file) else None
        image, odx_drv, odx_chk = screen._load_app_bytes_from_file(screen.session.app_image_path)
        companion_db51 = (
            resolve_companion_db51_for_app_file(screen.session.app_image_path, image)
            if odx_container is None
            else None
        )
    except (OSError, ValueError) as exc:
        QMessageBox.warning(screen, tr("Ошибка чтения файла", "File read error"), str(exc))
        return
    if not image:
        QMessageBox.warning(
            screen,
            tr("Пустой образ", "Empty image"),
            tr("Файл образа приложения пуст.", "The application image file is empty."),
        )
        return
    resolved = screen._resolve_driver_and_check(odx_driver=odx_drv, odx_check=odx_chk)
    if resolved is None:
        return
    driver, check, driver_label = resolved

    if not screen.show_dialog(
        Ars4bFlashDialog(
            image_name=screen.session.app_image_path.name,
            image_bytes=len(image),
            driver_name=driver_label,
            part_number=screen.part_number,
            db51_name=str(companion_db51.get("name") or "DB_51FLASHDATA") if companion_db51 is not None else None,
            via_gateway=screen._via_gateway,
            parent=screen,
        )
    ):
        return

    port, iface, via_gw, gw_br, gw_ch = screen._snapshot_routing()
    s_dir = screen._ars4b_session_dir("ars4b_flash", dumps=False)
    if s_dir is None:
        return
    gen = screen._session_gen

    def task(rep: Any) -> dict[str, Any]:
        kw: dict[str, Any] = {
            "image": image,
            "driver_image": driver,
            "check_payload": check,
            "interface": iface,
            "via_gateway": via_gw,
            "gateway_bridge": gw_br,
            "gateway_channel": gw_ch,
            "session_dir": s_dir,
            "reporter": rep,
        }
        if odx_container is not None:
            kw["odx_container"] = odx_container
        elif companion_db51 is not None:
            kw["db51_block"] = companion_db51
        return call_ars4b(flash_app_task, port, **kw)

    screen.runner.run_task(
        tr("Прошивка приложения радара ARS4B", "Flashing the ARS4B radar application"),
        task,
        on_success=lambda res, g=gen: _on_flashed(screen, res, expected_gen=g),
    )


def _on_flashed(screen: Ars4bScreen, res: dict[str, Any], *, expected_gen: int | None = None) -> None:
    if not screen._callback_valid(expected_gen):
        return
    screen.session.last_flash_report = dict(res)
    screen.note.emit(tr("Приложение радара ARS4B прошито.", "The ARS4B radar application was flashed."))
    screen.refresh()
    screen.changed.emit()


def show_flash_result(screen: Ars4bScreen) -> None:
    if not screen.session.last_flash_report:
        return
    screen._show_json_dialog(
        tr("Отчёт: прошивка приложения", "Report: application flashing"),
        screen.session.last_flash_report,
    )
