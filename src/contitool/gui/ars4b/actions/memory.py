"""Radar memory and application reads and completion callbacks."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING, Any

from PySide6.QtWidgets import QMessageBox

from contitool.core.ars4b import ARS4B_APP_BASE
from contitool.gui.ars4b.actions.compat import call_ars4b
from contitool.gui.ars4b.reports import format_read
from contitool.gui.dialogs.ars4b import Ars4bUnlockXcpDialog
from contitool.gui.workspace import _remember_recent
from contitool.i18n import tr

if TYPE_CHECKING:
    from contitool.gui.screens.ars4b import Ars4bScreen


def read_region(screen: Ars4bScreen, region: str) -> None:
    screen.draft.region = region
    screen.draft.addr = ""
    screen.draft.len = ""
    screen.action_read_memory()


def read_memory(screen: Ars4bScreen, *, read_memory_task: Callable[..., Any]) -> None:
    if not screen.require_connection():
        return
    port, iface, via_gw, gw_br, gw_ch = screen._snapshot_routing()
    region = screen.draft.region or "dflash"
    address = _parse_hex_int(screen.draft.addr)
    length = _parse_hex_int(screen.draft.len)
    if (screen.draft.addr.strip() and address is None) or (screen.draft.len.strip() and length is None):
        QMessageBox.warning(
            screen,
            tr("Некорректное окно чтения", "Invalid read window"),
            tr(
                "Адрес и длина должны быть числами в HEX (например 0x00800000 и 0x10000).",
                "The address and length must be HEX numbers (e.g. 0x00800000 and 0x10000).",
            ),
        )
        return
    if (address is None) != (length is None):
        QMessageBox.warning(
            screen,
            tr("Некорректное окно чтения", "Invalid read window"),
            tr(
                "Адрес и длина задаются вместе: либо оба поля пустые, либо оба заполнены.",
                "Address and length go together: either leave both blank or fill both in.",
            ),
        )
        return
    overlaps_app = (
        region == "app"
        if (address is None or length is None)
        else not (address + length <= ARS4B_APP_BASE or address >= 0x01180000)
    )
    unlock_bytes: bytes | None = None
    if bool(screen.session.status.get("xcp_gate_locked")):
        if overlaps_app:
            _warn_locked_series_app_read(screen)
            return
        x_path = screen._pick_unlock_x_odx_path(
            start_hint=screen.session.patch_source_path or screen.session.app_image_path,
        )
        if x_path is None:
            return
        cur_sw = str(
            screen.session.passport.get("sw_version") or screen.session.status.get("sw_profile") or "ARS4B"
        )
        if not screen.show_dialog(
            Ars4bUnlockXcpDialog(
                unlock_x_name=x_path.name,
                current_sw=cur_sw,
                target_action_ru=f"чтение области «{region}»",
                target_action_en=f"reading memory region '{region}'",
                part_number=screen.part_number,
                via_gateway=screen._via_gateway,
                parent=screen,
            )
        ):
            return
        try:
            unlock_bytes = x_path.read_bytes()
        except OSError as exc:
            QMessageBox.warning(screen, tr("Ошибка чтения файла", "File read error"), str(exc))
            return

    s_dir = screen._ars4b_session_dir(f"ars4b_{region}", dumps=True)
    if s_dir is None:
        return
    via_vfbl = screen.draft.read_via_vfbl
    unlock_first = unlock_bytes is not None
    gen = screen._session_gen

    def task(rep: Any) -> dict[str, Any]:
        return call_ars4b(
            read_memory_task,
            port,
            region=region,
            address=address,
            length=length,
            via_vfbl=via_vfbl,
            unlock_odx_bytes=unlock_bytes,
            unlock_first=unlock_first,
            interface=iface,
            via_gateway=via_gw,
            gateway_bridge=gw_br,
            gateway_channel=gw_ch,
            session_dir=s_dir,
            reporter=rep,
        )

    screen.runner.run_task(
        tr(f"Чтение памяти радара ARS4B ({region})", f"Reading the ARS4B radar memory ({region})"),
        task,
        on_success=lambda res, g=gen: _on_memory_read(screen, res, expected_gen=g),
    )


def _on_memory_read(screen: Ars4bScreen, res: dict[str, Any], *, expected_gen: int | None = None) -> None:
    if not screen._callback_valid(expected_gen):
        return
    screen.session.last_mem_report = dict(res)
    if screen.session.status.get("xcp_gate_locked"):
        screen.session.status["xcp_gate_locked"] = False
    path = res.get("file")
    if path:
        p = Path(str(path))
        if p.is_file():
            _remember_recent(p.parent)
        screen.note.emit(tr(f"Дамп сохранён в: {p}", f"Dump saved to: {p}"))
    screen.refresh()
    screen.changed.emit()


def _parse_hex_int(raw: str) -> int | None:
    cleaned = "".join(str(raw or "").split()).replace("0x", "").replace("0X", "")
    if not cleaned:
        return None
    try:
        return int(cleaned, 16)
    except ValueError:
        return None


def _warn_locked_series_app_read(screen: Ars4bScreen) -> None:
    sw_now = str(screen.session.passport.get("sw_version") or screen.session.status.get("sw_profile") or "ARS4B")
    QMessageBox.information(
        screen,
        tr(
            "Стоковое серийное (не-X) ПО: чтение Application закрыто",
            "Stock series (non-X) SW: Application read is locked",
        ),
        tr(
            f"На стоковой серийной (не-X) прошивке {sw_now} XCP закрыт заводом (маркер 0x2345) одновременно и в "
            "приложении, и в загрузчике VFBL (FbL).\n\n"
            "• Прошивка инженерного X390.odx открывает XCP и позволяет считать ключи IKA/GFA и DataFlash (NvM), "
            "однако заменяет раздел Application (0x00FC0000) на X390 — поэтому считать оригинальный Application "
            "с непатченого серийного блока по CAN нельзя (берите его из заводского файла .odx / .frf).\n"
            "• Чтобы считать ключи IKA/GFA или DataFlash — нажмите «Открыть XCP через X-ODX и считать IKA/GFA…».\n"
            "• Чтобы пропатчить CP OFF + SWaP на серийном ПО — нажмите «Патч и прошивка из ODX / FRF…».",
            f"On stock series (non-X) firmware {sw_now}, XCP is factory-locked (marker 0x2345) in both the "
            "application and the VFBL (FbL) bootloader.\n\n"
            "• Flashing engineering X390.odx unlocks XCP so you can read IKA/GFA keys and DataFlash (NvM), "
            "but replaces Application (0x00FC0000) with X390 — so stock non-X Application cannot be dumped over "
            "CAN (unpack it from a signed .odx / .frf file instead).\n"
            "• To read IKA/GFA keys or DataFlash — click 'Unlock XCP via X-ODX & read IKA/GFA…'.\n"
            "• To patch CP OFF + SWaP onto series SW — click 'Patch & flash from ODX / FRF…'.",
        ),
    )


def read_app(screen: Ars4bScreen, *, with_dflash: bool | None = None, read_app_task: Callable[..., Any]) -> None:
    if not screen.require_connection():
        return
    if bool(screen.session.status.get("xcp_gate_locked")):
        _warn_locked_series_app_read(screen)
        return
    port, iface, via_gw, gw_br, gw_ch = screen._snapshot_routing()
    s_dir = screen._resume_session_dir("ars4b_app", dumps=True, state_file="app_state.json")
    if s_dir is None:
        return
    eff_dflash = screen.options.with_dflash if with_dflash is None else bool(with_dflash)
    via_vfbl = screen.draft.read_via_vfbl
    gen = screen._session_gen

    def task(rep: Any) -> dict[str, Any]:
        return call_ars4b(
            read_app_task,
            port,
            via_vfbl=via_vfbl,
            interface=iface,
            via_gateway=via_gw,
            gateway_bridge=gw_br,
            gateway_channel=gw_ch,
            session_dir=s_dir,
            with_dflash=eff_dflash,
            reporter=rep,
        )

    screen.runner.run_task(
        tr(
            "Чтение приложения и DataFlash радара ARS4B" if eff_dflash else "Чтение приложения радара ARS4B",
            "Reading the ARS4B radar application and DataFlash"
            if eff_dflash
            else "Reading the ARS4B radar application",
        ),
        task,
        on_success=lambda res, g=gen: _on_app_read(screen, res, expected_gen=g),
    )


def _on_app_read(screen: Ars4bScreen, res: dict[str, Any], *, expected_gen: int | None = None) -> None:
    if not screen._callback_valid(expected_gen):
        return
    screen.session.last_app_report = dict(res)
    app_info = res.get("app") or {}
    app_file = app_info.get("file")
    if app_file:
        p = Path(str(app_file))
        if p.is_file():
            screen.session.patch_source_path = p
            if screen.session.app_image_path is None:
                screen.session.app_image_path = p
            _remember_recent(p.parent)
    screen.note.emit(
        tr("Приложение радара считано и проверено по CRC-32.", "Radar application read and verified by CRC-32.")
    )
    screen._show_text_dialog(
        tr("Отчёт: чтение приложения ARS4B", "Report: ARS4B application read"),
        format_read(res),
    )
    screen.refresh()
    screen.changed.emit()
