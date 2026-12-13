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
            tr("ui.ars4b.memory.invalid_read_window"),
            tr("ui.ars4b.memory.address_length_must_be_hex_numbers_e"),
        )
        return
    if (address is None) != (length is None):
        QMessageBox.warning(
            screen,
            tr("ui.ars4b.memory.invalid_read_window"),
            tr("ui.ars4b.memory.address_length_go_together_either_leave_both"),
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
                target_action=tr("ui.ars4b.memory.reading_memory_region_region", region=region),
                part_number=screen.part_number,
                via_gateway=screen._via_gateway,
                parent=screen,
            )
        ):
            return
        try:
            unlock_bytes = x_path.read_bytes()
        except OSError as exc:
            QMessageBox.warning(screen, tr("common.file_read_error"), str(exc))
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
        tr("ui.ars4b.memory.reading_ars4b_radar_memory_region", region=region),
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
        screen.note.emit(tr("ui.ars4b.memory.dump_saved_p", p=p))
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
        tr("ui.ars4b.memory.stock_series_non_x_sw_application_read"),
        tr("ui.ars4b.memory.stock_series_non_x_firmware_sw_now", sw_now=sw_now),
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
        (tr("ui.ars4b.memory.reading_ars4b_radar_application_dataflash") if eff_dflash else tr("ui.ars4b.memory.reading_ars4b_radar_application")),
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
        tr("ui.ars4b.memory.radar_application_read_verified_crc_32")
    )
    screen._show_text_dialog(
        tr("ui.ars4b.memory.report_ars4b_application_read"),
        format_read(res),
    )
    screen.refresh()
    screen.changed.emit()
