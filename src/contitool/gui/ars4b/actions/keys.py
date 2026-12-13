"""Existing radar key commands and their completion callbacks."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING, Any

from PySide6.QtWidgets import QMessageBox
from shiboken6 import isValid as _qt_valid

from contitool.gui.ars4b.actions.compat import call_ars4b
from contitool.gui.dialogs.ars4b import Ars4bUnlockXcpDialog, Ars4bWriteKeysDialog
from contitool.gui.workspace import _remember_recent
from contitool.i18n import tr

if TYPE_CHECKING:
    from contitool.gui.screens.ars4b import Ars4bScreen


def unlock_xcp_and_read_keys(screen: Ars4bScreen, *, via_vfbl: bool = False) -> None:
    if not screen.require_connection():
        return
    x_path = screen._pick_unlock_x_odx_path(
        start_hint=screen.session.patch_source_path or screen.session.app_image_path,
    )
    if x_path is None:
        return
    cur_sw = str(screen.session.passport.get("sw_version") or screen.session.status.get("sw_profile") or "ARS4B")
    if not screen.show_dialog(
        Ars4bUnlockXcpDialog(
            unlock_x_name=x_path.name,
            current_sw=cur_sw,
            target_action=(
                tr("ui.ars4b.keys.reading_decrypting_ika_gfa_nvm_fee_via")
                if via_vfbl
                else tr("ui.ars4b.keys.reading_ika_gfa_keys_cp_swap_state")
            ),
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
    screen._start_read_keys_task(via_vfbl=via_vfbl, unlock_odx_bytes=unlock_bytes, unlock_first=True)


def read_keys(screen: Ars4bScreen) -> None:
    _run_read_keys(screen, via_vfbl=False)


def read_keys_vfbl(screen: Ars4bScreen) -> None:
    _run_read_keys(screen, via_vfbl=True)


def _run_read_keys(screen: Ars4bScreen, *, via_vfbl: bool = False) -> None:
    if not screen.require_connection():
        return
    if bool(screen.session.status.get("xcp_gate_locked")):
        screen.action_unlock_xcp_and_read_keys(via_vfbl=via_vfbl)
        return
    screen._start_read_keys_task(via_vfbl=via_vfbl, unlock_odx_bytes=None, unlock_first=False)


def start_read_keys_task(
    screen,
    *,
    via_vfbl: bool,
    unlock_odx_bytes: bytes | None,
    unlock_first: bool = False,
    read_keys_task: Callable[..., Any],
) -> None:
    port, iface, via_gw, gw_br, gw_ch = screen._snapshot_routing()
    s_dir = screen._ars4b_session_dir("ars4b_keys", dumps=True)
    if s_dir is None:
        return
    gen = screen._session_gen

    def task(rep: Any) -> dict[str, Any]:
        return call_ars4b(
            read_keys_task,
            port,
            via_vfbl=via_vfbl,
            unlock_odx_bytes=unlock_odx_bytes,
            unlock_first=unlock_first,
            interface=iface,
            via_gateway=via_gw,
            gateway_bridge=gw_br,
            gateway_channel=gw_ch,
            session_dir=s_dir,
            reporter=rep,
        )

    title = (
        tr("ui.ars4b.keys.unlocking_xcp_via_x_odx_reading_ika")
        if unlock_odx_bytes is not None
        else (
            tr("ui.ars4b.keys.reading_ika_gfa_keys_via_vfbl_fbl")
            if via_vfbl
            else tr("ui.ars4b.keys.reading_keys_cp_swap_state")
        )
    )
    screen.runner.run_task(
        title,
        task,
        on_success=lambda res, g=gen: screen._on_keys_read(res, expected_gen=g),
    )


def on_keys_read(screen: Ars4bScreen, res: dict[str, Any], *, expected_gen: int | None = None) -> None:
    if not screen._callback_valid(expected_gen):
        return
    screen._offline_mode = False
    passport = res.get("passport")
    if isinstance(passport, dict) and passport:
        screen.session.passport = dict(passport)
    screen.session.keys = {k: v for k, v in res.items() if k not in ("passport", "saved_files")}
    screen.session.status = dict(screen.session.keys)
    screen.session.gate_error = None
    if screen.session.keys.get("ram_layout_valid") is not False:
        ika = str(screen.session.keys.get("ika_hex") or "")
        gfa = str(screen.session.keys.get("gfa_hex") or "")
        if ika:
            screen.draft.cur_ika = ika.upper()
        if gfa and screen.draft.new_gfa is None:
            screen.draft.new_gfa = gfa.upper()
    for p in res.get("saved_files") or []:
        path = Path(str(p))
        if path.is_file():
            _remember_recent(path.parent)
            break
    screen.note.emit(tr("ui.ars4b.keys.keys_cp_swap_state_were_read"))
    screen.refresh()
    screen.changed.emit()


def show_keys_result(screen: Ars4bScreen) -> None:
    if not screen.session.keys:
        return
    screen._show_json_dialog(
        tr("ui.ars4b.keys.report_ars4b_keys_state"),
        {"passport": screen.session.passport, **screen.session.keys},
    )


def _clean_hex_key16(raw_txt: str) -> tuple[bool, str]:
    cleaned = "".join(raw_txt.split()).replace("0x", "").replace("0X", "")
    if not cleaned:
        return True, ""
    ok = len(cleaned) == 32 and all(c in "0123456789abcdefABCDEF" for c in cleaned)
    return ok, cleaned.upper()


def fill_gfa_from_cluster(screen: Ars4bScreen) -> None:
    from contitool.core.bcm import bcm_extract_cluster_ffb_material

    if not callable(screen._cluster_provider):
        return
    try:
        src = screen._cluster_provider()
    except (OSError, ValueError) as exc:
        QMessageBox.warning(
            screen,
            tr("common.17_fpk_e_kombi_dump_error"),
            str(exc),
        )
        return
    if not isinstance(src, dict) or not src:
        QMessageBox.information(
            screen,
            "ContiTool",
            tr("ui.ars4b.keys.open_17_fpk_e_kombi_instrument_cluster"),
        )
        return

    gfa_hex = str(src.get("gfa_hex") or src.get("cp_gfa_hex") or "").strip()
    if not gfa_hex:
        keys_val = src.get("keys")
        if isinstance(keys_val, dict):
            gfa_hex = str(keys_val.get("/1") or keys_val.get("1") or "").strip()
        elif isinstance(keys_val, list):
            for item in keys_val:
                if isinstance(item, dict) and str(item.get("slot") or "") in ("/1", "1"):
                    gfa_hex = str(item.get("hex") or item.get("key") or item.get("value") or "").strip()
                    if gfa_hex:
                        break
    if not gfa_hex and src.get("dflash_bytes"):
        try:
            mat = bcm_extract_cluster_ffb_material(src["dflash_bytes"], src.get("cflash_bytes"))
            gfa_hex = str((mat or {}).get("gfa_hex") or "").strip()
        except (OSError, ValueError) as exc:
            QMessageBox.warning(
                screen,
                tr("common.17_fpk_e_kombi_dump_error"),
                str(exc),
            )
            return

    ok, cleaned = _clean_hex_key16(gfa_hex)
    if ok and cleaned:
        screen.draft.new_gfa = cleaned
        if hasattr(screen, "ed_new_gfa") and _qt_valid(screen.ed_new_gfa):
            screen.ed_new_gfa.setText(screen.draft.new_gfa)
        screen.note.emit(
            tr("ui.ars4b.keys.loaded_vehicle_group_key_gfa_17_fpk")
        )
    else:
        QMessageBox.information(
            screen,
            "ContiTool",
            tr("ui.ars4b.keys.no_vehicle_group_key_gfa_slot_1"),
        )


def write_keys(
    screen: Ars4bScreen, *, read_keys_task: Callable[..., Any], write_keys_task: Callable[..., Any]
) -> None:
    if screen.runner.is_busy or not screen.require_connection():
        return
    cur_ika_raw = (
        screen.ed_cur_ika.text()
        if hasattr(screen, "ed_cur_ika") and _qt_valid(screen.ed_cur_ika)
        else (screen.draft.cur_ika or "")
    ).strip()
    new_ika_raw = (
        screen.ed_new_ika.text()
        if hasattr(screen, "ed_new_ika") and _qt_valid(screen.ed_new_ika)
        else screen.draft.new_ika
    ).strip()
    new_gfa_raw = (
        screen.ed_new_gfa.text()
        if hasattr(screen, "ed_new_gfa") and _qt_valid(screen.ed_new_gfa)
        else (screen.draft.new_gfa or "")
    ).strip()

    cur_ok, cur_ika_txt = _clean_hex_key16(cur_ika_raw)
    if not cur_ok:
        QMessageBox.warning(
            screen,
            tr("common.invalid_current_ika"),
            tr("common.current_radar_ika_must_be_exactly_32"),
        )
        return

    new_ika_ok, new_ika_txt = _clean_hex_key16(new_ika_raw)
    if not new_ika_ok:
        QMessageBox.warning(
            screen,
            tr("common.invalid_new_ika"),
            tr("common.new_ika_did_0x00be_must_be_exactly"),
        )
        return

    new_gfa_ok, new_gfa_txt = _clean_hex_key16(new_gfa_raw)
    if not new_gfa_ok:
        QMessageBox.warning(
            screen,
            tr("common.invalid_gfa"),
            tr("common.target_vehicle_group_key_gfa_did_0x00bd"),
        )
        return

    if not new_ika_txt and not new_gfa_txt:
        QMessageBox.warning(
            screen,
            tr("common.no_keys_specified"),
            tr("common.enter_new_ika_00be_vehicle_group_key"),
        )
        return

    if not screen.show_dialog(
        Ars4bWriteKeysDialog(
            new_ika=new_ika_txt or None,
            new_gfa=new_gfa_txt or None,
            part_number=screen.part_number,
            parent=screen,
        )
    ):
        return

    port, iface, via_gw, gw_br, gw_ch = screen._snapshot_routing()
    do_rst = screen.draft.write_reset
    gen = screen._session_gen

    def task(rep: Any) -> dict[str, Any]:
        current = bytes.fromhex(cur_ika_txt) if cur_ika_txt else b""
        if not current:
            read = call_ars4b(
                read_keys_task,
                port,
                interface=iface,
                via_gateway=via_gw,
                gateway_bridge=gw_br,
                gateway_channel=gw_ch,
                reporter=rep,
            )
            if read.get("ram_layout_valid") is False:
                raise RuntimeError(
                    tr("ui.ars4b.keys.radars_ram_layout_not_verified_sw_version")
                )
            ika_hex = str(read.get("ika_hex") or "")
            if not ika_hex:
                raise RuntimeError(
                    tr("ui.ars4b.keys.could_not_read_radars_current_ika_there")
                )
            current = bytes.fromhex(ika_hex)
        return call_ars4b(
            write_keys_task,
            port,
            current_ika=current,
            new_ika=bytes.fromhex(new_ika_txt) if new_ika_txt else None,
            new_gfa=bytes.fromhex(new_gfa_txt) if new_gfa_txt else None,
            interface=iface,
            via_gateway=via_gw,
            gateway_bridge=gw_br,
            gateway_channel=gw_ch,
            reset_after=do_rst,
            reporter=rep,
        )

    screen.runner.run_task(
        tr("ui.ars4b.keys.writing_ika_gfa_ars4b_radar"),
        task,
        on_success=lambda res, g=gen: _on_keys_written(screen, res, expected_gen=g),
    )


def _on_keys_written(screen: Ars4bScreen, res: dict[str, Any], *, expected_gen: int | None = None) -> None:
    if not screen._callback_valid(expected_gen):
        return
    screen.note.emit(tr("ui.ars4b.keys.ika_gfa_keys_written_ars4b_radar"))
    screen._show_json_dialog(tr("ui.ars4b.keys.report_key_write"), res)
    screen.refresh()
    screen.changed.emit()
