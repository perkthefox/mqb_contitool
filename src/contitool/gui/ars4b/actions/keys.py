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
            target_action_ru=(
                "чтение и расшифровка IKA / GFA из NvM FEE через VFBL (FbL)"
                if via_vfbl
                else "чтение ключей IKA / GFA и состояния CP / SWaP"
            ),
            target_action_en=(
                "reading & decrypting IKA / GFA from NvM FEE via VFBL (FbL)"
                if via_vfbl
                else "reading IKA / GFA keys and CP / SWaP state"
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
        QMessageBox.warning(screen, tr("Ошибка чтения файла", "File read error"), str(exc))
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
        tr(
            "Открытие XCP через X-ODX и чтение ключей IKA / GFA",
            "Unlocking XCP via X-ODX and reading IKA / GFA keys",
        )
        if unlock_odx_bytes is not None
        else (
            tr(
                "Чтение ключей IKA / GFA через загрузчик VFBL (FbL)",
                "Reading IKA / GFA keys via VFBL (FbL) bootloader",
            )
            if via_vfbl
            else tr("Чтение ключей и состояния CP / SWaP", "Reading keys and the CP / SWaP state")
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
    screen.note.emit(tr("Ключи и состояние CP / SWaP считаны.", "Keys and the CP / SWaP state were read."))
    screen.refresh()
    screen.changed.emit()


def show_keys_result(screen: Ars4bScreen) -> None:
    if not screen.session.keys:
        return
    screen._show_json_dialog(
        tr("Отчёт: ключи и состояние ARS4B", "Report: ARS4B keys and state"),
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
            tr("Ошибка чтения дампа 17 FPK_E / Kombi", "17 FPK_E / Kombi dump error"),
            str(exc),
        )
        return
    if not isinstance(src, dict) or not src:
        QMessageBox.information(
            screen,
            "ContiTool",
            tr(
                "Сначала откройте дамп приборной панели 17 FPK_E / Kombi.",
                "Open a 17 FPK_E / Kombi instrument cluster dump first.",
            ),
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
                tr("Ошибка чтения дампа 17 FPK_E / Kombi", "17 FPK_E / Kombi dump error"),
                str(exc),
            )
            return

    ok, cleaned = _clean_hex_key16(gfa_hex)
    if ok and cleaned:
        screen.draft.new_gfa = cleaned
        if hasattr(screen, "ed_new_gfa") and _qt_valid(screen.ed_new_gfa):
            screen.ed_new_gfa.setText(screen.draft.new_gfa)
        screen.note.emit(
            tr(
                "Подставлен групповой ключ GFA из панели приборов 17 FPK_E.",
                "Loaded vehicle group key GFA from the 17 FPK_E cluster.",
            )
        )
    else:
        QMessageBox.information(
            screen,
            "ContiTool",
            tr(
                "В открытом дампе панели приборов 17 не найден групповой ключ GFA (слот /1).",
                "No vehicle group key GFA (slot /1) was found in the loaded 17 cluster dump.",
            ),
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
            tr("Некорректный текущий IKA", "Invalid current IKA"),
            tr(
                "Текущий IKA радара должен содержать ровно 32 hex-символа (16 байт) либо быть пустым.",
                "Current radar IKA must be exactly 32 hex characters (16 bytes) or left blank.",
            ),
        )
        return

    new_ika_ok, new_ika_txt = _clean_hex_key16(new_ika_raw)
    if not new_ika_ok:
        QMessageBox.warning(
            screen,
            tr("Некорректный новый IKA", "Invalid new IKA"),
            tr(
                "Новый IKA (DID 0x00BE) должен содержать ровно 32 hex-символа (16 байт).",
                "New IKA (DID 0x00BE) must be exactly 32 hex characters (16 bytes).",
            ),
        )
        return

    new_gfa_ok, new_gfa_txt = _clean_hex_key16(new_gfa_raw)
    if not new_gfa_ok:
        QMessageBox.warning(
            screen,
            tr("Некорректный GFA", "Invalid GFA"),
            tr(
                "Целевой групповой ключ GFA (DID 0x00BD) должен содержать ровно 32 hex-символа (16 байт).",
                "Target vehicle group key GFA (DID 0x00BD) must be exactly 32 hex characters (16 bytes).",
            ),
        )
        return

    if not new_ika_txt and not new_gfa_txt:
        QMessageBox.warning(
            screen,
            tr("Ключи не указаны", "No keys specified"),
            tr(
                "Укажите новый IKA (00BE) и/или групповой ключ GFA (00BD) для записи.",
                "Enter a new IKA (00BE) and/or vehicle group key GFA (00BD) to write.",
            ),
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
                    tr(
                        "Схема ОЗУ этого ПО радара не подтверждена (ram_layout_valid=False): адрес 0x4015508C "
                        "не проверен как ячейка IKA. Отказ шифровать 2E 00BE/00BD непроверенными байтами ОЗУ — "
                        "укажите достоверный текущий IKA вручную.",
                        "The radar's RAM layout is not verified for this SW version (ram_layout_valid=False): "
                        "0x4015508C is not confirmed as the IKA cell. Refusing to encrypt 2E 00BE/00BD with "
                        "unverified RAM bytes — enter the known current IKA manually.",
                    )
                )
            ika_hex = str(read.get("ika_hex") or "")
            if not ika_hex:
                raise RuntimeError(
                    tr(
                        "Не удалось считать текущий IKA радара — контейнер ключей нечем зашифровать.",
                        "Could not read the radar's current IKA — there is no key to encrypt the container with.",
                    )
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
        tr("Запись IKA / GFA в радар ARS4B", "Writing IKA / GFA to the ARS4B radar"),
        task,
        on_success=lambda res, g=gen: _on_keys_written(screen, res, expected_gen=g),
    )


def _on_keys_written(screen: Ars4bScreen, res: dict[str, Any], *, expected_gen: int | None = None) -> None:
    if not screen._callback_valid(expected_gen):
        return
    screen.note.emit(tr("Ключи IKA / GFA записаны в радар ARS4B.", "IKA / GFA keys written to the ARS4B radar."))
    screen._show_json_dialog(tr("Отчёт: запись ключей", "Report: key write"), res)
    screen.refresh()
    screen.changed.emit()
