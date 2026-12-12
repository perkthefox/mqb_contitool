"""Open and export saved sessions, restore state and locate incomplete work."""

from __future__ import annotations

import json
from pathlib import Path
from typing import TYPE_CHECKING, Any

from PySide6.QtWidgets import QFileDialog, QMessageBox

from contitool.gui.ars4b.reports import normalize_dtcs
from contitool.gui.workspace import _remember_recent
from contitool.i18n import tr
from contitool.storage import DUMPS, WRITES

if TYPE_CHECKING:
    from contitool.gui.screens.ars4b import Ars4bScreen


def open_offline(screen: Ars4bScreen, path: Path | None = None) -> None:
    """Open the ARS4B workspace offline from a JSON report, an application binary/ODX/FRF, or a DataFlash dump."""
    screen._reset_session_state()
    screen._is_open = True
    screen._offline_mode = True
    screen._via_gateway = False
    screen._gateway_bridge = False
    screen._gateway_channel = 2
    target_tab = "status"
    if path is not None and path.is_file():
        try:
            if path.suffix.lower() == ".json":
                data = json.loads(path.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    _apply_offline_json(screen, data)
                sib_app = path.parent / "app.bin"
                if sib_app.is_file() and sib_app.stat().st_size >= 0x40060:
                    with sib_app.open("rb") as fh:
                        fh.seek(0x40010)
                        if fh.read(8) == b"GRMSTRM\x00":
                            screen.session.patch_source_path = sib_app
                            screen.session.app_image_path = sib_app
                target_tab = "status"
            else:
                raw = path.read_bytes()
                if len(raw) >= 0x40060 and raw[0x40010:0x40018] == b"GRMSTRM\x00":
                    screen.session.patch_source_path = path
                    screen.session.app_image_path = path
                    target_tab = "cp_keys"
                elif (
                    len(raw) in (32728, 32768, 65536, 131072)
                    and raw[:8] == b"GRMSTRM\x00"
                    and (b"ARS410" in raw[:0x100] or int.from_bytes(raw[0x10:0x14], "big") == 0x00800000)
                ):
                    screen.session.last_mem_report = {
                        "region": "dflash",
                        "address": "0x00800000",
                        "length": len(raw),
                        "file": str(path),
                    }
                    target_tab = "memory"
                else:
                    screen.session.patch_source_path = path
                    screen.session.app_image_path = path
                    target_tab = "cp_keys"
            _remember_recent(path.parent)
        except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
            screen.note.emit(tr(f"Ошибка загрузки файла ARS4B: {exc}", f"Error loading ARS4B file: {exc}"))
    screen._key = target_tab
    if target_tab == "cp_keys" and screen.session.patch_source_path is not None:
        screen._cp_view = "file"
    screen.select(target_tab)
    screen.refresh()
    screen.changed.emit()


def _apply_offline_json(screen: Ars4bScreen, data: dict[str, Any]) -> None:
    if isinstance(data.get("passport"), dict) and data["passport"]:
        screen.session.passport = dict(data["passport"])
    if isinstance(data.get("dtcs"), list):
        screen.session.dtcs = normalize_dtcs(data["dtcs"])
    state_obj: dict[str, Any] = {}
    if isinstance(data.get("state"), dict) and data["state"]:
        state_obj = dict(data["state"])
    elif isinstance(data.get("status"), dict) and data["status"]:
        state_obj = dict(data["status"])
    elif any(k in data for k in ("ika_hex", "gfa_hex", "ks_meta_hex", "cp_counter", "swap_table")):
        state_obj = {
            k: v
            for k, v in data.items()
            if k
            not in (
                "ecu",
                "ecu_kind",
                "passport",
                "dtcs",
                "saved_files",
                "session_dir",
                "via_gateway",
                "gate_error",
                "memory",
            )
        }
    keys_obj: dict[str, Any] = (
        dict(data["keys"]) if isinstance(data.get("keys"), dict) and data["keys"] else dict(state_obj)
    )
    if state_obj:
        screen.session.status = dict(state_obj)
    if keys_obj:
        screen.session.keys = dict(keys_obj)
        if not screen.session.status:
            screen.session.status = dict(keys_obj)
        if keys_obj.get("ram_layout_valid") is not False:
            ika = str(keys_obj.get("ika_hex") or "")
            gfa = str(keys_obj.get("gfa_hex") or "")
            if ika:
                screen.draft.cur_ika = ika.upper()
            if gfa and screen.draft.new_gfa is None:
                screen.draft.new_gfa = gfa.upper()
    if isinstance(data.get("memory"), dict) and data["memory"]:
        screen.session.last_mem_report = dict(data["memory"])
    if not screen.session.status and data.get("gate_error"):
        screen.session.gate_error = str(data["gate_error"])


def apply_status_result(screen: Ars4bScreen, res: dict[str, Any]) -> None:
    passport = res.get("passport")
    if isinstance(passport, dict) and passport:
        screen.session.passport = dict(passport)
    dtcs = res.get("dtcs")
    if isinstance(dtcs, list):
        screen.session.dtcs = normalize_dtcs(dtcs)
    state = res.get("state")
    if isinstance(state, dict) and state:
        screen.session.status = dict(state)
        screen.session.gate_error = None
        if state.get("state_source") == "uds":
            screen.session.keys = {}
        else:
            screen.session.keys = dict(state)
            if state.get("ram_layout_valid") is not False:
                ika = str(state.get("ika_hex") or "")
                gfa = str(state.get("gfa_hex") or "")
                if ika:
                    screen.draft.cur_ika = ika.upper()
                if gfa and screen.draft.new_gfa is None:
                    screen.draft.new_gfa = gfa.upper()
    else:
        screen.session.gate_error = str(res.get("gate_error") or "") or None


def peek_resume_dir(screen: Ars4bScreen, kind: str, *, dumps: bool = False, state_file: str = "") -> Path | None:
    base = screen.conn.out_dir / screen._unit_folder_name() / (DUMPS if dumps else WRITES)
    try:
        cands = sorted(
            (p for p in base.glob(f"*_{kind}") if p.is_dir()),
            key=lambda p: p.name,
            reverse=True,
        )
    except OSError:
        return None
    if state_file:
        for cand in cands:
            try:
                state = json.loads((cand / state_file).read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            off = int(state.get("off", 0))
            length = int(state.get("length", 0))
            if 0 < off < length:
                return cand
            if kind == "ars4b_auto" and length > 0 and off == length and (cand / "app.bin").is_file():
                fl_st_path = cand / "flash_state.json"
                if fl_st_path.is_file():
                    try:
                        fl_st = json.loads(fl_st_path.read_text(encoding="utf-8"))
                    except (OSError, ValueError):
                        fl_st = {}
                    if fl_st.get("dirty"):
                        return cand
                else:
                    return cand
    return None


def resume_session_dir(screen: Ars4bScreen, kind: str, *, dumps: bool = False, state_file: str = "") -> Path | None:
    existing = screen._peek_resume_dir(kind, dumps=dumps, state_file=state_file)
    if existing is not None:
        return existing
    return screen._ars4b_session_dir(kind, dumps=dumps)


def export_json(screen: Ars4bScreen) -> None:
    safe_pn = screen.part_number.replace(" ", "_").replace("/", "_")
    path_str, _ = QFileDialog.getSaveFileName(
        screen,
        tr("Сохранить данные радара ARS4B в JSON", "Save the ARS4B radar data to JSON"),
        str(screen.conn.out_dir / f"ars4b_{safe_pn}_report.json"),
        "JSON (*.json)",
    )
    if not path_str:
        return
    payload = {
        "ecu_kind": "ars4b",
        "passport": screen.session.passport,
        "status": screen.session.status,
        "keys": screen.session.keys,
        "dtcs": screen.session.dtcs or [],
        "memory": screen.session.last_mem_report,
    }
    try:
        Path(path_str).write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    except OSError as exc:
        QMessageBox.warning(screen, tr("Ошибка сохранения", "Save error"), str(exc))
        return
    screen.note.emit(tr(f"Данные радара ARS4B сохранены: {path_str}", f"ARS4B radar data saved: {path_str}"))
