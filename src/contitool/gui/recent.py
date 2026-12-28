"""Lightweight metadata for the start screen. This module has no Qt dependencies."""

from __future__ import annotations

import json
import re
from datetime import datetime
from pathlib import Path
from typing import Any

_RE_TIMESTAMP_DIR = re.compile(r"^(\d{4}-\d{2}-\d{2})_(\d{2}-\d{2}-\d{2})(?:_(.+))?$")
_RE_VAG_PN = re.compile(r"^([0-9A-Z]{3}[0-9]{6}[0-9A-Z]{0,2})(?:[_-](.+))?$")


def summarize_recent_folder(folder: Path) -> dict[str, Any]:
    """Extract clean engineering metadata (ECU address, part number, FAZIT, dump tags, timestamp) from a dump folder."""
    unit_name = ""
    session_tag = ""
    raw_name = folder.name
    m_ts = _RE_TIMESTAMP_DIR.match(raw_name)
    if m_ts:
        session_tag = (m_ts.group(3) or "").replace("_", " ")
        # Walk up past `dumps/` to find `<part>_<fazit>`
        parent = folder.parent
        if parent.name.lower() == "dumps":
            parent = parent.parent
        unit_name = parent.name
    elif folder.parent.name.lower() == "dumps":
        session_tag = raw_name.replace("_", " ")
        unit_name = folder.parent.parent.name
    else:
        unit_name = raw_name

    part_num = unit_name
    fazit = ""
    m_pn = _RE_VAG_PN.match(unit_name)
    if m_pn:
        part_num = m_pn.group(1)
        fazit = (m_pn.group(2) or "").strip("_- ")

    # Inspect sizes first. Only small reports can supply missing identity fields.
    file_sizes: dict[str, int] = {}
    try:
        for child in folder.iterdir():
            if child.is_file():
                file_sizes[child.name.lower()] = child.stat().st_size
    except OSError:
        pass

    is_mrr = (
        "mrr_keys.json" in file_sizes
        or "mrr_read_report.json" in file_sizes
        or "mrr" in raw_name.lower()
        or part_num.startswith(("3Q0907572", "5Q0907572", "3QF907561"))
    )
    is_elv = not is_mrr and (
        "elv_dflash_32k.bin" in file_sizes
        or "elv_dflash_64k.bin" in file_sizes
        or "elv_report.json" in file_sizes
        or "elv_backup_report.json" in file_sizes
        or "elv" in raw_name.lower()
        or part_num.startswith(("3Q0905861", "5Q0905861", "2Q0905861"))
    )
    if is_elv and not m_pn:
        for meta_name in ("elv_report.json", "elv_backup_report.json"):
            if meta_name in file_sizes and file_sizes[meta_name] <= 262144:
                try:
                    mdata = json.loads((folder / meta_name).read_text(encoding="utf-8"))
                    pp = mdata.get("passport") or mdata.get("identity") if isinstance(mdata, dict) else None
                    if isinstance(pp, dict):
                        pn_json = str(pp.get("part_number") or "").strip()
                        fz_json = str(pp.get("fazit") or "").strip()
                        if pn_json:
                            part_num = pn_json
                            fazit = fz_json
                            break
                except (OSError, UnicodeDecodeError, json.JSONDecodeError):
                    pass
    if is_mrr and not m_pn:
        for meta_name in ("mrr_keys.json", "mrr_read_report.json"):
            if meta_name in file_sizes and file_sizes[meta_name] <= 131072:
                try:
                    mdata = json.loads((folder / meta_name).read_text(encoding="utf-8"))
                    pp = mdata.get("passport") if isinstance(mdata, dict) else None
                    if isinstance(pp, dict):
                        pn_json = str(pp.get("part_number") or pp.get("hw_part_number") or "").strip()
                        fz_json = str(pp.get("fazit") or "").strip()
                        if pn_json:
                            part_num = pn_json
                            fazit = fz_json
                            break
                except (OSError, UnicodeDecodeError, json.JSONDecodeError):
                    pass
    is_rvc = "camera_report.json" in file_sizes or part_num.startswith("5Q0980556")
    is_kombi = (
        not is_mrr
        and not is_rvc
        and not is_elv
        and (
            "kombi_report.json" in file_sizes
            or "eellogical.bin" in file_sizes
            or "eel_phys_offsets.bin" in file_sizes
            or "kombi" in raw_name.lower()
            or part_num.startswith(
                ("5NA920740", "5NA920750", "5E0920740", "5E0920750", "5G0920", "3Q0920", "8V0920860")
            )
        )
    )
    is_fpke = (
        not is_mrr
        and not is_rvc
        and not is_elv
        and not is_kombi
        and (
            "extraarea.bin" in file_sizes
            or "fpke_report.json" in file_sizes
            or "immo_passport.json" in file_sizes
            or "fpke" in raw_name.lower()
            or part_num.startswith(("83A", "5E0", "3G0920", "5G1920", "8W5"))
        )
    )
    is_j533 = (
        not is_mrr
        and not is_rvc
        and not is_elv
        and not is_kombi
        and not is_fpke
        and (
            part_num.startswith(("3Q0", "V03"))
            or any(n in file_sizes for n in ("uflash.bin", "eeprom.bin", "opbt.bin", "cflash.bin"))
        )
    )

    tags: list[str] = []
    if any("cflash" in n for n in file_sizes):
        sz = next(s for n, s in file_sizes.items() if "cflash" in n)
        tags.append("CF 2M" if sz >= 1_900_000 else "CF 1.5M")
    if any("application" in n for n in file_sizes):
        tags.append("APP")
    if any("bootloader" in n for n in file_sizes):
        tags.append("BOOT")
    if any("dflash" in n for n in file_sizes):
        sz_df = next(s for n, s in file_sizes.items() if "dflash" in n)
        tags.append("DF 32K" if sz_df == 32768 else "DF 64K")
    if "eellogical.bin" in file_sizes:
        tags.append("EEL 130" if file_sizes["eellogical.bin"] == 8334 else "EEL 132")
    if any("sram" in n for n in file_sizes):
        tags.append("SRAM")
    if any("uflash" in n for n in file_sizes):
        tags.append("UF 32K")
    if any("extraarea" in n or "extra_area" in n for n in file_sizes):
        tags.append("EX 256B")
    if any("bflash" in n for n in file_sizes):
        tags.append("BF 96K")
    if any("eeprom" in n or "m95640" in n for n in file_sizes):
        tags.append("EE 8K")
    if any("opbt" in n for n in file_sizes):
        tags.append("OPBT")
    if is_rvc:
        tags.append("CAL" if "camera_bank0.bin" in file_sizes else "UDS")
    if is_mrr and not tags and ("mrr_keys.json" in file_sizes or "mrr_read_report.json" in file_sizes):
        tags.append("UDS")
    if is_elv and not tags and ("elv_report.json" in file_sizes or "elv_backup_report.json" in file_sizes):
        tags.append("UDS")

    try:
        when = datetime.fromtimestamp(folder.stat().st_mtime).strftime("%d.%m.%Y  %H:%M")
    except OSError:
        when = ""

    if is_elv:
        addr, tone = "2B", "warn"
    elif is_rvc:
        addr, tone = "6C", "info"
    elif is_mrr or "ars4b_report.json" in file_sizes or part_num.startswith("2Q0907572"):
        addr, tone = "13", "info"
    elif is_fpke or is_kombi:
        addr, tone = "17", "can"
    elif is_j533:
        addr, tone = "19", "ok"
    else:
        addr, tone = "BIN", "muted"
    return {
        "addr": addr,
        "tone": tone,
        "title": part_num or raw_name,
        "subtitle": fazit or (session_tag if not m_pn else ""),
        "session": session_tag,
        "tags": tags[:4],
        "when": when,
    }
