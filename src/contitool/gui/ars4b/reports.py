"""Formatting and normalization for radar reports. No Qt objects or device connections."""

from __future__ import annotations

from typing import Any

from contitool.core import dtc as dtc_mod
from contitool.core.ars4b import ars4b_describe_patched_swap
from contitool.i18n import tr

_REGION_TITLES: dict[str, tuple[str, str]] = {
    "app": ("Application (основная прошивка)", "Application (main firmware)"),
    "dflash": ("Data Flash (NvM / калибровки)", "Data Flash (NvM / calibration)"),
    "vfbl": ("Загрузчик VFBL", "VFBL Bootloader"),
    "bres": ("BRES (Boot Manager)", "BRES (Boot Manager)"),
}


def format_size(n_bytes: int) -> str:
    if n_bytes >= 1024 * 1024 and n_bytes % (512 * 1024) == 0:
        mb = n_bytes / (1024 * 1024)
        return tr(f"{mb:.1f} МиБ", f"{mb:.1f} MiB")
    if n_bytes >= 1024 * 1024:
        mb = n_bytes / (1024 * 1024)
        return tr(f"{mb:.2f} МиБ", f"{mb:.2f} MiB")
    if n_bytes >= 1024:
        return tr(f"{n_bytes // 1024} КиБ", f"{n_bytes // 1024} KiB")
    return tr(f"{n_bytes} Б", f"{n_bytes} B")


def protection_tone(active: bool) -> str:
    return "err" if active else "ok"


def normalize_dtcs(raw_dtcs: list[dict[str, Any]] | None) -> list[dict[str, Any]]:
    """Decode raw `{code, status}` DTC dicts through `describe_ars4b` and sort active faults first."""
    if raw_dtcs is None:
        return []
    active: list[dict[str, Any]] = []
    stored: list[dict[str, Any]] = []
    for item in raw_dtcs:
        if not isinstance(item, dict):
            continue
        code_int = item.get("code_int")
        if not isinstance(code_int, int):
            raw_c = str(item.get("code") or "").strip()
            try:
                code_int = int(raw_c, 16)
            except ValueError:
                continue
        st_raw = item.get("status", 0x08)
        if isinstance(st_raw, int):
            st_byte = st_raw & 0xFF
        else:
            st_str = str(st_raw).strip()
            try:
                st_byte = int(st_str, 16) if st_str.lower().startswith("0x") else int(st_str, 0)
            except ValueError:
                st_byte = 0x08
        grp = dtc_mod.group(st_byte)
        if grp == "untested":
            continue
        disp, desc = dtc_mod.describe_ars4b(code_int)
        entry = {
            "code": f"0x{code_int:06X}",
            "code_int": code_int,
            "display": disp,
            "description": desc,
            "status": f"0x{st_byte:02X}",
            "status_text": dtc_mod.status_text(st_byte),
            "group": grp,
            "active": grp == "active",
        }
        if grp == "active":
            active.append(entry)
        else:
            stored.append(entry)
    return active + stored


def format_inspection(rep: dict[str, Any]) -> str:
    state_ru = {"stock": "сток", "patched": "патч", "unexpected": "неожиданно"}
    state_en = {"stock": "stock", "patched": "patched", "unexpected": "unexpected"}
    cp_txt = (
        tr("ОТКЛЮЧЕНА (CP OFF)", "DISABLED (CP OFF)")
        if rep.get("cp_patched")
        else (
            tr("Заводской сток (CP активна по штатной логике)", "Factory stock")
            if rep.get("cp_state") == "stock"
            else tr("Частичный / нестандартный патч", "Partial / non-standard")
        )
    )
    lines = [
        tr(
            f"Точек патча: {rep.get('patched_sites', 0)} патченых, {rep.get('stock_sites', 0)} сток, "
            f"всего {rep.get('total_sites', 0)}",
            f"Patch sites: {rep.get('patched_sites', 0)} patched, {rep.get('stock_sites', 0)} stock, "
            f"{rep.get('total_sites', 0)} total",
        ),
        tr(f"Защита компонентов (CP): {cp_txt}", f"Component Protection (CP): {cp_txt}"),
        tr(
            f"Ошибки автомата CP: {'ПОГАШЕНЫ' if rep.get('cp_errors_suppressed') else 'заводская логика'}",
            f"CP fault codes: {'SUPPRESSED' if rep.get('cp_errors_suppressed') else 'factory behavior'}",
        ),
    ]
    sw_g = rep.get("swap_groups")
    if isinstance(sw_g, list) and len(sw_g) == 4:
        mode_lbl = (
            tr(f"единый уровень {sw_g[0]} для всех 4 групп", f"uniform level {sw_g[0]} across all 4 groups")
            if rep.get("swap_mode") == "uniform"
            else tr("индивидуальная таблица 4 групп", "4-group table")
        )
        lines.append(
            tr(
                f"Патч SWaP / FeC: АКТИВЕН ({sw_g[0]}, {sw_g[1]}, {sw_g[2]}, {sw_g[3]} — {mode_lbl})",
                f"SWaP / FeC patch: ACTIVE ({sw_g[0]}, {sw_g[1]}, {sw_g[2]}, {sw_g[3]} — {mode_lbl})",
            )
        )
        sw_rows = rep.get("swap_rows") or ars4b_describe_patched_swap(sw_g)
        for row in sw_rows:
            lines.append(f"  • {row.get('code', '—')} — {row.get('label', '—')} ({row.get('status_text', '')})")
    else:
        lines.append(
            tr(
                "Патч SWaP / FeC: НЕТ (используются заводские лицензии из NvM)",
                "SWaP / FeC patch: NONE (factory NvM licenses in effect)",
            )
        )
    lines.append("")
    for site in rep.get("sites") or []:
        state = str(site.get("state") or "")
        label = tr(state_ru.get(state, state), state_en.get(state, state))
        lines.append(f"{site.get('va', '')}  {label:<12} {site.get('current', '')}  {site.get('what', '')}")
    if "crc32_stored" in rep:
        lines.append("")
        lines.append(
            tr(
                f"CRC-32 дескриптора: сохранён {rep.get('crc32_stored')} / рассчитан {rep.get('crc32_calculated')} "
                f"({'совпал' if rep.get('crc32_ok') else 'НЕ совпал'})",
                f"Descriptor CRC-32: stored {rep.get('crc32_stored')} / calculated {rep.get('crc32_calculated')} "
                f"({'OK' if rep.get('crc32_ok') else 'MISMATCH'})",
            )
        )
    return "\n".join(lines)


def format_changes(rep: dict[str, Any]) -> str:
    applied = ", ".join(str(a) for a in (rep.get("applied") or [])) or "—"
    sw_g = rep.get("swap_groups")
    if isinstance(sw_g, list) and len(sw_g) == 4:
        swap_txt = f"({sw_g[0]}, {sw_g[1]}, {sw_g[2]}, {sw_g[3]})"
    else:
        swap_txt = "—" if rep.get("swap_level") is None else str(rep.get("swap_level"))
    return "\n".join(
        [
            tr(f"Применено: {applied}", f"Applied: {applied}"),
            tr(
                f"CP OFF: {'да' if rep.get('cp_off') else 'нет'}", f"CP OFF: {'yes' if rep.get('cp_off') else 'no'}"
            ),
            tr(
                f"Подавление CP-ошибок: {'да' if rep.get('cp_errors_suppressed') else 'нет'}",
                f"CP DTC suppression: {'yes' if rep.get('cp_errors_suppressed') else 'no'}",
            ),
            tr(f"Группы SWaP / FeC: {swap_txt}", f"SWaP / FeC groups: {swap_txt}"),
            tr(f"CRC-32 сохранён: {rep.get('crc32_stored')}", f"CRC-32 stored: {rep.get('crc32_stored')}"),
            tr(
                f"CRC-32 рассчитан: {rep.get('crc32_calculated')}",
                f"CRC-32 calculated: {rep.get('crc32_calculated')}",
            ),
            tr(
                f"CRC-32 совпал: {'да' if rep.get('crc32_ok') else 'нет'}",
                f"CRC-32 OK: {'yes' if rep.get('crc32_ok') else 'no'}",
            ),
            tr(f"Исходный образ: {rep.get('source')}", f"Source image: {rep.get('source')}"),
            tr(f"Результат: {rep.get('output')}", f"Result: {rep.get('output')}"),
        ]
    )


def format_read(res: dict[str, Any]) -> str:
    desc = res.get("descriptor") or {}
    app = res.get("app") or {}
    dflash = res.get("dflash") or {}
    lines = [
        tr(
            f"Дескриптор блока: {desc.get('base', '—')} … {desc.get('end', '—')} · "
            f"{desc.get('length', 0)} байт · CRC {desc.get('crc32', '—')}",
            f"Block descriptor: {desc.get('base', '—')} … {desc.get('end', '—')} · "
            f"{desc.get('length', 0)} bytes · CRC {desc.get('crc32', '—')}",
        ),
        tr(f"Приложение: {app.get('file', '—')}", f"Application: {app.get('file', '—')}"),
    ]
    if dflash:
        lines.append(tr(f"DataFlash: {dflash.get('file', '—')}", f"DataFlash: {dflash.get('file', '—')}"))
    lines.append(
        tr(
            f"CRC-32 блока: сохранён {res.get('crc32_stored')} / рассчитан {res.get('crc32_calculated')} "
            f"({'совпал' if res.get('crc32_ok') else 'НЕ совпал'})",
            f"Block CRC-32: stored {res.get('crc32_stored')} / calculated {res.get('crc32_calculated')} "
            f"({'OK' if res.get('crc32_ok') else 'MISMATCH'})",
        )
    )
    patch_state = res.get("patch_state")
    if isinstance(patch_state, dict):
        lines.append("")
        lines.append(format_inspection(patch_state))
    return "\n".join(lines)


def format_result(res: dict[str, Any]) -> str:
    read = res.get("read") or {}
    patch = res.get("patch") or {}
    flash = res.get("flash") or {}
    prog = flash.get("program") or {}
    return "\n".join(
        [
            format_read(read),
            "",
            tr("Патч:", "Patch:"),
            format_changes(patch),
            "",
            tr(
                f"Пропатченный образ: {res.get('patched_file', '—')}",
                f"Patched image: {res.get('patched_file', '—')}",
            ),
            tr(
                f"Запись: стёрто за {flash.get('erase_seconds', 0)} с, записано {prog.get('bytes', 0)} байт "
                f"за {prog.get('elapsed_sec', 0)} с ({prog.get('bytes_per_sec', 0)} Б/с), launch-gate: "
                f"{flash.get('launch_gate', '—')}",
                f"Flash: erased in {flash.get('erase_seconds', 0)} s, programmed {prog.get('bytes', 0)} bytes "
                f"in {prog.get('elapsed_sec', 0)} s ({prog.get('bytes_per_sec', 0)} B/s), launch gate: "
                f"{flash.get('launch_gate', '—')}",
            ),
        ]
    )
