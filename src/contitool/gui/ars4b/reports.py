"""Formatting and normalization for radar reports. No Qt objects or device connections."""

from __future__ import annotations

from typing import Any

from contitool.core import dtc as dtc_mod
from contitool.core.ars4b import ars4b_describe_patched_swap
from contitool.i18n import localized, source_pair, source_text, tr

_REGION_TITLES: dict[str, tuple[str, str]] = {
    "app": source_pair("labels.ars4b.reports.application_main_firmware"),
    "dflash": source_pair("labels.ars4b.reports.data_flash_nvm_calibration"),
    "vfbl": source_pair("ui.ars4b.memory.vfbl_bootloader"),
    "bres": ("BRES (Boot Manager)", "BRES (Boot Manager)"),
}


def format_size(n_bytes: int) -> str:
    if n_bytes >= 1024 * 1024 and n_bytes % (512 * 1024) == 0:
        mb = n_bytes / (1024 * 1024)
        return tr("ui.ars4b.reports.mb_mib", mb=f'{mb:.1f}')
    if n_bytes >= 1024 * 1024:
        mb = n_bytes / (1024 * 1024)
        return tr("ui.ars4b.reports.mb_mib", mb=f'{mb:.2f}')
    if n_bytes >= 1024:
        return tr("ui.ars4b.reports.n_bytes_kib", n_bytes=n_bytes // 1024)
    return tr("ui.ars4b.reports.n_bytes_b", n_bytes=n_bytes)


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


def feature_rows(report: dict[str, Any]) -> list[dict[str, Any]]:
    """Refresh captions in a saved table without changing its order, codes or flags."""
    saved = report.get("swap_rows") or []
    groups = report.get("swap_groups")
    if not isinstance(groups, (tuple, list)):
        return saved
    try:
        fresh = ars4b_describe_patched_swap(groups)
    except (ValueError, TypeError):
        # Older reports may contain only a display table or a non-numeric group name.
        return saved
    if not saved:
        return fresh

    captions = {row["code"]: row for row in fresh}
    result = []
    for row in saved:
        match = captions.get(row.get("code"))
        if match and row.get("level") == match["level"] and row.get("active") == match["active"]:
            labels = {key: match[key] for key in ("label", "group_title", "status_text")}
            row = {**row, **labels}
        result.append(row)
    return result


def format_inspection(rep: dict[str, Any]) -> str:
    state_ru = {"stock": source_text("labels.ars4b.reports.stock", "ru"), "patched": source_text("labels.ars4b.reports.patched", "ru"), "unexpected": source_text("labels.ars4b.reports.unexpected", "ru")}
    state_en = {"stock": source_text("labels.ars4b.reports.stock", "en"), "patched": source_text("labels.ars4b.reports.patched", "en"), "unexpected": source_text("labels.ars4b.reports.unexpected", "en")}
    cp_txt = (
        tr("ui.ars4b.reports.disabled_cp_off")
        if rep.get("cp_patched")
        else (
            tr("ui.ars4b.reports.factory_stock")
            if rep.get("cp_state") == "stock"
            else tr("ui.ars4b.reports.partial_non_standard")
        )
    )
    lines = [
        tr(
            "ui.ars4b.reports.patch_sites_patched_sites_patched_stock_sites",
            patched_sites=rep.get('patched_sites', 0),
            stock_sites=rep.get('stock_sites', 0),
            total_sites=rep.get('total_sites', 0),
        ),
        tr("ui.ars4b.reports.component_protection_cp_cp_txt", cp_txt=cp_txt),
        tr(
            "ui.ars4b.reports.cp_fault_codes_state",
            state=(tr("ui.ars4b.reports.suppressed") if rep.get('cp_errors_suppressed') else tr("ui.ars4b.reports.factory_behavior")),
        ),
    ]
    sw_g = rep.get("swap_groups")
    if isinstance(sw_g, list) and len(sw_g) == 4:
        mode_lbl = (
            tr("ui.ars4b.reports.uniform_level_sw_g_across_all_4", sw_g=sw_g[0])
            if rep.get("swap_mode") == "uniform"
            else tr("ui.ars4b.reports.4_group_table")
        )
        lines.append(
            tr(
                "ui.ars4b.reports.swap_fec_patch_active_sw_g_sw",
                sw_g=sw_g[0],
                sw_g_2=sw_g[1],
                sw_g_3=sw_g[2],
                sw_g_4=sw_g[3],
                mode_lbl=mode_lbl,
            )
        )
        sw_rows = feature_rows(rep)
        for row in sw_rows:
            lines.append(f"  • {row.get('code', '—')} — {row.get('label', '—')} ({row.get('status_text', '')})")
    else:
        lines.append(
            tr("ui.ars4b.reports.swap_fec_patch_none_factory_nvm_licenses")
        )
    lines.append("")
    for site in rep.get("sites") or []:
        state = str(site.get("state") or "")
        label = localized(state_ru.get(state, state), state_en.get(state, state))
        lines.append(f"{site.get('va', '')}  {label:<12} {site.get('current', '')}  {site.get('what', '')}")
    if "crc32_stored" in rep:
        lines.append("")
        lines.append(
            tr(
                "ui.ars4b.reports.descriptor_crc_32_stored_crc32_stored_calculated",
                crc32_stored=rep.get('crc32_stored'),
                crc32_calculated=rep.get('crc32_calculated'),
                state=(tr("common.ok") if rep.get('crc32_ok') else tr("ui.ars4b.reports.mismatch")),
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
            tr("ui.ars4b.reports.applied_applied", applied=applied),
            tr(
                "ui.ars4b.reports.cp_off_state",
                state=(tr("ui.ars4b.reports.yes") if rep.get('cp_off') else tr("ui.ars4b.reports.no")),
            ),
            tr(
                "ui.ars4b.reports.cp_dtc_suppression_state",
                state=(tr("ui.ars4b.reports.yes") if rep.get('cp_errors_suppressed') else tr("ui.ars4b.reports.no")),
            ),
            tr("ui.ars4b.reports.swap_fec_groups_swap_txt", swap_txt=swap_txt),
            tr("ui.ars4b.reports.crc_32_stored_crc32_stored", crc32_stored=rep.get('crc32_stored')),
            tr(
                "ui.ars4b.reports.crc_32_calculated_crc32_calculated",
                crc32_calculated=rep.get('crc32_calculated'),
            ),
            tr(
                "ui.ars4b.reports.crc_32_ok_state",
                state=(tr("ui.ars4b.reports.yes") if rep.get('crc32_ok') else tr("ui.ars4b.reports.no")),
            ),
            tr("ui.ars4b.reports.source_image_source", source=rep.get('source')),
            tr("ui.ars4b.reports.result_output", output=rep.get('output')),
        ]
    )


def format_read(res: dict[str, Any]) -> str:
    desc = res.get("descriptor") or {}
    app = res.get("app") or {}
    dflash = res.get("dflash") or {}
    lines = [
        tr(
            "ui.ars4b.reports.block_descriptor_base_end_length_bytes_crc",
            base=desc.get('base', '—'),
            end=desc.get('end', '—'),
            length=desc.get('length', 0),
            crc32=desc.get('crc32', '—'),
        ),
        tr("ui.ars4b.reports.application_file", file=app.get('file', '—')),
    ]
    if dflash:
        lines.append(tr("ui.ars4b.reports.dataflash_file", file=dflash.get('file', '—')))
    lines.append(
        tr(
            "ui.ars4b.reports.block_crc_32_stored_crc32_stored_calculated",
            crc32_stored=res.get('crc32_stored'),
            crc32_calculated=res.get('crc32_calculated'),
            state=(tr("common.ok") if res.get('crc32_ok') else tr("ui.ars4b.reports.mismatch")),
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
            tr("ui.ars4b.reports.patch"),
            format_changes(patch),
            "",
            tr("ui.ars4b.reports.patched_image_patched_file", patched_file=res.get('patched_file', '—')),
            tr(
                "ui.ars4b.reports.flash_erased_erase_seconds_s_programmed_bytes",
                erase_seconds=flash.get('erase_seconds', 0),
                bytes=prog.get('bytes', 0),
                elapsed_sec=prog.get('elapsed_sec', 0),
                bytes_per_sec=prog.get('bytes_per_sec', 0),
                launch_gate=flash.get('launch_gate', '—'),
            ),
        ]
    )
