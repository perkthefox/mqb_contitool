"""Memory page, selected file preview and last read summary."""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QCheckBox, QFrame, QGridLayout, QHBoxLayout, QLabel, QSizePolicy, QVBoxLayout, QWidget

from contitool.core.ars4b import (
    ARS4B_APP_BASE,
    ARS4B_BRES_BASE,
    ARS4B_BRES_SIZE,
    ARS4B_DFLASH_ADDR,
    ARS4B_DFLASH_SIZE,
    ARS4B_VFBL_BASE,
    ARS4B_VFBL_SIZE,
    ars4b_describe_patched_swap,
)
from contitool.gui.ars4b.fields import build_swap_table, compact_section, open_folder_on_disk
from contitool.gui.ars4b.pages.access import build_access_banner
from contitool.gui.ars4b.reports import format_size
from contitool.gui.theme import mono_font, set_tone
from contitool.gui.widgets.fields import field_box, metric_strip
from contitool.gui.widgets.page import Callout, Section, button, status_readout
from contitool.i18n import tr

if TYPE_CHECKING:
    from contitool.gui.screens.ars4b import Ars4bScreen


def build_memory_page(screen: Ars4bScreen, lay: QVBoxLayout) -> None:
    fw_banner = build_access_banner(screen, page_key="memory")
    if fw_banner is not None:
        lay.addWidget(fw_banner)

    _add_read_sections(screen, lay)

    _add_image_section(screen, lay)


def _last_read_summary(screen: Ars4bScreen) -> QFrame:
    box = QFrame()
    box.setObjectName("MetaStrip")
    lay = QHBoxLayout(box)
    lay.setContentsMargins(12, 8, 10, 8)
    lay.setSpacing(10)

    target_file: Path | None = None
    if screen.session.last_app_report:
        app_d = screen.session.last_app_report.get("app") or {}
        f_str = str(app_d.get("file") or "")
        if f_str:
            target_file = Path(f_str)
        crc_ok = bool(screen.session.last_app_report.get("crc32_ok"))
        p_st = screen.session.last_app_report.get("patch_state")
        p_badge = ""
        if isinstance(p_st, dict):
            if p_st.get("cp_patched") and p_st.get("swap_patched"):
                rows_p = p_st.get("swap_rows") or ars4b_describe_patched_swap(p_st.get("swap_groups") or [])
                fecs = ", ".join(str(r["code"]) for r in rows_p if r.get("active")) or tr("ui.ars4b.memory.all_off")
                p_badge = f" · <b>CP OFF + SWaP ({fecs})</b>"
            elif p_st.get("cp_patched"):
                p_badge = f" · <b>{tr("ui.ars4b.memory.patched_cp_off_only")}</b>"
            elif int(p_st.get("patched_sites") or 0) == 0:
                p_badge = f" · {tr("ui.ars4b.memory.factory_stock_unpatched")}"
        mode_tag = " · VFBL (FbL)" if screen.session.last_app_report.get("read_mode") == "vfbl" else ""
        txt = tr(
            "ui.ars4b.memory.last_dump_target_file_mode_tag_crc",
            target_file=target_file.name if target_file else 'app.bin',
            mode_tag=mode_tag,
            crc32_calculated=screen.session.last_app_report.get('crc32_calculated', '—'),
            crc_ok=('OK' if crc_ok else tr("ui.ars4b.memory.mismatch")),
            p_badge=p_badge,
        )
    else:
        rep = screen.session.last_mem_report
        f_str = str(rep.get("file") or "")
        if f_str:
            target_file = Path(f_str)
        mode_tag = " · VFBL (FbL)" if rep.get("read_mode") == "vfbl" else ""
        txt = tr(
            "ui.ars4b.memory.last_dump_region_format_size_mode_tag",
            region=rep.get('region', '—'),
            format_size=format_size(int(rep.get('length') or 0)),
            mode_tag=mode_tag,
            elapsed_sec=rep.get('elapsed_sec', 0),
            bytes_per_sec=rep.get('bytes_per_sec', 0),
        )
    lbl = QLabel(txt)
    lbl.setTextFormat(Qt.TextFormat.RichText)
    lbl.setWordWrap(True)
    lay.addWidget(lbl, 1)
    if target_file is not None:
        btn_open = button(
            tr("common.open_folder"),
            "InlineBtn",
            slot=lambda p=target_file.parent: open_folder_on_disk(p),
        )
        lay.addWidget(btn_open, 0, Qt.AlignmentFlag.AlignVCenter)
    return box


def _image_preview(screen: Ars4bScreen, path: Path) -> QWidget | None:
    st = screen._inspect_file_cached(path)
    if st is None:
        return None
    src_kind = str(st.get("source_kind") or "RAW .bin")
    desc_len = int(st.get("descriptor_length") or 0)
    p_cnt = int(st.get("patched_sites") or 0)
    tot = int(st.get("total_sites") or 8)
    sw_g = st.get("swap_groups")
    if p_cnt == 0 and not st.get("swap_legacy_caller"):
        p_txt, p_tone = tr("common.factory_stock"), "info"
    elif st.get("swap_legacy_caller"):
        p_txt, p_tone = tr("ui.ars4b.memory.legacy_swap_patch_update"), "warn"
    elif st.get("cp_patched") and isinstance(sw_g, list):
        p_txt, p_tone = f"CP OFF + SWaP ({', '.join(str(x) for x in sw_g)})", "ok"
    elif st.get("cp_patched"):
        p_txt, p_tone = tr("common.cp_off_only"), "ok"
    elif isinstance(sw_g, list):
        p_txt, p_tone = f"SWaP ({', '.join(str(x) for x in sw_g)})", "ok"
    else:
        p_txt, p_tone = tr("ui.ars4b.memory.patched_p_cnt_tot", p_cnt=p_cnt, tot=tot), "ok"

    wrap = QWidget()
    wlay = QVBoxLayout(wrap)
    wlay.setContentsMargins(0, 0, 0, 0)
    wlay.setSpacing(6)
    wlay.addWidget(
        metric_strip(
            [
                (tr("ui.ars4b.memory.format"), src_kind, "info"),
                (tr("ui.ars4b.memory.block_size"), format_size(desc_len), "muted"),
                ("CRC-32", str(st.get("crc32_calculated") or "—"), "ok" if st.get("crc32_ok") else "err"),
                (tr("ui.ars4b.memory.image_state"), p_txt, p_tone),
            ]
        )
    )
    sw_rows = st.get("swap_rows") or (ars4b_describe_patched_swap(sw_g) if isinstance(sw_g, list) else [])
    if sw_rows:
        wlay.addWidget(build_swap_table(sw_rows))
    return wrap


def _add_read_sections(screen: Ars4bScreen, lay: QVBoxLayout) -> None:
    sec_live = compact_section(
        tr("ui.ars4b.memory.live_radar_memory_backup_over_can_xcp"),
        tr("ui.ars4b.memory.dumps_flash_via_block_xcp_upload_0xf5"),
    )
    sec_live.head.addWidget(status_readout("NXP S32R274 · 2.0 MiB", "info"))

    screen.chk_read_via_vfbl = QCheckBox(
        tr("ui.ars4b.memory.read_directly_via_vfbl_bootloader_fbl_240")
    )
    screen.chk_read_via_vfbl.setToolTip(
        tr("ui.ars4b.memory.enters_vfbl_bootloader_10_02_240_b")
    )
    screen.chk_read_via_vfbl.setChecked(screen.draft.read_via_vfbl)
    screen.chk_read_via_vfbl.toggled.connect(lambda v: setattr(screen.draft, "read_via_vfbl", bool(v)))
    sec_live.body.addWidget(screen.chk_read_via_vfbl)

    mem_grid = QGridLayout()
    mem_grid.setHorizontalSpacing(10)
    mem_grid.setVerticalSpacing(8)
    mem_grid.setColumnStretch(0, 1)
    mem_grid.setColumnStretch(1, 1)

    regions = (
        (
            "app",
            tr("ui.ars4b.memory.application_firmware"),
            f"0x{ARS4B_APP_BASE:08X}",
            "~1.75 MiB",
            tr("ui.ars4b.memory.exact_descriptor_range_crc_32_check"),
        ),
        (
            "dflash",
            tr("ui.ars4b.memory.data_flash_nvm"),
            f"0x{ARS4B_DFLASH_ADDR:08X}",
            format_size(ARS4B_DFLASH_SIZE),
            tr("ui.ars4b.memory.calibrations_keys_nvm_20_s"),
        ),
        (
            "vfbl",
            tr("ui.ars4b.memory.vfbl_bootloader"),
            f"0x{ARS4B_VFBL_BASE:08X}",
            format_size(ARS4B_VFBL_SIZE),
            tr("ui.ars4b.memory.flash_bootloader_sa2_xcp_pgm"),
        ),
        (
            "bres",
            tr("ui.ars4b.memory.bres_boot_manager"),
            f"0x{ARS4B_BRES_BASE:08X}",
            format_size(ARS4B_BRES_SIZE),
            tr("ui.ars4b.memory.s32r274_startup_boot_manager"),
        ),
    )

    for idx, (reg_code, title_r, addr_r, sz_r, sub_r) in enumerate(regions):
        tile = QFrame()
        tile.setObjectName("MetaStrip")
        tile.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        tl = QHBoxLayout(tile)
        tl.setContentsMargins(12, 8, 10, 8)
        tl.setSpacing(10)

        info_col = QVBoxLayout()
        info_col.setContentsMargins(0, 0, 0, 0)
        info_col.setSpacing(2)

        row_top = QHBoxLayout()
        row_top.setContentsMargins(0, 0, 0, 0)
        row_top.setSpacing(8)
        lbl_t = QLabel(title_r)
        lbl_t.setWordWrap(True)
        lbl_t.setObjectName("FieldLabel")
        lbl_t.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        lbl_sz = QLabel(sz_r)
        lbl_sz.setFont(mono_font(10))
        set_tone(lbl_sz, "info")
        row_top.addWidget(lbl_t, 1)
        row_top.addWidget(lbl_sz, 0)
        info_col.addLayout(row_top)

        lbl_m = QLabel(f"{addr_r} · {sub_r}")
        lbl_m.setObjectName("Hint")
        lbl_m.setWordWrap(True)
        lbl_m.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        info_col.addWidget(lbl_m)
        tl.addLayout(info_col, 1)

        slot_fn = (
            (lambda: screen.action_read_app(with_dflash=False))
            if reg_code == "app"
            else (lambda r=reg_code: screen.action_read_region(r))
        )
        btn_r = screen._register_can_btn(
            button(tr("common.read_2"), "InlineBtn", slot=slot_fn),
            needs_xcp=True,
        )
        btn_r.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)
        tl.addWidget(btn_r, 0, Qt.AlignmentFlag.AlignVCenter)
        mem_grid.addWidget(tile, idx // 2, idx % 2)
    regions = Section()
    regions.set_text(tr("common.read_single_memory_area"))
    regions.body.addLayout(mem_grid)

    resume_app = screen._peek_resume_dir("ars4b_app", dumps=True, state_file="app_state.json")
    if resume_app is not None:
        r_box = Callout("info")
        r_box.label.setText(
            tr(
                "ui.ars4b.memory.interrupted_application_read_found_clicking_read",
                resume_app_name=resume_app.name,
            )
        )
        sec_live.body.addWidget(r_box)

    hours_note = Callout("info")
    hours_note.label.setText(
        tr("ui.ars4b.memory.reading_application_1_75_mib_via_block")
    )
    sec_live.body.addWidget(hours_note)

    if screen.session.last_app_report or screen.session.last_mem_report:
        sec_live.body.addWidget(_last_read_summary(screen))

    btn_full_app = screen._register_can_btn(
        button(
            tr("ui.ars4b.memory.read_application_dataflash"),
            "PrimaryBtn",
            slot=screen.action_read_app,
        ),
        needs_xcp=True,
    )
    btn_fast_df = screen._register_can_btn(
        button(
            tr("ui.ars4b.memory.data_flash_only_64_kib"),
            slot=lambda: screen.action_read_region("dflash"),
        ),
        needs_xcp=True,
    )
    sec_live.add_footer(btn_full_app, btn_fast_df)
    lay.addWidget(sec_live)
    screen._secondary_section(lay, "regions", regions)


def _add_image_section(screen: Ars4bScreen, lay: QVBoxLayout) -> None:
    sec_fl = compact_section(
        tr("ui.ars4b.memory.flash_application_bin_odx_frf"),
        tr("ui.ars4b.memory.programs_segment_0x50_0x00fc0000_via_vfbl"),
    )
    sec_fl.head.addWidget(status_readout(tr("ui.ars4b.memory.built_db_30_vfbl_0x50"), "ok"))

    lbl_app = QLabel(
        screen.session.app_image_path.name
        if screen.session.app_image_path is not None
        else tr("ui.ars4b.memory.no_file_selected_bin_odx_frf")
    )
    lbl_app.setFont(mono_font(12))
    lbl_app.setWordWrap(True)
    btn_app = button(tr("ui.ars4b.memory.select_image"), "InlineBtn", slot=screen.action_choose_app_image)
    c_app, _ = field_box(
        tr("ui.ars4b.memory.application_firmware_file_0x00fc0000"),
        lbl_app,
        badge_text=tr("ui.ars4b.memory.db_30_built"),
        badge_tone="ok",
        trailing=(btn_app,),
    )
    sec_fl.body.addWidget(c_app)

    if screen.session.app_image_path is not None and screen.session.app_image_path.is_file():
        preview = _image_preview(screen, screen.session.app_image_path)
        if preview is not None:
            sec_fl.body.addWidget(preview)

    if screen.session.last_flash_report:
        rep = screen.session.last_flash_report
        if rep.get("mode") == "odx_uds":
            blks = rep.get("blocks") or []
            tot_u = sum(int(b.get("uncompressed_bytes") or 0) for b in blks)
            tot_er = round(sum(float(b.get("erase_sec") or 0.0) for b in blks), 1)
            tot_wr = max(0.1, sum(float(b.get("write_sec") or 0.0) for b in blks))
            tot_c = sum(int(b.get("compressed_bytes") or 0) for b in blks)
            sec_fl.body.addWidget(
                metric_strip(
                    [
                        (tr("ui.ars4b.memory.programmed"), format_size(tot_u), "ok"),
                        (tr("ui.ars4b.memory.erase"), f"{tot_er} s", "muted"),
                        (tr("common.speed"), f"{tot_c / 1024.0 / tot_wr:.1f} KiB/s", "muted"),
                        (
                            tr("ui.ars4b.memory.booted_sw"),
                            str(rep.get("booted_sw_version") or rep.get("sw_version") or "OK"),
                            "ok",
                        ),
                    ]
                )
            )
        else:
            prog = rep.get("program") or {}
            sec_fl.body.addWidget(
                metric_strip(
                    [
                        (
                            tr("ui.ars4b.memory.programmed"),
                            format_size(int(prog.get("bytes") or rep.get("image_bytes") or 0)),
                            "ok",
                        ),
                        (tr("ui.ars4b.memory.erase"), f"{rep.get('erase_seconds', 0)} s", "muted"),
                        (tr("common.speed"), f"{prog.get('bytes_per_sec', 0)} B/s", "muted"),
                        ("LAUNCH-GATE", str(rep.get("launch_gate") or "OK"), "ok"),
                    ]
                )
            )

    odx_sel = screen.session.app_image_path is not None and screen.session.app_image_path.suffix.lower() in (
        ".odx",
        ".odx-f",
        ".frf",
    )
    btn_flash = screen._register_can_btn(
        button(tr("ui.ars4b.memory.flash_radar"), "PrimaryBtn", slot=screen.action_flash_app),
        needs_xcp=not odx_sel,
        needs_flash_write=not odx_sel,
    )
    btn_pf_sel = button(
        tr("ui.ars4b.memory.patch_cp_swap_flash"),
        slot=screen.action_patch_and_flash_selected_flash_image,
    )
    if screen.session.app_image_path is None:
        btn_pf_sel.setEnabled(False)
    else:
        screen._register_can_btn(
            btn_pf_sel,
            needs_xcp=True,
            needs_flash_write=True,
        )
    btn_patch_this = button(
        tr("ui.ars4b.memory.save_cp_swap_patch_bin"),
        slot=screen.action_patch_selected_flash_image,
    )
    btn_patch_this.setEnabled(screen.session.app_image_path is not None)
    sec_fl.add_footer(btn_flash, btn_pf_sel, btn_patch_this)
    screen._secondary_section(lay, "fl", sec_fl)
