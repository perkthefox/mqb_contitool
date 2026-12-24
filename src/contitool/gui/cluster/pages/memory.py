"""Cluster memory selection and recovery controls."""

from __future__ import annotations

from typing import TYPE_CHECKING

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QVBoxLayout,
    QWidget,
)

from contitool.can.fpke import FPKE_PROFILES
from contitool.gui.widgets.page import Callout, Section, button, divider, group_label, status_readout
from contitool.i18n import tr

if TYPE_CHECKING:
    from contitool.gui.screens.fpke import FpkeScreen


def build_read_page(screen: FpkeScreen, lay: QVBoxLayout) -> None:
    busy = screen.runner.is_busy
    iface = screen.conn.interface or "slcan"
    blocker = screen._memory_blocker()
    sup = screen._support_info()
    platform_blocked = bool(sup.get("non_continental") or sup.get("fpk_basic_entry"))
    native_ok = blocker is None and not platform_blocked

    if blocker:
        warn = Callout("err")
        if blocker == "gateway":
            warn.label.setText(
                tr("ui.cluster.memory.level_8_memory_access_unavailable_through_gateway")
            )
        elif screen.document.via_gateway:
            warn.label.setText(
                tr("ui.cluster.memory.adapter_iface_selected_reading_instrument_cluster", iface=iface)
            )
        else:
            warn.label.setText(
                tr("ui.cluster.memory.adapter_iface_selected_reading_instrument_cluster_2", iface=iface)
            )
        lay.addWidget(warn)
    elif platform_blocked and sup.get("warning"):
        warn = Callout("err")
        warn.label.setText(str(sup["warning"]))
        lay.addWidget(warn)

    live_f189 = next(
        (str(it.get("value") or "").strip() for it in screen.document.ident_items if it.get("did") == "F189"),
        "",
    )
    if screen.document.source == "can" and not screen._is_kombi_mode() and not live_f189:
        sec_rec = Section()
        sec_rec.set_text(
            tr("ui.cluster.memory.cluster_recovery_dataflash_backup"),
            tr("ui.cluster.memory.dataflash_identification_did_f189_f187_missing"),
        )
        rec_row = QHBoxLayout()
        rec_row.setSpacing(12)
        lbl_prof = QLabel(tr("common.sw_profile"))
        lbl_prof.setObjectName("FieldLabel")
        cmb_prof = QComboBox()
        cmb_prof.setObjectName("RecProfileCombo")
        cmb_prof.addItem(
            tr("ui.cluster.memory.auto_backup_file_auto_probe"),
            None,
        )
        for p_key, p_cfg in FPKE_PROFILES.items():
            cmb_prof.addItem(f"{p_key.upper()} — {p_cfg['target_label']}", p_key)
        cur_idx = cmb_prof.findData(screen.document.recovery_sw_profile)
        if cur_idx >= 0:
            cmb_prof.setCurrentIndex(cur_idx)
        cmb_prof.currentIndexChanged.connect(
            lambda _i, c=cmb_prof: setattr(screen.document, "recovery_sw_profile", c.currentData())
        )
        rec_row.addWidget(lbl_prof)
        rec_row.addWidget(cmb_prof, 1)
        sec_rec.body.addLayout(rec_row)
        btn_rec = button(
            tr("ui.cluster.memory.recover_backup"),
            "PrimaryBtn",
            slot=screen.restore_dflash_from_file,
        )
        btn_rec.setEnabled(not busy and native_ok)
        sec_rec.add_footer(btn_rec)
        lay.addWidget(sec_rec)

    _add_full_read(screen, lay, busy=busy, native_ok=native_ok)

    _add_region_list(screen, lay, busy=busy, native_ok=native_ok)
    add_write_section(screen, lay, busy=busy, native_ok=native_ok)
    add_repair_section(screen, lay, busy=busy, native_ok=native_ok)


def add_repair_section(screen: FpkeScreen, lay: QVBoxLayout, *, busy: bool, native_ok: bool) -> None:
    """Render live CAN / offline DataFlash `B2000` reset and multi-SW CodeFlash / PFlash speaker fault patch controls."""
    import contextlib

    df_bytes, cf_bytes = screen._own_dflash_and_cflash()
    b2000_info = None
    if df_bytes is not None:
        with contextlib.suppress(Exception):
            b2000_info = screen._analyze_b2000_dflash(df_bytes, cf_bytes)

    spk_info = screen.document.cflash_speaker_info
    spk_err = screen.document.cflash_speaker_err

    sec_rep = Section()
    sec_rep.set_text(
        tr("ui.cluster.repair.b2000_section_title"),
        tr("ui.cluster.repair.b2000_section_desc"),
    )

    if b2000_info is not None:
        slots = list(b2000_info.get("b2000_slots") or [])
        if b2000_info.get("needs_repair"):
            b_badge = status_readout(
                tr("ui.cluster.repair.b2000_found_badge", count=len(slots)),
                "warn",
            )
        else:
            b_badge = status_readout(tr("ui.cluster.repair.b2000_clean_badge"), "ok")
        sec_rep.head.addWidget(b_badge, 0, Qt.AlignmentFlag.AlignVCenter)

    b2_row = QHBoxLayout()
    b2_row.setSpacing(8)
    btn_can_b2000 = button(
        tr("ui.cluster.repair.reset_b2000_can_btn"),
        "PrimaryBtn" if (b2000_info is None or not b2000_info.get("needs_repair")) else "",
        slot=screen.run_can_reset_b2000,
    )
    btn_can_b2000.setEnabled(not busy and native_ok)
    btn_df_b2000 = button(
        tr("ui.cluster.repair.repair_b2000_dflash_btn"),
        "PrimaryBtn" if (b2000_info is not None and b2000_info.get("needs_repair")) else "",
        slot=screen.repair_dflash_b2000,
    )
    btn_df_b2000.setEnabled(
        not busy and df_bytes is not None and bool(b2000_info and b2000_info.get("needs_repair"))
    )
    b2_row.addWidget(btn_can_b2000)
    b2_row.addWidget(btn_df_b2000)
    b2_row.addStretch(1)
    sec_rep.body.addLayout(b2_row)

    sec_rep.body.addWidget(divider())

    spk_hdr = QHBoxLayout()
    spk_hdr.setSpacing(10)
    spk_hdr.addWidget(group_label(tr("ui.cluster.repair.speaker_section_title")), 1)
    if spk_info is not None:
        st = str(spk_info.get("state") or "")
        crc_ok = bool(spk_info.get("memcheck_covering_valid"))
        if st == "speaker_disabled":
            s_lbl, s_tone = tr("ui.cluster.repair.speaker_disabled_badge"), ("ok" if crc_ok else "warn")
        elif st == "stock":
            s_lbl, s_tone = tr("ui.cluster.repair.speaker_stock_badge"), ("info" if crc_ok else "warn")
        else:
            s_lbl, s_tone = tr("ui.cluster.repair.speaker_custom_badge"), "warn"
    elif spk_err:
        s_lbl, s_tone = tr("ui.cluster.boot.codeflash_parse_error"), "err"
    else:
        s_lbl, s_tone = tr("ui.cluster.boot.codeflash_not_loaded"), "muted"
    spk_hdr.addWidget(status_readout(s_lbl, s_tone), 0, Qt.AlignmentFlag.AlignVCenter)
    sec_rep.body.addLayout(spk_hdr)

    if spk_info is not None:
        offs_txt = ", ".join(spk_info.get("patch_offsets") or [])
        crc_cnt = int(spk_info.get("memcheck_active_covering_count") or 0)
        desc_spk = tr(
            "ui.cluster.repair.speaker_section_loaded_desc",
            offs=offs_txt,
            crc_cnt=crc_cnt,
        )
    elif spk_err:
        desc_spk = spk_err
    else:
        desc_spk = tr("ui.cluster.repair.speaker_section_desc")
    lbl_spk_desc = QLabel(desc_spk)
    lbl_spk_desc.setObjectName("Hint")
    lbl_spk_desc.setWordWrap(True)
    sec_rep.body.addWidget(lbl_spk_desc)

    spk_btns: list[QWidget] = []
    if spk_info is not None:
        if spk_info.get("state") != "speaker_disabled":
            btn_dis = button(
                tr("ui.cluster.repair.disable_speaker_fault_btn"),
                "PrimaryBtn",
                slot=lambda: screen.apply_cflash_speaker_patch(restore_stock=False),
            )
            btn_dis.setEnabled(not busy)
            spk_btns.append(btn_dis)
        if spk_info.get("state") != "stock":
            btn_rest = button(
                tr("ui.cluster.repair.restore_speaker_check_btn"),
                "GhostBtn",
                slot=lambda: screen.apply_cflash_speaker_patch(restore_stock=True),
            )
            btn_rest.setEnabled(not busy)
            spk_btns.append(btn_rest)
        btn_save_cf = button(
            tr("ui.cluster.repair.save_codeflash_btn"),
            slot=screen.save_cflash_as,
        )
        btn_save_cf.setEnabled(not busy)
        spk_btns.append(btn_save_cf)

    btn_open_cf = button(
        tr("ui.cluster.repair.open_codeflash_btn"),
        "GhostBtn" if spk_info is not None else "PrimaryBtn",
        slot=lambda: screen.load_cflash_for_speaker(),
    )
    btn_open_cf.setEnabled(not busy)
    spk_btns.append(btn_open_cf)
    sec_rep.add_footer(*spk_btns)
    screen._secondary_section(lay, "b2000_repair", sec_rep)


def add_write_section(screen: FpkeScreen, lay: QVBoxLayout, *, busy: bool, native_ok: bool) -> None:
    write = Section()
    write.set_text(
        tr("ui.cluster.memory.write_restore"),
        tr("ui.cluster.memory.these_actions_change_ecu_memory_check_part"),
    )
    current = button(
        tr("ui.cluster.memory.write_current_dump_ecu"), slot=screen.write_dflash_to_ecu
    )
    current.setEnabled(not busy and native_ok and screen.document.dflash_info is not None)
    restore = button(tr("ui.cluster.memory.restore_file"), slot=screen.restore_dflash_from_file)
    restore.setEnabled(not busy and native_ok)
    write.add_footer(current, restore)
    screen._secondary_section(lay, "write", write)


def _add_full_read(screen: FpkeScreen, lay: QVBoxLayout, *, busy: bool, native_ok: bool) -> None:
    sec_full = Section()
    sec_full.set_text(
        tr("ui.cluster.memory.what_include_backup"),
        tr("ui.cluster.memory.dataflash_64_kb_extra_area_256_b"),
    )
    if screen.document.via_gateway and native_ok:
        gw_badge = status_readout(
            tr(
                "ui.cluster.navigation.via_j533_gateway_ram_bridge_ch_gateway",
                gateway_channel=screen.document.gateway_channel,
            ),
            "ok" if screen._support_info()["verified"] else "warn",
        )
        gw_badge.setToolTip(
            tr("ui.cluster.memory.during_memory_read_write_j533_gateway_automatically")
        )
        sec_full.head.addWidget(gw_badge, 0, Qt.AlignmentFlag.AlignVCenter)

    opts = QGridLayout()
    opts.setHorizontalSpacing(24)
    opts.setVerticalSpacing(6)

    chk_stream = QCheckBox(tr("ui.cluster.memory.fast_can_streaming"))
    chk_stream.setChecked(screen.options.stream)
    chk_stream.toggled.connect(lambda v: setattr(screen.options, "stream", bool(v)))

    chk_uf = QCheckBox(tr("ui.cluster.memory.uflash_32_kb"))
    chk_uf.setChecked(screen.options.uflash)
    chk_uf.toggled.connect(lambda v: setattr(screen.options, "uflash", bool(v)))

    chk_bf = QCheckBox(tr("ui.cluster.memory.bflash_96_kb"))
    chk_bf.setChecked(screen.options.bflash)
    chk_bf.toggled.connect(lambda v: setattr(screen.options, "bflash", bool(v)))

    chk_cf = QCheckBox(tr("ui.cluster.memory.codeflash_2_mb"))
    chk_cf.setChecked(screen.options.cflash)
    chk_cf.toggled.connect(lambda v: setattr(screen.options, "cflash", bool(v)))

    opts.addWidget(chk_stream, 0, 0)
    opts.addWidget(chk_uf, 0, 1)
    opts.addWidget(chk_bf, 1, 0)
    opts.addWidget(chk_cf, 1, 1)
    opts.setColumnStretch(2, 1)
    sec_full.body.addLayout(opts)

    btn_full = button(
        tr("common.read_ecu"),
        "PrimaryBtn",
        slot=screen._run_full_read,
    )
    btn_full.setEnabled(not busy and native_ok)
    sec_full.add_footer(btn_full)
    lay.addWidget(sec_full)


def _add_region_list(screen: FpkeScreen, lay: QVBoxLayout, *, busy: bool, native_ok: bool) -> None:
    sec_ind = Section()
    sec_ind.set_text(tr("common.read_single_memory_area"))
    btn_df = button(
        tr("ui.cluster.memory.dataflash_64_kb"),
        slot=lambda: screen._run_region_read("dflash", use_stream=False),
    )
    btn_ex = button(
        tr("ui.cluster.memory.extra_area_256_b"),
        slot=lambda: screen._run_region_read("extra", use_stream=False),
    )
    btn_uf = button(
        tr("ui.cluster.memory.uflash_32_kb"),
        slot=lambda: screen._run_region_read("uflash", use_stream=screen.options.stream),
    )
    btn_bf = button(
        tr("ui.cluster.memory.bflash_96_kb"),
        slot=lambda: screen._run_region_read("bflash", use_stream=screen.options.stream),
    )
    btn_cf = button(
        tr("ui.cluster.memory.codeflash_2_mb"),
        slot=lambda: screen._run_region_read("cflash", use_stream=screen.options.stream),
    )
    for b in (btn_df, btn_ex, btn_uf, btn_bf, btn_cf):
        b.setEnabled(not busy and native_ok)
    ind_grid = QGridLayout()
    ind_grid.setHorizontalSpacing(8)
    ind_grid.setVerticalSpacing(8)
    ind_grid.addWidget(btn_df, 0, 0)
    ind_grid.addWidget(btn_ex, 0, 1)
    ind_grid.addWidget(btn_uf, 0, 2)
    ind_grid.addWidget(btn_bf, 1, 0)
    ind_grid.addWidget(btn_cf, 1, 1)
    ind_grid.setColumnStretch(3, 1)
    sec_ind.body.addLayout(ind_grid)
    screen._secondary_section(lay, "individual", sec_ind)
