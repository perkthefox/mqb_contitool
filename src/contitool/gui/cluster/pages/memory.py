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
)

from contitool.can.fpke import FPKE_PROFILES
from contitool.gui.widgets.page import Callout, Section, button, status_readout
from contitool.i18n import tr

if TYPE_CHECKING:
    from contitool.gui.screens.fpke import FpkeScreen


def build_read_page(screen: FpkeScreen, lay: QVBoxLayout) -> None:
    busy = screen.runner.is_busy
    iface = screen.conn.interface or "slcan"
    blocker = screen._memory_blocker()
    native_ok = blocker is None and not screen._support_info().get("non_continental")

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
