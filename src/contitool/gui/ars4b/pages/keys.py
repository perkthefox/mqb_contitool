"""Radar key form and readouts."""

from __future__ import annotations

from typing import TYPE_CHECKING

from PySide6.QtWidgets import QCheckBox, QGridLayout, QLineEdit, QWidget

from contitool.gui.ars4b.fields import bind_hex_validator, compact_section, copy_text
from contitool.gui.theme import mono_font
from contitool.gui.widgets.fields import field_box
from contitool.gui.widgets.page import (
    Section,
    button,
    copy_button,
    divider,
    status_readout,
)
from contitool.i18n import tr

if TYPE_CHECKING:
    from contitool.gui.screens.ars4b import Ars4bScreen


def build_radar_keys(screen: Ars4bScreen) -> Section:
    keys = screen.session.keys
    sec_keys = compact_section(
        tr("ui.ars4b.keys.radar_keys_ika_gfa_vehicle_pairing"),
        tr("ui.ars4b.keys.read_individual_key_ika_00be_vehicle_group"),
    )
    if keys.get("state_source") == "vfbl_nvm":
        sec_keys.head.addWidget(
            status_readout(tr("ui.ars4b.keys.vfbl_nvm_fee_crc_16_ok"), "ok")
        )
    elif keys.get("ika_hex"):
        ram_ok = keys.get("ram_layout_valid") is not False
        sec_keys.head.addWidget(
            status_readout(
                tr("ui.ars4b.keys.ram_xcp_ika_ok")
                if ram_ok
                else tr("ui.ars4b.keys.ram_xcp_unverified"),
                "ok" if ram_ok else "warn",
            )
        )
    else:
        sec_keys.head.addWidget(
            status_readout(tr("ui.ars4b.keys.ram_vfbl_fbl_uds_2e"), "info")
        )

    ika = str(keys.get("ika_hex") or "")
    gfa = str(keys.get("gfa_hex") or "")

    read_grid = QGridLayout()
    read_grid.setHorizontalSpacing(12)
    read_grid.setVerticalSpacing(8)
    read_grid.setColumnStretch(0, 1)
    read_grid.setColumnStretch(1, 1)

    ed_ika = QLineEdit(ika.upper())
    ed_ika.setFont(mono_font(12))
    ed_ika.setReadOnly(True)
    ed_ika.setPlaceholderText(tr("common.not_read_3"))
    ed_ika.setCursorPosition(0)
    btn_cp_ika = copy_button(slot=lambda: copy_text(screen, ika.upper(), "IKA"))
    c_ika, _ = field_box(
        tr("ui.ars4b.keys.read_radar_ika_did_0x00be"),
        ed_ika,
        badge_text="16 B" if ika else "",
        badge_tone="ok" if ika else "muted",
        trailing=(btn_cp_ika,),
    )
    read_grid.addWidget(c_ika, 0, 0)

    ed_gfa = QLineEdit(gfa.upper())
    ed_gfa.setFont(mono_font(12))
    ed_gfa.setReadOnly(True)
    ed_gfa.setPlaceholderText(tr("common.not_read_3"))
    ed_gfa.setCursorPosition(0)
    btn_cp_gfa = copy_button(slot=lambda: copy_text(screen, gfa.upper(), "GFA"))
    c_gfa, _ = field_box(
        tr("ui.ars4b.keys.read_vehicle_gfa_did_0x00bd"),
        ed_gfa,
        badge_text="16 B" if gfa else "",
        badge_tone="ok" if gfa else "muted",
        trailing=(btn_cp_gfa,),
    )
    read_grid.addWidget(c_gfa, 0, 1)
    sec_keys.body.addLayout(read_grid)

    sec_keys.body.addWidget(divider())

    wr_grid = QGridLayout()
    wr_grid.setHorizontalSpacing(12)
    wr_grid.setVerticalSpacing(8)
    wr_grid.setColumnStretch(0, 1)
    wr_grid.setColumnStretch(1, 1)

    cur_ika_init = ika.upper() if screen.draft.cur_ika is None else screen.draft.cur_ika
    screen.ed_cur_ika = QLineEdit(cur_ika_init)
    screen.ed_cur_ika.setFont(mono_font(12))
    screen.ed_cur_ika.setPlaceholderText(tr("ui.ars4b.keys.automatic_read"))
    screen.ed_cur_ika.setToolTip(
        tr("ui.ars4b.keys.leave_field_blank_read_value_automatically")
    )
    screen.ed_cur_ika.textChanged.connect(lambda t: setattr(screen.draft, "cur_ika", t))
    btn_use_ika = button(
        tr("common.use_read_ika"),
        "InlineBtn",
        slot=lambda: screen.ed_cur_ika.setText(ika.upper()),
    )
    btn_use_ika.setEnabled(bool(ika))
    c_cur, b_cur = field_box(
        tr("ui.ars4b.keys.current_radar_ika_encrypts_container"),
        screen.ed_cur_ika,
        trailing=(btn_use_ika,),
    )
    bind_hex_validator(screen.ed_cur_ika, b_cur, 16, allow_empty=True)
    wr_grid.addWidget(c_cur, 0, 0)

    screen.ed_new_ika = QLineEdit(screen.draft.new_ika)
    screen.ed_new_ika.setFont(mono_font(12))
    screen.ed_new_ika.setPlaceholderText(tr("ui.ars4b.keys.no_change"))
    screen.ed_new_ika.textChanged.connect(lambda t: setattr(screen.draft, "new_ika", t))
    c_new_ika, b_new_ika = field_box(
        tr("common.new_ika_did_0x00be_optional"),
        screen.ed_new_ika,
    )
    bind_hex_validator(screen.ed_new_ika, b_new_ika, 16, allow_empty=True)
    wr_grid.addWidget(c_new_ika, 0, 1)
    sec_keys.body.addLayout(wr_grid)

    new_gfa_init = gfa.upper() if screen.draft.new_gfa is None else screen.draft.new_gfa
    screen.ed_new_gfa = QLineEdit(new_gfa_init)
    screen.ed_new_gfa.setFont(mono_font(12))
    screen.ed_new_gfa.setPlaceholderText("32 HEX (16 B)")
    screen.ed_new_gfa.textChanged.connect(lambda t: setattr(screen.draft, "new_gfa", t))
    gfa_trailing: tuple[QWidget, ...] = ()
    if callable(screen._cluster_provider):
        screen.btn_gfa_from_cluster = button(
            tr("ui.ars4b.keys.17_fpk_e"),
            "InlineBtn",
            slot=screen.action_fill_gfa_from_cluster,
        )
        gfa_trailing = (screen.btn_gfa_from_cluster,)
    c_new_gfa, b_new_gfa = field_box(
        tr("ui.ars4b.keys.target_vehicle_gfa_did_0x00bd_slot_1"),
        screen.ed_new_gfa,
        trailing=gfa_trailing,
    )
    bind_hex_validator(screen.ed_new_gfa, b_new_gfa, 16, allow_empty=True)
    sec_keys.body.addWidget(c_new_gfa)

    screen.chk_wr_reset = QCheckBox(
        tr("ui.ars4b.keys.reboot_radar_uds_11_02_after_writing")
    )
    screen.chk_wr_reset.setChecked(screen.draft.write_reset)
    screen.chk_wr_reset.toggled.connect(lambda v: setattr(screen.draft, "write_reset", bool(v)))
    sec_keys.body.addWidget(screen.chk_wr_reset)

    btn_rd_keys = screen._register_can_btn(
        button(tr("ui.ars4b.keys.read_keys_xcp"), slot=screen.action_read_keys),
        needs_xcp=True,
    )
    btn_rd_keys_vfbl = screen._register_can_btn(
        button(tr("ui.ars4b.keys.read_via_vfbl_fbl"), slot=screen.action_read_keys_vfbl),
        needs_xcp=True,
    )
    btn_wr_keys = screen._register_can_btn(
        button(tr("ui.ars4b.keys.write_keys_uds"), "PrimaryBtn", slot=screen.action_write_keys),
    )
    sec_keys.add_footer(btn_wr_keys, btn_rd_keys, btn_rd_keys_vfbl)
    return sec_keys
