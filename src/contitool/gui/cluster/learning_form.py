"""Widget layout for the cluster learning dialog."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QFrame, QHBoxLayout, QLabel, QLineEdit, QSpinBox

from contitool.gui.cluster.fields import bind_hex_validator, compact_section
from contitool.gui.theme import mono_font, set_tone
from contitool.gui.widgets.fields import field_box
from contitool.gui.widgets.labels import WrapCheckBox
from contitool.gui.widgets.page import Section, button, group_label, status_readout
from contitool.i18n import tr

if TYPE_CHECKING:
    from contitool.gui.dialogs.cluster_learning import ClusterLearningDialog


def build_form(
    dialog: ClusterLearningDialog,
    *,
    slots: dict[str, Any],
    meta: dict[str, Any],
    part_number: str,
    initial_s0_hex: str,
    initial_s1_hex: str,
    cur_learned: int,
) -> None:
    dialog._scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
    dialog.body.setContentsMargins(18, 6, 18, 6)
    dialog.body.setSpacing(6)

    _add_status(dialog, cur_learned)

    _add_fields(dialog, slots, meta, part_number, initial_s0_hex, initial_s1_hex)

    _add_configuration(dialog, cur_learned)

    _add_progress_controls(dialog)


def _add_status(dialog: ClusterLearningDialog, cur_learned: int) -> None:
    dialog.strip_status = QFrame()
    dialog.strip_status.setObjectName("ResultStrip")
    st_lay = QHBoxLayout(dialog.strip_status)
    st_lay.setContentsMargins(12, 5, 12, 5)
    st_lay.setSpacing(10)
    dialog.lbl_live_status = QLabel(
        tr(
            "ui.cluster.learning_form.dump_cur_learned_learned_key_s_crc",
            cur_learned=cur_learned,
            expected_crc_a=dialog._expected_crc_a or '—',
            expected_crc_b=dialog._expected_crc_b or '—',
        )
    )
    dialog.lbl_live_status.setWordWrap(True)
    set_tone(dialog.lbl_live_status, "info")
    dialog.btn_poll_coil = button(
        tr("ui.cluster.learning_form.poll_lf_coil_02e4"),
        "InlineBtn",
        slot=dialog.run_poll_coil,
    )
    st_lay.addWidget(dialog.lbl_live_status, 1)
    st_lay.addWidget(dialog.btn_poll_coil, 0)
    dialog.body.addWidget(dialog.strip_status)


def _add_fields(
    dialog: ClusterLearningDialog,
    slots: dict[str, Any],
    meta: dict[str, Any],
    part_number: str,
    initial_s0_hex: str,
    initial_s1_hex: str,
) -> None:
    sec_s01 = _tight_card(Section())
    sec_s01.set_text(
        tr("ui.cluster.learning_form.step_1_slot_secret_s0_s1_32"),
    )
    dialog.lbl_crc_state = status_readout(tr("ui.cluster.learning_form.awaiting_s0_s1"), "warn")
    sec_s01.head.addWidget(dialog.lbl_crc_state, 0, Qt.AlignmentFlag.AlignVCenter)

    lbl_s01_hint = QLabel(
        tr("ui.cluster.learning_form.hold_working_key_lf_coil_kl15_extract")
    )
    lbl_s01_hint.setObjectName("Hint")
    lbl_s01_hint.setWordWrap(True)
    sec_s01.body.addWidget(lbl_s01_hint)

    raw_s0 = initial_s0_hex or str(slots.get("S0") or "").upper()
    raw_s1 = initial_s1_hex or str(slots.get("S1") or "").upper()
    if raw_s0 in ("FF" * 16, "00" * 16):
        raw_s0 = ""
    if raw_s1 in ("FF" * 16, "00" * 16):
        raw_s1 = ""

    s01_row = QHBoxLayout()
    s01_row.setSpacing(10)
    if dialog._kombi_mode:
        from contitool.core.kombi import get_kombi_sw_profile

        k_prof = get_kombi_sw_profile(
            sw_version=str(meta.get("sw_version_eel") or ""),
            part_number=part_number,
        )
        lbl_s0_addr = f"S0 (RAM 0x{int(k_prof['ram_slot_a_addr']):08X} / EEL 0x69)"
        lbl_s1_addr = f"S1 (RAM 0x{int(k_prof['ram_slot_b_addr']):08X} / EEL 0x69)"
    else:
        lbl_s0_addr = "S0 (RAM 0xFEDF2D44 / EEL 0x69)"
        lbl_s1_addr = "S1 (RAM 0xFEDF2D54 / EEL 0x69)"
    dialog.ed_s0 = QLineEdit(raw_s0)
    dialog.ed_s0.setFont(mono_font(11))
    dialog.ed_s0.setMinimumWidth(0)
    dialog.ed_s0.setPlaceholderText("32 HEX (16 B S0)")
    c_s0, b_s0 = field_box(lbl_s0_addr, dialog.ed_s0)
    bind_hex_validator(dialog.ed_s0, b_s0, 16, allow_empty=False)

    dialog.ed_s1 = QLineEdit(raw_s1)
    dialog.ed_s1.setFont(mono_font(11))
    dialog.ed_s1.setMinimumWidth(0)
    dialog.ed_s1.setPlaceholderText("32 HEX (16 B S1)")
    c_s1, b_s1 = field_box(lbl_s1_addr, dialog.ed_s1)
    bind_hex_validator(dialog.ed_s1, b_s1, 16, allow_empty=False)

    s01_row.addWidget(c_s0, 1)
    s01_row.addWidget(c_s1, 1)
    sec_s01.body.addLayout(s01_row)

    dialog.lbl_slots_preview = QLabel("")
    dialog.lbl_slots_preview.setFont(mono_font(10))
    dialog.lbl_slots_preview.setWordWrap(True)
    dialog.lbl_slots_preview.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
    set_tone(dialog.lbl_slots_preview, "muted")
    sec_s01.body.addWidget(dialog.lbl_slots_preview)

    dialog.btn_extract_s01 = button(
        tr("ui.cluster.learning_form.extract_s0_s1_working_key_coil_ram"),
        "PrimaryBtn",
        slot=dialog.run_extract_s0_s1,
    )
    dialog.btn_calc_sync = button(
        tr("Калькулятор по CS (AKL)...", "Calculate from CS (AKL)..."),
        "GhostBtn",
        slot=dialog.open_sync_calculator,
    )
    sec_s01.add_footer(dialog.btn_extract_s01, dialog.btn_calc_sync)
    dialog.body.addWidget(sec_s01)


def _add_configuration(dialog: ClusterLearningDialog, cur_learned: int) -> None:
    sec_02f7 = _tight_card(Section())
    sec_02f7.set_text(
        tr("ui.cluster.learning_form.step_2_enter_learning_mode_add_overwrite"),
    )
    lbl_02f7_warn = QLabel(
        tr("ui.cluster.learning_form.1a_recommended_adds_new_key_mode_5")
    )
    lbl_02f7_warn.setObjectName("Hint")
    lbl_02f7_warn.setWordWrap(True)
    sec_02f7.body.addWidget(lbl_02f7_warn)

    cfg_row = QHBoxLayout()
    cfg_row.setSpacing(12)
    lbl_cnt = group_label(tr("ui.cluster.learning_form.target_total_keys_1_8"))
    dialog.spn_target_keys = QSpinBox()
    dialog.spn_target_keys.setRange(1, 8)
    dialog.spn_target_keys.setValue(min(8, max(1, cur_learned + 1)))
    dialog.spn_target_keys.setFont(mono_font(12, bold=True))
    dialog.spn_target_keys.setFixedWidth(68)
    lbl_kc_info = QLabel(f"CS/K_c: {dialog._kc_hex[:12]}… • P_class: 0x{dialog._power_class:02X}")
    lbl_kc_info.setFont(mono_font(10))
    set_tone(lbl_kc_info, "muted")
    cfg_row.addWidget(lbl_cnt)
    cfg_row.addWidget(dialog.spn_target_keys)
    cfg_row.addSpacing(8)
    cfg_row.addWidget(lbl_kc_info, 1)
    sec_02f7.body.addLayout(cfg_row)

    dialog.btn_prepare_additive = button(
        tr("ui.cluster.learning_form.1a_add_new_key_keep_existing_mode"),
        "PrimaryBtn",
        slot=dialog.run_prepare_additive_mode4,
    )
    dialog.btn_start_02f7 = button(
        tr("ui.cluster.learning_form.1b_overwrite_all_2e_02f7"),
        "GhostBtn",
        slot=dialog.run_start_learning_02f7,
    )
    dialog.btn_relearn_mode3 = button(
        tr("ui.cluster.learning_form.1c_relearn_existing_keys_odis_mode3"),
        "GhostBtn",
        slot=dialog.run_start_relearn_mode3,
    )
    dialog.btn_relearn_mode3.setToolTip(
        tr("ui.cluster.learning_form.1c_relearn_existing_keys_odis_mode3_tip")
    )
    sec_02f7.body.addWidget(dialog.btn_relearn_mode3)
    sec_02f7.add_footer(dialog.btn_prepare_additive, dialog.btn_start_02f7)
    dialog.body.addWidget(sec_02f7)


def _add_progress_controls(dialog: ClusterLearningDialog) -> None:
    sec_learn = _tight_card(Section())
    sec_learn.set_text(
        tr("ui.cluster.learning_form.step_3_bind_keys_lf_coil_finish"),
    )
    lbl_lrn_hint = QLabel(
        tr("ui.cluster.learning_form.present_each_key_coil_click_2_learn")
    )
    lbl_lrn_hint.setObjectName("Hint")
    lbl_lrn_hint.setWordWrap(True)
    sec_learn.body.addWidget(lbl_lrn_hint)

    dialog.chk_sync_ch3 = WrapCheckBox(
        tr("ui.cluster.learning_form.send_queue_0x6a_node_0x0e_bcm_09")
    )
    dialog.chk_sync_ch3.setChecked(False)
    sec_learn.body.addWidget(dialog.chk_sync_ch3)

    dialog.btn_learn_key = button(
        tr("ui.cluster.learning_form.2_learn_key_coil_40_00"),
        "PrimaryBtn",
        slot=dialog.run_learn_next_key,
    )
    dialog.btn_finish_learn = button(
        tr("ui.cluster.learning_form.3_finish_learning_80_00"),
        "GhostBtn",
        slot=dialog.run_finish_learning,
    )
    sec_learn.add_footer(dialog.btn_learn_key, dialog.btn_finish_learn)
    dialog.body.addWidget(sec_learn)


def _tight_card(sec: Section) -> Section:
    sec = compact_section(sec)
    sec.head.setContentsMargins(14, 7, 14, 3)
    sec.body.setContentsMargins(14, 2, 14, 8)
    sec.body.setSpacing(5)
    return sec
