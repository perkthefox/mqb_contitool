"""User-friendly ZDC parameterization dialogs: Driving Profiles & Buttons (FPA), Driver Alert (MKE), Start-Stop, Range (electric cars), Alternator (BEM), and Passport/Blocks."""

from __future__ import annotations

import copy
from pathlib import Path
from typing import Any

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFileDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMessageBox,
    QScrollArea,
    QSizePolicy,
    QSpinBox,
    QTabWidget,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)
from shiboken6 import isValid

from contitool.can import can_learn_mfl_button, can_read_gateway_coding, can_write_gateway_coding
from contitool.core.analyzer import analyze_dflash_swap
from contitool.core.zdc_templates import FPA_SLOT_DEFAULTS
from contitool.core import (
    BEM_SUPPLIER_NAMES,
    FPA_PRESET_CATALOG,
    FPA_TARGET_MODE_NAMES,
    MFL_KEYCODE_PRESETS,
    ROM_BEM_CATALOG,
    SSA_OUTPUT_MODES,
    FpaDataset,
    analyze_dflash_datasets,
    analyze_gateway_coding_consistency,
    apply_fpa_dataset,
    apply_mke_config,
    apply_range_config,
    apply_ssa_config,
    apply_zdc_passport,
    build_fpa_preset_block,
    erase_zdc_block,
    export_zdc_block,
    import_zdc_block,
    inject_bem_preset,
    inject_mke_preset,
    inject_ssa_preset,
    parse_bem_block,
    parse_mke_block,
    parse_range_block,
    parse_ssa_block,
    parse_zdc_passport,
    replace_bem_slot_from_rom,
    sync_gateway_coding_for_zdc,
    zdc_ver_ok,
)
from contitool.gui import icons, theme
from contitool.gui.connection import CanConnection, ensure_ready
from contitool.gui.theme import mono_font
from contitool.gui.widgets.action_row import ActionRow
from contitool.gui.widgets.commands import CommandMenu
from contitool.gui.widgets.page import Callout, Dialog, Section, button, divider, hint, row
from contitool.gui.worker import OperationRunner
from contitool.i18n import localized, source_pair, tr

# Human-readable descriptions for standard driving profile slots 1..9
_SLOT_DESCRIPTIONS: dict[int, tuple[str, str, str, str]] = {
    1: ("Comfort", "Comfort", *source_pair("labels.dialog.zdc.comfort_settings_systems_dcc_soft_damping")),
    2: ("Normal", "Normal", *source_pair("labels.dialog.zdc.factory_default_mode")),
    3: ("Sport", "Sport", *source_pair("labels.dialog.zdc.sport_settings_throttle_steering_suspension_gearbox")),
    4: ("Offroad", "Offroad", *source_pair("labels.dialog.zdc.awd_offroad_mode_esc_clutch_hill_descent")),
    5: ("Eco", "Eco", *source_pair("labels.dialog.zdc.economical_engine_climate_settings_coasting")),
    6: ("Race / Cupra", "Race / Cupra", *source_pair("labels.dialog.zdc.race_golf_r_cupra_without_its_own")),
    7: ("Individual", "Individual", *source_pair("labels.dialog.zdc.driver_picks_each_systems_mode_head_unit")),
    8: ("Snow", "Snow", *source_pair("labels.dialog.zdc.awd_as_tiguan_snow_mode")),
    9: ("Offroad Individual", "Offroad Individual", *source_pair(
        "labels.dialog.zdc.awd_as_tiguan_offroad_drivers_own_settings",
    )),
}

_WHEEL_QUICK_PAIRS: tuple[tuple[str, tuple[int, int], str, str], ...] = (
    ("2_3", (2, 3), *source_pair("labels.dialog.zdc.quick_2_mode_toggle_normal_sport")),
    ("2_7", (2, 7), *source_pair("labels.dialog.zdc.quick_2_mode_toggle_normal_individual")),
    ("2_6", (2, 6), *source_pair("labels.dialog.zdc.quick_2_mode_toggle_normal_race_cupra")),
)


def _scroll_tab(content: QWidget) -> QScrollArea:
    for sec in content.findChildren(Section):
        sec.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Maximum)
        sec.lbl_desc.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Maximum)
    for cmb in content.findChildren(QComboBox):
        cmb.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        cmb.setMinimumContentsLength(16)
    area = QScrollArea()
    area.setWidgetResizable(True)
    area.setFrameShape(QFrame.Shape.NoFrame)
    area.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
    area.setWidget(content)
    return area


def _slot_short_name(slot: int) -> str:
    meta = _SLOT_DESCRIPTIONS.get(slot)
    if meta:
        return localized(meta[0], meta[1])
    return f"#{slot}"


def _format_ring_preview(slots: list[int]) -> str:
    names = [_slot_short_name(s) for s in slots if 1 <= s <= 12]
    if not names:
        return "—"
    if len(names) == 2:
        return f"{names[0]} ↔ {names[1]}"
    return " → ".join(names)


class FpaEditorDialog(Dialog):
    """User-friendly editor for Driving Profiles (`FPA`), `Kl.15` memory, and Console `MODE` + Steering-Wheel buttons."""

    def __init__(
        self,
        df: bytes,
        conn: CanConnection | None = None,
        runner: OperationRunner | None = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(
            parent,
            tr("common.driving_profiles_buttons"),
            tr("ui.dialog.zdc.choose_driving_modes_assign_buttons_decide_which"),
            width=960,
        )
        self._df = bytes(df)
        self._conn = conn
        self._runner = runner
        try:  # which slots the gateway may offer: a profile needs its slot's FEC active
            self._active_fecs = {f.fec_code for f in analyze_dflash_swap(self._df).active_fscs}
        except ValueError:
            self._active_fecs = set()

        self._orig_loaded = FpaDataset.from_dflash(self._df)
        self._was_empty = self._orig_loaded.empty or not self._orig_loaded.crc_ok
        self._was_passive = (not self._was_empty) and self._orig_loaded.is_passive_base
        self._needs_onboarding = self._was_empty or self._was_passive
        self._unconfigured = self._needs_onboarding
        self.fpa = FpaDataset(bytes(self._orig_loaded.buf))

        self.cmb_preset = QComboBox()
        self.cmb_preset.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self.cmb_preset.setMinimumContentsLength(18)
        if self._needs_onboarding:
            self.cmb_preset.addItem(
                tr("ui.dialog.zdc.choose_configuration"),
                "",
            )
        for key, ru, en in FPA_PRESET_CATALOG:
            self.cmb_preset.addItem(localized(ru, en), key)
        if not self._needs_onboarding:
            det_idx = self.cmb_preset.findData(self.fpa.detected_preset())
            if det_idx >= 0:
                self.cmb_preset.setCurrentIndex(det_idx)

        self.cmb_schema = QComboBox()
        self.cmb_schema.addItem(tr("ui.dialog.zdc.automatic_match_ecu_firmware"), "")
        for tag, desc in (("PC00", "PC00 (2WD)"), ("NC00", "NC00 (4Motion)"), ("JC00", "JC00 (SW 5366)")):
            self.cmb_schema.addItem(desc, tag)
        self.cmb_schema.setVisible(False)
        self.lbl_schema_info = hint()
        self.lbl_schema_info.setVisible(False)
        self.btn_load_preset = button(tr("ui.dialog.zdc.overwrite_template"), slot=self._on_load_preset)

        if self._needs_onboarding:
            self.onboard_frame = QFrame()
            self.onboard_frame.setObjectName("Callout")
            ob_lay = QVBoxLayout(self.onboard_frame)
            ob_lay.setContentsMargins(16, 12, 16, 12)
            ob_lay.setSpacing(8)
            self.lbl_onboard = QLabel()
            self.lbl_onboard.setWordWrap(True)
            ob_lay.addWidget(self.lbl_onboard)
            pick_lay = QHBoxLayout()
            pick_lay.setSpacing(10)
            pick_lay.addWidget(QLabel(tr("ui.dialog.zdc.vehicle_configuration")))
            pick_lay.addWidget(self.cmb_preset, 1)
            ob_lay.addLayout(pick_lay)
            self.cmb_preset.currentIndexChanged.connect(lambda _i: self._on_load_preset())
            self.btn_load_preset.setVisible(False)
            self.body.addWidget(self.onboard_frame)
            self.lbl_detected_base = QLabel()
            self.lbl_detected_base.setVisible(False)
            self.pnl_reset_preset = QWidget()
            self.pnl_reset_preset.setVisible(False)
        else:
            self.onboard_frame = None
            self.lbl_onboard = None
            status_bar = QHBoxLayout()
            status_bar.setSpacing(8)
            self.lbl_detected_base = hint()
            self.btn_toggle_reset = button(
                tr("ui.dialog.zdc.reset_car_template"),
                "GhostBtn",
            )
            self.btn_toggle_reset.setCheckable(True)
            self.btn_toggle_reset.toggled.connect(self._on_toggle_reset_preset)
            status_bar.addWidget(self.lbl_detected_base, 1)
            status_bar.addWidget(self.btn_toggle_reset)
            self.body.addLayout(status_bar)

            self.pnl_reset_preset = QFrame()
            self.pnl_reset_preset.setObjectName("Step")
            rp_lay = QVBoxLayout(self.pnl_reset_preset)
            rp_lay.setContentsMargins(14, 10, 14, 10)
            rp_lay.setSpacing(8)
            rp_lay.addWidget(
                hint(
                    tr("ui.dialog.zdc.template_another_cars_dataset_it_replaces_profile")
                )
            )
            preset_bar = QHBoxLayout()
            preset_bar.setSpacing(8)
            preset_bar.addWidget(self.cmb_preset, 1)
            preset_bar.addWidget(self.btn_load_preset)
            rp_lay.addLayout(preset_bar)
            self.pnl_reset_preset.setVisible(False)
            self.body.addWidget(self.pnl_reset_preset)

        self.tabs = QTabWidget()
        self.tabs.addTab(self._build_tab_profiles(), tr("ui.dialog.zdc.profiles"))
        self.tabs.addTab(self._build_tab_buttons(), tr("ui.dialog.zdc.buttons_steering_wheel"))
        self.tabs.addTab(self._build_tab_matrix(), tr("ui.dialog.zdc.subsystems"))
        self.tabs.addTab(self._build_tab_individual(), tr("ui.dialog.zdc.individual"))
        self.tabs.addTab(self._build_tab_coding(), tr("ui.dialog.zdc.coding"))
        self.tabs.currentChanged.connect(self._on_tab_changed)
        self.body.addWidget(self.tabs, 1)

        self.btn_ok = button(tr("common.save_settings"), "PrimaryBtn", slot=self._on_accept)
        destination = hint(tr("ui.dialog.zdc.saving_only_updates_working_copy"))
        destination.setWordWrap(False)
        self.finish(destination, ok=self.btn_ok)
        if runner is not None:
            runner.busy_changed.connect(self._on_runner_busy)
        self.resize(1040, 780)
        self._load_all_from_fpa()

    # ── Tab 1: Profiles & Ignition Memory ──

    def _build_tab_profiles(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(14, 14, 14, 14)
        lay.setSpacing(12)

        sec_mem = Section()
        sec_mem.set_text(
            tr("ui.dialog.zdc.when_you_switch_ignition_off"),
            tr("ui.dialog.zdc.s029_controls_profile_used_next_start_s075"),
        )
        self.chk_kl15_profiles = QCheckBox(
            tr("ui.dialog.zdc.keep_selected_profile_instead_resetting_normal")
        )
        self.chk_kl15_powertrain = QCheckBox(
            tr("ui.dialog.zdc.pass_comfort_sport_offroad_powertrain_start_stop")
        )
        self.chk_kl15_profiles.toggled.connect(self._on_kl15_profiles_toggled)
        self.chk_kl15_powertrain.toggled.connect(self._on_kl15_powertrain_toggled)
        sec_mem.body.addWidget(self.chk_kl15_profiles)
        sec_mem.body.addWidget(self.chk_kl15_powertrain)
        lay.addWidget(sec_mem)

        sec_profs = Section()
        sec_profs.set_text(
            tr("ui.dialog.zdc.profiles_shown_head_unit_screen"),
            tr("ui.dialog.zdc.each_profile_needs_active_fec_check_its"),
        )
        self.tbl_slots = QTableWidget(9, 3)
        self.tbl_slots.setHorizontalHeaderLabels(
            [
                tr("ui.dialog.zdc.profile"),
                tr("ui.dialog.zdc.what_it_does"),
                tr("common.state"),
            ]
        )
        self.tbl_slots.verticalHeader().setVisible(False)
        self.tbl_slots.verticalHeader().setDefaultSectionSize(29)
        self.tbl_slots.setShowGrid(False)
        self.tbl_slots.setAlternatingRowColors(True)
        self.tbl_slots.setSelectionMode(QTableWidget.SelectionMode.NoSelection)
        self.tbl_slots.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        self.tbl_slots.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        hh = self.tbl_slots.horizontalHeader()
        hh.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        hh.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        hh.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        hh.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        self.tbl_slots.setFixedHeight(29 * 9 + 32)
        self.tbl_slots.itemChanged.connect(self._on_slot_item_changed)
        self.tbl_slots.cellClicked.connect(self._toggle_slot_row)
        sec_profs.body.addWidget(self.tbl_slots)
        lay.addWidget(sec_profs)
        lay.addStretch(1)
        return _scroll_tab(w)

    # ── Tab 2: Console MODE & Steering-Wheel Buttons (Redesigned!) ──

    def _build_tab_buttons(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(14, 14, 14, 14)
        lay.setSpacing(12)

        # 1. Where physical buttons live
        sec_mode = Section()
        sec_mode.set_text(
            tr("ui.dialog.zdc.which_physical_buttons_switch_profiles"),
            tr("ui.dialog.zdc.mode_button_gear_selector_wheel_button_both"),
        )
        self.cmb_btn_mode = QComboBox()
        for val, ru, en in (
            ("both", *source_pair("labels.dialog.zdc.console_mode_button_wheel_button")),
            ("console", *source_pair("labels.dialog.zdc.console_mode_button_only")),
            ("mfl", *source_pair("labels.dialog.zdc.wheel_button_only_no_mode_button")),
            ("none", *source_pair("labels.dialog.zdc.no_buttons_head_unit_screen_only")),
        ):
            self.cmb_btn_mode.addItem(localized(ru, en), val)
        self.cmb_btn_mode.currentIndexChanged.connect(lambda _i: self._sync_button_controls())
        sec_mode.body.addWidget(self.cmb_btn_mode)
        lay.addWidget(sec_mode)

        # 1a. The 4MOTION Active Control knob, as the factory dataset of a 2019 Tiguan (OZ00) has it
        sec_knob = Section()
        sec_knob.set_text(
            tr("ui.dialog.zdc.4motion_active_control_knob"),
            tr("ui.dialog.zdc.positions_snow_road_offroad_offroad_individual"),
        )
        self.chk_knob = QCheckBox(tr("ui.dialog.zdc.add_knob_dataset"))
        sec_knob.body.addWidget(self.chk_knob)
        lay.addWidget(sec_knob)


        # 2. Steering-wheel button picker (ONLY visible when 'mfl' or 'both' is selected!)
        self.sec_wheel = Section()
        self.sec_wheel.set_text(
            tr("ui.dialog.zdc.steering_wheel_button_setup"),
            tr("ui.dialog.zdc.pick_button_list_press_detect_over_can"),
        )
        grid_mfl = QGridLayout()
        grid_mfl.setHorizontalSpacing(12)
        grid_mfl.setVerticalSpacing(10)

        self.cmb_mfl_preset = QComboBox()
        for code, ru, en in MFL_KEYCODE_PRESETS:
            self.cmb_mfl_preset.addItem(localized(ru, en), code)
        self.cmb_mfl_preset.addItem(tr("ui.dialog.zdc.other_button_enter_code_manually"), -1)
        self.cmb_mfl_preset.currentIndexChanged.connect(self._on_mfl_preset_changed)

        self.btn_learn_mfl = button(
            tr("ui.dialog.zdc.detect_press_over_can"),
            slot=self._learn_mfl_live,
        )

        self.row_custom_hex = QWidget()
        hex_lay = QHBoxLayout(self.row_custom_hex)
        hex_lay.setContentsMargins(0, 0, 0, 0)
        hex_lay.setSpacing(8)
        self.ed_mfl_hex = QLineEdit("19")
        self.ed_mfl_hex.setFont(mono_font(13))
        self.ed_mfl_hex.setMaximumWidth(90)
        self.ed_mfl_hex.textChanged.connect(self._on_mfl_hex_changed)
        hex_lay.addWidget(QLabel(tr("ui.dialog.zdc.button_code_hex")))
        hex_lay.addWidget(self.ed_mfl_hex)
        hex_lay.addWidget(
            hint(
                tr("ui.dialog.zdc.example_19_voice_23_view_0c_assistants")
            ),
            1,
        )
        self.row_custom_hex.setVisible(False)

        self.row_r_firm = QWidget()
        r_firm_lay = QHBoxLayout(self.row_r_firm)
        r_firm_lay.setContentsMargins(0, 0, 0, 0)
        r_firm_lay.setSpacing(8)
        self.chk_r_firm = QCheckBox(
            tr("ui.dialog.zdc.firm_r_press_0x71_jumps_straight")
        )
        self.cmb_r_firm_slot = QComboBox()
        for r_slot, r_ru, r_en in (
            (6, "Race / Cupra", "Race / Cupra"),
            (3, "Sport", "Sport"),
            (7, "Individual", "Individual"),
        ):
            self.cmb_r_firm_slot.addItem(localized(r_ru, r_en), r_slot)
        self.chk_r_firm.toggled.connect(lambda on: self.cmb_r_firm_slot.setEnabled(on))
        self.cmb_r_firm_slot.setEnabled(False)
        r_firm_lay.addWidget(self.chk_r_firm)
        r_firm_lay.addWidget(self.cmb_r_firm_slot)
        r_firm_lay.addStretch(1)
        self.row_r_firm.setVisible(False)

        grid_mfl.addWidget(QLabel(tr("common.wheel_button")), 0, 0)
        grid_mfl.addWidget(self.cmb_mfl_preset, 0, 1)
        grid_mfl.addWidget(self.btn_learn_mfl, 0, 2)
        grid_mfl.addWidget(self.row_custom_hex, 1, 1, 1, 2)
        grid_mfl.addWidget(self.row_r_firm, 2, 1, 1, 2)
        grid_mfl.setColumnStretch(1, 1)
        self.sec_wheel.body.addLayout(grid_mfl)
        self.sec_wheel.body.addWidget(
            hint(
                tr("ui.dialog.zdc.standard_physical_mqb_wheel_buttons_send_single")
            )
        )
        lay.addWidget(self.sec_wheel)

        # 3. Which profiles each button cycles through — NO RAW NUMBERS!
        self.sec_rings = Section()
        self.sec_rings.set_text(
            tr("ui.dialog.zdc.which_profiles_each_button_cycles_through"),
            tr("ui.dialog.zdc.example_mode_steps_through_every_mode_while"),
        )

        # 3a. Console MODE ring block
        self.box_console_ring = QWidget()
        con_lay = QVBoxLayout(self.box_console_ring)
        con_lay.setContentsMargins(0, 0, 0, 0)
        con_lay.setSpacing(8)
        self.cmb_console_ring_mode = QComboBox()
        self.cmb_console_ring_mode.addItem(
            tr("ui.dialog.zdc.all_enabled_profiles_turn"),
            "all",
        )
        self.cmb_console_ring_mode.addItem(
            tr("ui.dialog.zdc.choose_profiles_manually"),
            "custom",
        )
        self.cmb_console_ring_mode.currentIndexChanged.connect(lambda _i: self._on_ring_mode_changed())
        con_head = QGridLayout()
        con_head.setHorizontalSpacing(12)
        con_head.addWidget(QLabel(tr("ui.dialog.zdc.console_mode_button")), 0, 0)
        con_head.addWidget(self.cmb_console_ring_mode, 0, 1)
        con_head.setColumnStretch(1, 1)
        con_lay.addLayout(con_head)

        self.pnl_console_checks, self._console_ring_checks = self._build_ring_checkbox_grid(is_mfl=False)
        con_lay.addWidget(self.pnl_console_checks)
        self.lbl_console_preview = hint()
        con_lay.addWidget(self.lbl_console_preview)
        self.sec_rings.body.addWidget(self.box_console_ring)

        self.ring_divider = divider()
        self.sec_rings.body.addWidget(self.ring_divider)

        # 3b. Steering-wheel ring block
        self.box_mfl_ring = QWidget()
        mfl_lay = QVBoxLayout(self.box_mfl_ring)
        mfl_lay.setContentsMargins(0, 0, 0, 0)
        mfl_lay.setSpacing(8)
        self.cmb_mfl_ring_mode = QComboBox()
        self.cmb_mfl_ring_mode.addItem(
            tr("ui.dialog.zdc.all_enabled_profiles_same_as_mode_button"),
            "all",
        )
        for key, _pair, ru, en in _WHEEL_QUICK_PAIRS:
            self.cmb_mfl_ring_mode.addItem(localized(ru, en), key)
        self.cmb_mfl_ring_mode.addItem(
            tr("ui.dialog.zdc.choose_custom_profiles"),
            "custom",
        )
        self.cmb_mfl_ring_mode.currentIndexChanged.connect(lambda _i: self._on_ring_mode_changed())
        mfl_head = QGridLayout()
        mfl_head.setHorizontalSpacing(12)
        mfl_head.addWidget(QLabel(tr("ui.dialog.zdc.steering_wheel_button")), 0, 0)
        mfl_head.addWidget(self.cmb_mfl_ring_mode, 0, 1)
        mfl_head.setColumnStretch(1, 1)
        mfl_lay.addLayout(mfl_head)

        self.pnl_mfl_checks, self._mfl_ring_checks = self._build_ring_checkbox_grid(is_mfl=True)
        mfl_lay.addWidget(self.pnl_mfl_checks)
        self.lbl_mfl_preview = hint()
        mfl_lay.addWidget(self.lbl_mfl_preview)
        self.sec_rings.body.addWidget(self.box_mfl_ring)
        lay.addWidget(self.sec_rings)

        # 4. Cabin comfort & indication
        sec_comfort = Section()
        sec_comfort.set_text(
            tr("ui.dialog.zdc.cabin_behaviour_lighting"),
        )
        self.chk_led_off_normal = QCheckBox(
            tr("ui.dialog.zdc.turn_off_amber_mode_button_light_when")
        )
        self.chk_mib_popup = QCheckBox(
            tr("ui.dialog.zdc.show_profile_selection_popup_head_unit_when")
        )
        self.chk_decouple_dsg = QCheckBox(
            tr("ui.dialog.zdc.d_s_selector_changes_only_gearbox_mode")
        )
        self.chk_pso = QCheckBox(
            tr("ui.dialog.zdc.keep_profile_per_key_personalisation")
        )
        for chk in (self.chk_led_off_normal, self.chk_mib_popup, self.chk_decouple_dsg, self.chk_pso):
            sec_comfort.body.addWidget(chk)

        # Collapsible fine-tuning (LED brightness & popup timeout)
        self.btn_more_comfort = button(tr("ui.dialog.zdc.mode_light_brightness"), "GhostBtn")
        self.btn_more_comfort.setCheckable(True)
        self.pnl_more_comfort = QWidget()
        more_lay = QHBoxLayout(self.pnl_more_comfort)
        more_lay.setContentsMargins(8, 4, 0, 0)
        more_lay.setSpacing(12)
        self.spn_led_pwm = QSpinBox()
        self.spn_led_pwm.setRange(0, 15)
        more_lay.addWidget(QLabel(tr("ui.dialog.zdc.mode_led_brightness_0_15")))
        more_lay.addWidget(self.spn_led_pwm)
        more_lay.addStretch(1)
        self.pnl_more_comfort.setVisible(False)
        self.btn_more_comfort.toggled.connect(self._toggle_more_comfort)
        sec_comfort.body.addLayout(row(self.btn_more_comfort))
        sec_comfort.body.addWidget(self.pnl_more_comfort)

        lay.addWidget(sec_comfort)
        lay.addStretch(1)
        return _scroll_tab(w)

    def _build_ring_checkbox_grid(self, *, is_mfl: bool) -> tuple[QWidget, dict[int, QCheckBox]]:
        pnl = QFrame()
        pnl.setObjectName("Step")
        grid = QGridLayout(pnl)
        grid.setContentsMargins(12, 8, 12, 8)
        grid.setHorizontalSpacing(16)
        grid.setVerticalSpacing(6)
        checks: dict[int, QCheckBox] = {}
        ordered_slots = (5, 1, 2, 3, 6, 7, 4, 8)
        for idx, slot in enumerate(ordered_slots):
            chk = QCheckBox(_slot_short_name(slot))
            chk.toggled.connect(lambda _c, m=is_mfl: self._update_ring_previews(from_checks=True, is_mfl=m))
            checks[slot] = chk
            r, c = divmod(idx, 4)
            grid.addWidget(chk, r, c)
        pnl.setVisible(False)
        return pnl, checks

    def _toggle_more_comfort(self, on: bool) -> None:
        self.pnl_more_comfort.setVisible(on)
        self.btn_more_comfort.setText(
            tr("ui.dialog.zdc.mode_light_brightness_2")
            if on
            else tr("ui.dialog.zdc.mode_light_brightness")
        )

    # ── Tab 3: Subsystem Target Matrix ──

    def _build_tab_matrix(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(14, 14, 14, 14)
        lay.setSpacing(10)
        lay.addWidget(
            hint(
                tr("ui.dialog.zdc.mode_gateway_requests_each_system_car_when")
            )
        )
        self.tbl_s031 = QTableWidget(0, 0)
        self.tbl_s031.setAlternatingRowColors(True)
        self.tbl_s031.verticalHeader().setDefaultSectionSize(34)
        lay.addWidget(self.tbl_s031, 1)
        return w

    # ── Tab 4: Individual Setup Menu ──

    _S033_MODE_BITS: tuple[int, ...] = (1, 2, 3, 4, 5, 6, 8, 9)
    _SLIDER_CAPABLE_FGS: frozenset[int] = frozenset({0x07, 0x0D, 0x22, 0x2A, 0x2B})

    def _build_tab_individual(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(14, 14, 14, 14)
        lay.setSpacing(10)
        lay.addWidget(
            hint(
                tr("ui.dialog.zdc.tick_modes_selectable_driver_inside_individual")
            )
        )
        self.tbl_s033 = QTableWidget(0, 9)
        self.tbl_s033.setHorizontalHeaderLabels(
            [
                "Comfort",
                "Normal",
                "Sport",
                "Offroad",
                "Eco",
                "Race",
                tr("ui.dialog.zdc.value"),
                tr("ui.dialog.zdc.off"),
                "DCC 1–15",
            ]
        )
        dcc_hdr = self.tbl_s033.horizontalHeaderItem(8)
        if dcc_hdr is not None:
            dcc_hdr.setToolTip(
                tr("ui.dialog.zdc.15_step_dcc_damper_stiffness_slider_individual")
            )
        self.tbl_s033.setAlternatingRowColors(True)
        self.tbl_s033.verticalHeader().setDefaultSectionSize(30)
        hh_s033 = self.tbl_s033.horizontalHeader()
        hh_s033.setMinimumSectionSize(58)
        hh_s033.setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
        hh_s033.setStretchLastSection(True)
        self.tbl_s033.itemChanged.connect(self._on_s033_item_changed)
        lay.addWidget(self.tbl_s033, 1)
        return w

    # ── Tab 5: Gateway Coding Check (0x0600) ──

    def _build_tab_coding(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(14, 14, 14, 14)
        lay.setSpacing(10)

        lay.addWidget(
            hint(
                tr("ui.dialog.zdc.systems_taking_part_profiles_must_be_enabled")
            )
        )
        self.ed_coding = QLineEdit()
        self.ed_coding.setFont(mono_font(12))
        self.ed_coding.setPlaceholderText(tr("ui.dialog.zdc.30_byte_gateway_coding_60_hex_characters"))
        self.ed_coding.textChanged.connect(lambda _t: self._refresh_coding_tab())

        btn_read = button(tr("ui.dialog.zdc.read_ecu_over_can"), slot=self._read_coding_live)
        btn_sync = button(tr("ui.dialog.zdc.auto_match_coding_bits"), slot=self._sync_coding_bits)
        btn_write = button(tr("ui.dialog.zdc.write_coding_over_can"), "DangerBtn", slot=self._write_coding_live)
        lay.addWidget(self.ed_coding)
        actions = ActionRow()
        actions.addWidget(btn_read)
        actions.addWidget(btn_sync)
        actions.align_remaining_right()
        actions.addWidget(btn_write)
        lay.addLayout(actions)

        self.coding_warn = Callout("warn")
        self.coding_warn.label.setTextFormat(Qt.TextFormat.PlainText)
        self.coding_warn.setVisible(False)
        lay.addWidget(self.coding_warn)

        self.tbl_coding = QTableWidget(0, 3)
        self.tbl_coding.setHorizontalHeaderLabels(
            [
                tr("ui.dialog.zdc.subsystem_ecu"),
                tr("ui.dialog.zdc.coding_byte_bit"),
                tr("common.state"),
            ]
        )
        self.tbl_coding.verticalHeader().setVisible(False)
        self.tbl_coding.verticalHeader().setDefaultSectionSize(28)
        self.tbl_coding.setAlternatingRowColors(True)
        hh = self.tbl_coding.horizontalHeader()
        hh.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        hh.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        hh.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        lay.addWidget(self.tbl_coding, 1)
        return w

    # ── State load & sync ──

    def _on_toggle_reset_preset(self, on: bool) -> None:
        self.pnl_reset_preset.setVisible(on)
        self.btn_toggle_reset.setText(
            tr("ui.dialog.zdc.reset_car_template_2")
            if on
            else tr("ui.dialog.zdc.reset_car_template")
        )

    def _sync_onboarding_banner(self) -> None:
        for tab_idx in (1, 2, 3):
            self.tabs.setTabEnabled(tab_idx, not self._unconfigured)
        # a CAN action of this editor puts its result here when it ends: no saving before that
        self.btn_ok.setEnabled(not self._unconfigured and not (self._runner is not None and self._runner.is_busy))
        if self.onboard_frame is None or self.lbl_onboard is None:
            return
        if self._unconfigured:
            theme.set_tone(self.onboard_frame, "warn")
            if self._orig_loaded.empty:
                reason = tr("ui.dialog.zdc.dump_has_no_profiles")
            elif self._was_passive:
                reason = tr("ui.dialog.zdc.base_dataset_has_no_profiles")
            else:
                reason = tr("ui.dialog.zdc.profile_checksum_invalid")
            instruction = tr("ui.dialog.zdc.choose_vehicle_configuration_select_modes_you_need")
            self.lbl_onboard.setText(f"{reason} {instruction}")
        else:
            theme.set_tone(self.onboard_frame, "ok")
            self.lbl_onboard.setText(
                tr("ui.dialog.zdc.review_modes_buttons_steering_wheel_tab_then")
            )

    def _bootstrap_if_needed(self, preset: str = "fwd_dcc", *, custom_slots: tuple[int, ...] | None = None) -> None:
        if not self._unconfigured:
            return
        schema = str(self.cmb_schema.currentData() or "") or None
        self.fpa = build_fpa_preset_block(preset, target_schema=schema, existing_zdc4=bytes(self._orig_loaded.buf))
        if custom_slots is not None:
            wanted = set(custom_slots)
            for s in range(1, 10):
                self.fpa.set_slot_enabled(s, s in wanted)
            self.fpa._write_switch_ring(0, self.fpa.default_cycle_ring())
        self._unconfigured = False
        p_idx = self.cmb_preset.findData(self.fpa.detected_preset())
        if p_idx >= 0:
            self.cmb_preset.blockSignals(True)
            self.cmb_preset.setCurrentIndex(p_idx)
            self.cmb_preset.blockSignals(False)
        self._load_all_from_fpa()

    def _load_all_from_fpa(self) -> None:
        has_knob = self.fpa.has_knob
        self.chk_knob.setChecked(has_knob)
        self.chk_knob.setEnabled(not has_knob and not self._unconfigured)  # the knob needs profiles to point at
        self.chk_knob.setText(tr("ui.dialog.zdc.knob_already_dataset") if has_knob
                              else tr("ui.dialog.zdc.add_knob_dataset"))
        rotary_txt = (tr("ui.dialog.zdc.factory_4motion_buttons_kept")
                      if self.fpa.button_config().has_4motion_rotary else "")
        self.lbl_schema_info.setText(
            f"{tr("ui.dialog.zdc.ecu_format")} {self.fpa.schema_tag or '—'}{rotary_txt}"
        )
        ch_ru, ch_en = self.fpa.chassis_summary()
        ch_txt = localized(ch_ru, ch_en)
        self.lbl_detected_base.setText(
            f"{tr("ui.dialog.zdc.closest_template")} {ch_txt}"
        )
        if not self._needs_onboarding:
            det_idx = self.cmb_preset.findData(self.fpa.detected_preset())
            if det_idx >= 0 and det_idx != self.cmb_preset.currentIndex():
                self.cmb_preset.blockSignals(True)
                self.cmb_preset.setCurrentIndex(det_idx)
                self.cmb_preset.blockSignals(False)
        self._sync_onboarding_banner()
        self._populate_slots_table()
        self._populate_buttons_tab()
        self._rebuild_matrix_tabs()
        self._refresh_coding_tab()

    def _on_load_preset(self) -> None:
        preset = str(self.cmb_preset.currentData() or "")
        if not preset:
            self._unconfigured = True
            self.fpa = FpaDataset(bytes(self._orig_loaded.buf))
            self._load_all_from_fpa()
            return
        self._unconfigured = False
        schema = str(self.cmb_schema.currentData() or "") or None
        base_buf = bytes(self._orig_loaded.buf) if self._needs_onboarding else bytes(self.fpa.buf)
        self.fpa = build_fpa_preset_block(preset, target_schema=schema, existing_zdc4=base_buf)
        self._load_all_from_fpa()

    def _populate_slots_table(self) -> None:
        self.tbl_slots.blockSignals(True)
        try:
            self.chk_kl15_profiles.blockSignals(True)
            self.chk_kl15_powertrain.blockSignals(True)
            if self._unconfigured:
                self.chk_kl15_profiles.setChecked(False)
                self.chk_kl15_powertrain.setChecked(False)
            else:
                self.chk_kl15_profiles.setChecked(self.fpa.all_active_profiles_persist_kl15)
                self.chk_kl15_powertrain.setChecked(self.fpa.powertrain_persists_kl15)
            self.chk_kl15_profiles.blockSignals(False)
            self.chk_kl15_powertrain.blockSignals(False)

            by_slot = {st.slot: st for st in self.fpa.slots()}
            for r in range(9):
                slot_num = r + 1
                st = by_slot.get(slot_num)
                is_on = False if (self._unconfigured or st is None) else bool(st.selectable)
                name_ru, name_en, desc_ru, desc_en = _SLOT_DESCRIPTIONS[slot_num]
                title = localized(name_ru, name_en)
                desc = localized(desc_ru, desc_en)

                it_en = QTableWidgetItem(f"  {title}")
                it_en.setData(Qt.ItemDataRole.UserRole, slot_num)
                it_en.setFlags(Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsUserCheckable)
                it_en.setCheckState(Qt.CheckState.Checked if is_on else Qt.CheckState.Unchecked)

                it_desc = QTableWidgetItem(desc)
                it_desc.setFlags(Qt.ItemFlag.ItemIsEnabled)
                it_desc.setToolTip(desc)

                if self._unconfigured:
                    state_txt = tr("ui.dialog.zdc.not_dataset")
                    state_col = theme.TEXT_MUTED
                elif is_on and FPA_SLOT_DEFAULTS[slot_num][1] not in self._active_fecs:
                    state_txt = tr("ui.dialog.zdc.no_fec")  # the gateway does not offer a slot without its licence
                    state_col = theme.WARN
                elif is_on:
                    state_txt = tr("ui.dialog.zdc.menu")
                    state_col = theme.OK
                else:
                    state_txt = tr("ui.dialog.zdc.off_2")
                    state_col = theme.TEXT_MUTED
                it_state = QTableWidgetItem(state_txt)
                it_state.setFlags(Qt.ItemFlag.ItemIsEnabled)
                it_state.setForeground(QColor(state_col))

                self.tbl_slots.setItem(r, 0, it_en)
                self.tbl_slots.setItem(r, 1, it_desc)
                self.tbl_slots.setItem(r, 2, it_state)
        finally:
            self.tbl_slots.blockSignals(False)

    def _toggle_slot_row(self, r: int, c: int) -> None:
        if c != 0:
            it = self.tbl_slots.item(r, 0)
            if it is not None:
                it.setCheckState(
                    Qt.CheckState.Unchecked if it.checkState() == Qt.CheckState.Checked else Qt.CheckState.Checked
                )

    def _on_slot_item_changed(self, item: QTableWidgetItem) -> None:
        if item.column() != 0:
            return
        slot = item.data(Qt.ItemDataRole.UserRole)
        if not slot:
            return
        slot_i = int(slot)
        en = item.checkState() == Qt.CheckState.Checked
        if self._unconfigured:
            if not en:
                return
            base_preset = "awd_dcc" if slot_i in (4, 8) else "fwd_dcc"
            self._bootstrap_if_needed(base_preset, custom_slots=(2, slot_i))
            return
        self.fpa.set_slot_enabled(slot_i, en)  # switching a slot back on brings back what it had
        ch_ru, ch_en = self.fpa.chassis_summary()
        self.lbl_detected_base.setText(
            f"{tr("ui.dialog.zdc.closest_template")} {localized(ch_ru, ch_en)}"
        )
        self._populate_slots_table()
        self._update_ring_previews(from_checks=False, is_mfl=False)

    def _on_kl15_profiles_toggled(self, checked: bool) -> None:
        if self._unconfigured and checked:
            self._bootstrap_if_needed("fwd_dcc")
        if not self._unconfigured:
            self.fpa.set_kl15_persistence(persist_profiles=checked)

    def _on_kl15_powertrain_toggled(self, checked: bool) -> None:
        if self._unconfigured and checked:
            self._bootstrap_if_needed("fwd_dcc")
        if not self._unconfigured:
            self.fpa.set_kl15_persistence(persist_powertrain=checked, original=self._orig_loaded)

    # ── Buttons tab state & ring helpers ──

    def _set_ring_checks(self, checks: dict[int, QCheckBox], slots: list[int]) -> None:
        wanted = set(slots)
        for slot, chk in checks.items():
            chk.blockSignals(True)
            chk.setChecked(slot in wanted)
            chk.blockSignals(False)

    def _read_ring_checks(self, checks: dict[int, QCheckBox], fallback: list[int]) -> list[int]:
        ordered = (5, 1, 2, 3, 6, 7, 4, 8)
        picked = [s for s in ordered if checks[s].isChecked()]
        return picked[:8] if picked else list(fallback)

    def set_console_ring_slots(self, slots: list[int]) -> None:
        """Programmatically select a custom profile list for the console MODE button."""
        def_ring = self.fpa.default_cycle_ring()
        if slots == def_ring:
            self.cmb_console_ring_mode.setCurrentIndex(self.cmb_console_ring_mode.findData("all"))
        else:
            self._set_ring_checks(self._console_ring_checks, slots)
            self.cmb_console_ring_mode.setCurrentIndex(self.cmb_console_ring_mode.findData("custom"))
        self._on_ring_mode_changed()

    def set_mfl_ring_slots(self, slots: list[int]) -> None:
        """Programmatically select a profile list (or quick 2-mode pair) for the steering-wheel button."""
        matched_key = None
        if list(slots) == self._current_console_ring():  # "all" on the wheel is the MODE button's ring
            matched_key = "all"
        else:
            for key, pair, _ru, _en in _WHEEL_QUICK_PAIRS:
                if list(slots) == list(pair) or set(slots) == set(pair) and len(slots) == 2:
                    matched_key = key
                    break
        self._set_ring_checks(self._mfl_ring_checks, slots)
        if matched_key is not None:
            self.cmb_mfl_ring_mode.setCurrentIndex(self.cmb_mfl_ring_mode.findData(matched_key))
        else:
            self.cmb_mfl_ring_mode.setCurrentIndex(self.cmb_mfl_ring_mode.findData("custom"))
        self._on_ring_mode_changed()

    def _current_console_ring(self) -> list[int]:
        def_ring = self.fpa.default_cycle_ring()
        mode = str(self.cmb_console_ring_mode.currentData() or "all")
        if mode == "all":
            return def_ring
        return self._read_ring_checks(self._console_ring_checks, def_ring)

    def _current_mfl_ring(self) -> list[int]:
        c_ring = self._current_console_ring()
        mode = str(self.cmb_mfl_ring_mode.currentData() or "all")
        if mode == "all":
            return c_ring
        for key, pair, _ru, _en in _WHEEL_QUICK_PAIRS:
            if mode == key:
                return list(pair)
        return self._read_ring_checks(self._mfl_ring_checks, c_ring)

    def _populate_buttons_tab(self) -> None:
        cfg = self.fpa.button_config()
        def_ring = self.fpa.default_cycle_ring()

        self.cmb_btn_mode.blockSignals(True)
        self.cmb_btn_mode.setCurrentIndex(max(0, self.cmb_btn_mode.findData(cfg.mode)))
        self.cmb_btn_mode.blockSignals(False)

        kc = cfg.mfl_keycode or 0x19
        self.ed_mfl_hex.blockSignals(True)
        self.ed_mfl_hex.setText(f"{kc:02X}")
        self.ed_mfl_hex.blockSignals(False)
        p_idx = self.cmb_mfl_preset.findData(kc)
        self.cmb_mfl_preset.blockSignals(True)
        self.cmb_mfl_preset.setCurrentIndex(p_idx if p_idx >= 0 else self.cmb_mfl_preset.count() - 1)
        self.cmb_mfl_preset.blockSignals(False)
        self.row_custom_hex.setVisible(p_idx < 0)

        has_r_firm = kc == 0x70 and cfg.mfl_second_keycode == 0x71 and len(cfg.mfl_second_ring) >= 1
        self.chk_r_firm.setChecked(has_r_firm)
        self.cmb_r_firm_slot.setEnabled(has_r_firm)
        if has_r_firm:
            r_idx = self.cmb_r_firm_slot.findData(cfg.mfl_second_ring[0])
            if r_idx >= 0:
                self.cmb_r_firm_slot.setCurrentIndex(r_idx)
        self._sync_r_firm_visibility()

        c_ring = cfg.console_ring or def_ring
        m_ring = cfg.mfl_ring or c_ring
        self._set_ring_checks(self._console_ring_checks, c_ring)
        self._set_ring_checks(self._mfl_ring_checks, m_ring)
        self.set_console_ring_slots(c_ring)
        self.set_mfl_ring_slots(m_ring)
        # the controls cannot show every ring (order, slot 9): one left as loaded is saved as the dataset has it
        self._rings_loaded = (self._current_console_ring(), self._current_mfl_ring(), c_ring, m_ring)

        self.chk_led_off_normal.setChecked(cfg.normal_led_off)
        self.chk_mib_popup.setChecked(cfg.mib_popup)
        self.spn_led_pwm.setValue(cfg.led_pwm)
        self.chk_decouple_dsg.setChecked(cfg.decouple_dsg_lever)
        self.chk_pso.setChecked(cfg.personalization_pso)
        self._sync_button_controls()
        self._buttons_loaded_state = self._current_buttons_ui_state()

    def _selected_mfl_keycode(self) -> int:
        preset_kc = int(self.cmb_mfl_preset.currentData() or -1)
        if preset_kc > 0:
            kc = preset_kc
        else:
            try:
                kc = int(self.ed_mfl_hex.text().strip().removeprefix("0x"), 16) & 0xFF
            except ValueError:
                kc = 0x19
        return kc or 0x19

    def _current_buttons_ui_state(self) -> tuple[Any, ...]:
        kc = self._selected_mfl_keycode()
        r_firm_on = kc == 0x70 and self.chk_r_firm.isChecked()
        return (
            str(self.cmb_btn_mode.currentData() or "none"),
            kc,
            r_firm_on,
            int(self.cmb_r_firm_slot.currentData() or 6) if r_firm_on else 0,
            self._current_console_ring(),
            self._current_mfl_ring(),
            self.chk_led_off_normal.isChecked(),
            self.spn_led_pwm.value(),
            self.chk_mib_popup.isChecked(),
            self.chk_decouple_dsg.isChecked(),
            self.chk_pso.isChecked(),
        )

    def _sync_r_firm_visibility(self) -> None:
        self.row_r_firm.setVisible(self._selected_mfl_keycode() == 0x70)

    def _has_multi_factory_mfl(self) -> bool:
        s036, s038, s039 = self.fpa.sec_bytes(36), self.fpa.sec_bytes(38), self.fpa.sec_bytes(39)
        mfl_idxs = [i for i, b in enumerate(s036) if b in (0xFD, 0xFE, 0xFB)]
        return (
            len(mfl_idxs) > 1
            and all((s038[i] & 0x02) == 0 and s039[i] <= 0x03 for i in mfl_idxs)
        )

    def _sync_button_controls(self) -> None:
        mode = str(self.cmb_btn_mode.currentData() or "none")
        use_con = mode in ("console", "both")
        use_mfl = mode in ("mfl", "both")
        self.sec_wheel.setVisible(use_mfl)
        self.sec_rings.setVisible(use_con or use_mfl)
        # the car's own MODE button (on-road and off-road rings) is never rewritten: nothing to set up for it
        self.box_console_ring.setVisible(use_con and not self.fpa.button_config().vehicle_mode_button)
        self.box_mfl_ring.setVisible(use_mfl)
        self.ring_divider.setVisible(use_con and use_mfl)
        self._on_ring_mode_changed()

    def _on_mfl_preset_changed(self, _idx: int) -> None:
        val = int(self.cmb_mfl_preset.currentData() or -1)
        if val > 0:
            self.ed_mfl_hex.blockSignals(True)
            self.ed_mfl_hex.setText(f"{val:02X}")
            self.ed_mfl_hex.blockSignals(False)
            self.row_custom_hex.setVisible(False)
        else:
            self.row_custom_hex.setVisible(True)
        self._sync_r_firm_visibility()

    def _on_mfl_hex_changed(self, txt: str) -> None:
        if not self.row_custom_hex.isVisible():
            try:
                kc = int(txt.strip().removeprefix("0x"), 16) & 0xFF
            except ValueError:
                return
            if kc <= 0:
                return
            p_idx = self.cmb_mfl_preset.findData(kc)
            self.cmb_mfl_preset.blockSignals(True)
            self.cmb_mfl_preset.setCurrentIndex(p_idx if p_idx >= 0 else self.cmb_mfl_preset.count() - 1)
            self.cmb_mfl_preset.blockSignals(False)
            if p_idx < 0:
                self.row_custom_hex.setVisible(True)
        self._sync_r_firm_visibility()

    def _on_ring_mode_changed(self) -> None:
        c_custom = str(self.cmb_console_ring_mode.currentData() or "all") == "custom"
        m_custom = str(self.cmb_mfl_ring_mode.currentData() or "all") == "custom"
        self.pnl_console_checks.setVisible(c_custom)
        self.pnl_mfl_checks.setVisible(m_custom)
        self._update_ring_previews(from_checks=False, is_mfl=False)

    def _update_ring_previews(self, *, from_checks: bool, is_mfl: bool) -> None:
        _ = (from_checks, is_mfl)
        c_slots = self._current_console_ring()
        m_slots = self._current_mfl_ring()
        self.lbl_console_preview.setText(
            f"{tr("ui.dialog.zdc.mode_button_cycle")}  {_format_ring_preview(c_slots)}"
        )
        self.lbl_mfl_preview.setText(
            f"{tr("ui.dialog.zdc.wheel_button_cycle")}  {_format_ring_preview(m_slots)}"
        )

    def _commit_buttons_to_fpa(self) -> None:
        adding_knob = self.chk_knob.isChecked() and not self.fpa.has_knob
        if adding_knob:
            self.fpa.add_4motion_knob()  # first: the button setup below keeps the knob and its switches as the car's own
        elif (
            hasattr(self, "_buttons_loaded_state")
            and not self.fpa.button_config().needs_mfl_repair
            and self._has_multi_factory_mfl()
            and self._current_buttons_ui_state() == self._buttons_loaded_state
        ):
            return
        mode = str(self.cmb_btn_mode.currentData() or "none")
        kc = self._selected_mfl_keycode()
        r_firm_on = mode in ("mfl", "both") and kc == 0x70 and self.chk_r_firm.isChecked()
        sec_kc = 0x71 if r_firm_on else 0
        sec_ring = [int(self.cmb_r_firm_slot.currentData() or 6)] if r_firm_on else []

        c_ring = self._current_console_ring()
        m_ring = self._current_mfl_ring()
        shown_c, shown_m, loaded_c, loaded_m = self._rings_loaded
        c_ring = loaded_c if c_ring == shown_c else c_ring
        m_ring = loaded_m if m_ring == shown_m else m_ring
        # Automatically enable any profile explicitly picked for a quick toggle or firm-R jump (e.g. Sport / Race)
        if mode in ("mfl", "both"):
            for s in (*m_ring, *sec_ring):
                if 1 <= s <= 9 and not self.fpa.slots()[s - 1].selectable:
                    self.fpa.set_slot_enabled(s, True)

        self.fpa.configure_buttons(
            mode=mode,
            mfl_keycode=kc,
            console_ring=c_ring,
            mfl_ring=m_ring,
            mfl_second_keycode=sec_kc,
            mfl_second_ring=sec_ring,
            normal_led_off=self.chk_led_off_normal.isChecked(),
            led_pwm=self.spn_led_pwm.value(),
            mib_popup=self.chk_mib_popup.isChecked(),
            decouple_dsg_lever=self.chk_decouple_dsg.isChecked(),
            personalization_pso=self.chk_pso.isChecked(),
        )

    def _learn_mfl_live(self) -> None:
        if self._conn is None or not ensure_ready(self._conn, self):
            return
        port, iface = self._conn.port, self._conn.interface

        def apply_res(res: dict[str, Any]) -> None:
            if res.get("captured") and res.get("keycode"):
                kc = int(res["keycode"])
                self.ed_mfl_hex.setText(f"{kc:02X}")
                idx = self.cmb_mfl_preset.findData(kc)
                self.cmb_mfl_preset.setCurrentIndex(idx if idx >= 0 else self.cmb_mfl_preset.count() - 1)
                self.row_custom_hex.setVisible(idx < 0)
                if self.cmb_btn_mode.currentData() in ("none", "console"):
                    self.cmb_btn_mode.setCurrentIndex(self.cmb_btn_mode.findData("both"))
                QMessageBox.information(
                    self,
                    tr("ui.dialog.zdc.steering_wheel_button_detected"),
                    tr(
                        "ui.dialog.zdc.detected_wheel_button_label_code_0x_kc",
                        label=localized(res.get('label_ru', ''), res.get('label_en', '')),
                        kc=f'{kc:02X}',
                    ),
                )
            elif res.get("gra_button_detected"):
                QMessageBox.warning(
                    self,
                    tr("ui.dialog.zdc.cruise_control_button_pressed"),
                    tr("ui.dialog.zdc.button_travel_assist_set_res_belongs_cruise"),
                )
            else:
                QMessageBox.information(
                    self,
                    tr("common.no_button_press_detected"),
                    tr("ui.dialog.zdc.no_steering_wheel_button_press_was_detected"),
                )

        self._run_live(
            tr("ui.dialog.zdc.detecting_steering_wheel_button_over_can"),
            lambda rep: can_learn_mfl_button(port, interface=iface, reporter=rep),
            apply_res,
        )

    def _run_live(self, title: str, fn: Any, done: Any = None) -> None:
        """CAN work always goes through the shared runner: never on the GUI thread, never next to another operation."""

        def to_dialog(res: Any) -> None:  # the editor may have been closed while the CAN action ran
            if done is not None and isValid(self) and self.isVisible():
                done(res)

        if self._runner is None or not self._runner.run_task(title, fn, on_success=to_dialog):
            QMessageBox.information(
                self,
                tr("common.adapter_busy"),
                tr("ui.dialog.zdc.wait_until_current_ecu_operation_finishes"),
            )

    def _on_runner_busy(self, _busy: bool) -> None:
        self._sync_onboarding_banner()

    def _on_tab_changed(self, idx: int) -> None:
        if idx in (2, 3):
            self._rebuild_matrix_tabs()
        elif idx == 4:
            self._refresh_coding_tab()

    def _rebuild_s031_table(self) -> None:
        groups = self.fpa.logical_groups()
        act_slots = [s for s in self.fpa.slots() if s.selectable]

        self.tbl_s031.setRowCount(len(groups))
        self.tbl_s031.setColumnCount(len(act_slots))
        self.tbl_s031.setHorizontalHeaderLabels([_slot_short_name(s.slot) for s in act_slots])
        self.tbl_s031.setVerticalHeaderLabels([name for _lidx, _fg, name in groups])
        dcc_step_notes = {
            1: tr("ui.dialog.zdc.softest"),
            3: " (Comfort)",
            8: " (Normal)",
            13: " (Sport)",
            15: tr("ui.dialog.zdc.stiffest"),
        }
        for r, (lidx, fg, _name) in enumerate(groups):
            is_slider = fg in self._SLIDER_CAPABLE_FGS and self.fpa.get_individual_mask(lidx) == 0xFFFE
            for c, st in enumerate(act_slots):
                cmb = QComboBox()
                cur_m = self.fpa.get_target_mode(st.slot, lidx)
                if is_slider:
                    cmb.addItem(tr("labels.core.zdc_templates.off_unused"), 0)
                    for step in range(1, 16):
                        cmb.addItem(f"{tr("ui.dialog.zdc.step")} {step}{dcc_step_notes.get(step, '')}", step)
                else:
                    for mval, (mru, men) in FPA_TARGET_MODE_NAMES.items():
                        cmb.addItem(localized(mru, men), mval)
                if cmb.findData(cur_m) < 0:
                    cmb.addItem(f"{cur_m}", cur_m)
                cmb.setCurrentIndex(max(0, cmb.findData(cur_m)))
                cmb.currentIndexChanged.connect(
                    lambda _i, slot=st.slot, li=lidx, cb=cmb: self.fpa.set_target_mode(slot, li, int(cb.currentData() or 0))
                )
                self.tbl_s031.setCellWidget(r, c, cmb)
        self.tbl_s031.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)

    def _populate_s033_row(self, r: int, lidx: int, fg: int) -> None:
        mask = self.fpa.get_individual_mask(lidx)
        is_slider = mask == 0xFFFE
        slider_col = len(self._S033_MODE_BITS)
        for c, bit in enumerate(self._S033_MODE_BITS):
            it = self.tbl_s033.item(r, c)
            if it is None:
                it = QTableWidgetItem("")
                self.tbl_s033.setItem(r, c, it)
            it.setData(Qt.ItemDataRole.UserRole, (r, lidx, fg, bit))
            if is_slider:
                it.setFlags(Qt.ItemFlag.NoItemFlags)
                it.setCheckState(Qt.CheckState.Unchecked)
            else:
                it.setFlags(Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsUserCheckable)
                it.setCheckState(Qt.CheckState.Checked if (mask & (1 << bit)) else Qt.CheckState.Unchecked)

        sl_it = self.tbl_s033.item(r, slider_col)
        if sl_it is None:
            sl_it = QTableWidgetItem("")
            self.tbl_s033.setItem(r, slider_col, sl_it)
        sl_it.setData(Qt.ItemDataRole.UserRole, (r, lidx, fg, -1))
        if fg in self._SLIDER_CAPABLE_FGS or is_slider:
            sl_it.setFlags(Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsUserCheckable)
            sl_it.setCheckState(Qt.CheckState.Checked if is_slider else Qt.CheckState.Unchecked)
        else:
            sl_it.setFlags(Qt.ItemFlag.NoItemFlags)
            sl_it.setCheckState(Qt.CheckState.Unchecked)

    def _rebuild_matrix_tabs(self) -> None:
        self._rebuild_s031_table()
        groups = self.fpa.logical_groups()
        self.tbl_s033.blockSignals(True)
        try:
            self.tbl_s033.setRowCount(len(groups))
            self.tbl_s033.setVerticalHeaderLabels([name for _lidx, _fg, name in groups])
            for r, (lidx, fg, _name) in enumerate(groups):
                self._populate_s033_row(r, lidx, fg)
        finally:
            self.tbl_s033.blockSignals(False)

    def _on_s033_item_changed(self, item: QTableWidgetItem) -> None:
        meta = item.data(Qt.ItemDataRole.UserRole)
        if not meta:
            return
        r, lidx, fg, bit = meta
        if bit == -1:
            to_slider = item.checkState() == Qt.CheckState.Checked
            self.fpa.set_individual_mask(lidx, 0xFFFE if to_slider else 0x000E)
            if fg == 0x07:
                for st in self.fpa.slots():
                    cur = self.fpa.get_target_mode(st.slot, lidx)
                    if cur == 0:
                        continue
                    if to_slider and cur in (1, 2, 3, 6):
                        self.fpa.set_target_mode(st.slot, lidx, {1: 3, 2: 8, 3: 13, 6: 15}[cur])
                    elif not to_slider:
                        self.fpa.set_target_mode(st.slot, lidx, 1 if cur <= 5 else (2 if cur <= 10 else 3))
            self.tbl_s033.blockSignals(True)
            try:
                self._populate_s033_row(r, lidx, fg)
            finally:
                self.tbl_s033.blockSignals(False)
            self._rebuild_s031_table()
            return
        mask = self.fpa.get_individual_mask(lidx)
        if mask == 0xFFFE:
            return
        if item.checkState() == Qt.CheckState.Checked:
            mask |= 1 << bit
        else:
            mask &= ~(1 << bit)
        self.fpa.set_individual_mask(lidx, mask)

    def _parsed_coding30(self) -> bytes | None:
        raw = self.ed_coding.text().strip().replace(" ", "")
        if len(raw) == 60 and all(c in "0123456789abcdefABCDEF" for c in raw):
            return bytes.fromhex(raw)
        return None

    def _refresh_coding_tab(self) -> None:
        preview_df = apply_fpa_dataset(self._df, self.fpa)
        c30 = self._parsed_coding30()
        rep = analyze_gateway_coding_consistency(preview_df, c30)
        if rep.warnings:
            self.coding_warn.label.setText("\n".join(rep.warnings))
            self.coding_warn.setVisible(True)
        else:
            self.coding_warn.setVisible(False)

        rows_data: list[tuple[str, str, str, str]] = []
        for g in rep.master_gates:
            st_txt = (
                tr("ui.dialog.zdc.matched")
                if g.consistent and g.coding_enabled is not None
                else (
                    tr("ui.dialog.zdc.coding_mismatch")
                    if not g.consistent
                    else (tr("ui.dialog.zdc.present_dataset") if g.dataset_present else tr("ui.dialog.zdc.empty_3"))
                )
            )
            tone = theme.OK if (g.consistent and g.coding_enabled is not None) else (theme.WARN if not g.consistent else theme.TEXT_MUTED)
            rows_data.append(
                (g.code, tr(
                    "ui.dialog.zdc.byte_byte_idx_bit_bit_idx",
                    byte_idx=g.byte_idx,
                    bit_idx=g.bit_idx,
                ), st_txt, tone)
            )

        for p in rep.paco_ecus:
            bit_txt = (
                tr(
                    "ui.dialog.zdc.byte_coding_byte_bit_coding_bit",
                    coding_byte=p.coding_byte,
                    coding_bit=p.coding_bit,
                )
                if p.coding_byte is not None
                else tr("ui.dialog.zdc.always")
            )
            st_txt = (
                tr("ui.dialog.zdc.enabled_coding")
                if p.coding_enabled is True
                else (tr("ui.dialog.zdc.off_coding") if p.coding_enabled is False else tr("ui.dialog.zdc.profile_participant"))
            )
            tone = theme.OK if p.coding_enabled is True else theme.TEXT_MUTED
            rows_data.append((p.sg_name, bit_txt, st_txt, tone))

        self.tbl_coding.setRowCount(len(rows_data))
        for r, (c0, c1, c2, color) in enumerate(rows_data):
            for c, val in enumerate((c0, c1, c2)):
                it = QTableWidgetItem(val)
                it.setFlags(Qt.ItemFlag.ItemIsEnabled)
                if c == 1:
                    it.setFont(mono_font(11))
                if c == 2:
                    it.setForeground(QColor(color))
                self.tbl_coding.setItem(r, c, it)

    def _read_coding_live(self) -> None:
        if self._conn is None or not ensure_ready(self._conn, self):
            return
        port, iface = self._conn.port, self._conn.interface

        def done(res: dict[str, Any]) -> None:
            self.ed_coding.setText(str(res.get("coding_hex", "")))

        self._run_live(
            tr("ui.dialog.zdc.reading_ecu_coding"),
            lambda rep: can_read_gateway_coding(port, interface=iface, reporter=rep),
            done,
        )

    def _sync_coding_bits(self) -> None:
        c30 = self._parsed_coding30()
        if c30 is None:
            QMessageBox.information(
                self,
                tr("ui.dialog.zdc.read_coding_first"),
                tr("ui.dialog.zdc.click_read_ecu_over_can_first_paste"),
            )
            return
        preview_df = apply_fpa_dataset(self._df, self.fpa)
        synced = sync_gateway_coding_for_zdc(preview_df, c30)
        self.ed_coding.setText(synced.hex().upper())

    def _write_coding_live(self) -> None:
        c30 = self._parsed_coding30()
        if c30 is None:
            QMessageBox.warning(
                self,
                tr("ui.dialog.zdc.invalid_coding_length"),
                tr("ui.dialog.zdc.coding_must_be_30_bytes_60_hex"),
            )
            return
        if self._conn is None or not ensure_ready(self._conn, self):
            return
        port, iface = self._conn.port, self._conn.interface
        self._run_live(
            tr("ui.dialog.zdc.writing_coding_ecu"),
            lambda rep: can_write_gateway_coding(port, c30, interface=iface, reporter=rep),
        )

    def _on_accept(self) -> None:
        before = copy.deepcopy(self.fpa)
        try:
            self._commit_buttons_to_fpa()
        except ValueError as exc:  # no room for the knob or the buttons: say so and stay in the dialog
            knob_refused = self.chk_knob.isChecked() and not self.fpa.has_knob  # the knob goes in before the buttons
            self.fpa = before  # the knob may already be in: nothing of the failed attempt stays
            title = (tr("ui.dialog.zdc.4motion_active_control_knob") if knob_refused
                     else tr("ui.dialog.zdc.settings_not_saved"))
            QMessageBox.warning(self, title, str(exc))
            return
        self.accept()

    def result_dflash(self) -> bytes:
        if self._unconfigured:
            return self._df
        self._commit_buttons_to_fpa()
        out = apply_fpa_dataset(self._df, self.fpa)
        pp = parse_zdc_passport(out)
        if pp.empty or not pp.crc_ok:
            out = apply_zdc_passport(out)
        return out


def _factory_preview(reason: str) -> Callout:
    """Distinguish the editor preview from data already present in the dump."""
    notice = Callout("warn")
    notice.label.setTextFormat(Qt.TextFormat.PlainText)
    message = tr("ui.dialog.zdc.factory_defaults_shown_here_apply_working_copy")
    notice.label.setText(f"{reason} {message}")
    return notice


class MkeEditorDialog(Dialog):
    """Simple, friendly editor for Driver Alert System (`MKE`)."""

    def __init__(self, df: bytes, parent: QWidget | None = None) -> None:
        super().__init__(
            parent,
            tr("ui.dialog.zdc.driver_alert_system_mke"),
            tr("ui.dialog.zdc.system_watches_steering_corrections_suggests_break"),
            width=660,
        )
        self._df = bytes(df)
        self._erased = False
        self._cfg = parse_mke_block(self._df)
        if self._cfg.empty or not self._cfg.plausible:
            reason = (
                tr("ui.dialog.zdc.dump_has_no_mke_settings")
                if self._cfg.empty
                else tr("ui.dialog.zdc.mke_settings_could_not_be_read")
            )
            self._cfg = parse_mke_block(inject_mke_preset(self._df, "86"))
            self.body.addWidget(_factory_preview(reason))

        presets = CommandMenu(tr("ui.dialog.zdc.presets_reset"))
        presets.add("refresh", lambda: self._load_preset("86"), tr("ui.dialog.zdc.factory_defaults"))
        presets.add("files", lambda: self._load_preset("84"), tr("ui.dialog.zdc.defaults_newer_ecus"))
        presets.separate()
        presets.add("trash", self._erase_and_accept, tr("ui.dialog.zdc.remove_mke_dump"))

        self._spins: dict[str, QSpinBox] = {}
        sec_main = Section()
        sec_main.set_text(tr("ui.dialog.zdc.when_warn_driver"))
        grid_main = QGridLayout()
        grid_main.setHorizontalSpacing(16)
        grid_main.setVerticalSpacing(10)
        main_fields = (
            ("speed_on_kmh", tr("ui.dialog.zdc.minimum_speed_km_h_default_60")),
            ("speed_off_high_kmh", tr("ui.dialog.zdc.maximum_speed_km_h_default_200")),
            ("min_drive_min", tr("ui.dialog.zdc.start_monitoring_after_min")),
            ("full_rest_min", tr("ui.dialog.zdc.break_duration_reset_alert_min")),
        )
        for r, (attr, label) in enumerate(main_fields):
            spn = QSpinBox()
            spn.setRange(0, 255)
            spn.setValue(int(getattr(self._cfg, attr)))
            self._spins[attr] = spn
            caption = QLabel(label)
            caption.setWordWrap(True)
            caption.setBuddy(spn)
            grid_main.addWidget(caption, r, 0)
            grid_main.addWidget(spn, r, 1)
        grid_main.setColumnStretch(0, 1)
        sec_main.body.addLayout(grid_main)
        self.body.addWidget(sec_main)

        # Collapsible expert settings
        self.btn_adv = button(tr("ui.dialog.zdc.advanced_settings"), "GhostBtn", symbol="next")
        self.btn_adv.setCheckable(True)
        self.pnl_adv = Section()
        self.pnl_adv.hide_head()
        grid_adv = QGridLayout()
        grid_adv.setHorizontalSpacing(16)
        grid_adv.setVerticalSpacing(8)
        adv_fields = (
            ("speed_hyst_low_kmh", tr("ui.dialog.zdc.activation_speed_hysteresis_km_h")),
            ("speed_hyst_high_kmh", tr("ui.dialog.zdc.speed_qualification_delay_s")),
            ("speed_urban_reset_kmh", tr("ui.dialog.zdc.urban_driving_threshold_km_h")),
            ("primary_window_min", tr("ui.dialog.zdc.accumulation_step_window_min")),
            ("short_break_min", tr("ui.dialog.zdc.short_break_threshold_min")),
            ("suppress_stage1_min", tr("ui.dialog.zdc.repeat_suppression_stage_1_min")),
            ("suppress_stage2_min", tr("ui.dialog.zdc.repeat_suppression_stage_2_min")),
            ("stage1_threshold", tr("ui.dialog.zdc.stage_1_alert_threshold")),
            ("stage2_threshold", tr("ui.dialog.zdc.stage_2_alert_threshold")),
        )
        for idx, (attr, label) in enumerate(adv_fields):
            r, c = divmod(idx, 2)
            spn = QSpinBox()
            spn.setRange(0, 25 if attr == "speed_hyst_high_kmh" else 255)
            spn.setValue(int(getattr(self._cfg, attr)))
            self._spins[attr] = spn
            caption = QLabel(label)
            caption.setWordWrap(True)
            caption.setBuddy(spn)
            grid_adv.addWidget(caption, r, c * 2)
            grid_adv.addWidget(spn, r, c * 2 + 1)
        grid_adv.setColumnStretch(0, 1)
        grid_adv.setColumnStretch(2, 1)
        self.pnl_adv.body.addLayout(grid_adv)
        self.pnl_adv.setVisible(False)
        self.btn_adv.toggled.connect(self._toggle_adv)
        self.body.addLayout(row(self.btn_adv))
        self.body.addWidget(self.pnl_adv)

        self.btn_ok = button(tr("common.save_settings"), "PrimaryBtn", slot=self.accept)
        self.finish(presets, ok=self.btn_ok)

    def _toggle_adv(self, on: bool) -> None:
        self.pnl_adv.setVisible(on)
        icons.decorate(self.btn_adv, "down" if on else "next")
        self.fit_height()

    def _load_preset(self, variant: str) -> None:
        self._erased = False
        self._cfg = parse_mke_block(inject_mke_preset(self._df, variant))
        for attr, spn in self._spins.items():
            spn.setValue(int(getattr(self._cfg, attr)))

    def _erase_and_accept(self) -> None:
        self._erased = True
        self.accept()

    def result_dflash(self) -> bytes:
        if self._erased:
            return erase_zdc_block(self._df, 1)
        for attr, spn in self._spins.items():
            setattr(self._cfg, attr, spn.value())
        out = apply_mke_config(self._df, self._cfg)
        pp = parse_zdc_passport(out)
        if pp.empty or not pp.crc_ok:
            out = apply_zdc_passport(out)
        return out


class RangeEditorDialog(Dialog):
    """Editor for the range prediction of electric cars (`ZDC #3`)."""

    def __init__(self, df: bytes, parent: QWidget | None = None) -> None:
        super().__init__(
            parent,
            tr("common.electric_range"),
            tr("ui.dialog.zdc.range_low_warning_and_calculation"),
            width=680,
        )
        self._df = bytes(df)
        self._cfg = parse_range_block(self._df)
        ready = self._cfg.supported
        if not ready:
            notice = Callout("warn")
            notice.label.setTextFormat(Qt.TextFormat.PlainText)
            notice.label.setText(
                tr("ui.dialog.zdc.range_no_settings")
                if self._cfg.empty
                else tr("ui.dialog.zdc.range_unknown_layout_or_checksum")
            )
            self.body.addWidget(notice)

        self._spins: dict[str, QSpinBox] = {}
        sec = Section()
        sec.set_text(tr("ui.dialog.zdc.range_low_warning"), tr("ui.dialog.zdc.range_warning_goes_off_only"))
        self.chk_warn = QCheckBox(tr("ui.dialog.zdc.range_warning_enabled"))
        self.chk_warn.setChecked(bool(self._cfg.warn_enabled))
        sec.body.addWidget(self.chk_warn)
        sec.body.addLayout(self._grid((
            ("warn_on_km", tr("ui.dialog.zdc.range_comes_on_at_km"), 4095, 1),
            ("warn_off_km", tr("ui.dialog.zdc.range_goes_off_above_km"), 4095, 1),
        )))
        self.body.addWidget(sec)
        for attr in ("warn_on_km", "warn_off_km"):  # settle both limits once typing is finished, not per digit
            self._spins[attr].setKeyboardTracking(False)
        self._spins["warn_on_km"].valueChanged.connect(
            lambda v: self._spins["warn_off_km"].setValue(max(v, self._spins["warn_off_km"].value())))
        self._spins["warn_off_km"].valueChanged.connect(
            lambda v: self._spins["warn_on_km"].setValue(min(v, self._spins["warn_on_km"].value())))

        self.btn_adv = button(tr("ui.dialog.zdc.advanced_settings"), "GhostBtn", symbol="next")
        self.btn_adv.setCheckable(True)
        self.pnl_adv = Section()
        self.pnl_adv.hide_head()
        self.cmb_route = QComboBox()
        for value, name in ((0, "PSD_01 / 02"), (1, "PSD_04 / 05 / 06")):
            self.cmb_route.addItem(name, value)
        if self._cfg.route_source > 1:
            self.cmb_route.addItem(str(self._cfg.route_source), self._cfg.route_source)
        self.cmb_route.setCurrentIndex(self.cmb_route.findData(self._cfg.route_source))
        lbl_route = QLabel(tr("ui.dialog.zdc.range_route_data_source"))
        lbl_route.setWordWrap(True)
        lbl_route.setBuddy(self.cmb_route)
        grid_adv = self._grid((
            ("mass_kg", tr("ui.dialog.zdc.range_vehicle_mass_kg"), 4095, 10),
            ("smoothing_s", tr("ui.dialog.zdc.range_smoothing_s"), 4095, 1),
            ("climate_max_w", tr("ui.dialog.zdc.range_climate_max_w"), 65535 * 50, 50),
            ("ac_max_w", tr("ui.dialog.zdc.range_ac_max_w"), 65535 * 50, 50),
            ("dcdc_max_w", tr("ui.dialog.zdc.range_dcdc_max_w"), 65535 * 50, 50),
        ))
        grid_adv.addWidget(lbl_route, 5, 0)
        grid_adv.addWidget(self.cmb_route, 5, 1)
        self.pnl_adv.body.addLayout(grid_adv)
        self.pnl_adv.setVisible(False)
        self.btn_adv.toggled.connect(self._toggle_adv)
        self.body.addLayout(row(self.btn_adv))
        self.body.addWidget(self.pnl_adv)

        for part in (sec, self.btn_adv, self.pnl_adv):
            part.setEnabled(ready)
        self.btn_ok = button(tr("common.save_settings"), "PrimaryBtn", slot=self.accept)
        self.btn_ok.setEnabled(ready)
        self.finish(ok=self.btn_ok)

    def _grid(self, fields: tuple[tuple[str, str, int, int], ...]) -> QGridLayout:
        grid = QGridLayout()
        grid.setHorizontalSpacing(16)
        grid.setVerticalSpacing(10)
        for r, (attr, label, top, step) in enumerate(fields):
            spn = QSpinBox()
            spn.setRange(0, top)
            spn.setSingleStep(step)
            spn.setValue(int(getattr(self._cfg, attr)))
            self._spins[attr] = spn
            caption = QLabel(label)
            caption.setWordWrap(True)
            caption.setBuddy(spn)
            grid.addWidget(caption, r, 0)
            grid.addWidget(spn, r, 1)
        grid.setColumnStretch(0, 1)
        return grid

    def _toggle_adv(self, on: bool) -> None:
        self.pnl_adv.setVisible(on)
        icons.decorate(self.btn_adv, "down" if on else "next")
        self.fit_height()

    def result_dflash(self) -> bytes:
        cfg = copy.copy(self._cfg)
        for spn in self._spins.values():
            spn.interpretText()
        for attr, spn in self._spins.items():
            setattr(cfg, attr, spn.value())
        if self.chk_warn.isChecked() != bool(cfg.warn_enabled):
            cfg.warn_enabled = int(self.chk_warn.isChecked())
        cfg.route_source = int(self.cmb_route.currentData())
        out = apply_range_config(self._df, cfg)
        pp = parse_zdc_passport(out)
        if pp.empty or not pp.crc_ok:
            out = apply_zdc_passport(out)
        return out


class SsaEditorDialog(Dialog):
    """Friendly editor for Start-Stop messages on the head unit."""

    def __init__(self, df: bytes, parent: QWidget | None = None) -> None:
        super().__init__(
            parent,
            tr("common.start_stop_messages"),
            tr("ui.dialog.zdc.choose_how_vehicle_status_displays_reasons_engine"),
            width=680,
        )
        self._df = bytes(df)
        self._erased = False
        self._cfg = parse_ssa_block(self._df)
        if self._cfg.empty or not self._cfg.crc_ok:
            reason = (
                tr("ui.dialog.zdc.dump_has_no_message_settings")
                if self._cfg.empty
                else tr("ui.dialog.zdc.message_settings_checksum_invalid")
            )
            self._cfg = parse_ssa_block(inject_ssa_preset(self._df))
            self.body.addWidget(_factory_preview(reason))

        note = Callout("info")
        note.label.setTextFormat(Qt.TextFormat.PlainText)
        note.label.setText(
            tr("ui.dialog.zdc.only_messages_change_here_use_driving_profiles")
        )
        self.body.addWidget(note)

        presets = CommandMenu(tr("ui.dialog.zdc.defaults"))
        presets.add("refresh", self._load_stock, tr("ui.dialog.zdc.restore_factory_values"))
        presets.separate()
        presets.add("trash", self._erase_and_accept, tr("ui.dialog.zdc.remove_start_stop_dump"))

        sec = Section()
        sec.set_text(tr("ui.dialog.zdc.message_display"))
        grid = QGridLayout()
        grid.setHorizontalSpacing(14)
        grid.setVerticalSpacing(10)

        self.cmb_mode = QComboBox()
        for val, ru, en in SSA_OUTPUT_MODES:
            self.cmb_mode.addItem(localized(ru, en), val)
        self.cmb_mode.setCurrentIndex(max(0, self.cmb_mode.findData(self._cfg.bap_output_mode)))

        self.spn_delay = QSpinBox()
        self.spn_delay.setRange(0, 65535)
        self.spn_delay.setSingleStep(500)
        self.spn_delay.setValue(self._cfg.standstill_notice_delay_ms)

        self.spn_fault = QSpinBox()
        self.spn_fault.setRange(0, 65535)
        self.spn_fault.setValue(self._cfg.fault_autoclear_s)

        self.spn_speed = QSpinBox()
        self.spn_speed.setRange(0, 65535)
        self.spn_speed.setValue(self._cfg.summary_suppress_kmh)

        self.cmb_mode.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self.cmb_mode.setMinimumContentsLength(18)
        self.cmb_mode.setAccessibleName(tr("ui.dialog.zdc.display_mode"))
        sec.body.addWidget(self.cmb_mode)
        fields = (
            (self.spn_delay, tr("ui.dialog.zdc.notice_delay_after_stopping_ms")),
            (self.spn_speed, tr("ui.dialog.zdc.hide_status_above_km_h")),
            (self.spn_fault, tr("ui.dialog.zdc.hide_error_after_s_0_keeps_it")),
        )
        for index, (field, text) in enumerate(fields):
            caption = QLabel(text)
            caption.setWordWrap(True)
            caption.setBuddy(field)
            grid.addWidget(caption, index, 0)
            grid.addWidget(field, index, 1)
        grid.setColumnStretch(0, 1)
        sec.body.addLayout(grid)
        self.body.addWidget(sec)
        self.btn_ok = button(tr("common.save_settings"), "PrimaryBtn", slot=self.accept)
        self.finish(presets, ok=self.btn_ok)

    def _load_stock(self) -> None:
        self._erased = False
        self._cfg = parse_ssa_block(inject_ssa_preset(self._df))
        self.cmb_mode.setCurrentIndex(max(0, self.cmb_mode.findData(self._cfg.bap_output_mode)))
        self.spn_delay.setValue(self._cfg.standstill_notice_delay_ms)
        self.spn_fault.setValue(self._cfg.fault_autoclear_s)
        self.spn_speed.setValue(self._cfg.summary_suppress_kmh)

    def _erase_and_accept(self) -> None:
        self._erased = True
        self.accept()

    def result_dflash(self) -> bytes:
        if self._erased:
            return erase_zdc_block(self._df, 2)
        self._cfg.bap_output_mode = int(self.cmb_mode.currentData() or 0)
        self._cfg.standstill_notice_delay_ms = self.spn_delay.value()
        self._cfg.fault_autoclear_s = self.spn_fault.value()
        self._cfg.summary_suppress_kmh = self.spn_speed.value()
        out = apply_ssa_config(self._df, self._cfg)
        pp = parse_zdc_passport(out)
        if pp.empty or not pp.crc_ok:
            out = apply_zdc_passport(out)
        return out


class BemEditorDialog(Dialog):
    """Friendly editor for 14V LIN Alternator models (`BEM`)."""

    def __init__(self, df: bytes, parent: QWidget | None = None) -> None:
        super().__init__(
            parent,
            tr("common.alternator_charging_bem"),
            tr("ui.dialog.zdc.pick_alternator_model_factory_catalogue_accurate"),
            width=800,
        )
        self._df = bytes(df)
        cur = parse_bem_block(self._df)
        if cur.empty or not cur.crc_ok:
            reason = (
                tr("ui.dialog.zdc.dump_has_no_bem_catalogue")
                if cur.empty
                else tr("ui.dialog.zdc.bem_catalogue_checksum_invalid")
            )
            self._df = inject_bem_preset(self._df, "2222")
            self.body.addWidget(_factory_preview(reason))

        presets = CommandMenu(tr("ui.dialog.zdc.presets_reset"))
        presets.add("files", lambda: self._load_preset("2222"), tr("ui.dialog.zdc.factory_set_newer_ecus"))
        presets.add("files", lambda: self._load_preset("0101"), tr("ui.dialog.zdc.factory_set_earlier_ecus"))
        presets.separate()
        presets.add("trash", self._erase_all, tr("ui.dialog.zdc.clear_bem_section"))

        self.tbl = QTableWidget(9, 4)
        self.tbl.setHorizontalHeaderLabels(
            [
                tr("ui.dialog.zdc.slot"),
                tr("ui.dialog.zdc.lin_supplier"),
                tr("ui.dialog.zdc.closest_catalogue_match"),
                tr("ui.dialog.zdc.max_power"),
            ]
        )
        self.tbl.verticalHeader().setVisible(False)
        self.tbl.verticalHeader().setDefaultSectionSize(30)
        self.tbl.setShowGrid(False)
        self.tbl.setAlternatingRowColors(True)
        self.tbl.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.tbl.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.tbl.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        hh = self.tbl.horizontalHeader()
        hh.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        hh.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        hh.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        hh.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        self.tbl.setFixedHeight(30 * 9 + 34)
        self.tbl.currentCellChanged.connect(self._on_row_selected)
        self.body.addWidget(self.tbl)

        sec_pick = Section()
        sec_pick.set_text(tr("ui.dialog.zdc.alternator_model"))
        self.cmb_slot = QComboBox()
        for i in range(9):
            self.cmb_slot.addItem(tr("ui.dialog.zdc.slot_i", i=i + 1), i)
        self.cmb_slot.setAccessibleName(tr("ui.dialog.zdc.slot"))
        self.cmb_rom = QComboBox()
        self.cmb_rom.setAccessibleName(tr("ui.dialog.zdc.alternator_model"))
        self.cmb_rom.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self.cmb_rom.setMinimumContentsLength(18)
        for item in ROM_BEM_CATALOG:
            ridx, _sup, _cls, _amps, _rm, _ud, _pm, ru, en = item
            self.cmb_rom.addItem(localized(ru, en), ridx)
        self.cmb_rom.addItem(tr("ui.dialog.zdc.clear_slot"), None)
        self.cmb_rom.currentIndexChanged.connect(self._on_rom_model_picked)

        self.btn_apply_slot = button(tr("ui.dialog.zdc.assign"), slot=self._assign_slot)
        pick_row = QHBoxLayout()
        pick_row.setSpacing(10)
        pick_row.addWidget(self.cmb_slot)
        pick_row.addWidget(self.cmb_rom, 1)
        pick_row.addWidget(self.btn_apply_slot)
        sec_pick.body.addLayout(pick_row)

        # Hidden-by-default manual LIN class/supplier override
        self.btn_adv = button(tr("ui.dialog.zdc.set_lin_class_manually"), "GhostBtn", symbol="next")
        self.btn_adv.setCheckable(True)
        self.pnl_adv = QWidget()
        adv_lay = QHBoxLayout(self.pnl_adv)
        adv_lay.setContentsMargins(4, 4, 0, 0)
        adv_lay.setSpacing(10)
        self.spn_cls = QSpinBox()
        self.spn_cls.setRange(0, 255)
        self.spn_cls.setDisplayIntegerBase(16)
        self.spn_cls.setPrefix("0x")
        self.cmb_sup = QComboBox()
        for sid, (sru, sen) in BEM_SUPPLIER_NAMES.items():
            self.cmb_sup.addItem(localized(sru, sen), sid)
        adv_lay.addWidget(QLabel(tr("ui.dialog.zdc.lin_class")))
        adv_lay.addWidget(self.spn_cls)
        adv_lay.addWidget(QLabel(tr("ui.dialog.zdc.supplier")))
        adv_lay.addWidget(self.cmb_sup)
        adv_lay.addStretch(1)
        self.pnl_adv.setVisible(False)
        self.btn_adv.toggled.connect(self.pnl_adv.setVisible)
        self.btn_adv.toggled.connect(lambda on: icons.decorate(self.btn_adv, "down" if on else "next"))
        sec_pick.body.addLayout(row(self.btn_adv))
        sec_pick.body.addWidget(self.pnl_adv)
        self.body.addWidget(sec_pick)

        self.btn_ok = button(tr("common.save_settings"), "PrimaryBtn", slot=self.accept)
        self.finish(presets, ok=self.btn_ok)
        self._on_rom_model_picked(0)
        self._refresh_table()

    def _load_preset(self, variant: str) -> None:
        self._df = inject_bem_preset(self._df, variant)
        self._refresh_table()

    def _erase_all(self) -> None:
        self._df = erase_zdc_block(self._df, 6)
        self.accept()

    def _on_row_selected(self, row_idx: int, _col: int, _pr: int, _pc: int) -> None:
        if 0 <= row_idx < 9:
            self.cmb_slot.setCurrentIndex(row_idx)

    def _on_rom_model_picked(self, _idx: int) -> None:
        ridx = self.cmb_rom.currentData()
        if ridx is not None:
            cat = {x[0]: x for x in ROM_BEM_CATALOG}[int(ridx)]
            self.spn_cls.setValue(cat[2])
            s_idx = self.cmb_sup.findData(cat[1])
            if s_idx >= 0:
                self.cmb_sup.setCurrentIndex(s_idx)

    def _assign_slot(self) -> None:
        sidx = int(self.cmb_slot.currentData() or 0)
        ridx = self.cmb_rom.currentData()
        if ridx is None:
            self._df = replace_bem_slot_from_rom(self._df, sidx, None)
        else:
            self._df = replace_bem_slot_from_rom(
                self._df,
                sidx,
                int(ridx),
                class_id=self.spn_cls.value(),
                supplier_id=int(self.cmb_sup.currentData() or 1),
            )
        self._refresh_table()

    def _refresh_table(self) -> None:
        bem = parse_bem_block(self._df)
        for s in bem.slots:
            vals = (
                f"  #{s.slot_idx + 1}",
                "—" if s.empty else s.supplier_name,
                tr("ui.dialog.zdc.empty_2") if s.empty else s.matched_label,
                "—" if s.empty else tr("ui.dialog.zdc.p_max_w_w", p_max_w=s.p_max_w),
            )
            for c, txt in enumerate(vals):
                it = QTableWidgetItem(txt)
                it.setFlags(Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsSelectable)
                if c == 2 and not s.empty:
                    it.setToolTip(tr("ui.dialog.zdc.model_matched_its_parameters_catalogue_name_can"))
                if s.empty:
                    it.setForeground(QColor(theme.TEXT_MUTED))
                self.tbl.setItem(s.slot_idx, c, it)

    def result_dflash(self) -> bytes:
        out = self._df
        bem = parse_bem_block(out)
        if not bem.empty and bem.crc_ok:
            pp = parse_zdc_passport(out)
            if pp.empty or not pp.crc_ok:
                out = apply_zdc_passport(out)
        return out


class ZdcPassportBlocksDialog(Dialog):
    """Passport (`F1A0`/`F1A1`/`F1A4`) & Per-Block Export/Import/Donor Transplant manager."""

    def __init__(self, df: bytes, parent: QWidget | None = None) -> None:
        super().__init__(
            parent,
            tr("ui.dialog.zdc.dataset_passport_section_transfer"),
            tr("ui.dialog.zdc.dataset_number_version_odis_vcds_section_import"),
            width=800,
        )
        self._df = bytes(df)
        pp = parse_zdc_passport(self._df)

        sec_pp = Section()
        sec_pp.set_text(tr("ui.dialog.zdc.dataset_diagnostic_identification"))
        grid = QGridLayout()
        grid.setHorizontalSpacing(14)
        grid.setVerticalSpacing(10)
        self.ed_pn = QLineEdit(pp.dataset_pn or "V03935256AA")
        self.ed_pn.setFont(mono_font(13))
        self.ed_pn.setMaxLength(11)
        self.ed_ver = QLineEdit(pp.dataset_ver if zdc_ver_ok(pp.dataset_ver) else "0001")
        self.ed_ver.setFont(mono_font(13))
        self.ed_ver.setMaxLength(4)
        init_equip = "" if pp.equip_bytes == b"\xff" * 12 else (pp.equip_ascii or pp.equip_hex)
        self.ed_equip = QLineEdit(init_equip)
        self.ed_equip.setFont(mono_font(12))
        self.ed_equip.setPlaceholderText(tr("ui.dialog.zdc.optional"))

        grid.addWidget(QLabel(tr("ui.dialog.zdc.dataset_number_f1a0")), 0, 0)
        grid.addWidget(self.ed_pn, 0, 1)
        grid.addWidget(QLabel(tr("ui.dialog.zdc.version_f1a1")), 0, 2)
        grid.addWidget(self.ed_ver, 0, 3)
        grid.addWidget(QLabel(tr("ui.dialog.zdc.equipment_code_f1a4")), 1, 0)
        grid.addWidget(self.ed_equip, 1, 1, 1, 3)
        grid.setColumnStretch(1, 1)
        grid.setColumnStretch(3, 1)
        sec_pp.body.addLayout(grid)

        self.chk_clean_pads = QCheckBox(
            tr("ui.dialog.zdc.clean_unused_passport_bytes_recalculate_checksum")
        )
        self.chk_clean_pads.setChecked(True)
        sec_pp.body.addWidget(self.chk_clean_pads)
        self.body.addWidget(sec_pp)

        sec_blks = Section()
        sec_blks.set_text(tr("ui.dialog.zdc.parameterization_sections_dataflash"))
        self.tbl = QTableWidget(7, 4)
        self.tbl.setHorizontalHeaderLabels(
            [
                tr("ui.dialog.zdc.section"),
                tr("ui.dialog.zdc.subsystem"),
                tr("ui.dialog.zdc.size"),
                tr("common.state"),
            ]
        )
        self.tbl.verticalHeader().setVisible(False)
        self.tbl.verticalHeader().setDefaultSectionSize(30)
        self.tbl.setShowGrid(False)
        self.tbl.setAlternatingRowColors(True)
        self.tbl.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.tbl.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.tbl.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        hh = self.tbl.horizontalHeader()
        hh.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        hh.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        hh.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        hh.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        self.tbl.setFixedHeight(30 * 7 + 34)
        sec_blks.body.addWidget(self.tbl)

        sec_blks.body.addLayout(
            row(
                button(tr("ui.dialog.zdc.export_section_bin"), "GhostBtn", slot=self._export_selected),
                button(tr("ui.dialog.zdc.import_bin_donor_dump"), slot=self._import_selected),
                1,
                button(tr("ui.dialog.zdc.clear_section"), "DangerBtn", slot=self._erase_selected),
            )
        )
        self.body.addWidget(sec_blks)

        self.btn_ok = button(tr("common.save"), "PrimaryBtn", slot=self._on_accept)
        self.finish(ok=self.btn_ok)
        self.tbl.selectRow(4)
        self._refresh_blocks_table()

    def _selected_idx(self) -> int:
        r = self.tbl.currentRow()
        return r if 0 <= r <= 6 else 4

    def _refresh_blocks_table(self) -> None:
        ds = analyze_dflash_datasets(self._df)
        for b in ds.blocks:
            if b.empty:
                st = tr("ui.dialog.zdc.empty")
                col = theme.TEXT_MUTED
            elif b.crc_ok:
                tag = f"({b.version_tag}) " if b.version_tag else ""
                st = tr("ui.dialog.zdc.valid_tag", tag=tag).strip()
                col = theme.OK
            else:
                st = tr("ui.dialog.zdc.checksum_error")
                col = theme.ERR
            cells = (
                f"  ZDC #{b.idx}",
                b.label,
                tr("ui.dialog.zdc.size_b", size=b.size),
                st,
            )
            for c, txt in enumerate(cells):
                it = QTableWidgetItem(txt)
                it.setFlags(Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsSelectable)
                if c == 0:
                    it.setFont(mono_font(11))
                if c == 3:
                    it.setForeground(QColor(col))
                self.tbl.setItem(b.idx, c, it)

    def _export_selected(self) -> None:
        idx = self._selected_idx()
        raw = export_zdc_block(self._df, idx)
        dest, _ = QFileDialog.getSaveFileName(
            self,
            tr("ui.dialog.zdc.save_section_zdc_idx", idx=idx),
            f"ZDC_block_{idx}.bin",
            tr("ui.dialog.zdc.binary_bin_all_files"),
        )
        if dest:
            try:
                Path(dest).write_bytes(raw)
            except OSError as exc:
                QMessageBox.critical(self, tr("ui.dialog.zdc.export_error"), str(exc))

    def _import_selected(self) -> None:
        idx = self._selected_idx()
        src, _ = QFileDialog.getOpenFileName(
            self,
            tr("ui.dialog.zdc.choose_zdc_idx_block_bin_64_kb", idx=idx),
            "",
            tr("ui.dialog.zdc.binary_bin_all_files"),
        )
        if not src:
            return
        try:
            blob = Path(src).read_bytes()
            self._df = import_zdc_block(self._df, idx, blob, fix_crc=True)
            self._refresh_blocks_table()
        except Exception as exc:  # noqa: BLE001
            QMessageBox.critical(self, tr("ui.dialog.zdc.import_error"), str(exc))

    def _erase_selected(self) -> None:
        idx = self._selected_idx()
        self._df = erase_zdc_block(self._df, idx)
        self._refresh_blocks_table()

    def _on_accept(self) -> None:
        try:
            self._df = apply_zdc_passport(
                self._df,
                dataset_pn=self.ed_pn.text(),
                dataset_ver=self.ed_ver.text(),
                equip=self.ed_equip.text(),
                clean_pads=self.chk_clean_pads.isChecked(),
            )
        except Exception as exc:  # noqa: BLE001
            QMessageBox.warning(self, tr("ui.dialog.zdc.check_dataset_passport"), str(exc))
            return
        self.accept()

    def result_dflash(self) -> bytes:
        return self._df
