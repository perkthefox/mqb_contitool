"""Keep the visible form in sync with draft selections without recreating widgets."""

from __future__ import annotations

from typing import TYPE_CHECKING

from PySide6.QtCore import QSignalBlocker
from PySide6.QtWidgets import QCheckBox, QHBoxLayout, QVBoxLayout

from contitool.core.ars4b import ARS4B_SWAP_GROUPS, ARS4B_SWAP_PRESETS, ars4b_describe_swap_groups
from contitool.gui import icons, motion
from contitool.gui.ars4b.fields import compact_section
from contitool.gui.widgets.fields import WrappingComboBox, field_box
from contitool.gui.widgets.page import Section, button, hint
from contitool.i18n import tr

if TYPE_CHECKING:
    from contitool.gui.screens.ars4b import Ars4bScreen


def build_settings(screen: Ars4bScreen) -> Section:
    sec_patch = compact_section(
        tr("Защита и функции радара", "Protection and radar features"),
        tr(
            "Здесь показан выбранный набор. Текущие данные радара — на вкладке «Обзор».",
            "This is your selection. See Overview for data read from the radar.",
        ),
    )
    # Simple checkboxes: CP OFF + Keep SWaP (stacked so narrow windows never clip)
    chk_col = QVBoxLayout()
    chk_col.setContentsMargins(0, 2, 0, 2)
    chk_col.setSpacing(5)
    screen.chk_cp_off = QCheckBox(
        tr("Отключить защиту компонентов (CP OFF)", "Disable component protection (CP OFF)")
    )
    screen.chk_cp_off.setChecked(screen.options.cp_off)
    screen.chk_cp_off.toggled.connect(lambda v: setattr(screen.options, "cp_off", bool(v)))

    screen.chk_suppress_cp_errors = QCheckBox(
        tr(
            "Погасить ошибки автомата CP (U110000 / U110100 / U111400)",
            "Suppress CP automaton fault codes (U110000 / U110100 / U111400)",
        )
    )
    screen.chk_suppress_cp_errors.setChecked(screen.options.suppress_cp_errors)
    screen.chk_suppress_cp_errors.toggled.connect(lambda v: setattr(screen.options, "suppress_cp_errors", bool(v)))

    screen.chk_swap_keep = QCheckBox(
        tr("Не трогать SWaP (оставить текущие лицензии)", "Do not touch SWaP (keep current licenses)")
    )
    screen.chk_swap_keep.setChecked(screen.options.swap_keep)
    screen.chk_swap_keep.toggled.connect(lambda checked: _on_keep_toggled(screen, checked))
    chk_col.addWidget(screen.chk_cp_off)
    chk_col.addWidget(screen.chk_suppress_cp_errors)
    chk_col.addWidget(screen.chk_swap_keep)
    sec_patch.body.addLayout(chk_col)

    _add_group_settings(screen, sec_patch)
    btn_auto = screen._register_can_btn(
        button(
            tr("Деактивировать CP / SWaP…", "Deactivate CP / activate SWaP…"),
            "PrimaryBtn",
            slot=screen.action_read_patch_flash,
        ),
        needs_xcp=True,
        needs_flash_write=True,
    )
    btn_patch_flash_odx = screen._register_can_btn(
        button(
            tr("Патч и прошивка ODX…", "Patch & flash ODX…"),
            slot=screen.action_choose_and_patch_flash_file,
        ),
        needs_xcp=True,
        needs_flash_write=True,
    )
    btn_pick_offline = button(
        tr("Патч в .bin…", "Patch to .bin…"),
        slot=screen.action_choose_and_patch_file,
    )
    sec_patch.add_footer(btn_auto, btn_patch_flash_odx, btn_pick_offline)
    return sec_patch


def _add_group_settings(screen: Ars4bScreen, section: Section) -> None:
    screen.cmb_swap_preset = WrappingComboBox()
    for pr in ARS4B_SWAP_PRESETS:
        screen.cmb_swap_preset.addItem(tr(pr["title_ru"], pr["title_en"]), pr["id"])
    screen.cmb_swap_preset.addItem(tr("Свой набор", "Custom selection"), "custom")
    screen.cmb_swap_preset.currentIndexChanged.connect(
        lambda _i, c=screen.cmb_swap_preset: _on_preset_changed(screen, str(c.currentData() or "custom"))
    )
    cell_preset, _ = field_box(
        tr("Набор функций SWaP / FeC", "SWaP / FeC preset"),
        screen.cmb_swap_preset,
        tip=tr(
            "Выберите готовый пакет под комплектацию автомобиля или настройте каждую из 4 групп FeC ниже. "
            "Если в машине нет навигации MIB, выбирайте пресет «без pACC», чтобы не висела ошибка B163002.",
            "Pick a preset matching the car's equipment or customize each of the 4 FeC groups below. "
            "For cars without MIB navigation, pick a 'without pACC' preset to avoid fault B163002.",
        ),
    )
    section.body.addWidget(cell_preset)

    groups = motion.Disclosure(expanded="groups" in screen._expanded_sections)
    group_layout = QVBoxLayout(groups.content)
    group_layout.setContentsMargins(0, 8, 0, 0)
    group_layout.setSpacing(10)
    screen._swap_group_combos = []
    for g_idx, g_meta in enumerate(ARS4B_SWAP_GROUPS):
        cmb_g = WrappingComboBox()
        for var_code, (_fsid_int, ru_lbl, en_lbl) in g_meta["variants"].items():
            cmb_g.addItem(tr(ru_lbl, en_lbl), int(var_code))
        cmb_g.currentIndexChanged.connect(
            lambda _i, gi=g_idx, c=cmb_g: _on_group_changed(screen, gi, int(c.currentData() or 0))
        )
        screen._swap_group_combos.append(cmb_g)
        cell_g, _ = field_box(
            tr(g_meta["title_ru"], g_meta["title_en"]),
            cmb_g,
        )
        group_layout.addWidget(cell_g)

    screen._selection_summary = hint()
    screen._selection_summary.setWordWrap(False)
    _sync_group_controls(screen)
    toggle = button(tr("Отдельные группы", "Individual groups"), "DisclosureBtn")
    toggle.setCheckable(True)
    toggle.setChecked("groups" in screen._expanded_sections)

    def refresh_caption(opened: bool) -> None:
        if opened:
            screen._expanded_sections.add("groups")
        else:
            screen._expanded_sections.discard("groups")
        icons.decorate(toggle, "down" if opened else "next", size=15)

    refresh_caption(toggle.isChecked())
    toggle.toggled.connect(refresh_caption)
    toggle.toggled.connect(groups.expand)
    screen._group_toggle = toggle
    line = QHBoxLayout()
    line.addWidget(toggle)
    line.addStretch(1)
    line.addWidget(screen._selection_summary)
    # Include the gap inside the clipped area so the footer never jumps on open or close.
    foldout = QVBoxLayout()
    foldout.setSpacing(0)
    foldout.addLayout(line)
    foldout.addWidget(groups)
    section.body.addLayout(foldout)


def _sync_group_controls(screen: Ars4bScreen) -> None:
    """Synchronize the visible draft without replacing the panel, focus or scroll position."""
    groups = tuple(screen.options.swap_groups)
    preset = next((p["id"] for p in ARS4B_SWAP_PRESETS if tuple(p["groups"]) == groups), "custom")
    for control, value in zip([screen.cmb_swap_preset, *screen._swap_group_combos], (preset, *groups), strict=True):
        control.setEnabled(not screen.options.swap_keep)
        index = control.findData(value)
        if index >= 0 and index != control.currentIndex():
            with QSignalBlocker(control):
                control.setCurrentIndex(index)
        control.setToolTip(control.currentText())

    if screen.options.swap_keep:
        caption = tr("Без изменений", "Unchanged")
    else:
        values = ars4b_describe_swap_groups(groups)
        codes = ", ".join(row["fsid_short"][-4:] for row in values if row["active"])
        caption = tr("Выбранные FeC", "Selected FeCs") + "  " + (codes or tr("нет", "none"))
    screen._selection_summary.setText(caption)
    screen._selection_summary.setToolTip(tr("Значения групп", "Group values") + f"  {groups}")


def _on_keep_toggled(screen: Ars4bScreen, checked: bool) -> None:
    screen.options.swap_keep = bool(checked)
    _sync_group_controls(screen)


def _on_preset_changed(screen: Ars4bScreen, preset_id: str) -> None:
    if preset_id == "custom":
        screen._group_toggle.setChecked(True)
        return
    for pr in ARS4B_SWAP_PRESETS:
        if str(pr["id"]) == preset_id:
            screen.options.swap_groups = [int(x) for x in pr["groups"]]
            _sync_group_controls(screen)
            return


def _on_group_changed(screen: Ars4bScreen, group_idx: int, value: int) -> None:
    if 0 <= group_idx < 4 and screen.options.swap_groups[group_idx] != int(value):
        screen.options.swap_groups[group_idx] = int(value)
        _sync_group_controls(screen)
