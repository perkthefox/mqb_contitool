"""Local image preview and its existing commands."""

from __future__ import annotations

from typing import TYPE_CHECKING

from PySide6.QtWidgets import QLabel, QPushButton

from contitool.core.ars4b import ars4b_describe_patched_swap
from contitool.gui.ars4b.fields import build_swap_table, compact_section
from contitool.gui.theme import mono_font
from contitool.gui.widgets.fields import field_box, metric_strip
from contitool.gui.widgets.page import Callout, Section, button, group_label
from contitool.i18n import tr

if TYPE_CHECKING:
    from contitool.gui.screens.ars4b import Ars4bScreen


def build_local_image(screen: Ars4bScreen) -> Section:
    sec_off = compact_section(
        tr("Файл прошивки", "Firmware file"),
        tr(
            "Проверка, патч CP / SWaP и быстрая прошивка готового образа (.bin / .odx / .frf) без чтения из радара.",
            "Inspect, patch CP / SWaP, and flash a local image (.bin / .odx / .frf) without reading over CAN.",
        ),
    )
    src_name = screen.session.patch_source_path.name if screen.session.patch_source_path else "—"
    lbl_src = QLabel(src_name)
    lbl_src.setFont(mono_font(12))
    btn_chg = button(tr("Сменить файл…", "Change file…"), "InlineBtn", slot=screen.action_choose_patch_image)
    c_src, _ = field_box(
        tr("Выбранный файл", "Selected file"),
        lbl_src,
        trailing=(btn_chg,),
    )
    sec_off.body.addWidget(c_src)

    src_insp = (
        screen._inspect_file_cached(screen.session.patch_source_path)
        if screen.session.patch_source_path is not None and screen.session.patch_source_path.is_file()
        else None
    )
    if src_insp is not None:
        cp_src_txt, cp_src_tone = (
            (tr("Отключена (CP OFF)", "Disabled (CP OFF)"), "ok")
            if src_insp.get("cp_patched")
            else (
                (tr("Заводской сток", "Factory stock"), "info")
                if src_insp.get("cp_state") == "stock"
                else (tr("Частичный патч", "Partial patch"), "warn")
            )
        )
        if src_insp.get("swap_patched"):
            sw_g_src = src_insp.get("swap_groups") or []
            mode_src = src_insp.get("swap_mode")
            if mode_src == "uniform":
                sw_src_txt = tr(
                    f"Патч: уровень {sw_g_src[0]} для всех 4 групп ({', '.join(str(x) for x in sw_g_src)})",
                    f"Patched: uniform level {sw_g_src[0]} ({', '.join(str(x) for x in sw_g_src)})",
                )
            else:
                sw_src_txt = tr(
                    f"Патч 4 групп ({', '.join(str(x) for x in sw_g_src)})",
                    f"Patched 4-group ({', '.join(str(x) for x in sw_g_src)})",
                )
            sw_src_tone = "ok"
        elif src_insp.get("swap_legacy_caller"):
            sw_src_txt = tr(
                "Устаревший патч SWaP (пересохраните для активации в ОЗУ)",
                "Legacy SWaP patch (re-save to activate RAM FeC)",
            )
            sw_src_tone = "warn"
        elif src_insp.get("swap_state") == "stock":
            sw_src_txt, sw_src_tone = tr("Заводской сток", "Factory stock"), "info"
        else:
            sw_src_txt, sw_src_tone = tr("Частичный патч", "Partial patch"), "warn"

        sec_off.body.addWidget(
            metric_strip(
                [
                    (tr("ЗАЩИТА CP В ФАЙЛЕ", "CP IN FILE"), cp_src_txt, cp_src_tone),
                    (tr("ПАТЧ SWaP В ФАЙЛЕ", "SWaP IN FILE"), sw_src_txt, sw_src_tone),
                    (
                        "CRC-32",
                        str(src_insp.get("crc32_calculated") or "—"),
                        "ok" if src_insp.get("crc32_ok") else "err",
                    ),
                ]
            )
        )
        src_sw_rows = src_insp.get("swap_rows") or (
            ars4b_describe_patched_swap(src_insp["swap_groups"])
            if isinstance(src_insp.get("swap_groups"), list)
            else []
        )
        if src_sw_rows:
            sec_off.body.addWidget(
                group_label(
                    tr(
                        "ПРОПАТЧЕННЫЕ ФУНКЦИИ SWaP / FeC В ВЫБРАННОЙ ПРОШИВКЕ",
                        "PATCHED SWaP / FeC FEATURES IN SELECTED FIRMWARE",
                    )
                )
            )
            sec_off.body.addWidget(build_swap_table(src_sw_rows))

    if screen.session.patch_report and screen.session.patch_report.get("output"):
        rep = screen.session.patch_report
        out_box = Callout("ok")
        out_box.label.setText(
            tr(
                f"Сохранена новая пропатченная копия (выбрана для прошивки): <code>{rep['output']}</code>",
                f"Saved new patched copy (selected for flashing): <code>{rep['output']}</code>",
            )
        )
        sec_off.body.addWidget(out_box)

    screen.btn_apply_patch = button(
        tr("Сохранить .bin…", "Save .bin…"),
        "PrimaryBtn",
        slot=screen.action_apply_patch,
    )
    screen.btn_apply_patch.setEnabled(screen.session.patch_source_path is not None)
    screen.btn_inspect_patch = button(
        tr("Проверить патч", "Inspect patch"),
        slot=screen.action_inspect_patch,
    )
    screen.btn_inspect_patch.setEnabled(screen.session.patch_source_path is not None)
    off_btns: list[QPushButton] = [screen.btn_apply_patch]
    if screen.session.patch_source_path is not None:
        btn_pf_loaded = screen._register_can_btn(
            button(
                tr("Патч и прошивка…", "Patch & flash…"),
                slot=screen.action_patch_and_flash_loaded_file,
            ),
            needs_xcp=True,
            needs_flash_write=True,
        )
        off_btns.append(btn_pf_loaded)
    off_btns.append(screen.btn_inspect_patch)
    if screen.session.app_image_path is not None:
        odx_sel_off = screen.session.app_image_path.suffix.lower() in (".odx", ".odx-f", ".frf")
        btn_fl_now = screen._register_can_btn(
            button(
                tr("Прошить образ…", "Flash image…"),
                slot=screen.action_flash_app,
            ),
            needs_xcp=not odx_sel_off,
            needs_flash_write=not odx_sel_off,
        )
        off_btns.append(btn_fl_now)
    sec_off.add_footer(*off_btns)
    return sec_off
