"""FPK_E Partition 2 Dataset page: vehicle family/derivative, factory presets, donor import, and fuel tank calibration."""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING, Any

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFileDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QMessageBox,
    QVBoxLayout,
)

from contitool.core.fpke_dataset import (
    analyze_fpke_dataset,
    apply_fpke_dataset_edits,
    carline_label,
    list_fpke_dataset_presets,
    load_fpke_dataset_preset,
    load_fpke_dataset_source,
    valid_columns_for_carline,
)
from contitool.gui.cluster.fields import compact_section, empty_dflash_callout
from contitool.gui.dialogs.fpke_dataset import FpkeFuelTankDialog
from contitool.gui.theme import mono_font, set_tone
from contitool.gui.widgets.page import Callout, Section, button, hint, status_readout, run_dialog
from contitool.i18n import tr

if TYPE_CHECKING:
    from contitool.gui.screens.fpke import FpkeScreen


def _slot_brief(slot: dict[str, Any]) -> str:
    active_mark = f" ★ {tr('ui.fpke_dataset.badge_active')}" if slot.get("is_active") else ""
    if not slot.get("populated"):
        return tr("ui.fpke_dataset.slot_brief_empty", slot=slot["slot"], active=active_mark)
    return tr(
        "ui.fpke_dataset.slot_brief_populated",
        slot=slot["slot"],
        max_l=f"{slot['max_volume_l']:.1f}",
        sensors=slot["active_sensor_count"],
        active=active_mark,
    )


def build_dataset_page(screen: FpkeScreen, lay: QVBoxLayout) -> None:
    df_cur, cf_cur = screen._own_dflash_and_cflash()
    if df_cur is None or not screen.document.dflash_info:
        empty_dflash_callout(lay)
        return

    info = analyze_fpke_dataset(df_cur, cf_cur)
    if not info.get("supported"):
        box = Callout("warn")
        reasons = "; ".join(info.get("reasons") or []) or tr("ui.fpke_dataset.unsupported_generic")
        box.label.setText(tr("ui.fpke_dataset.unsupported_callout", reasons=reasons))
        lay.addWidget(box)
        return

    layout = info["layout"]
    rom_table = info["rom_table"]
    rom_verified = bool(info.get("rom_table_verified") and rom_table is not None)
    gen = info.get("generation") or "8slot"
    cluster_brand = info.get("cluster_brand")
    cluster_brand_label = info.get("cluster_brand_label") or "—"
    part_num = info.get("part_number") or ""
    busy = screen.runner.is_busy
    sup_ds = screen._support_info()
    can_read_cflash = (
        screen.document.source == "can"
        and screen._memory_blocker() is None
        and not sup_ds.get("non_continental")
        and not sup_ds.get("fpk_basic_entry")
    )

    # ── Top Banner: CFlash ROM-table verification & safety invariant ─────────
    if rom_verified and rom_table is not None:
        note_box = Callout("info")
        brand_part = f"{cluster_brand_label} ({part_num})" if part_num else cluster_brand_label
        rom_src_txt = tr(
            "ui.fpke_dataset.rom_source_cflash_dims",
            rows=rom_table["rows"],
            cols=rom_table["cols"],
            offset=f"0x{rom_table['offset']:X}",
        )
        note_box.label.setText(
            tr(
                "ui.fpke_dataset.safety_callout_verified",
                gen=gen,
                brand=brand_part,
                rom_source=rom_src_txt,
            )
        )
        lay.addWidget(note_box)
    else:
        warn_cf = Callout("warn")
        warn_cf.label.setText(tr("ui.fpke_dataset.cflash_required_callout", gen=gen))
        lay.addWidget(warn_cf)

        cf_act_row = QHBoxLayout()
        cf_act_row.setSpacing(8)
        if screen.document.source == "can":
            btn_read_cf = button(
                tr("ui.fpke_dataset.btn_read_cflash_can"),
                "PrimaryBtn",
                slot=lambda: screen._run_region_read("cflash", use_stream=screen.options.stream),
            )
            btn_read_cf.setEnabled(not busy and can_read_cflash)
            cf_act_row.addWidget(btn_read_cf)
        btn_load_cf = button(
            tr("ui.fpke_dataset.btn_load_cflash_file"),
            "GhostBtn" if screen.document.source == "can" else "PrimaryBtn",
            slot=lambda: screen.load_cflash_from_file(),
        )
        btn_load_cf.setEnabled(not busy)
        cf_act_row.addWidget(btn_load_cf)
        cf_act_row.addStretch(1)
        lay.addLayout(cf_act_row)

    # ── Section 1: Vehicle Family, Body Derivative & Active Tank Slot ────────
    if layout.get("family_supported"):
        sec_fam = compact_section(Section())
        sec_fam.set_text(
            tr("ui.fpke_dataset.sec_family_title"),
            tr("ui.fpke_dataset.sec_family_desc"),
        )
        if rom_verified:
            cid = info.get("car_id")
            cid_ok = bool(info.get("car_id_valid"))
            cid_txt = (
                tr("ui.fpke_dataset.car_id_valid", car_id=f"0x{cid:02X}")
                if (cid is not None and cid_ok)
                else tr("ui.fpke_dataset.car_id_invalid")
            )
            lbl_cid = status_readout(cid_txt, "ok" if cid_ok else "err")
        else:
            lbl_cid = status_readout(tr("ui.fpke_dataset.badge_cflash_needed"), "warn")
        sec_fam.head.addWidget(lbl_cid, 0, Qt.AlignmentFlag.AlignVCenter)

        form_frame = QFrame()
        form_frame.setObjectName("MetaStrip")
        grid = QGridLayout(form_frame)
        grid.setContentsMargins(12, 10, 12, 10)
        grid.setHorizontalSpacing(14)
        grid.setVerticalSpacing(8)

        cur_row = info.get("carline_row")
        compat_rows = list(info.get("compatible_carlines") or [])
        all_rows = list(info.get("all_carlines") or [])
        compat_row_ids = {int(item["row"]) for item in compat_rows}

        cmb_carline = QComboBox()
        cmb_carline.setObjectName("FpkeCarlineCombo")
        cmb_body = QComboBox()
        cmb_body.setObjectName("FpkeBodyCombo")
        cmb_active_slot = QComboBox()
        cmb_active_slot.setObjectName("FpkeActiveSlotCombo")
        for s in info.get("slots") or []:
            cmb_active_slot.addItem(_slot_brief(s), int(s["slot"]))
        idx_slot = cmb_active_slot.findData(info.get("active_tank_slot"))
        if idx_slot != -1:
            cmb_active_slot.setCurrentIndex(idx_slot)

        def _populate_bodies(row_val: int, preferred_col: int | None = None) -> None:
            cmb_body.blockSignals(True)
            cmb_body.clear()
            if rom_verified and rom_table is not None:
                valid = valid_columns_for_carline(rom_table, row_val)
                for item in valid:
                    cmb_body.addItem(item["label"], int(item["col"]))
                target_col = preferred_col if preferred_col is not None else info.get("body_col")
                pos = cmb_body.findData(target_col)
                if pos != -1:
                    cmb_body.setCurrentIndex(pos)
                elif cmb_body.count() > 0:
                    cmb_body.setCurrentIndex(0)
            else:
                cmb_body.addItem(str(info.get("body_label") or "—"), info.get("body_col"))
            cmb_body.blockSignals(False)

        def _populate_carlines(show_all: bool) -> None:
            prev_row = cmb_carline.currentData() if cmb_carline.count() > 0 else cur_row
            cmb_carline.blockSignals(True)
            cmb_carline.clear()
            if rom_verified:
                src = all_rows if show_all else compat_rows
                for item in src:
                    r_val = int(item["row"])
                    lbl = str(item["label"])
                    if show_all and not item.get("compatible"):
                        lbl = f"⚠ {lbl}"
                    cmb_carline.addItem(lbl, r_val)
                pos = cmb_carline.findData(prev_row)
                if pos == -1:
                    pos = cmb_carline.findData(cur_row)
                if pos != -1:
                    cmb_carline.setCurrentIndex(pos)
                elif cmb_carline.count() > 0:
                    cmb_carline.setCurrentIndex(0)
            else:
                cmb_carline.addItem(str(info.get("carline_label") or "—"), cur_row)
            cmb_carline.blockSignals(False)
            sel = cmb_carline.currentData()
            _populate_bodies(int(sel) if sel is not None else int(cur_row or 0), info.get("body_col"))

        _populate_carlines(show_all=False)
        cmb_carline.setEnabled(rom_verified and not busy)
        cmb_body.setEnabled(rom_verified and not busy)
        cmb_active_slot.setEnabled(not busy)

        cmb_carline.currentIndexChanged.connect(
            lambda _i: _populate_bodies(int(cmb_carline.currentData() or 0), cmb_body.currentData())
        )

        def _key_lbl(txt: str) -> QLabel:
            l = QLabel(txt)
            l.setObjectName("FieldKey")
            return l

        slot_lbl_key = (
            "ui.fpke_dataset.label_active_slot_32slot"
            if gen == "32slot"
            else "ui.fpke_dataset.label_active_slot"
        )
        grid.addWidget(_key_lbl(tr("ui.fpke_dataset.label_carline")), 0, 0)
        grid.addWidget(cmb_carline, 0, 1)
        grid.addWidget(_key_lbl(tr("ui.fpke_dataset.label_body")), 1, 0)
        grid.addWidget(cmb_body, 1, 1)
        grid.addWidget(_key_lbl(tr(slot_lbl_key)), 2, 0)
        grid.addWidget(cmb_active_slot, 2, 1)

        b2 = int(info.get("coding_byte2") or 0)
        b18 = info.get("coding_byte18")
        if gen == "32slot" and b18 is not None:
            coding_disp = f"Byte 2: 0x{b2:02X}   ·   Byte 18: 0x{int(b18):02X}   ·   {info.get('coding_hex', '—')}"
        else:
            coding_disp = f"Byte 2: 0x{b2:02X}   ·   {info.get('coding_hex', '—')}"
        lbl_coding_val = QLabel(coding_disp)
        lbl_coding_val.setFont(mono_font(11))
        set_tone(lbl_coding_val, "muted")
        lbl_coding_val.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        grid.addWidget(_key_lbl(tr("ui.fpke_dataset.label_coding")), 3, 0)
        grid.addWidget(lbl_coding_val, 3, 1)
        grid.setColumnStretch(1, 1)
        sec_fam.body.addWidget(form_frame)

        chk_show_all: QCheckBox | None = None
        if rom_verified and len(all_rows) > len(compat_rows):
            chk_show_all = QCheckBox(
                tr("ui.fpke_dataset.chk_show_all_carlines", brand=cluster_brand_label)
            )
            chk_show_all.setObjectName("FpkeShowAllCarlinesCheck")
            chk_show_all.setChecked(False)
            chk_show_all.setEnabled(not busy)
            chk_show_all.toggled.connect(lambda checked: _populate_carlines(bool(checked)))
            sec_fam.body.addWidget(chk_show_all)

        if info.get("active_tank_slot_empty"):
            pop_list = ", ".join(f"#{k}" for k in (info.get("populated_slot_indices") or [])) or "—"
            warn_slot = Callout("warn")
            if gen == "32slot" and info.get("active_tank_slot_source") == "byte18" and b18 is not None:
                warn_slot.label.setText(
                    tr(
                        "ui.fpke_dataset.warn_active_slot_empty_byte18",
                        slot=info.get("active_tank_slot"),
                        byte18=f"0x{int(b18):02X}",
                        populated=pop_list,
                        b2_slot=b2 & 0x07,
                    )
                )
            else:
                warn_slot.label.setText(
                    tr(
                        "ui.fpke_dataset.warn_active_slot_empty",
                        slot=info.get("active_tank_slot"),
                        populated=pop_list,
                    )
                )
            sec_fam.body.addWidget(warn_slot)

        def _apply_family_coding() -> None:
            df_now, cf_now = screen._own_dflash_and_cflash()
            if df_now is None:
                return
            sel_slot = cmb_active_slot.currentData()
            if rom_verified:
                sel_row = cmb_carline.currentData()
                sel_col = cmb_body.currentData()
                expert_all = bool(chk_show_all is not None and chk_show_all.isChecked())
                is_cross = (
                    sel_row is not None
                    and int(sel_row) != cur_row
                    and int(sel_row) not in compat_row_ids
                )
                if is_cross:
                    ans = QMessageBox.warning(
                        screen,
                        tr("ui.fpke_dataset.confirm_cross_brand_title"),
                        tr(
                            "ui.fpke_dataset.confirm_cross_brand_body",
                            target=carline_label(int(sel_row)),
                            brand=cluster_brand_label,
                        ),
                        QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                        QMessageBox.StandardButton.No,
                    )
                    if ans != QMessageBox.StandardButton.Yes:
                        return
                req_row = int(sel_row) if sel_row is not None else None
                req_col = int(sel_col) if sel_col is not None else None
                allow_cross = expert_all
            else:
                req_row = None
                req_col = None
                allow_cross = False

            try:
                new_df, rep = apply_fpke_dataset_edits(
                    df_now,
                    cflash=cf_now,
                    carline_row=req_row,
                    body_col=req_col,
                    active_tank_slot=int(sel_slot) if sel_slot is not None else None,
                    auto_fix_coding=False,
                    allow_cross_brand=allow_cross,
                )
            except Exception as exc:
                QMessageBox.warning(screen, tr("ui.fpke_dataset.error_title"), str(exc))
                return
            if not rep["changed"]:
                screen.note.emit(tr("ui.fpke_dataset.no_changes_to_apply"))
                return
            screen._commit_dflash_bytes(
                new_df,
                tr(
                    "ui.fpke_dataset.log_family_applied",
                    carline=rep["after"].get("carline_label", "—"),
                    body=rep["after"].get("body_label", "—"),
                    slot=rep["after"].get("active_tank_slot"),
                ),
            )

        btn_apply_text = (
            tr("ui.fpke_dataset.btn_apply_family")
            if rom_verified
            else tr("ui.fpke_dataset.btn_apply_tank_slot")
        )
        btn_apply_fam = button(btn_apply_text, "PrimaryBtn", slot=_apply_family_coding)
        btn_apply_fam.setEnabled(not busy)
        sec_fam.add_footer(btn_apply_fam)
        lay.addWidget(sec_fam)

    # ── Section 2: Quick Model Conversion (Factory Presets & Donor File) ─────
    sec_preset = compact_section(Section())
    sec_preset.set_text(
        tr("ui.fpke_dataset.sec_preset_title"),
        tr("ui.fpke_dataset.sec_preset_desc"),
    )
    matched_pid = info.get("matched_preset_id")
    if matched_pid:
        sec_preset.head.addWidget(
            status_readout(tr("ui.fpke_dataset.preset_matched_badge", preset=matched_pid), "info"),
            0,
            Qt.AlignmentFlag.AlignVCenter,
        )

    presets = list_fpke_dataset_presets(brand=cluster_brand, generation=gen)
    cmb_preset: QComboBox | None = None
    if presets:
        preset_row = QHBoxLayout()
        preset_row.setSpacing(10)
        lbl_pr = QLabel(tr("ui.fpke_dataset.label_factory_preset"))
        lbl_pr.setObjectName("FieldKey")
        cmb_preset = QComboBox()
        for p in presets:
            cmb_preset.addItem(p["title"], p["id"])
        if matched_pid:
            m_idx = cmb_preset.findData(matched_pid)
            if m_idx != -1:
                cmb_preset.setCurrentIndex(m_idx)
        cmb_preset.setEnabled(not busy)
        preset_row.addWidget(lbl_pr)
        preset_row.addWidget(cmb_preset, 1)
        sec_preset.body.addLayout(preset_row)
    else:
        sec_preset.body.addWidget(
            hint(
                tr(
                    "ui.fpke_dataset.no_presets_for_platform_hint",
                    brand=cluster_brand_label,
                    gen=gen,
                )
            )
        )

    chk_imp_family = QCheckBox(tr("ui.fpke_dataset.chk_import_family"))
    chk_imp_family.setChecked(rom_verified)
    chk_imp_family.setEnabled(rom_verified and not busy)
    if not rom_verified:
        chk_imp_family.setToolTip(tr("core.fpke_dataset.cflash_required_for_family_edit"))
    chk_imp_tanks = QCheckBox(tr("ui.fpke_dataset.chk_import_tanks"))
    chk_imp_tanks.setChecked(True)
    chk_imp_extra = QCheckBox(tr("ui.fpke_dataset.chk_import_extra"))
    chk_imp_extra.setChecked(True)
    sec_preset.body.addWidget(chk_imp_family)
    sec_preset.body.addWidget(chk_imp_tanks)
    sec_preset.body.addWidget(chk_imp_extra)

    def _apply_donor_bundle(donor: dict[str, Any]) -> None:
        df_now, cf_now = screen._own_dflash_and_cflash()
        if df_now is None:
            return
        want_fam = chk_imp_family.isChecked() and rom_verified
        want_tanks = chk_imp_tanks.isChecked()
        want_extra = chk_imp_extra.isChecked() and (donor.get("generation") == gen)
        if not (want_fam or want_tanks or want_extra):
            QMessageBox.information(
                screen,
                tr("ui.fpke_dataset.sec_preset_title"),
                tr("ui.fpke_dataset.select_at_least_one_option"),
            )
            return
        try:
            new_df, rep = apply_fpke_dataset_edits(
                df_now,
                cflash=cf_now,
                donor=donor,
                import_family=want_fam,
                import_tanks=want_tanks,
                import_extra_params=want_extra,
                auto_fix_coding=True,
            )
        except Exception as exc:
            QMessageBox.warning(screen, tr("ui.fpke_dataset.error_title"), str(exc))
            return
        if not rep["changed"]:
            screen.note.emit(tr("ui.fpke_dataset.no_changes_to_apply"))
            return
        extra_notes = f" ({'; '.join(rep['notes'])})" if rep.get("notes") else ""
        screen._commit_dflash_bytes(
            new_df,
            tr(
                "ui.fpke_dataset.log_donor_applied",
                source=donor.get("label") or "donor",
                count=len(rep["changed_eel_ids"]),
                notes=extra_notes,
            ),
        )

    def _apply_selected_preset() -> None:
        if cmb_preset is None:
            return
        pid = cmb_preset.currentData()
        if not pid:
            return
        try:
            donor = load_fpke_dataset_preset(str(pid))
        except Exception as exc:
            QMessageBox.warning(screen, tr("ui.fpke_dataset.error_title"), str(exc))
            return
        _apply_donor_bundle(donor)

    def _import_from_file() -> None:
        start_dir = str(screen.document.folder) if screen.document.folder else ""
        path_str, _ = QFileDialog.getOpenFileName(
            screen,
            tr("ui.fpke_dataset.pick_donor_dialog_title"),
            start_dir,
            tr("ui.fpke_dataset.pick_donor_filter"),
        )
        if not path_str:
            return
        path = Path(path_str)
        try:
            donor = load_fpke_dataset_source(path, cflash=cf_cur)
        except Exception as exc:
            QMessageBox.warning(screen, tr("ui.fpke_dataset.error_title"), str(exc))
            return
        row_v = donor.get("carline_row")
        row_txt = carline_label(row_v) if row_v is not None else "—"
        slot_cnt = len(donor.get("tank_records") or donor.get("tank_subblocks") or {})
        extra_cnt = len(donor.get("extra_records") or donor.get("extra_subblocks") or {})
        ans = QMessageBox.question(
            screen,
            tr("ui.fpke_dataset.confirm_donor_title"),
            tr(
                "ui.fpke_dataset.confirm_donor_body",
                filename=path.name,
                kind=donor.get("source_kind", "?").upper(),
                gen=donor.get("generation", "?"),
                carline=row_txt,
                tank_slots=slot_cnt,
                extra_records=extra_cnt,
            ),
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.Yes,
        )
        if ans != QMessageBox.StandardButton.Yes:
            return
        _apply_donor_bundle(donor)

    footer_btns = []
    if presets:
        btn_apply_preset = button(tr("ui.fpke_dataset.btn_apply_preset"), "PrimaryBtn", slot=_apply_selected_preset)
        btn_apply_preset.setEnabled(not busy)
        footer_btns.append(btn_apply_preset)
    btn_import_donor = button(
        tr("ui.fpke_dataset.btn_import_donor_file"),
        "" if presets else "PrimaryBtn",
        slot=_import_from_file,
    )
    btn_import_donor.setEnabled(not busy)
    footer_btns.append(btn_import_donor)
    sec_preset.add_footer(*footer_btns)
    lay.addWidget(sec_preset)

    # ── Section 3: Fuel Tank Calibration Slots ───────────────────────────────
    if layout.get("tank_supported"):
        sec_tank = compact_section(Section())
        sec_tank.set_text(
            tr("ui.fpke_dataset.sec_tank_title"),
            tr("ui.fpke_dataset.sec_tank_desc"),
        )

        def _open_tank_editor(initial_slot: int | None = None) -> None:
            df_now, cf_now = screen._own_dflash_and_cflash()
            if df_now is None:
                return
            fresh_info = analyze_fpke_dataset(df_now, cf_now)
            if not fresh_info.get("supported") or not (fresh_info.get("layout") or {}).get("tank_supported"):
                return
            dlg = FpkeFuelTankDialog(screen.window(), fresh_info, initial_slot=initial_slot)
            if run_dialog(dlg) != FpkeFuelTankDialog.DialogCode.Accepted:
                return
            if not dlg.result_edits and dlg.result_active_slot is None:
                return
            try:
                new_df, rep = apply_fpke_dataset_edits(
                    df_now,
                    cflash=cf_now,
                    active_tank_slot=dlg.result_active_slot,
                    tank_slot_edits=dlg.result_edits or None,
                    auto_fix_coding=False,
                )
            except Exception as exc:
                QMessageBox.warning(screen, tr("ui.fpke_dataset.error_title"), str(exc))
                return
            if not rep["changed"]:
                return
            edited_slots = ", ".join(f"#{k}" for k in sorted(dlg.result_edits.keys())) or "—"
            screen._commit_dflash_bytes(
                new_df,
                tr("ui.fpke_dataset.log_tanks_applied", slots=edited_slots),
            )

        slot_box = QFrame()
        slot_box.setObjectName("MetaStrip")
        sgrid = QGridLayout(slot_box)
        sgrid.setContentsMargins(12, 8, 12, 8)
        sgrid.setHorizontalSpacing(14)
        sgrid.setVerticalSpacing(5)

        headers = (
            tr("ui.fpke_dataset.col_slot"),
            "EEL",
            tr("ui.fpke_dataset.col_max_full_res"),
            tr("ui.fpke_dataset.col_sensors"),
            "",
        )
        for c_idx, h_txt in enumerate(headers):
            hl = QLabel(h_txt)
            hl.setObjectName("FieldKey")
            sgrid.addWidget(hl, 0, c_idx)

        visible_slots = [s for s in (info.get("slots") or []) if s.get("populated") or s.get("is_active")]
        if not visible_slots:
            visible_slots = list((info.get("slots") or [])[:3])

        for r_i, s in enumerate(visible_slots, start=1):
            k = int(s["slot"])
            slot_lbl = QLabel(
                f"#{k}" + (f"  ★ {tr('ui.fpke_dataset.badge_active')}" if s.get("is_active") else "")
            )
            slot_lbl.setFont(mono_font(11, bold=bool(s.get("is_active"))))
            if s.get("is_active"):
                set_tone(slot_lbl, "ok" if s.get("populated") else "warn")

            eel_lbl = QLabel(f"0x{s['even_eel_id']:02X} / 0x{s['odd_eel_id']:02X}")
            eel_lbl.setFont(mono_font(11))
            set_tone(eel_lbl, "muted")

            if s.get("populated"):
                vol_lbl = QLabel(
                    f"{s['max_volume_l']:.1f} L  /  {s['full_threshold_l']:.1f} L  /  {s['reserve_warning_l']:.1f} L"
                )
                vol_lbl.setFont(mono_font(11))
                active_sens = [sn for sn in s["sensors"] if sn["active"]]
                if active_sens:
                    rng = f"{active_sens[0]['ohms'][0]}..{active_sens[0]['ohms'][-1]} Ω"
                    sens_lbl = QLabel(
                        tr("ui.fpke_dataset.sensors_summary", count=len(active_sens), ohm_range=rng)
                    )
                else:
                    sens_lbl = QLabel("—")
                    set_tone(sens_lbl, "muted")
            else:
                vol_lbl = QLabel(tr("ui.fpke_dataset.slot_empty"))
                set_tone(vol_lbl, "muted")
                sens_lbl = QLabel("—")
                set_tone(sens_lbl, "muted")

            btn_ed = button(
                tr("ui.fpke_dataset.btn_edit_slot"),
                "InlineBtn",
                slot=lambda slot_idx=k: _open_tank_editor(slot_idx),
            )
            btn_ed.setEnabled(not busy)

            sgrid.addWidget(slot_lbl, r_i, 0)
            sgrid.addWidget(eel_lbl, r_i, 1)
            sgrid.addWidget(vol_lbl, r_i, 2)
            sgrid.addWidget(sens_lbl, r_i, 3)
            sgrid.addWidget(btn_ed, r_i, 4, Qt.AlignmentFlag.AlignRight)

        sgrid.setColumnStretch(2, 1)
        sec_tank.body.addWidget(slot_box)

        btn_open_tank = button(
            tr("ui.fpke_dataset.btn_open_tank_editor"),
            "PrimaryBtn",
            slot=lambda: _open_tank_editor(info.get("active_tank_slot")),
        )
        btn_open_tank.setEnabled(not busy)
        sec_tank.add_footer(btn_open_tank)
        lay.addWidget(sec_tank)
