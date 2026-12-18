"""Component protection and key pages."""

from __future__ import annotations

import secrets as _py_secrets
from typing import TYPE_CHECKING, Any

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QCheckBox,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QSpinBox,
    QVBoxLayout,
)

from contitool.coil_state import key_slot_states
from contitool.gui.cluster.fields import (
    bind_hex_validator,
    build_calculator,
    compact_section,
    copy_hex,
    empty_dflash_callout,
)
from contitool.gui.theme import mono_font, set_tone
from contitool.gui.widgets.fields import field_box
from contitool.gui.widgets.page import (
    Section,
    button,
    copy_button,
    group_label,
    status_readout,
)
from contitool.i18n import tr

if TYPE_CHECKING:
    from contitool.gui.screens.fpke import FpkeScreen


def build_protection_page(screen: FpkeScreen, lay: QVBoxLayout) -> None:
    if not screen.document.dflash_info:
        empty_dflash_callout(lay)
        return

    by_id = {it["key_id"]: it for it in screen.document.dflash_info.get("items", [])}
    cp_st = screen.document.dflash_info.get("component_protection_state") or {}

    sec_cp = compact_section(Section())
    sec_cp.set_text(
        tr("ui.cluster.protection.component_protection_cp"),
        tr("ui.cluster.protection.ika_3_00be_binds_cluster_j533_gateway"),
    )
    err_cnt = cp_st.get("error_counter")
    if cp_st.get("active"):
        cp_txt, cp_tone = (
            tr("ui.cluster.protection.safe_cp_active_errors_err_cnt", err_cnt=err_cnt),
            "err",
        )
    elif cp_st.get("adapted"):
        cp_txt, cp_tone = tr("ui.cluster.protection.adapted_errors_err_cnt", err_cnt=err_cnt or 0), "ok"
    else:
        cp_txt, cp_tone = tr("ui.cluster.protection.status_not_set"), "muted"
    sec_cp.head.addWidget(status_readout(cp_txt, cp_tone), 0, Qt.AlignmentFlag.AlignVCenter)

    raw_ika = (by_id.get("ika_cp3") or {}).get("hex", "").upper()
    ed_ika = QLineEdit("" if raw_ika == "FF" * 16 else raw_ika)
    ed_ika.setFont(mono_font(12, bold=True))
    ed_ika.setMinimumWidth(0)
    ed_ika.setCursorPosition(0)
    ed_ika.setPlaceholderText("32 HEX (16 B)")
    btn_gen_ika = button(
        tr("common.generate"),
        "InlineBtn",
        slot=lambda: ed_ika.setText(_py_secrets.token_hex(16).upper()),
    )
    btn_cp_ika = copy_button(
        slot=lambda: copy_hex(screen, ed_ika.text(), "IKA"),
    )
    c_ika, b_ika = field_box(
        tr("ui.cluster.protection.ika_key_j533_gateway_16_b"),
        ed_ika,
        trailing=(btn_gen_ika, btn_cp_ika),
        tip=(by_id.get("ika_cp3") or {}).get("role") or "EEL 0x6B (CP /3 working key, UDS 00BE)",
    )
    bind_hex_validator(ed_ika, b_ika, 16)
    sec_cp.body.addWidget(c_ika)

    raw_gfa = (by_id.get("cp1_bank_0") or {}).get("hex", "").upper()
    ed_gfa = QLineEdit("" if raw_gfa == "FF" * 16 else raw_gfa)
    ed_gfa.setFont(mono_font(12))
    ed_gfa.setMinimumWidth(0)
    ed_gfa.setCursorPosition(0)
    ed_gfa.setPlaceholderText("32 HEX (16 B)")
    btn_gen_gfa = button(
        tr("common.generate"),
        "InlineBtn",
        slot=lambda: ed_gfa.setText(_py_secrets.token_hex(16).upper()),
    )
    btn_cp_gfa = copy_button(
        slot=lambda: copy_hex(screen, ed_gfa.text(), "GFA"),
    )
    c_gfa, b_gfa = field_box(
        tr("ui.cluster.protection.cp_1_key_gfa_bcm_09_16"),
        ed_gfa,
        trailing=(btn_gen_gfa, btn_cp_gfa),
        tip="EEL 0x6B + 0x12..0x21 (UDS 00BD: 0x17F8140E & 0x29E/0x29F)",
    )
    bind_hex_validator(ed_gfa, b_gfa, 16)
    sec_cp.body.addWidget(c_gfa)

    chk_reset_cp = QCheckBox(
        tr("ui.cluster.protection.reset_safe_cp_error_counter_mark_cluster")
    )
    chk_reset_cp.setChecked(bool(cp_st.get("active")))
    sec_cp.body.addWidget(chk_reset_cp)

    if cp_st.get("prng_0") or cp_st.get("record_2_first_10"):
        diag_strip = QFrame()
        diag_strip.setObjectName("ResultStrip")
        ds_lay = QHBoxLayout(diag_strip)
        ds_lay.setContentsMargins(10, 6, 10, 6)
        ds_lay.setSpacing(16)
        lbl_prng = QLabel(f"PRNG: {(cp_st.get('prng_0') or '—').upper()}")
        lbl_prng.setFont(mono_font(11))
        set_tone(lbl_prng, "muted")
        lbl_rec2 = QLabel(f"CP STATUS: {(cp_st.get('record_2_first_10') or '—').upper()}")
        lbl_rec2.setFont(mono_font(11))
        set_tone(lbl_rec2, "muted")
        ds_lay.addWidget(lbl_prng)
        ds_lay.addWidget(lbl_rec2)
        ds_lay.addStretch(1)
        sec_cp.body.addWidget(diag_strip)

    def _save_cp_changes(silent_if_unchanged: bool = False) -> bool:
        if screen.runner.is_busy or screen._page_commit_fn is not _save_cp_changes:
            return False
        df_cur, cf_cur = screen._own_dflash_and_cflash()
        if df_cur is None:
            return False
        try:
            new_df = screen._apply_dflash_edits(
                df_cur,
                ika_key_hex=ed_ika.text(),
                gfa_key_hex=ed_gfa.text(),
                reset_cp_counter=chk_reset_cp.isChecked(),
                cflash=cf_cur,
            )
        except Exception as exc:
            QMessageBox.warning(screen, tr("ui.cluster.protection.cp_validation_error"), str(exc))
            return False
        if silent_if_unchanged and new_df == df_cur:
            return True
        return screen._commit_dflash_bytes(
            new_df,
            ""
            if silent_if_unchanged
            else tr("ui.cluster.protection.component_protection_keys_saved_working_dump"),
        )

    screen._page_commit_fn = _save_cp_changes
    btn_write_cp = button(
        tr("common.write_ecu"),
        "PrimaryBtn",
        slot=lambda: screen.write_dflash_to_ecu() if _save_cp_changes(True) else None,
    )
    btn_apply_cp = button(
        tr("common.apply_copy_only"),
        slot=lambda: _save_cp_changes(False),
    )
    btn_reset_cp = button(tr("common.reset_fields"), "GhostBtn", slot=screen._render_page)
    sec_cp.add_footer(btn_write_cp, btn_apply_cp, btn_reset_cp)
    lay.addWidget(sec_cp)


def build_keys_page(screen: FpkeScreen, lay: QVBoxLayout) -> None:
    if not screen.document.dflash_info:
        empty_dflash_callout(lay)
        build_calculator(screen, lay)
        return

    tp = screen.document.dflash_info.get("transponder_records") or {}
    meta = screen.document.dflash_info.get("metadata") or {}
    odo = screen.document.dflash_info.get("odometer") or {}
    immo_cfg = screen.document.dflash_info.get("immo_config") or {}
    learned = int(tp.get("learned_keys", 0))
    allowed_raw = tp.get("allowed_keys")
    allowed = 8 if allowed_raw in (None, "") else int(allowed_raw)
    xor_fl = int(tp.get("session_xor_flags", 0))

    spn_odo, ed_coding = _add_instrument_fields(screen, lay, immo_cfg, meta, odo)

    sec_tp = compact_section(Section())
    sec_tp.set_text(
        tr("ui.cluster.protection.keys_8_slots"),
    )

    cnt_bar = QHBoxLayout()
    cnt_bar.setSpacing(6)
    lbl_lrn = group_label(tr("ui.cluster.protection.learned"))
    spn_learned = QSpinBox()
    spn_learned.setRange(0, 8)
    spn_learned.setValue(learned)
    spn_learned.setFont(mono_font(11, bold=True))
    spn_learned.setFixedWidth(56)

    lbl_alw = group_label(tr("ui.cluster.protection.allowed"))
    spn_allowed = QSpinBox()
    spn_allowed.setRange(0, 8)
    spn_allowed.setValue(allowed)
    spn_allowed.setFont(mono_font(11))
    spn_allowed.setFixedWidth(56)

    lbl_xor = QLabel(f"XOR: 0x{xor_fl:X}")
    lbl_xor.setFont(mono_font(11))
    set_tone(lbl_xor, "muted")

    cnt_bar.addWidget(lbl_lrn)
    cnt_bar.addWidget(spn_learned)
    cnt_bar.addSpacing(4)
    cnt_bar.addWidget(lbl_alw)
    cnt_bar.addWidget(spn_allowed)
    cnt_bar.addSpacing(4)
    cnt_bar.addWidget(lbl_xor)
    sec_tp.head.addLayout(cnt_bar)

    key_grid = QGridLayout()
    key_grid.setHorizontalSpacing(10)
    key_grid.setVerticalSpacing(6)
    key_edits: list[QLineEdit] = []
    key_badges: list[QLabel] = []
    key_slots_data = list(tp.get("key_ids") or [])

    for slot_idx in range(8):
        k_info = key_slots_data[slot_idx] if slot_idx < len(key_slots_data) else {}
        disp_id = (k_info.get("display_id") or "") if k_info.get("present") else ""
        ed_k = QLineEdit(disp_id)
        ed_k.setFont(mono_font(12, bold=bool(disp_id)))
        ed_k.setMaxLength(8)
        ed_k.setMinimumWidth(0)
        ed_k.setPlaceholderText(tr("ui.cluster.protection.empty"))
        cell_w, b_lbl = field_box(
            tr("ui.cluster.protection.key_slot_idx", slot_idx=slot_idx + 1),
            ed_k,
            tip=f"EEL 0x67 slot {slot_idx + 1} (4-byte u32 LE transponder ID)",
        )
        key_edits.append(ed_k)
        key_badges.append(b_lbl)
        r_i, c_i = divmod(slot_idx, 4)
        key_grid.addWidget(cell_w, r_i, c_i)

    def _refresh_key_badges() -> None:
        ids = [edit.text().strip() for edit in key_edits]
        states = key_slot_states(ids, spn_learned.value(), spn_allowed.value())
        for ed_k, b_lbl, raw, state in zip(key_edits, key_badges, ids, states):
            if state == "empty":
                set_tone(ed_k, "")
                b_lbl.setText(tr("ui.cluster.protection.free"))
                set_tone(b_lbl, "muted")
            elif state == "invalid":
                set_tone(ed_k, "err")
                b_lbl.setText(f"{len(raw)}/8" if 0 < len(raw) < 8 else tr("common.invalid_key_id"))
                set_tone(b_lbl, "err")
            elif state == "active":
                set_tone(ed_k, "")
                b_lbl.setText(tr("ui.cluster.protection.active"))
                set_tone(b_lbl, "ok")
            else:
                set_tone(ed_k, "")
                b_lbl.setText(tr("ui.cluster.protection.spare"))
                set_tone(b_lbl, "warn")
            b_lbl.setVisible(True)

    for ed_k in key_edits:
        ed_k.textChanged.connect(lambda _t: _refresh_key_badges())
    spn_learned.valueChanged.connect(lambda _v: _refresh_key_badges())
    spn_allowed.valueChanged.connect(lambda _v: _refresh_key_badges())
    _refresh_key_badges()

    sec_tp.body.addLayout(key_grid)

    def _save_keys_and_odo(silent_if_unchanged: bool = False) -> bool:
        if screen.runner.is_busy or screen._page_commit_fn is not _save_keys_and_odo:
            return False
        df_cur, cf_cur = screen._own_dflash_and_cflash()
        if df_cur is None:
            return False
        cod_txt = ed_coding.text().strip()
        try:
            new_df = screen._apply_dflash_edits(
                df_cur,
                odometer_km=spn_odo.value(),
                coding_hex=cod_txt if cod_txt else None,
                key_display_ids=[e.text().strip() for e in key_edits],
                learned_keys=spn_learned.value(),
                allowed_keys=spn_allowed.value(),
                session_xor_flags=xor_fl,
                cflash=cf_cur,
            )
        except Exception as exc:
            QMessageBox.warning(screen, tr("common.validation_error"), str(exc))
            return False
        if silent_if_unchanged and new_df == df_cur:
            return True
        return screen._commit_dflash_bytes(
            new_df,
            ""
            if silent_if_unchanged
            else tr("ui.cluster.protection.keys_odometer_saved_working_dump"),
        )

    screen._page_commit_fn = _save_keys_and_odo
    btn_write_keys = button(
        tr("common.write_ecu"),
        "PrimaryBtn",
        slot=lambda: screen.write_dflash_to_ecu() if _save_keys_and_odo(True) else None,
    )
    btn_apply_keys = button(
        tr("common.apply_copy_only"),
        slot=lambda: _save_keys_and_odo(False),
    )
    btn_reset_keys = button(tr("common.reset_fields"), "GhostBtn", slot=screen._render_page)
    sec_tp.add_footer(btn_write_keys, btn_apply_keys, btn_reset_keys)
    lay.addWidget(sec_tp)


def _add_instrument_fields(
    screen: FpkeScreen, lay: QVBoxLayout, immo_cfg: dict[str, Any], meta: dict[str, Any], odo: dict[str, Any]
) -> tuple[QSpinBox, QLineEdit]:
    sec_odo = compact_section(Section())
    sec_odo.set_text(
        tr("ui.cluster.protection.odometer_coding"),
    )
    odo_ok = bool(odo.get("unanimous"))
    odo_badge = status_readout(
        tr("ui.cluster.protection.3_3_copies_match")
        if odo_ok
        else tr("ui.cluster.protection.2_3_majority_vote"),
        "ok" if odo_ok else "warn",
    )
    sec_odo.head.addWidget(odo_badge, 0, Qt.AlignmentFlag.AlignVCenter)

    odo_row = QHBoxLayout()
    odo_row.setSpacing(10)

    spn_odo = QSpinBox()
    spn_odo.setRange(0, 999_998)
    spn_odo.setSingleStep(2)
    spn_odo.setSuffix(tr("ui.cluster.protection.km"))
    spn_odo.setFont(mono_font(12, bold=True))
    spn_odo.setMinimumWidth(0)
    spn_odo.setValue(int(odo.get("odometer_km") or 0))
    c_odo, _ = field_box(
        tr("ui.cluster.protection.odometer_km"),
        spn_odo,
        badge_text=tr("ui.cluster.protection.2_km"),
        badge_tone="muted",
    )

    cur_cod = str(meta.get("coding_hex") or "")
    ed_coding = QLineEdit(cur_cod)
    ed_coding.setFont(mono_font(12))
    ed_coding.setMinimumWidth(0)
    ed_coding.setCursorPosition(0)
    ed_coding.setPlaceholderText(tr("ui.cluster.protection.40_hex_chars_20_bytes"))
    btn_cp_cod = copy_button(
        slot=lambda: copy_hex(screen, ed_coding.text(), "Coding"),
    )
    c_cod, b_cod = field_box(
        tr("ui.cluster.protection.long_coding_20_b"),
        ed_coding,
        trailing=(btn_cp_cod,),
        tip="EEL 0x30 + 11..30 (DID 0x0600, 20 bytes)",
    )
    bind_hex_validator(ed_coding, b_cod, 20, allow_empty=True)

    odo_row.addWidget(c_odo, 2)
    odo_row.addWidget(c_cod, 5)
    sec_odo.body.addLayout(odo_row)

    cur_k_ffb = str(immo_cfg.get("k_ffb_hex") or "").upper()
    ed_keys_kffb = QLineEdit(cur_k_ffb)
    ed_keys_kffb.setReadOnly(True)
    ed_keys_kffb.setFont(mono_font(12, bold=True))
    ed_keys_kffb.setMinimumWidth(0)
    ed_keys_kffb.setCursorPosition(0)
    ed_keys_kffb.setPlaceholderText("AES-128-ECB(K_c, C16)")
    btn_cp_keys_kffb = copy_button(
        slot=lambda: copy_hex(screen, ed_keys_kffb.text(), "K_ffb"),
    )
    btn_cp_keys_kffb.setEnabled(bool(cur_k_ffb))
    c_keys_kffb, _ = field_box(
        tr("common.radio_channel_key_k_ffb_09_bcm"),
        ed_keys_kffb,
        badge_text="AES_Kc(C16)" if cur_k_ffb else tr("ui.cluster.protection.no_k_c"),
        badge_tone="ok" if cur_k_ffb else "muted",
        trailing=(btn_cp_keys_kffb,),
        tip="K_ffb = AES128_ECB_ENC(K_c, C16 @ 0x197720: 5837cfd1731411120286804d2facaffe)",
    )
    sec_odo.body.addWidget(c_keys_kffb)
    lay.addWidget(sec_odo)
    return spn_odo, ed_coding
