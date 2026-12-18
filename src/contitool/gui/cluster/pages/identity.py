"""Cluster identity editor."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QSizePolicy,
    QVBoxLayout,
)

from contitool.core.fpke import fpke_derive_k_ffb
from contitool.gui.cluster.fields import (
    bind_hex_validator,
    build_calculator,
    compact_section,
    copy_hex,
    empty_dflash_callout,
)
from contitool.gui.theme import mono_font, set_tone
from contitool.gui.widgets.fields import FieldColumns, field_box
from contitool.gui.widgets.page import (
    Callout,
    Section,
    button,
    copy_button,
    status_readout,
)
from contitool.i18n import localized, source_pair, tr

if TYPE_CHECKING:
    from contitool.gui.screens.fpke import FpkeScreen


def build_identity_page(screen: FpkeScreen, lay: QVBoxLayout) -> None:
    if not screen.document.dflash_info:
        empty_dflash_callout(lay)
        build_calculator(screen, lay)
        return

    by_id = {it["key_id"]: it for it in screen.document.dflash_info.get("items", [])}
    meta = screen.document.dflash_info.get("metadata") or {}
    immo_cfg = screen.document.dflash_info.get("immo_config") or {}
    slots = screen.document.dflash_info.get("slot_secrets") or {}

    sec_immo = compact_section(Section())
    sec_immo.set_text(
        tr("ui.cluster.identity.immobilizer_passport"),
    )
    pers = bool(immo_cfg.get("personalized"))
    ext_5c = bool(immo_cfg.get("external_immo_5c"))
    if pers:
        st_lbl = status_readout(tr("common.personalized"), "ok")
    elif ext_5c:
        st_lbl = status_readout(
            tr("ui.cluster.identity.immo_5c_05_kessy_no_cluster_immo"),
            "info",
        )
    else:
        st_lbl = status_readout(tr("ui.cluster.identity.virgin_blank"), "warn")
    if hasattr(screen, "export_mqb_immo_file"):
        btn_mqb_bin = button(
            tr("Сохранить иммо-дату", "Save Immo Data"),
            "InlineBtn",
            slot=screen.export_mqb_immo_file,
        )
        btn_mqb_bin.setToolTip(
            tr(
                "Сохранить 189-байтный файл иммо-даты приборки (.bin) для VVDI2, Key Tool Plus, Autel и калькуляторов синхры",
                "Save 189-byte cluster immobilizer data (.bin) for VVDI2, Key Tool Plus, Autel, and sync calculators",
            )
        )
        sec_immo.head.addWidget(btn_mqb_bin, 0, Qt.AlignmentFlag.AlignVCenter)
    sec_immo.head.addWidget(st_lbl, 0, Qt.AlignmentFlag.AlignVCenter)

    if ext_5c:
        ext_box = Callout("info")
        ext_box.label.setText(
            tr("ui.cluster.identity.vw48x_platform_passat_b8_arteon_3g0_920")
        )
        sec_immo.body.addWidget(ext_box)

    # Row 1: [VIN (17 chars) | Power Class (1 B) | Immo Mode | Key Reader Path]
    ed_vin, ed_pc, cmb_mode, cmb_kpath = _vehicle_fields(sec_immo, meta, immo_cfg)

    # Row 2: [CS / Kc (16 B) + Copy | K_ffb (16 B) + Copy] — full 32-hex width, zero clipping

    ed_kc = _key_fields(screen, sec_immo, by_id)

    # Row 3: [VDO CS+ Slot A (4 B) | VDO CS+ Slot B (4 B)]
    ed_crc_a, ed_crc_b = _slot_fields(sec_immo, slots)
    lay.addWidget(sec_immo)

    sec_mac, ed_mac_dash, partner_controls = _partner_section(screen, immo_cfg)

    def _save_immo_changes(silent_if_unchanged: bool = False) -> bool:
        if screen.runner.is_busy or screen._page_commit_fn is not _save_immo_changes:
            return False
        df_cur, cf_cur = screen._own_dflash_and_cflash()
        if df_cur is None:
            return False
        base_mask = int(immo_cfg.get("partners_mask") or 0)
        for chk_w, _ed_w, bit_idx in partner_controls.values():
            if chk_w.isChecked():
                base_mask |= 1 << bit_idx
            else:
                base_mask &= ~(1 << bit_idx)
        pmacs = {code: ed_w.text().strip() for code, (_chk_w, ed_w, _b) in partner_controls.items()}
        try:
            new_df = screen._apply_dflash_edits(
                df_cur,
                vin=ed_vin.text(),
                cs_hex=ed_kc.text(),
                crc_a_hex=ed_crc_a.text(),
                crc_b_hex=ed_crc_b.text(),
                power_class=ed_pc.text(),
                immo_mode=cmb_mode.currentData(),
                key_over_can=bool(cmb_kpath.currentData()),
                partners_mask=base_mask,
                clear_lockouts=True,
                mac_dash_hex=ed_mac_dash.text(),
                partner_macs=pmacs,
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
            else tr("ui.cluster.identity.immobilizer_mac_fields_saved_working_dump"),
        )

    screen._page_commit_fn = _save_immo_changes
    btn_write_immo = button(
        tr("common.write_ecu"),
        "PrimaryBtn",
        slot=lambda: screen.write_dflash_to_ecu() if _save_immo_changes(True) else None,
    )
    btn_apply_immo = button(
        tr("common.apply_copy_only"),
        slot=lambda: _save_immo_changes(False),
    )
    btn_reset_immo = button(
        tr("common.reset_fields"),
        "GhostBtn",
        slot=screen._render_page,
    )
    foot_mac = sec_mac.add_footer(btn_write_immo, btn_apply_immo, btn_reset_immo)
    sec_mac.body.setContentsMargins(14, 2, 14, 4)
    foot_mac.setContentsMargins(14, 2, 14, 8)
    lay.addWidget(sec_mac)


def _vehicle_fields(
    sec_immo: Section, meta: dict[str, Any], immo_cfg: dict[str, Any]
) -> tuple[QLineEdit, QLineEdit, QComboBox, QComboBox]:
    row1 = QHBoxLayout()
    row1.setSpacing(10)

    cur_vin = str(meta.get("vin") or "")
    ed_vin = QLineEdit(cur_vin)
    ed_vin.setFont(mono_font(12, bold=True))
    ed_vin.setMaxLength(17)
    ed_vin.setMinimumWidth(0)
    ed_vin.setPlaceholderText(tr("ui.cluster.identity.17_chars_z_0_9"))
    c_vin, b_vin = field_box(
        tr("common.vehicle_vin"),
        ed_vin,
        tip="EEL 0x68 + 0x17 (DID F190, 17 ASCII bytes)",
    )

    def _upd_vin(txt: str) -> None:
        s = txt.strip().upper()
        if not s:
            set_tone(ed_vin, "")
            b_vin.setText(tr("common.empty"))
            set_tone(b_vin, "muted")
            b_vin.setVisible(True)
            return
        ok = len(s) == 17 and all(("0" <= c <= "9") or ("A" <= c <= "Z") for c in s)
        set_tone(ed_vin, "" if ok else "err")
        b_vin.setText(f"{len(s)}/17")
        set_tone(b_vin, "ok" if ok else "err")
        b_vin.setVisible(True)

    ed_vin.textChanged.connect(_upd_vin)
    _upd_vin(cur_vin)

    cur_pc = str(immo_cfg.get("power_class_byte") or "")
    ed_pc = QLineEdit(cur_pc)
    ed_pc.setFont(mono_font(12, bold=True))
    ed_pc.setMaxLength(4)
    ed_pc.setMinimumWidth(0)
    ed_pc.setPlaceholderText("4C")
    c_pc, b_pc = field_box(
        "POWER CLASS",
        ed_pc,
        tip=tr("ui.cluster.identity.engine_powerclass_eel_0x68_0x40_did_02ed"),
    )
    bind_hex_validator(ed_pc, b_pc, 1)

    cmb_mode = QComboBox()
    cmb_mode.setMinimumWidth(0)
    mode_options = (
        (1, tr("ui.cluster.identity.1_normal")),
        (0, tr("ui.cluster.identity.0_virgin")),
        (2, tr("ui.cluster.identity.2_no_keys")),
        (3, tr("ui.cluster.identity.3_learning")),
        (4, tr("ui.cluster.identity.4_add_key_4")),
        (5, tr("ui.cluster.identity.5_add_key_5")),
    )
    cur_mode = immo_cfg.get("immo_mode")
    for m_val, m_txt in mode_options:
        cmb_mode.addItem(m_txt, m_val)
    # A missing or unrecognised value must survive unrelated edits unchanged.
    placeholder = tr("common.unknown")
    if cur_mode is not None:
        placeholder += f" ({cur_mode})"
    cmb_mode.setPlaceholderText(placeholder)
    cmb_mode.setCurrentIndex(cmb_mode.findData(cur_mode))
    c_mode, _ = field_box(
        tr("ui.cluster.identity.immo_mode"),
        cmb_mode,
        tip="EEL 0x68 + 0x4B",
    )

    cmb_kpath = QComboBox()
    cmb_kpath.setMinimumWidth(0)
    cmb_kpath.addItem(tr("ui.cluster.identity.local_coil"), False)
    cmb_kpath.addItem(tr("ui.cluster.identity.kessy_over_can"), True)
    cmb_kpath.setCurrentIndex(1 if immo_cfg.get("key_over_can") else 0)
    c_kpath, _ = field_box(
        tr("ui.cluster.identity.key_reader"),
        cmb_kpath,
        tip="EEL 0x68 + 0x4D bit 7 (0x80)",
    )

    row1.addWidget(c_vin, 4)
    row1.addWidget(c_pc, 2)
    modes = QHBoxLayout()
    modes.setSpacing(10)
    modes.addWidget(c_mode, 1)
    modes.addWidget(c_kpath, 1)
    sec_immo.body.addWidget(FieldColumns(row1, modes))
    return ed_vin, ed_pc, cmb_mode, cmb_kpath


def _key_fields(screen: FpkeScreen, sec_immo: Section, by_id: dict[str, Any]) -> QLineEdit:
    raw_kc = (by_id.get("kc") or {}).get("hex", "").upper()
    cur_kc = "" if raw_kc == "FF" * 16 else raw_kc
    ed_kc = QLineEdit(cur_kc)
    ed_kc.setFont(mono_font(12, bold=True))
    ed_kc.setMinimumWidth(0)
    ed_kc.setCursorPosition(0)
    ed_kc.setPlaceholderText("32 HEX (16 B)")
    btn_copy_kc = copy_button(slot=lambda: copy_hex(screen, ed_kc.text(), "CS / Kc"))
    c_kc, b_kc = field_box(
        tr("ui.cluster.identity.immo_secret_cs_kc_16_b"),
        ed_kc,
        trailing=(btn_copy_kc,),
        tip="EEL 0x68 + 0x28..0x37 (16 bytes)",
    )
    bind_hex_validator(ed_kc, b_kc, 16)

    ed_k_ffb = QLineEdit()
    ed_k_ffb.setReadOnly(True)
    ed_k_ffb.setFont(mono_font(12, bold=True))
    ed_k_ffb.setMinimumWidth(0)
    ed_k_ffb.setPlaceholderText("AES-128-ECB(K_c, C16)")
    btn_copy_k_ffb = copy_button(
        slot=lambda: copy_hex(screen, ed_k_ffb.text(), "K_ffb"),
    )
    c_k_ffb, b_k_ffb = field_box(
        tr("ui.cluster.identity.radio_key_k_ffb_09_bcm"),
        ed_k_ffb,
        trailing=(btn_copy_k_ffb,),
        tip="K_ffb = AES128_ECB_ENC(K_c, C16 @ 0x197720: 5837cfd1731411120286804d2facaffe)",
    )

    def _sync_live_k_ffb(txt: str) -> None:
        raw = "".join(txt.split()).replace("0x", "").replace("0X", "").upper()
        if len(raw) == 32 and all(c in "0123456789ABCDEF" for c in raw) and raw != "FF" * 16:
            derived = fpke_derive_k_ffb(raw).hex().upper()
            ed_k_ffb.setText(derived)
            ed_k_ffb.setCursorPosition(0)
            b_k_ffb.setText("AES_Kc(C16)")
            set_tone(b_k_ffb, "ok")
            btn_copy_k_ffb.setEnabled(True)
        else:
            ed_k_ffb.setText("")
            b_k_ffb.setText(tr("common.needs_k_c"))
            set_tone(b_k_ffb, "muted")
            btn_copy_k_ffb.setEnabled(False)
        b_k_ffb.setVisible(True)

    ed_kc.textChanged.connect(_sync_live_k_ffb)
    _sync_live_k_ffb(ed_kc.text())

    sec_immo.body.addWidget(FieldColumns(c_kc, c_k_ffb))
    return ed_kc


def _slot_fields(sec_immo: Section, slots: dict[str, Any]) -> tuple[QLineEdit, QLineEdit]:
    row3 = QHBoxLayout()
    row3.setSpacing(10)

    raw_crc_a = (slots.get("A_crc32_le") or "").upper()
    ed_crc_a = QLineEdit("" if raw_crc_a == "FFFFFFFF" else raw_crc_a)
    ed_crc_a.setFont(mono_font(12))
    ed_crc_a.setMinimumWidth(0)
    ed_crc_a.setPlaceholderText("8 HEX")
    c_crc_a, b_crc_a = field_box(
        tr("ui.cluster.identity.vdo_cs_slot"),
        ed_crc_a,
        tip="EEL 0x68 + 0x38..0x3B (CRC-32 LE)",
    )
    bind_hex_validator(ed_crc_a, b_crc_a, 4)

    raw_crc_b = (slots.get("B_crc32_le") or "").upper()
    ed_crc_b = QLineEdit("" if raw_crc_b == "FFFFFFFF" else raw_crc_b)
    ed_crc_b.setFont(mono_font(12))
    ed_crc_b.setMinimumWidth(0)
    ed_crc_b.setPlaceholderText("8 HEX")
    c_crc_b, b_crc_b = field_box(
        tr("ui.cluster.identity.vdo_cs_slot_b"),
        ed_crc_b,
        tip="EEL 0x68 + 0x3C..0x3F (CRC-32 LE)",
    )
    bind_hex_validator(ed_crc_b, b_crc_b, 4)

    row3.addWidget(c_crc_a, 1)
    row3.addWidget(c_crc_b, 1)
    row3.addStretch(1)
    sec_immo.body.setSpacing(5)
    sec_immo.body.setContentsMargins(14, 2, 14, 8)
    sec_immo.body.addLayout(row3)
    return ed_crc_a, ed_crc_b


def _partner_section(
    screen: FpkeScreen, immo_cfg: dict[str, Any]
) -> tuple[Section, QLineEdit, dict[str, tuple[QCheckBox, QLineEdit, int]]]:
    sec_mac = compact_section(Section())
    sec_mac.set_text(
        tr("ui.cluster.identity.partner_modules_mac"),
    )
    lbl_mac4 = status_readout("MAC4: —", "info")
    lbl_mac4.setFont(mono_font(11, bold=True))
    btn_copy_mac4 = copy_button(
        slot=lambda: copy_hex(screen, lbl_mac4.property("raw_mac4") or "", "MAC4"),
    )
    sec_mac.head.addWidget(lbl_mac4, 0, Qt.AlignmentFlag.AlignVCenter)
    sec_mac.head.addWidget(btn_copy_mac4, 0, Qt.AlignmentFlag.AlignVCenter)

    nodes_row = QHBoxLayout()
    nodes_row.setSpacing(8)

    # Node 0: Cluster (DASH)
    dash_tile = QFrame()
    dash_tile.setObjectName("ResultStrip")
    dt_lay = QVBoxLayout(dash_tile)
    dt_lay.setContentsMargins(9, 6, 9, 7)
    dt_lay.setSpacing(4)
    dt_top = QHBoxLayout()
    dt_top.setSpacing(4)
    lbl_dash_t = QLabel(tr("ui.cluster.identity.cluster"))
    lbl_dash_t.setObjectName("FieldLabel")
    lbl_dash_t.setWordWrap(True)
    lbl_dash_t.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
    lbl_dash_tag = QLabel("DASH")
    lbl_dash_tag.setFont(mono_font(10))
    set_tone(lbl_dash_tag, "info")
    dt_top.addWidget(lbl_dash_t, 1)
    dt_top.addWidget(lbl_dash_tag, 0)
    dt_lay.addLayout(dt_top)

    ed_mac_dash = QLineEdit(immo_cfg.get("cluster_mac_id") or "")
    ed_mac_dash.setFont(mono_font(12, bold=True))
    ed_mac_dash.setMaxLength(4)
    ed_mac_dash.setMinimumWidth(0)
    ed_mac_dash.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Fixed)
    ed_mac_dash.setPlaceholderText("—")
    dt_lay.addWidget(ed_mac_dash)
    nodes_row.addWidget(dash_tile, 1)

    by_pcode = {p["code"]: p for p in immo_cfg.get("partners", [])}
    partner_controls: dict[str, tuple[QCheckBox, QLineEdit, int]] = {}
    for p_idx, code, short_tag, title_ru, title_en, ph in (
        (0, "MSG_1", "ECU", *source_pair("labels.cluster.identity.engine"), "—"),
        (1, "GSG", "TCU", *source_pair("labels.cluster.identity.gearbox"), "—"),
        (5, "ELV", "ELV", *source_pair("labels.cluster.identity.steering"), "—"),
    ):
        p_info = by_pcode.get(code) or {}
        tile = QFrame()
        tile.setObjectName("ResultStrip")
        t_lay = QVBoxLayout(tile)
        t_lay.setContentsMargins(9, 6, 9, 7)
        t_lay.setSpacing(4)
        p_top = QHBoxLayout()
        p_top.setSpacing(4)
        chk = QCheckBox(localized(title_ru, title_en))
        chk.setChecked(bool(p_info.get("adapted")))
        lbl_ptag = QLabel(short_tag)
        lbl_ptag.setFont(mono_font(10))
        set_tone(lbl_ptag, "muted")
        p_top.addWidget(chk)
        p_top.addStretch(1)
        p_top.addWidget(lbl_ptag)
        ed_m = QLineEdit(p_info.get("mac_id_hex") or "")
        ed_m.setFont(mono_font(12, bold=True))
        ed_m.setMaxLength(4)
        ed_m.setMinimumWidth(0)
        ed_m.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Fixed)
        ed_m.setPlaceholderText(ph)
        t_lay.addLayout(p_top)
        t_lay.addWidget(ed_m)
        nodes_row.addWidget(tile, 1)
        partner_controls[code] = (chk, ed_m, p_idx)

    def _sync_mac4_banner() -> None:
        d_hex = ed_mac_dash.text().strip().upper()
        e_hex = partner_controls["MSG_1"][1].text().strip().upper()
        comb = f"{d_hex}{e_hex}" if (len(d_hex) == 4 and len(e_hex) == 4) else ""
        lbl_mac4.setProperty("raw_mac4", comb)
        lbl_mac4.setText(f"MAC4: {comb}" if comb else "MAC4: —")
        btn_copy_mac4.setEnabled(bool(comb))

    ed_mac_dash.textChanged.connect(lambda _t: _sync_mac4_banner())
    partner_controls["MSG_1"][1].textChanged.connect(lambda _t: _sync_mac4_banner())
    _sync_mac4_banner()

    sec_mac.body.addLayout(nodes_row)
    return sec_mac, ed_mac_dash, partner_controls
