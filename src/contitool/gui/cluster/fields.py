"""Shared presentation helpers for cluster editors and dialogs."""

from __future__ import annotations

from typing import TYPE_CHECKING

from PySide6.QtCore import Qt
from PySide6.QtGui import QGuiApplication
from PySide6.QtWidgets import QHBoxLayout, QLabel, QLineEdit, QVBoxLayout

from contitool.core.fpke import fpke_derive_k_ffb
from contitool.gui.theme import mono_font, set_tone
from contitool.gui.widgets.fields import field_box
from contitool.gui.widgets.page import Callout, Section, button, copy_button
from contitool.i18n import tr

if TYPE_CHECKING:
    from contitool.gui.screens.fpke import FpkeScreen


def compact_section(sec: Section) -> Section:
    sec.head.setContentsMargins(14, 7, 14, 2)
    sec.body.setContentsMargins(14, 3, 14, 9)
    sec.body.setSpacing(6)
    return sec


def empty_dflash_callout(lay: QVBoxLayout) -> None:
    empty = Callout("info")
    empty.label.setText(
        tr("ui.cluster.fields.no_dataflash_dump_loaded_yet_open_memory")
    )
    lay.addWidget(empty)


def bind_hex_validator(ed: QLineEdit, badge: QLabel, expected_bytes: int, *, allow_empty: bool = True) -> None:
    def _check(txt: str) -> None:
        raw = "".join(txt.split()).replace("0x", "").replace("0X", "")
        if not raw:
            set_tone(ed, "")
            badge.setText(tr("common.empty") if allow_empty else f"0/{expected_bytes * 2}")
            set_tone(badge, "muted" if allow_empty else "err")
            badge.setVisible(True)
            return
        hex_ok = all(c in "0123456789abcdefABCDEF" for c in raw)
        exact = hex_ok and len(raw) == expected_bytes * 2
        set_tone(ed, "" if exact else "err")
        badge.setText(
            f"{len(raw) // 2}/{expected_bytes} B" if len(raw) % 2 == 0 else f"{len(raw)}/{expected_bytes * 2}"
        )
        set_tone(badge, "ok" if exact else "err")
        badge.setVisible(True)

    ed.textChanged.connect(_check)
    _check(ed.text())


def copy_hex(screen: FpkeScreen, hex_value: str, label: str) -> None:
    cleaned = hex_value.strip().upper()
    if not cleaned or cleaned == "—":
        return
    cb = QGuiApplication.clipboard()
    if cb is not None:
        cb.setText(cleaned)
        screen.note.emit(tr("ui.ars4b.fields.copied_clipboard_label", label=label))


def build_calculator(screen: FpkeScreen, lay: QVBoxLayout, initial_kc: str = "") -> None:
    """Standalone K_ffb = AES128_ECB_ENC(K_c, C16) calculator card when no DataFlash dump is loaded yet."""
    sec_calc = compact_section(Section())
    sec_calc.set_text(
        tr("ui.cluster.fields.radio_channel_secret_k_ffb_calculator"),
        tr("ui.cluster.fields.derives_16_byte_remote_key_secret_k"),
    )
    if hasattr(screen, "open_sync_calculator_dialog"):
        btn_open_sync = button(
            tr("Калькулятор S0 / S1 и Sync (AKL)...", "S0 / S1 & Sync Calculator (AKL)..."),
            "InlineBtn",
            slot=screen.open_sync_calculator_dialog,
        )
        sec_calc.head.addWidget(btn_open_sync, 0, Qt.AlignmentFlag.AlignVCenter)
    row_calc = QHBoxLayout()
    row_calc.setSpacing(10)

    ed_kc_in = QLineEdit(initial_kc)
    ed_kc_in.setFont(mono_font(12, bold=True))
    ed_kc_in.setMinimumWidth(0)
    ed_kc_in.setPlaceholderText("32 HEX (16 B, EEL 0x68+0x28)")
    btn_cp_kc_in = copy_button(
        slot=lambda: copy_hex(screen, ed_kc_in.text(), "CS / Kc"),
    )
    c_kc_in, b_kc_in = field_box(
        tr("ui.cluster.fields.immo_secret_cs_kc_16_b"),
        ed_kc_in,
        trailing=(btn_cp_kc_in,),
        tip="EEL 0x68 + 0x28..0x37 (16 bytes)",
    )
    bind_hex_validator(ed_kc_in, b_kc_in, 16)

    ed_kffb_out = QLineEdit()
    ed_kffb_out.setReadOnly(True)
    ed_kffb_out.setFont(mono_font(12, bold=True))
    ed_kffb_out.setMinimumWidth(0)
    ed_kffb_out.setPlaceholderText("AES-128-ECB(K_c, C16)")
    btn_cp_kffb_out = copy_button(
        slot=lambda: copy_hex(screen, ed_kffb_out.text(), "K_ffb"),
    )
    c_kffb_out, b_kffb_out = field_box(
        tr("common.radio_channel_key_k_ffb_09_bcm"),
        ed_kffb_out,
        trailing=(btn_cp_kffb_out,),
        tip="K_ffb = AES128_ECB_ENC(K_c, 5837cfd1731411120286804d2facaffe)",
    )

    def _sync_standalone_kffb(txt: str) -> None:
        raw = "".join(txt.split()).replace("0x", "").replace("0X", "").upper()
        if len(raw) == 32 and all(c in "0123456789ABCDEF" for c in raw) and raw != "FF" * 16:
            derived = fpke_derive_k_ffb(raw).hex().upper()
            ed_kffb_out.setText(derived)
            ed_kffb_out.setCursorPosition(0)
            b_kffb_out.setText("AES_Kc(C16)")
            set_tone(b_kffb_out, "ok")
            btn_cp_kffb_out.setEnabled(True)
        else:
            ed_kffb_out.setText("")
            b_kffb_out.setText(tr("common.needs_k_c"))
            set_tone(b_kffb_out, "muted")
            btn_cp_kffb_out.setEnabled(False)
        b_kffb_out.setVisible(True)

    ed_kc_in.textChanged.connect(_sync_standalone_kffb)
    _sync_standalone_kffb(ed_kc_in.text())

    row_calc.addWidget(c_kc_in, 1)
    row_calc.addWidget(c_kffb_out, 1)
    sec_calc.body.addLayout(row_calc)
    lay.addWidget(sec_calc)
