"""WFS5 (MQB Immo 5) S0 / S1 & 32-byte Megamos AES Dealer Sync calculator dialog."""

from __future__ import annotations

from collections.abc import Callable
import contextlib
import html
from pathlib import Path
import re
from typing import Any

from PySide6.QtCore import Qt, QTimer, Signal
from PySide6.QtGui import QGuiApplication
from PySide6.QtWidgets import (
    QComboBox,
    QFileDialog,
    QHBoxLayout,
    QInputDialog,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QVBoxLayout,
    QWidget,
)
from shiboken6 import isValid as _qt_valid

from contitool.can.elv import can_elv_recover_cs_via_02f9
from contitool.can.fpke import atomic_write, close_active_fpke_link
from contitool.cluster_files import read_immo_passport, require_separate_output
from contitool.core.elv import elv_is_dflash_bytes, elv_parse_dflash
from contitool.core.fpke import (
    analyze_fpke_dflash,
    detect_fpke_files,
    export_mqb_immo_bin,
    format_wfs5_sync_summary,
    fpke_calculate_s0_s1_from_cs,
    fpke_derive_partner_cs,
    fpke_describe_sync_modules_mask,
    fpke_s0_s1_from_dealer_key_sync,
    is_fpke_dflash,
    is_mqb_immo_bin,
    parse_mqb_immo_bin,
)
from contitool.core.kombi import (
    analyze_kombi_dflash,
    detect_kombi_files,
    is_kombi_dflash,
    normalize_kombi_dflash_input,
)
from contitool.gui.cluster.fields import bind_hex_validator, compact_section
from contitool.gui.connection import CanConnection, ensure_ready
from contitool.gui.theme import mono_font, set_tone
from contitool.gui.widgets.fields import field_box
from contitool.gui.widgets.labels import WrapCheckBox
from contitool.gui.widgets.page import (
    Callout,
    Dialog,
    Section,
    button,
    copy_button,
    status_readout,
)
from contitool.gui.worker import OperationRunner
from contitool.i18n import localized, tr

_STANDARD_SYNC_MASKS: tuple[int, ...] = (0x00, 0x01, 0x02, 0x03, 0x20, 0x21, 0x22, 0x23)


def _clean_hex(txt: str) -> str:
    return "".join(txt.split()).replace("0x", "").replace("0X", "").upper()


def _is_valid_hex(txt: str, byte_len: int) -> bool:
    raw = _clean_hex(txt)
    return len(raw) == byte_len * 2 and all(c in "0123456789ABCDEF" for c in raw)


class ClusterSyncCalculatorDialog(Dialog):
    """Calculate WFS5 `S0 / S1` and 32-byte `Dealer Sync` from known ECU / TCU / ELV CS values (`AKL`)."""

    note = Signal(str)

    def __init__(
        self,
        parent: QWidget | None = None,
        *,
        conn: CanConnection | None = None,
        runner: OperationRunner | None = None,
        dflash_info: dict[str, Any] | None = None,
        dflash_bytes: bytes | None = None,
        cflash_bytes: bytes | None = None,
        source_path: Path | None = None,
        initial_elv_cs_hex: str = "",
        initial_s0_hex: str = "",
        initial_s1_hex: str = "",
        via_gateway: bool = False,
        on_apply_s0_s1: Callable[[str, str], None] | None = None,
        on_elv_cs_recovered: Callable[[str, dict[str, Any]], None] | None = None,
    ) -> None:
        super().__init__(
            parent,
            tr(
                "Калькулятор WFS5 S0 / S1 и 32 Б Dealer Sync (AKL)",
                "WFS5 S0 / S1 & 32-Byte Dealer Sync Calculator (AKL)",
            ),
            tr(
                "Расчёт секретов иммобилайзера MQB по CS блоков (00..23) • импорт/экспорт иммо-даты VVDI / Autel (189 Б)",
                "MQB immobilizer secret solver from module CS keys (00..23) • 189 B VVDI / Autel Immo Data import/export",
            ),
            width=820,
        )
        self.conn = conn
        self.runner = runner
        self.via_gateway = bool(via_gateway)
        self._on_apply_s0_s1 = on_apply_s0_s1
        self._on_elv_cs_recovered = on_elv_cs_recovered
        self._raw_cluster_bytes: bytes | None = dflash_bytes
        self._raw_cflash_bytes: bytes | None = cflash_bytes
        self._source_path: Path | None = source_path
        self._initial_elv_cs_hex = _clean_hex(initial_elv_cs_hex)
        self._initial_s0_hex = _clean_hex(initial_s0_hex)
        self._initial_s1_hex = _clean_hex(initial_s1_hex)
        self._manual_s0_hex: str = ""
        self._manual_s1_hex: str = ""
        self._last_calc: dict[str, Any] | None = None
        self._updating_fields = False

        self._scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.body.setContentsMargins(18, 8, 18, 8)
        self.body.setSpacing(8)

        self._build_cluster_section()
        self._build_partner_cs_section()
        self._build_result_section()

        footer_btns: list[QPushButton] = []
        self.btn_save_sync = button(
            tr("Сохранить Sync .txt...", "Save Sync .txt..."),
            "GhostBtn",
            slot=self.save_sync_txt,
        )
        self.btn_export_mqb = button(
            tr("Сохранить иммо-дату (VVDI / Autel)...", "Save Immo Data (VVDI / Autel)..."),
            "GhostBtn",
            slot=self.export_mqb_immo,
        )
        self.btn_export_mqb.setToolTip(
            tr(
                "Сохранить 189-байтный файл иммо-даты приборки (.bin) для VVDI2, Key Tool Plus, Autel",
                "Save 189-byte cluster immobilizer data (.bin) for VVDI2, Key Tool Plus, Autel",
            )
        )
        footer_btns.append(self.btn_save_sync)
        footer_btns.append(self.btn_export_mqb)

        self.btn_apply_s01: QPushButton | None = None
        if self._on_apply_s0_s1 is not None:
            self.btn_apply_s01 = button(
                tr("Подставить S0 / S1", "Apply S0 / S1"),
                "PrimaryBtn",
                slot=self.apply_and_close,
            )
            footer_btns.append(self.btn_apply_s01)

        self.finish(*footer_btns, cancel_text=tr("common.close"))

        if self._is_hex16(self._initial_elv_cs_hex):
            self.ed_elv_cs.setText(self._initial_elv_cs_hex)

        if dflash_info is not None:
            self._populate_from_dflash_info(dflash_info)
        elif dflash_bytes is not None:
            self._load_cluster_bytes(dflash_bytes, cflash_bytes=cflash_bytes, source_path=source_path)

        if self._is_hex16(self._initial_s0_hex) and self._is_hex16(self._initial_s1_hex):
            self.apply_s0_s1(self._initial_s0_hex, self._initial_s1_hex, recalculate=False)

        if self.runner is not None:
            self.runner.busy_changed.connect(self._on_runner_busy)

        self._recalculate()
        self.resize(self.width(), self.height() + 18)
        self._fit_screen()

    def done(self, result: int) -> None:
        if self.runner is not None:
            with contextlib.suppress(RuntimeError, TypeError):
                self.runner.busy_changed.disconnect(self._on_runner_busy)
        super().done(result)

    @staticmethod
    def _is_hex16(val: str) -> bool:
        return _is_valid_hex(val, 16) and _clean_hex(val) not in ("FF" * 16, "00" * 16)

    # ────────────────────────────── UI Construction ──────────────────────────────

    def _build_cluster_section(self) -> None:
        sec = compact_section(Section())
        sec.set_text(
            tr(
                "1. Данные приборки (17 Dash / иммо-дата)",
                "1. Cluster Data (17 Dash / Immo Data)",
            ),
        )
        self.btn_load_cluster = button(
            tr("Загрузить дамп / иммо-дату...", "Load Dump / Immo Data..."),
            "InlineBtn",
            slot=self.pick_cluster_file,
        )
        sec.head.addWidget(self.btn_load_cluster, 0, Qt.AlignmentFlag.AlignVCenter)

        row_meta = QHBoxLayout()
        row_meta.setSpacing(10)

        self.ed_vin = QLineEdit()
        self.ed_vin.setFont(mono_font(11))
        self.ed_vin.setMaxLength(17)
        self.ed_vin.setPlaceholderText("17 ASCII (VIN)")
        c_vin, b_vin = field_box("VIN (EEL 0x68)", self.ed_vin)
        b_vin.setVisible(False)

        self.ed_pc = QLineEdit()
        self.ed_pc.setFont(mono_font(11))
        self.ed_pc.setPlaceholderText("2 HEX")
        c_pc, b_pc = field_box("Power Class", self.ed_pc)
        bind_hex_validator(self.ed_pc, b_pc, 1, allow_empty=True)
        c_pc.setMaximumWidth(150)

        self.cmb_mask = QComboBox()
        self.cmb_mask.addItem(
            tr("Не проверять (авто по введённым CS)", "Unchecked (auto from entered CS)"),
            None,
        )
        for m in _STANDARD_SYNC_MASKS:
            desc = fpke_describe_sync_modules_mask(m)
            self.cmb_mask.addItem(localized(desc["label_ru"], desc["label_en"]), m)
        c_mask, b_mask = field_box(
            tr("Конфигурация модулей (0x41)", "Sync Modules Config (0x41)"),
            self.cmb_mask,
        )
        b_mask.setVisible(False)

        row_meta.addWidget(c_vin, 2)
        row_meta.addWidget(c_pc, 0)
        row_meta.addWidget(c_mask, 3)
        sec.body.addLayout(row_meta)

        row_dash = QHBoxLayout()
        row_dash.setSpacing(10)

        self.ed_dash_cs = QLineEdit()
        self.ed_dash_cs.setFont(mono_font(11))
        self.ed_dash_cs.setPlaceholderText("32 HEX (16 B Dash CS / K_c)")
        btn_cp_kc = copy_button(slot=lambda: self._copy_text(self.ed_dash_cs.text(), "Dash CS"))
        c_kc, b_kc = field_box("MQB CS (Dash / K_c)", self.ed_dash_cs, trailing=(btn_cp_kc,))
        bind_hex_validator(self.ed_dash_cs, b_kc, 16, allow_empty=True)

        self.ed_crc_a = QLineEdit()
        self.ed_crc_a.setFont(mono_font(11))
        self.ed_crc_a.setPlaceholderText("8 HEX LE")
        c_ca, b_ca = field_box("CRC-32 Slot A (0x38)", self.ed_crc_a)
        bind_hex_validator(self.ed_crc_a, b_ca, 4, allow_empty=True)
        c_ca.setMaximumWidth(190)

        self.ed_crc_b = QLineEdit()
        self.ed_crc_b.setFont(mono_font(11))
        self.ed_crc_b.setPlaceholderText("8 HEX LE")
        c_cb, b_cb = field_box("CRC-32 Slot B (0x3C)", self.ed_crc_b)
        bind_hex_validator(self.ed_crc_b, b_cb, 4, allow_empty=True)
        c_cb.setMaximumWidth(190)

        row_dash.addWidget(c_kc, 3)
        row_dash.addWidget(c_ca, 1)
        row_dash.addWidget(c_cb, 1)
        sec.body.addLayout(row_dash)

        self.cmb_mask.currentIndexChanged.connect(lambda _i: self._recalculate())
        for ed in (self.ed_dash_cs, self.ed_crc_a, self.ed_crc_b):
            ed.textChanged.connect(lambda _t: self._recalculate())

        self.body.addWidget(sec)

    def _build_partner_cs_section(self) -> None:
        sec = compact_section(Section())
        sec.set_text(
            tr(
                "2. Известные CS привязанных блоков (16 Б = 32 HEX)",
                "2. Known Partner Module CS Values (16 B = 32 HEX)",
            ),
        )
        self.btn_decode_s0_s1 = button(
            tr("Из S0 / S1...", "From S0 / S1..."),
            "InlineBtn",
            slot=self.prompt_decode_s0_s1,
        )
        self.btn_decode_s0_s1.setToolTip(
            tr(
                "Разложить известные S0 (16 Б) и S1 (16 Б) во все 16-байтные CS блоков (ECU, TCU, ELV, OCU, MSG_2)",
                "Derive all 16-byte partner module CS keys (ECU, TCU, ELV, OCU, MSG_2) from known S0 (16 B) and S1 (16 B)",
            )
        )
        sec.head.addWidget(self.btn_decode_s0_s1, 0, Qt.AlignmentFlag.AlignVCenter)
        self.btn_decode_sync = button(
            tr("Декодировать Sync (64 HEX)...", "Decode Sync (64 HEX)..."),
            "InlineBtn",
            slot=self.prompt_decode_existing_sync,
        )
        sec.head.addWidget(self.btn_decode_sync, 0, Qt.AlignmentFlag.AlignVCenter)

        row_et = QHBoxLayout()
        row_et.setSpacing(10)

        self.ed_ecu_cs = QLineEdit()
        self.ed_ecu_cs.setFont(mono_font(11))
        self.ed_ecu_cs.setPlaceholderText("32 HEX (S0[0..15])")
        btn_cp_ecu = copy_button(slot=lambda: self._copy_text(self.ed_ecu_cs.text(), "ECU CS"))
        c_ecu, b_ecu = field_box("ECU CS (01 Engine / MSG_1)", self.ed_ecu_cs, trailing=(btn_cp_ecu,))
        bind_hex_validator(self.ed_ecu_cs, b_ecu, 16, allow_empty=True)

        self.ed_tcu_cs = QLineEdit()
        self.ed_tcu_cs.setFont(mono_font(11))
        self.ed_tcu_cs.setPlaceholderText("32 HEX (S1[0..6] || S0[7..15])")
        btn_cp_tcu = copy_button(slot=lambda: self._copy_text(self.ed_tcu_cs.text(), "TCU CS"))
        c_tcu, b_tcu = field_box("TCU CS (02 Gearbox / GSG)", self.ed_tcu_cs, trailing=(btn_cp_tcu,))
        bind_hex_validator(self.ed_tcu_cs, b_tcu, 16, allow_empty=True)

        row_et.addWidget(c_ecu, 1)
        row_et.addWidget(c_tcu, 1)
        sec.body.addLayout(row_et)

        self.ed_elv_cs = QLineEdit()
        self.ed_elv_cs.setFont(mono_font(11))
        self.ed_elv_cs.setPlaceholderText("32 HEX (Slot A = S0[0..3] || S1[4..11] || S0[12..15])")
        btn_cp_elv = copy_button(slot=lambda: self._copy_text(self.ed_elv_cs.text(), "ELV CS"))
        c_elv, b_elv = field_box("ELV CS (2B Steering Lock / J764)", self.ed_elv_cs, trailing=(btn_cp_elv,))
        bind_hex_validator(self.ed_elv_cs, b_elv, 16, allow_empty=True)
        sec.body.addWidget(c_elv)

        elv_btn_row = QHBoxLayout()
        elv_btn_row.setSpacing(8)
        self.btn_load_elv_dump = button(
            tr("Из дампа 2B ELV...", "From 2B ELV Dump..."),
            "InlineBtn",
            slot=self.pick_elv_dump_file,
        )
        elv_btn_row.addWidget(self.btn_load_elv_dump)

        self.btn_from_open_elv: QPushButton | None = None
        if self._is_hex16(self._initial_elv_cs_hex):
            self.btn_from_open_elv = button(
                tr("Взять из открытого 2B ELV", "Use Open 2B ELV Tab"),
                "InlineBtn",
                slot=lambda: self.ed_elv_cs.setText(self._initial_elv_cs_hex),
            )
            elv_btn_row.addWidget(self.btn_from_open_elv)

        self.btn_recover_elv_can = button(
            tr("Подобрать ELV CS по CAN (22 02F9)", "Recover ELV CS via CAN (22 02F9)"),
            "InlineBtn",
            slot=self.run_recover_elv_cs_can,
        )
        self.btn_recover_elv_can.setToolTip(
            tr(
                "Перебирает 256 математических кандидатов ELV CS (при известных ECU CS + TCU CS + CRC-32 Slot A) по одному read-only запросу UDS 22 02F9 без чтения DFlash защёлки.",
                "Pinpoints the exact 1-of-256 ELV CS candidate (when ECU CS + TCU CS + CRC-32 Slot A are known) via a single read-only UDS 22 02F9 query without reading ELV DataFlash.",
            )
        )
        elv_btn_row.addWidget(self.btn_recover_elv_can)
        elv_btn_row.addStretch(1)

        self.chk_extra_partners = WrapCheckBox(
            tr("Доп. блоки (OCU / MSG_2)", "Extra modules (OCU / MSG_2)")
        )
        self.chk_extra_partners.setChecked(False)
        elv_btn_row.addWidget(self.chk_extra_partners)
        sec.body.addLayout(elv_btn_row)

        self.extra_partners_box = QWidget()
        extra_lay = QHBoxLayout(self.extra_partners_box)
        extra_lay.setContentsMargins(0, 2, 0, 0)
        extra_lay.setSpacing(10)

        self.ed_ocu_cs = QLineEdit()
        self.ed_ocu_cs.setFont(mono_font(11))
        self.ed_ocu_cs.setPlaceholderText("32 HEX (S0[0..8] || S1[9..15])")
        c_ocu, b_ocu = field_box("OCU CS (75 Telematics)", self.ed_ocu_cs)
        bind_hex_validator(self.ed_ocu_cs, b_ocu, 16, allow_empty=True)

        self.ed_msg2_cs = QLineEdit()
        self.ed_msg2_cs.setFont(mono_font(11))
        self.ed_msg2_cs.setPlaceholderText("32 HEX (S1[0..1] || S0[2..13] || S1[14..15])")
        c_msg2, b_msg2 = field_box("MSG_2 CS (Slave 2)", self.ed_msg2_cs)
        bind_hex_validator(self.ed_msg2_cs, b_msg2, 16, allow_empty=True)

        extra_lay.addWidget(c_ocu, 1)
        extra_lay.addWidget(c_msg2, 1)
        self.extra_partners_box.setVisible(False)
        sec.body.addWidget(self.extra_partners_box)

        self.chk_extra_partners.toggled.connect(self._toggle_extra_partners)
        for ed in (self.ed_ecu_cs, self.ed_tcu_cs, self.ed_elv_cs, self.ed_ocu_cs, self.ed_msg2_cs):
            ed.textChanged.connect(self._on_partner_cs_edited)

        self.body.addWidget(sec)

    def _build_result_section(self) -> None:
        sec = compact_section(Section())
        sec.set_text(
            tr(
                "3. Результат: 32 Б Dealer Sync и S0 / S1",
                "3. Calculated Result: 32-Byte Dealer Sync & S0 / S1",
            ),
        )
        self.lbl_calc_status = status_readout(
            tr("Введите CRC-32 A/B", "Enter CRC-32 A/B"),
            "warn",
        )
        sec.head.addWidget(self.lbl_calc_status, 0, Qt.AlignmentFlag.AlignVCenter)

        self.callout_msg = Callout("info")
        self.callout_msg.setVisible(False)
        sec.body.addWidget(self.callout_msg)

        self.ed_dealer_sync = QLineEdit()
        self.ed_dealer_sync.setReadOnly(True)
        self.ed_dealer_sync.setFont(mono_font(11, bold=True))
        self.ed_dealer_sync.setPlaceholderText(
            tr(
                "64 HEX (32 Б Megamos AES Page 7..8 — укажите Dash CS + CRC-32 A/B)",
                "64 HEX (32 B Megamos AES Page 7..8 — provide Dash CS + CRC-32 A/B)",
            )
        )
        self.btn_cp_sync = copy_button(
            slot=lambda: self._copy_text(self.ed_dealer_sync.text(), "Dealer Sync (32 B)")
        )
        c_sync, self.b_sync = field_box(
            tr(
                "Dealer Key Sync Data (32 Б = 64 HEX для VVDI2 / Key Tool / Autel)",
                "Dealer Key Sync Data (32 B = 64 HEX for VVDI2 / Key Tool / Autel)",
            ),
            self.ed_dealer_sync,
            trailing=(self.btn_cp_sync,),
        )
        self.b_sync.setVisible(False)
        sec.body.addWidget(c_sync)

        row_s01 = QHBoxLayout()
        row_s01.setSpacing(10)

        self.ed_out_s0 = QLineEdit()
        self.ed_out_s0.setFont(mono_font(11, bold=True))
        self.ed_out_s0.setPlaceholderText("32 HEX (16 B)")
        self.btn_cp_s0 = copy_button(slot=lambda: self._copy_text(self.ed_out_s0.text(), "S0"))
        c_s0, b_s0 = field_box("S0 (16 B = ECU CS)", self.ed_out_s0, trailing=(self.btn_cp_s0,))
        bind_hex_validator(self.ed_out_s0, b_s0, 16, allow_empty=True)

        self.ed_out_s1 = QLineEdit()
        self.ed_out_s1.setFont(mono_font(11, bold=True))
        self.ed_out_s1.setPlaceholderText("32 HEX (16 B)")
        self.btn_cp_s1 = copy_button(slot=lambda: self._copy_text(self.ed_out_s1.text(), "S1"))
        c_s1, b_s1 = field_box("S1 (16 B)", self.ed_out_s1, trailing=(self.btn_cp_s1,))
        bind_hex_validator(self.ed_out_s1, b_s1, 16, allow_empty=True)

        self.ed_out_s0.textChanged.connect(self._on_direct_s0_s1_edited)
        self.ed_out_s1.textChanged.connect(self._on_direct_s0_s1_edited)

        row_s01.addWidget(c_s0, 1)
        row_s01.addWidget(c_s1, 1)
        sec.body.addLayout(row_s01)

        self.lbl_derived_preview = QLabel("")
        self.lbl_derived_preview.setFont(mono_font(10))
        self.lbl_derived_preview.setWordWrap(True)
        self.lbl_derived_preview.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        set_tone(self.lbl_derived_preview, "muted")
        sec.body.addWidget(self.lbl_derived_preview)

        self.body.addWidget(sec)

    # ────────────────────────────── File & Passport Loading ──────────────────────────────

    def _toggle_extra_partners(self, checked: bool) -> None:
        self.extra_partners_box.setVisible(checked)
        if checked and self._manual_s0_hex and self._manual_s1_hex:
            drv = fpke_derive_partner_cs(self._manual_s0_hex, self._manual_s1_hex)
            self._updating_fields = True
            try:
                self.ed_ocu_cs.setText(drv["ocu"])
                self.ed_msg2_cs.setText(drv["msg2"])
            finally:
                self._updating_fields = False
        elif not checked:
            self._updating_fields = True
            try:
                self.ed_ocu_cs.clear()
                self.ed_msg2_cs.clear()
            finally:
                self._updating_fields = False
            self._recalculate()
        self._fit_screen()

    def _on_partner_cs_edited(self, _txt: str) -> None:
        if self._updating_fields:
            return
        self._manual_s0_hex = ""
        self._manual_s1_hex = ""
        self._recalculate()

    def _on_direct_s0_s1_edited(self, _txt: str) -> None:
        if self._updating_fields or not _qt_valid(self):
            return
        s0_c = _clean_hex(self.ed_out_s0.text())
        s1_c = _clean_hex(self.ed_out_s1.text())
        if self._is_hex16(s0_c) and self._is_hex16(s1_c):
            self.apply_s0_s1(s0_c, s1_c, preserve_s01_editors=True)
        else:
            self._manual_s0_hex = ""
            self._manual_s1_hex = ""

    def apply_s0_s1(
        self,
        s0_hex: bytes | str,
        s1_hex: bytes | str,
        *,
        recalculate: bool = True,
        preserve_s01_editors: bool = False,
    ) -> dict[str, str]:
        """Populate partner module CS fields (`ECU`, `TCU`, `ELV`, `OCU`, `MSG_2`) from `(S0, S1)`."""
        s0_c = s0_hex.hex().upper() if isinstance(s0_hex, (bytes, bytearray)) else _clean_hex(str(s0_hex))
        s1_c = s1_hex.hex().upper() if isinstance(s1_hex, (bytes, bytearray)) else _clean_hex(str(s1_hex))
        drv = fpke_derive_partner_cs(s0_c, s1_c)
        self._manual_s0_hex = s0_c
        self._manual_s1_hex = s1_c
        mask_data = self.cmb_mask.currentData()
        need_extra = bool(isinstance(mask_data, int) and (mask_data & 0x44))
        was_updating = self._updating_fields
        self._updating_fields = True
        try:
            if need_extra and not self.chk_extra_partners.isChecked():
                self.chk_extra_partners.setChecked(True)
                self.extra_partners_box.setVisible(True)
            self.ed_ecu_cs.setText(drv["ecu"])
            self.ed_tcu_cs.setText(drv["tcu"])
            self.ed_elv_cs.setText(drv["elv"])
            if self.chk_extra_partners.isChecked():
                self.ed_ocu_cs.setText(drv["ocu"])
                self.ed_msg2_cs.setText(drv["msg2"])
            if not preserve_s01_editors:
                self.ed_out_s0.setText(s0_c)
                self.ed_out_s0.setCursorPosition(0)
                self.ed_out_s1.setText(s1_c)
                self.ed_out_s1.setCursorPosition(0)
        finally:
            self._updating_fields = was_updating
        if recalculate and not self._updating_fields:
            self._recalculate(preserve_s0_s1=preserve_s01_editors)
        return drv

    def _copy_text(self, value: str, label: str) -> None:
        cleaned = _clean_hex(value)
        if not cleaned:
            return
        cb = QGuiApplication.clipboard()
        if cb is not None:
            cb.setText(cleaned)
            self.note.emit(
                tr(
                    f"{label} скопирован в буфер обмена.",
                    f"{label} copied to clipboard.",
                )
            )

    def _set_combo_mask(self, mask: int | None) -> None:
        if mask is None:
            self.cmb_mask.setCurrentIndex(0)
            return
        m = int(mask) & 0xFF
        for idx in range(self.cmb_mask.count()):
            if self.cmb_mask.itemData(idx) == m:
                self.cmb_mask.setCurrentIndex(idx)
                return
        desc = fpke_describe_sync_modules_mask(m)
        self.cmb_mask.addItem(localized(desc["label_ru"], desc["label_en"]), m)
        self.cmb_mask.setCurrentIndex(self.cmb_mask.count() - 1)

    def _populate_from_dflash_info(self, info: dict[str, Any]) -> None:
        self._updating_fields = True
        try:
            by_id = {it["key_id"]: it for it in info.get("items", [])}
            meta = info.get("metadata") or {}
            immo_cfg = info.get("immo_config") or {}
            slots = info.get("slot_secrets") or {}

            vin = str(meta.get("vin") or "").strip()
            kc = str((by_id.get("kc") or {}).get("hex") or "").upper()
            pc_byte = str(immo_cfg.get("power_class_byte") or "").upper()
            if not pc_byte and immo_cfg.get("power_class") is not None:
                pc_byte = f"{int(immo_cfg['power_class']):02X}"
            crc_a = str(slots.get("A_crc32_le") or "").upper()
            crc_b = str(slots.get("B_crc32_le") or "").upper()
            pm = immo_cfg.get("partners_mask")

            if vin:
                self.ed_vin.setText(vin)
            if pc_byte:
                self.ed_pc.setText(pc_byte)
            if kc and kc != "FF" * 16:
                self.ed_dash_cs.setText(kc)
            if crc_a and crc_a != "FFFFFFFF":
                self.ed_crc_a.setText(crc_a)
            if crc_b and crc_b != "FFFFFFFF":
                self.ed_crc_b.setText(crc_b)
            self._set_combo_mask(pm)

            # If EEL 0x0069 happens to contain non-blank S0 / S1, pre-fill ECU / TCU / ELV / OCU / MSG_2 CS!
            s0_raw = _clean_hex(str(slots.get("S0") or ""))
            s1_raw = _clean_hex(str(slots.get("S1") or ""))
            if self._is_hex16(s0_raw) and self._is_hex16(s1_raw):
                self.apply_s0_s1(s0_raw, s1_raw, recalculate=False)
        finally:
            self._updating_fields = False

    def _populate_from_passport_json(self, passport: dict[str, Any]) -> None:
        im = passport.get("immo") or {}
        mf = im.get("mode_and_flags") or {}
        self._updating_fields = True
        try:
            if im.get("vin"):
                self.ed_vin.setText(str(im["vin"]))
            if im.get("power_class"):
                self.ed_pc.setText(str(im["power_class"]).replace("0x", "").upper())
            if im.get("cs"):
                self.ed_dash_cs.setText(str(im["cs"]).upper())
            if im.get("crc32_a_le"):
                self.ed_crc_a.setText(str(im["crc32_a_le"]).upper())
            if im.get("crc32_b_le"):
                self.ed_crc_b.setText(str(im["crc32_b_le"]).upper())
            self._set_combo_mask(mf.get("partners_mask"))
        finally:
            self._updating_fields = False

    def _load_cluster_bytes(
        self,
        raw: bytes,
        *,
        cflash_bytes: bytes | None = None,
        source_path: Path | None = None,
    ) -> None:
        if is_mqb_immo_bin(raw):
            info = parse_mqb_immo_bin(raw)
        elif is_kombi_dflash(raw):
            norm = normalize_kombi_dflash_input(raw)
            info = analyze_kombi_dflash(norm, cflash_bytes)
        elif is_fpke_dflash(raw):
            info = analyze_fpke_dflash(raw, cflash_bytes)
        else:
            raise ValueError(
                tr(
                    f"Файл ({len(raw)} Б) не распознан как DataFlash приборки (64/32 КБ, EelLogical) или MQB-IMMO.bin (189 Б).",
                    f"File ({len(raw)} B) is not recognized as a cluster DataFlash (64/32 KB, EelLogical) or MQB-IMMO.bin (189 B).",
                )
            )
        self._raw_cluster_bytes = raw
        self._raw_cflash_bytes = cflash_bytes
        self._source_path = source_path
        self._populate_from_dflash_info(info)
        self._recalculate()

    def pick_cluster_file(self) -> None:
        start_dir = str(self._source_path.parent if self._source_path is not None else Path.home())
        picked, _ = QFileDialog.getOpenFileName(
            self,
            tr(
                "Выберите дамп приборки (Dflash / EelLogical), MQB-IMMO.bin или Immo JSON",
                "Select cluster dump (Dflash / EelLogical), MQB-IMMO.bin, or Immo JSON",
            ),
            start_dir,
            "Cluster Dump / MQB-IMMO / JSON (*.bin *.raw *.json);;All files (*)",
        )
        if not picked:
            return
        p = Path(picked)
        try:
            if p.suffix.lower() == ".json":
                data = read_immo_passport(p)
                self._raw_cluster_bytes = None
                self._raw_cflash_bytes = None
                self._source_path = p
                self._populate_from_passport_json(data)
                self._recalculate()
            else:
                raw = p.read_bytes()
                cf_bytes: bytes | None = None
                if is_fpke_dflash(raw) and not is_kombi_dflash(raw):
                    sib_cf = detect_fpke_files([p.parent]).get("cflash")
                    if sib_cf is not None and sib_cf.is_file():
                        cf_bytes = sib_cf.read_bytes()
                elif is_kombi_dflash(raw):
                    sib_cf = detect_kombi_files([p.parent]).get("cflash")
                    if sib_cf is not None and sib_cf.is_file():
                        cf_bytes = sib_cf.read_bytes()
                self._load_cluster_bytes(raw, cflash_bytes=cf_bytes, source_path=p)
            self.note.emit(
                tr(
                    f"Загружены иммо-данные приборки из {p.name}.",
                    f"Loaded cluster immobilizer data from {p.name}.",
                )
            )
        except Exception as exc:
            QMessageBox.warning(
                self,
                tr("Ошибка чтения файла", "File Read Error"),
                str(exc),
            )

    def pick_elv_dump_file(self) -> None:
        start_dir = str(self._source_path.parent if self._source_path is not None else Path.home())
        picked, _ = QFileDialog.getOpenFileName(
            self,
            tr(
                "Выберите дамп DataFlash 2B ELV (32 КБ / 64 КБ)",
                "Select 2B ELV DataFlash dump (32 KB / 64 KB)",
            ),
            start_dir,
            "ELV DataFlash (*.bin *.raw);;All files (*)",
        )
        if not picked:
            return
        p = Path(picked)
        try:
            from contitool.core.elv_spc import elv_is_spc_dflash_bytes

            raw = p.read_bytes()
            if not (elv_is_dflash_bytes(raw) or elv_is_spc_dflash_bytes(raw, filename=p.name)):
                raise ValueError(
                    tr(
                        f"{p.name} ({len(raw)} Б) не распознан как DataFlash защёлки Marquardt 2B ELV (32/64 КБ).",
                        f"{p.name} ({len(raw)} B) is not recognized as a Marquardt 2B ELV DataFlash (32/64 KB).",
                    )
                )
            parsed = elv_parse_dflash(raw)
            b34 = parsed.get("block34") or {}
            k5 = _clean_hex(str(b34.get("slot_a_hex") or ""))
            if not self._is_hex16(k5):
                raise ValueError(
                    tr(
                        f"Не удалось расшифровать Block 34 (ELV CS) из {p.name} (возможно защёлка обнулена или требуется seed10 PFlash).",
                        f"Could not decrypt Block 34 (ELV CS) from {p.name} (unit may be virgin or requires PFlash seed10).",
                    )
                )
            self.ed_elv_cs.setText(k5)
            self.note.emit(
                tr(
                    f"ELV CS загружен из {p.name}: {k5}",
                    f"ELV CS loaded from {p.name}: {k5}",
                )
            )
        except Exception as exc:
            QMessageBox.warning(
                self,
                tr("Ошибка чтения дампа 2B ELV", "2B ELV Dump Error"),
                str(exc),
            )

    def prompt_decode_s0_s1(self) -> None:
        """Open a 2-field `S0 / S1` dialog (auto-detecting clipboard hex) and derive all partner module CS keys."""
        cb = QGuiApplication.clipboard()
        clip_txt = (cb.text() if cb is not None else "") or ""
        clip_clean = _clean_hex(clip_txt)
        init_s0 = _clean_hex(self.ed_out_s0.text())
        init_s1 = _clean_hex(self.ed_out_s1.text())
        if _is_valid_hex(clip_clean, 32):
            init_s0, init_s1 = clip_clean[:32], clip_clean[32:64]
        else:
            tokens = re.findall(r"[0-9A-Fa-f]{32}", clip_txt)
            if len(tokens) >= 2:
                init_s0, init_s1 = tokens[0].upper(), tokens[1].upper()

        dlg = Dialog(
            self,
            tr("Получить CS блоков из S0 / S1", "Derive Module CS from S0 / S1"),
            tr(
                "Введите 16-байтные секреты S0 и S1 (например, вычитанные из ОЗУ приборки с рабочим ключом в катушке)",
                "Enter 16-byte S0 and S1 secrets (e.g. extracted from cluster RAM with a working key in the LF coil)",
            ),
            width=580,
        )
        dlg.body.setSpacing(10)

        ed_s0_in = QLineEdit(init_s0)
        ed_s0_in.setFont(mono_font(12, bold=True))
        ed_s0_in.setPlaceholderText("32 HEX (16 B)")
        c_s0_in, b_s0_in = field_box("S0 (16 B)", ed_s0_in)
        bind_hex_validator(ed_s0_in, b_s0_in, 16)
        dlg.body.addWidget(c_s0_in)

        ed_s1_in = QLineEdit(init_s1)
        ed_s1_in.setFont(mono_font(12, bold=True))
        ed_s1_in.setPlaceholderText("32 HEX (16 B)")
        c_s1_in, b_s1_in = field_box("S1 (16 B)", ed_s1_in)
        bind_hex_validator(ed_s1_in, b_s1_in, 16)
        dlg.body.addWidget(c_s1_in)

        def _accept_s01() -> None:
            s0_v = _clean_hex(ed_s0_in.text())
            s1_v = _clean_hex(ed_s1_in.text())
            if not (_is_valid_hex(s0_v, 16) and _is_valid_hex(s1_v, 16)):
                QMessageBox.warning(
                    dlg,
                    tr("Проверьте S0 / S1", "Check S0 / S1"),
                    tr(
                        "S0 и S1 должны содержать ровно по 32 HEX-символа (16 байт).",
                        "S0 and S1 must each be exactly 32 HEX characters (16 bytes).",
                    ),
                )
                return
            self.apply_s0_s1(s0_v, s1_v)
            dlg.accept()

        btn_ok = button(
            tr("Разложить в CS блоков", "Derive Module CS"),
            "PrimaryBtn",
            slot=_accept_s01,
        )
        dlg.finish(ok=btn_ok)
        dlg.exec()

    def prompt_decode_existing_sync(self) -> None:
        if not _is_valid_hex(self.ed_dash_cs.text(), 16):
            QMessageBox.information(
                self,
                tr("Требуется Dash CS", "Dash CS Required"),
                tr(
                    "Сначала введите или загрузите 16-байтный MQB CS (Dash / K_c) приборки, чтобы расшифровать 32-байтную строку Sync.",
                    "Enter or load the 16-byte cluster MQB CS (Dash / K_c) first to decrypt a 32-byte Sync string.",
                ),
            )
            return
        cb = QGuiApplication.clipboard()
        clip_hex = _clean_hex(cb.text() if cb is not None else "")
        default_txt = clip_hex if (_is_valid_hex(clip_hex, 32)) else ""
        txt, ok = QInputDialog.getText(
            self,
            tr("Декодировать 32-байтную Dealer Sync", "Decode 32-Byte Dealer Sync"),
            tr(
                "Вставьте 64 HEX (32 Б) строки синхронизации дилерского ключа:",
                "Paste 64 HEX (32 B) dealer key synchronization string:",
            ),
            text=default_txt,
        )
        if not ok or not txt.strip():
            return
        try:
            s0_b, s1_b = fpke_s0_s1_from_dealer_key_sync(_clean_hex(self.ed_dash_cs.text()), _clean_hex(txt))
            self.apply_s0_s1(s0_b, s1_b)
        except Exception as exc:
            QMessageBox.warning(
                self,
                tr("Ошибка декодирования Sync", "Sync Decode Error"),
                str(exc),
            )

    # ────────────────────────────── Live CAN 22 02F9 Recovery ──────────────────────────────

    def _can_recover_elv_ready(self) -> bool:
        if self.conn is None or self.runner is None or self.runner.is_busy:
            return False
        return (
            _is_valid_hex(self.ed_ecu_cs.text(), 16)
            and _is_valid_hex(self.ed_tcu_cs.text(), 16)
            and _is_valid_hex(self.ed_crc_a.text(), 4)
        )

    def _on_runner_busy(self, _busy: bool) -> None:
        if not _qt_valid(self):
            return
        self._update_action_states()

    def run_recover_elv_cs_can(self) -> None:
        if self.conn is None or self.runner is None or self.runner.is_busy:
            return
        if not self._can_recover_elv_ready():
            QMessageBox.information(
                self,
                tr("Требуются ECU CS + TCU CS + CRC-32(A)", "ECU CS + TCU CS + CRC-32(A) Required"),
                tr(
                    "Для мгновенного подбора ELV CS по UDS 22 02F9 заполните ECU CS (32 HEX), TCU CS (32 HEX) и CRC-32 Slot A (8 HEX).",
                    "Fill in ECU CS (32 HEX), TCU CS (32 HEX), and CRC-32 Slot A (8 HEX) to recover ELV CS via UDS 22 02F9.",
                ),
            )
            return
        if not ensure_ready(self.conn, self):
            return

        ecu_h = _clean_hex(self.ed_ecu_cs.text())
        tcu_h = _clean_hex(self.ed_tcu_cs.text())
        crc_a_h = _clean_hex(self.ed_crc_a.text())
        port = self.conn.port
        iface = self.conn.interface or "slcan"
        via_gw = self.via_gateway

        # Free any cached cluster session holding the same CAN adapter port
        close_active_fpke_link()

        def _task(rep: Any) -> dict[str, Any]:
            return can_elv_recover_cs_via_02f9(
                port,
                ecu_cs=ecu_h,
                tcu_cs=tcu_h,
                crc_a_le=crc_a_h,
                interface=iface,
                via_gateway=via_gw,
                reporter=rep,
            )

        def _on_done(res: dict[str, Any]) -> None:
            if not _qt_valid(self):
                return
            elv_hex = str(res.get("elv_cs_hex") or "").upper()
            if elv_hex:
                self.ed_elv_cs.setText(elv_hex)
                if self._on_elv_cs_recovered is not None:
                    self._on_elv_cs_recovered(elv_hex, res)
                else:
                    for host in (self.parent(), self.window()):
                        elv_scr = getattr(host, "elv_screen", None)
                        setter = getattr(elv_scr, "set_recovered_k5", None)
                        if callable(setter):
                            setter(
                                elv_hex,
                                source="02f9",
                                passport=res.get("passport") if isinstance(res.get("passport"), dict) else None,
                                status=res.get("status") if isinstance(res.get("status"), dict) else None,
                            )
                            break
                self.note.emit(
                    tr(
                        f"2B ELV CS подобран по CAN (22 02F9): {elv_hex}",
                        f"2B ELV CS recovered over CAN (22 02F9): {elv_hex}",
                    )
                )

        self.runner.run_task(
            tr(
                "Подбор 2B ELV CS по CAN (UDS 22 02F9)",
                "Recovering 2B ELV CS via CAN (UDS 22 02F9)",
            ),
            _task,
            on_success=lambda res: QTimer.singleShot(0, lambda r=res: _on_done(r)),
        )

    # ────────────────────────────── Live Calculation & Export ──────────────────────────────

    def _update_action_states(self) -> None:
        has_calc = self._last_calc is not None
        has_sync = bool(has_calc and self._last_calc and self._last_calc.get("dealer_sync_hex"))
        self.btn_cp_sync.setEnabled(has_sync)
        self.btn_cp_s0.setEnabled(has_calc)
        self.btn_cp_s1.setEnabled(has_calc)
        self.btn_save_sync.setEnabled(has_calc)
        self.btn_export_mqb.setEnabled(self._raw_cluster_bytes is not None)
        self.btn_recover_elv_can.setEnabled(self._can_recover_elv_ready())
        if self.btn_apply_s01 is not None:
            self.btn_apply_s01.setEnabled(has_calc)

    def _show_callout(self, text: str, tone: str) -> None:
        if not text:
            self.callout_msg.setVisible(False)
            return
        self.callout_msg.set_tone(tone)
        self.callout_msg.label.setText(html.escape(text).replace("\n", "<br>"))
        self.callout_msg.setVisible(True)

    def _clear_outputs(
        self,
        status_text: str,
        tone: str,
        message: str = "",
        msg_tone: str = "info",
        *,
        preserve_s0_s1: bool = False,
    ) -> None:
        self._last_calc = None
        self.lbl_calc_status.setText(status_text)
        set_tone(self.lbl_calc_status, tone)
        self.ed_dealer_sync.clear()
        if not preserve_s0_s1:
            was_upd = self._updating_fields
            self._updating_fields = True
            try:
                self.ed_out_s0.clear()
                self.ed_out_s1.clear()
            finally:
                self._updating_fields = was_upd
        self.lbl_derived_preview.clear()
        self._show_callout(message, msg_tone)
        self._update_action_states()

    def _recalculate(self, *, preserve_s0_s1: bool = False) -> None:
        if self._updating_fields or not _qt_valid(self):
            return

        dash_raw = _clean_hex(self.ed_dash_cs.text())
        crc_a_raw = _clean_hex(self.ed_crc_a.text())
        crc_b_raw = _clean_hex(self.ed_crc_b.text())
        ecu_raw = _clean_hex(self.ed_ecu_cs.text())
        tcu_raw = _clean_hex(self.ed_tcu_cs.text())
        elv_raw = _clean_hex(self.ed_elv_cs.text())
        ocu_raw = _clean_hex(self.ed_ocu_cs.text())
        msg2_raw = _clean_hex(self.ed_msg2_cs.text())
        has_manual_s01 = bool(self._manual_s0_hex and self._manual_s1_hex)

        for label, val, exp_b in (
            ("Dash CS", dash_raw, 16),
            ("CRC-32 Slot A", crc_a_raw, 4),
            ("CRC-32 Slot B", crc_b_raw, 4),
            ("ECU CS", ecu_raw, 16),
            ("TCU CS", tcu_raw, 16),
            ("ELV CS", elv_raw, 16),
            ("OCU CS", ocu_raw, 16),
            ("MSG_2 CS", msg2_raw, 16),
        ):
            if val and not _is_valid_hex(val, exp_b):
                self._clear_outputs(
                    tr(f"Неверный формат {label}", f"Invalid {label} format"),
                    "warn",
                    preserve_s0_s1=preserve_s0_s1,
                )
                return

        if not crc_a_raw and not crc_b_raw and not has_manual_s01 and not (ecu_raw and tcu_raw and elv_raw):
            self._clear_outputs(
                tr("Ожидание данных приборки", "Awaiting cluster data"),
                "warn",
                tr(
                    "Загрузите дамп приборки / MQB-IMMO.bin (или введите Dash CS и CRC-32 Slot A/B), либо введите известные S0 / S1 для расчёта CS блоков.",
                    "Load a cluster dump / MQB-IMMO.bin (or enter Dash CS and CRC-32 Slot A/B), or enter known S0 / S1 to derive partner module CS keys.",
                ),
                "info",
                preserve_s0_s1=preserve_s0_s1,
            )
            return

        mask_data = self.cmb_mask.currentData()
        pm_val = int(mask_data) if isinstance(mask_data, int) else None

        try:
            calc = fpke_calculate_s0_s1_from_cs(
                dash_cs=dash_raw or None,
                crc_a_le=crc_a_raw or None,
                crc_b_le=crc_b_raw or None,
                s0=self._manual_s0_hex or None,
                s1=self._manual_s1_hex or None,
                ecu_cs=ecu_raw or None,
                tcu_cs=tcu_raw or None,
                elv_cs=elv_raw or None,
                ocu_cs=ocu_raw or None,
                msg2_cs=msg2_raw or None,
                partners_mask=pm_val,
            )
        except ValueError as exc:
            self._clear_outputs(
                tr("Ошибка / конфликт данных", "Error / Data Conflict"),
                "err",
                str(exc),
                "err",
                preserve_s0_s1=preserve_s0_s1 or has_manual_s01,
            )
            return

        self._last_calc = calc
        if not preserve_s0_s1:
            was_upd = self._updating_fields
            self._updating_fields = True
            try:
                self.ed_out_s0.setText(calc["s0_hex"])
                self.ed_out_s0.setCursorPosition(0)
                self.ed_out_s1.setText(calc["s1_hex"])
                self.ed_out_s1.setCursorPosition(0)
            finally:
                self._updating_fields = was_upd
        self.ed_dealer_sync.setText(calc["dealer_sync_hex"])
        self.ed_dealer_sync.setCursorPosition(0)

        drv = calc["derived_partner_cs"]
        preview_lines = [
            f"Slot A (ELV) : {calc['slot_a_hex']}  [CRC-32={calc['crc_a_le_hex']}, {calc['slot_a_mode']}]",
            f"Slot B       : {calc['slot_b_hex']}  [CRC-32={calc['crc_b_le_hex']}, {calc['slot_b_mode']}]",
            f"Derived TCU  : {drv['tcu']}" + (f"  •  K_ffb (09 BCM): {calc['k_ffb_hex']}" if calc["k_ffb_hex"] else ""),
            f"OCU / MSG_2  : {drv['ocu']}  •  {drv['msg2']}",
        ]
        self.lbl_derived_preview.setText("\n".join(preview_lines))

        warnings_list = calc["warnings_ru"] if localized("ru", "en") == "ru" else calc["warnings_en"]
        extra_notes: list[str] = list(warnings_list)
        if calc["elv_256_recoverable"] and self.conn is not None:
            extra_notes.append(
                tr(
                    "Подсказка: введены ECU CS + TCU CS (осталось всего 256 кандидатов ELV CS). Если защёлка руля на связи по CAN/OBD, нажмите «Подобрать ELV CS по CAN (22 02F9)», чтобы получить 100% заводской оригинал!",
                    "Tip: ECU CS + TCU CS are filled (only 256 ELV CS candidates remain). If 2B ELV is reachable over CAN/OBD, click 'Recover ELV CS via CAN (22 02F9)' to recover the 100% factory original!",
                )
            )

        if not calc["all_adapted_partners_covered"]:
            self.lbl_calc_status.setText(
                tr("Не хватает CS привязанных блоков", "Missing CS of adapted ECUs")
            )
            set_tone(self.lbl_calc_status, "warn")
            self._show_callout("\n".join(extra_notes), "warn")
        elif calc["exact_factory_s0_s1"]:
            self.lbl_calc_status.setText(
                tr("100% заводской оригинал S0 / S1", "100% Factory Original S0 / S1")
            )
            set_tone(self.lbl_calc_status, "ok")
            self._show_callout("", "ok")
        else:
            self.lbl_calc_status.setText(
                tr(
                    f"Подобрано под CRC-32 ({localized(calc['input_mode_label_ru'], calc['input_mode_label_en'])})",
                    f"CRC-32 Matched ({localized(calc['input_mode_label_ru'], calc['input_mode_label_en'])})",
                )
            )
            set_tone(self.lbl_calc_status, "ok")
            if extra_notes:
                self._show_callout("\n".join(extra_notes), "info")
            else:
                self._show_callout(
                    tr(
                        "Неиспользуемые байты партнёров синтезированы под CRC-32(A/B) приборки (100% совместимо с генераторами синхры MQB для обучения дилерского ключа).",
                        "Unused partner bytes were synthesized to match cluster CRC-32(A/B) (100% compatible with MQB sync generators for dealer key learning).",
                    ),
                    "info",
                )

        self._update_action_states()

    def save_sync_txt(self) -> None:
        if self._last_calc is None:
            return
        vin = self.ed_vin.text().strip().upper()
        pc = _clean_hex(self.ed_pc.text())
        base_dir = self._source_path.parent if self._source_path is not None else Path.home()
        default_name = f"[Sync]_{vin}.txt" if vin else "MQB_Dealer_Sync.txt"
        dest, _ = QFileDialog.getSaveFileName(
            self,
            tr("Сохранить отчёт Dealer Sync (.txt)", "Save Dealer Sync Report (.txt)"),
            str(base_dir / default_name),
            "Text (*.txt);;All files (*)",
        )
        if not dest:
            return
        out_path = Path(dest)
        txt = format_wfs5_sync_summary(self._last_calc, vin=vin, power_class=pc or None)
        try:
            require_separate_output(out_path, self._source_path)
            atomic_write(out_path, txt.encode("utf-8"))
        except (ValueError, OSError) as exc:
            QMessageBox.warning(self, tr("common.save_error"), str(exc))
            return
        self.note.emit(
            tr(
                f"Файл синхронизации сохранён: {out_path}",
                f"Sync report saved: {out_path}",
            )
        )

    def export_mqb_immo(self) -> None:
        if self._raw_cluster_bytes is None:
            return
        try:
            blob, parsed = export_mqb_immo_bin(self._raw_cluster_bytes, self._raw_cflash_bytes)
        except Exception as exc:
            QMessageBox.warning(self, tr("common.save_error"), str(exc))
            return
        vin = str((parsed.get("metadata") or {}).get("vin") or self.ed_vin.text().strip().upper())
        base_dir = self._source_path.parent if self._source_path is not None else Path.home()
        default_name = f"MQB-IMMO-{vin}.bin" if vin else "MQB-IMMO.bin"
        dest, _ = QFileDialog.getSaveFileName(
            self,
            tr(
                "Сохранить иммо-дату приборки (189 Б для VVDI2 / Key Tool / Autel)",
                "Save Cluster Immo Data (189 B for VVDI2 / Key Tool / Autel)",
            ),
            str(base_dir / default_name),
            tr(
                "Иммо-дата MQB 189 Б — VVDI / Autel (*.bin);;Все файлы (*)",
                "MQB Immo Data 189 B — VVDI / Autel (*.bin);;All files (*)",
            ),
        )
        if not dest:
            return
        out_path = Path(dest)
        try:
            require_separate_output(out_path, self._source_path)
            atomic_write(out_path, blob)
        except (ValueError, OSError) as exc:
            QMessageBox.warning(self, tr("common.save_error"), str(exc))
            return
        self.note.emit(
            tr(
                f"Сохранена иммо-дата приборки (189 Б, VVDI / Autel): {out_path}",
                f"Saved cluster immo data (189 B, VVDI / Autel): {out_path}",
            )
        )

    def apply_and_close(self) -> None:
        if self._last_calc is None or self._on_apply_s0_s1 is None:
            return
        self._on_apply_s0_s1(self._last_calc["s0_hex"], self._last_calc["s1_hex"])
        self.accept()


__all__ = ["ClusterSyncCalculatorDialog"]
