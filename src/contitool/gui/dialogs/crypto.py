"""Dialogs for direct Multi-FSC SWaP activation, embedding RSA-1024 keys, issuing FSCs, and ODX signing."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QButtonGroup,
    QCheckBox,
    QComboBox,
    QFrame,
    QGridLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QRadioButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from contitool.core import (
    DflashDatasetSummary,
    DflashSwapSummary,
    FPA_PRESET_CATALOG,
    FecDatasetSupport,
    GATEWAY_SWAP_SLOT_ORDER,
    KNOWN_GATEWAY_FECS,
    MFL_KEYCODE_PRESETS,
    MRR_KNOWN_SWAP_FECS,
    UNSUPPORTED_DATASET_RU,
    UNSUPPORTED_DATASET_WARNING,
    ZdcAutoParamConfig,
    check_fec_dataset_support,
    mrr_fsid_label,
)
from contitool.gui import theme
from contitool.gui.theme import mono_font, set_tone
from contitool.gui.widgets.file_drop import DumpFileSelector
from contitool.gui.widgets.page import Callout, Dialog, button, group_label, hint, row
from contitool.i18n import localized, source_pair, source_text, tr

_SWAP_ROW_H = 26

def key_selector(private: bool, path: Path | None = None) -> DumpFileSelector:
    """File field accepting an RSA-1024 key bundle, optionally pre-filled with the last key used."""
    title = source_pair("ui.dialog.crypto.rsa_private") if private else source_pair("ui.dialog.crypto.rsa")
    hint = (".json / .private.pem",) * 2 if private else source_pair("ui.dialog.crypto.rsa_formats")
    sel = DumpFileSelector(
        title_ru=title[0],
        title_en=title[1],
        hint_ru=hint[0],
        hint_en=hint[1],
        expected_kinds=("rsa_key",),
    )
    if path is not None and path.is_file():
        sel.set_path(path)
    return sel


class SwapActivateDialog(Dialog):
    """Direct certificate-free SWaP activation in DataFlash (Multi-FSC) with ZDC dataset compatibility check."""

    def __init__(
        self,
        swap_summary: DflashSwapSummary,
        dataset_summary: DflashDatasetSummary | None = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(
            parent,
            tr("ui.dialog.crypto.swap_fec_activation_dataflash"),
            tr("ui.dialog.crypto.select_fecs_activate_written_directly_multi_fsc"),
            width=760,
        )
        self._swap = swap_summary
        self._dataset = dataset_summary

        active_set = {f.fec_code for f in swap_summary.active_fscs}
        fecs: list[int] = list(GATEWAY_SWAP_SLOT_ORDER)
        for f in (*swap_summary.active_fscs, *swap_summary.foreign_fscs):
            if f.fec_code not in fecs:
                fecs.append(f.fec_code)
        self._fecs = fecs
        self._support_by_fec: dict[int, FecDatasetSupport] = {}
        for code in self._fecs:
            if dataset_summary is not None:
                self._support_by_fec[code] = check_fec_dataset_support(dataset_summary, code)
            else:
                self._support_by_fec[code] = FecDatasetSupport(
                    fec_code=code,
                    supported=False,
                    reason_ru=source_text("labels.dialog.crypto.zdc_dataset_information_unavailable", "ru"),
                    reason_en=source_text("labels.dialog.crypto.zdc_dataset_information_unavailable", "en"),
                )

        if dataset_summary is not None and dataset_summary.has_any_valid_dataset:
            pn = dataset_summary.dataset_pn or "—"
            ver = f" ({dataset_summary.dataset_ver})" if dataset_summary.dataset_ver else ""
            tag = f" ({dataset_summary.maingw_tag})" if dataset_summary.maingw_tag else ""
            ds_line = tr(
                "ui.dialog.crypto.current_zdc_dataset_pn_ver_tag_fecs",
                pn=pn,
                ver=ver,
                tag=tag,
                supported_fecs_count=len(dataset_summary.supported_fecs),
            )
        else:
            ds_line = tr("ui.dialog.crypto.current_zdc_dataset_region_0x0000_0x303f_empty")
        self.lbl_dataset = hint(ds_line)
        self.body.addWidget(self.lbl_dataset)

        self.foreign_callout = Callout("warn")
        self.foreign_callout.label.setTextFormat(Qt.TextFormat.PlainText)
        if swap_summary.foreign_fscs:
            f_vcrns = ", ".join(dict.fromkeys(f.vcrn_hex.upper() for f in swap_summary.foreign_fscs if f.vcrn_hex))
            cur_vcrn = swap_summary.vcrn.hex().upper()
            self.foreign_callout.label.setText(
                tr(
                    "ui.dialog.crypto.dataflash_holds_foreign_fscs_count_old_certificate",
                    foreign_fscs_count=len(swap_summary.foreign_fscs),
                    f_vcrns=f_vcrns,
                    cur_vcrn=cur_vcrn,
                )
            )
            self.foreign_callout.setVisible(True)
        else:
            self.foreign_callout.setVisible(False)
        self.body.addWidget(self.foreign_callout)

        # 1. Feature table + quick selection buttons
        self.btn_supported = button(
            tr("ui.dialog.crypto.dataset_supported"),
            "Chip",
            slot=self._select_supported,
        )
        self.btn_supported.setEnabled(bool(dataset_summary and dataset_summary.supported_fecs))
        self.btn_all = button(tr("ui.dialog.crypto.all"), "Chip", slot=self._select_all)
        self.btn_none = button(tr("common.clear_2"), "Chip", slot=self._select_none)
        self.body.addLayout(
            row(
                group_label(tr("ui.dialog.crypto.1_swap_fec_features")),
                1,
                self.btn_supported,
                self.btn_all,
                self.btn_none,
            )
        )

        self.tbl = QTableWidget(len(self._fecs), 3)
        self.tbl.setHorizontalHeaderLabels(
            [
                tr("ui.dialog.crypto.fec"),
                tr("ui.dialog.crypto.gateway_feature"),
                tr("ui.dialog.crypto.current_dataset"),
            ]
        )
        self.tbl.verticalHeader().setVisible(False)
        self.tbl.verticalHeader().setDefaultSectionSize(_SWAP_ROW_H)
        self.tbl.setShowGrid(False)
        self.tbl.setAlternatingRowColors(True)
        self.tbl.setWordWrap(False)
        self.tbl.setSelectionMode(QTableWidget.SelectionMode.NoSelection)
        self.tbl.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        if len(self._fecs) <= 13:
            self.tbl.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        hh = self.tbl.horizontalHeader()
        hh.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        hh.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        hh.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        hh.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)

        for r, code in enumerate(self._fecs):
            it_code = QTableWidgetItem(f"  {code:08X}")
            it_code.setFlags(Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsUserCheckable)
            it_code.setCheckState(Qt.CheckState.Checked if code in active_set else Qt.CheckState.Unchecked)
            it_code.setFont(mono_font(12, bold=True))

            names = KNOWN_GATEWAY_FECS.get(code)
            title = localized(*names) if names else tr("ui.dialog.crypto.custom_fec", code=f"{code:08X}")
            feat_label = title.replace(f" (0x{code:08X})", "")
            it_name = QTableWidgetItem(feat_label)
            it_name.setFlags(Qt.ItemFlag.ItemIsEnabled)

            sup = self._support_by_fec[code]
            it_ds = QTableWidgetItem(
                tr("ui.dialog.crypto.supported") if sup.supported else tr("ui.dialog.crypto.unsupported")
            )
            it_ds.setFlags(Qt.ItemFlag.ItemIsEnabled)
            it_ds.setForeground(QColor(theme.OK if sup.supported else theme.WARN))
            tip = sup.reason if sup.supported else f"{localized(UNSUPPORTED_DATASET_RU, UNSUPPORTED_DATASET_WARNING)}\n{sup.reason}"
            it_name.setToolTip(tip)
            it_ds.setToolTip(tip)

            for c, it in enumerate((it_code, it_name, it_ds)):
                self.tbl.setItem(r, c, it)

        visible_rows = min(len(self._fecs), 13)
        self.tbl.setFixedHeight(_SWAP_ROW_H * visible_rows + 32)
        self.tbl.itemChanged.connect(lambda _it: self._sync())
        self.tbl.cellClicked.connect(self._toggle_row)
        self.body.addWidget(self.tbl)

        self.warn_callout = Callout("warn")
        self.warn_callout.label.setTextFormat(Qt.TextFormat.PlainText)
        self.warn_callout.setVisible(False)
        self.body.addWidget(self.warn_callout)

        # Inline 1-click ZDC auto-parameterization panel (shown when unsupported FeCs are ticked)
        self.param_frame = QFrame()
        self.param_frame.setObjectName("Step")
        pf_lay = QVBoxLayout(self.param_frame)
        pf_lay.setContentsMargins(14, 12, 14, 12)
        pf_lay.setSpacing(10)
        self.chk_auto_param = QCheckBox(
            tr("ui.dialog.crypto.add_data_selected_fecs_parameterization")
        )
        self.chk_auto_param.setChecked(True)
        pf_lay.addWidget(self.chk_auto_param)

        pf_grid = QGridLayout()
        pf_grid.setHorizontalSpacing(12)
        pf_grid.setVerticalSpacing(8)
        self.cmb_param_preset = QComboBox()
        self.cmb_param_preset.addItem(
            tr("ui.dialog.crypto.add_current_parameterization"),
            "surgical",
        )
        for pkey, pru, pen in FPA_PRESET_CATALOG:
            self.cmb_param_preset.addItem(localized(pru, pen), pkey)

        self.cmb_param_btn = QComboBox()
        for bkey, bru, ben in (
            ("keep", *source_pair("labels.dialog.crypto.keep_existing_setting_console_mode")),
            ("console", *source_pair("labels.dialog.crypto.console_mode_button_only")),
            ("both", *source_pair("labels.dialog.crypto.console_mode_steering_wheel_button")),
            ("mfl", *source_pair("labels.dialog.crypto.steering_wheel_button_only")),
        ):
            self.cmb_param_btn.addItem(localized(bru, ben), bkey)

        self.lbl_param_wheel = QLabel(tr("common.wheel_button"))
        self.cmb_param_mfl_key = QComboBox()
        for kcode, kru, ken in MFL_KEYCODE_PRESETS:
            self.cmb_param_mfl_key.addItem(localized(kru, ken), kcode)

        pf_grid.addWidget(QLabel(tr("ui.dialog.crypto.profile_template")), 0, 0)
        pf_grid.addWidget(self.cmb_param_preset, 0, 1)
        pf_grid.addWidget(QLabel(tr("ui.dialog.crypto.physical_buttons")), 1, 0)
        pf_grid.addWidget(self.cmb_param_btn, 1, 1)
        pf_grid.addWidget(self.lbl_param_wheel, 2, 0)
        pf_grid.addWidget(self.cmb_param_mfl_key, 2, 1)
        pf_grid.setColumnStretch(1, 1)
        pf_lay.addLayout(pf_grid)

        self.chk_param_kl15 = QCheckBox(
            tr("ui.dialog.crypto.keep_selected_profile_after_ignition_switched_off")
        )
        pf_lay.addWidget(self.chk_param_kl15)
        self.param_frame.setVisible(False)
        self.body.addWidget(self.param_frame)

        self.chk_auto_param.toggled.connect(lambda _c: self._sync())
        self.cmb_param_btn.currentIndexChanged.connect(lambda _i: self._sync())

        # 2. Vehicle identity (VCRN + optional VIN)
        self.body.addWidget(group_label(tr("ui.dialog.crypto.2_ecu_identity")))
        grid = QGridLayout()
        grid.setHorizontalSpacing(10)
        grid.setVerticalSpacing(6)
        grid.setColumnStretch(1, 1)
        grid.setColumnStretch(3, 1)

        self.ed_vcrn = QLineEdit(swap_summary.vcrn.hex().upper())
        self.ed_vcrn.setFont(mono_font(13))
        self.ed_vcrn.setReadOnly(True)
        self.ed_vin = QLineEdit(swap_summary.vin)
        self.ed_vin.setFont(mono_font(13))
        self.ed_vin.setPlaceholderText("WVWZZZAUZJW000001")
        grid.addWidget(QLabel("VCRN"), 0, 0)
        grid.addWidget(self.ed_vcrn, 0, 1)
        grid.addWidget(QLabel("VIN"), 0, 2)
        grid.addWidget(self.ed_vin, 0, 3)
        self.body.addLayout(grid)

        self.chk_no_vin = QCheckBox(tr("ui.dialog.crypto.no_vin_binding"))
        self.chk_no_vin.toggled.connect(lambda _c: self._sync())
        self.ed_vin.textChanged.connect(lambda _t: self._sync())
        self.body.addWidget(self.chk_no_vin)

        self.lbl_vin_guard = QLabel()
        self.lbl_vin_guard.setWordWrap(True)
        self.lbl_vin_guard.setVisible(False)
        self.body.addWidget(self.lbl_vin_guard)

        self.btn_ok = button(tr("ui.dialog.crypto.apply_dataflash"), "PrimaryBtn", slot=self.accept)
        self.finish(ok=self.btn_ok)
        self._sync()

    def _toggle_row(self, r: int, c: int) -> None:
        if c != 0:
            it = self.tbl.item(r, 0)
            it.setCheckState(
                Qt.CheckState.Unchecked if it.checkState() == Qt.CheckState.Checked else Qt.CheckState.Checked
            )

    def _set_checked_set(self, wanted: set[int]) -> None:
        self.tbl.blockSignals(True)
        try:
            for r, code in enumerate(self._fecs):
                self.tbl.item(r, 0).setCheckState(
                    Qt.CheckState.Checked if code in wanted else Qt.CheckState.Unchecked
                )
        finally:
            self.tbl.blockSignals(False)
        self._sync()

    def _select_supported(self) -> None:
        sup_set = {code for code, sup in self._support_by_fec.items() if sup.supported}
        self._set_checked_set(sup_set)

    def _select_all(self) -> None:
        self._set_checked_set(set(self._fecs))

    def _select_none(self) -> None:
        self._set_checked_set(set())

    def set_fec_checked(self, fec_code: int, checked: bool = True) -> None:
        """Programmatically check or uncheck a specific FeC row."""
        for r, code in enumerate(self._fecs):
            if code == fec_code:
                self.tbl.item(r, 0).setCheckState(Qt.CheckState.Checked if checked else Qt.CheckState.Unchecked)
                return

    @property
    def selected_fecs(self) -> list[int]:
        return [
            code
            for r, code in enumerate(self._fecs)
            if self.tbl.item(r, 0).checkState() == Qt.CheckState.Checked
        ]

    @property
    def unsupported_selected(self) -> list[int]:
        return [code for code in self.selected_fecs if not self._support_by_fec[code].supported]

    def auto_param_config(self) -> ZdcAutoParamConfig | None:
        """Return 1-click ZDC auto-parameterization config when unsupported FeCs are selected and auto-param is checked."""
        if not self.unsupported_selected or not self.chk_auto_param.isChecked():
            return None
        kl15 = self.chk_param_kl15.isChecked()
        return ZdcAutoParamConfig(
            enabled=True,
            fpa_preset=str(self.cmb_param_preset.currentData() or "surgical"),
            button_mode=str(self.cmb_param_btn.currentData() or "keep"),
            mfl_keycode=int(self.cmb_param_mfl_key.currentData() or 0x19),
            kl15_persist_profiles=kl15,  # S029 only; the S075 option lives in the profile editor
        )

    @property
    def vin(self) -> str:
        return "" if self.chk_no_vin.isChecked() else self.ed_vin.text().strip().upper()

    def _vin_valid(self) -> bool:
        v = self.vin
        if not v:
            self.lbl_vin_guard.setVisible(False)
            return True
        if len(v) == 17 and all(0x20 <= ord(ch) <= 0x7E for ch in v):
            self.lbl_vin_guard.setVisible(False)
            return True
        set_tone(self.lbl_vin_guard, "err")
        self.lbl_vin_guard.setText(
            tr("ui.dialog.crypto.vin_must_be_17_ascii_characters_leave")
        )
        self.lbl_vin_guard.setVisible(True)
        return False

    def _sync(self) -> None:
        self.ed_vin.setEnabled(not self.chk_no_vin.isChecked())
        unsup = self.unsupported_selected
        if unsup:
            codes_txt = ", ".join(f"{c:08X}" for c in unsup)
            self.warn_callout.label.setText(
                f"{localized(UNSUPPORTED_DATASET_RU, UNSUPPORTED_DATASET_WARNING)}\n"
                + tr("ui.dialog.crypto.parameterization_has_no_data_selected_fecs_codes", codes_txt=codes_txt)
            )
            self.warn_callout.setVisible(True)
            self.param_frame.setVisible(True)
            ap_on = self.chk_auto_param.isChecked()
            need_wheel = str(self.cmb_param_btn.currentData()) in ("both", "mfl")
            self.cmb_param_preset.setEnabled(ap_on)
            self.cmb_param_btn.setEnabled(ap_on)
            self.lbl_param_wheel.setVisible(need_wheel)
            self.cmb_param_mfl_key.setVisible(need_wheel)
            self.cmb_param_mfl_key.setEnabled(ap_on and need_wheel)
            self.chk_param_kl15.setEnabled(ap_on)
        else:
            self.warn_callout.setVisible(False)
            self.param_frame.setVisible(False)

        self.fit_height()

        sel_cnt = len(self.selected_fecs)
        self.btn_ok.setText(
            tr("ui.dialog.crypto.apply_dataflash_sel_cnt", sel_cnt=sel_cnt)
            if sel_cnt
            else tr("ui.dialog.crypto.disable_all_dataflash")
        )
        self.btn_ok.setEnabled(self._vin_valid())


class RsaKeyDialog(Dialog):
    """Result: `key_path` (None = generate a new pair) for the SWaP or FBL key."""

    def __init__(self, target: str, parent: QWidget | None = None) -> None:
        swap = target == "swap"
        super().__init__(
            parent,
            tr("common.swap_key") if swap else tr("common.fbl_key"),
            tr("ui.dialog.crypto.embeds_rsa_1024_e_3_public_key")
            if swap
            else tr("ui.dialog.crypto.embeds_rsa_1024_e_3_public_key_2"),
        )
        self.rb_new = QRadioButton(tr("ui.dialog.crypto.create_new_keypair"))
        self.rb_file = QRadioButton(tr("ui.dialog.crypto.use_key_file"))
        grp = QButtonGroup(self)
        for rb in (self.rb_new, self.rb_file):
            grp.addButton(rb)
            self.body.addWidget(rb)
        self.rb_new.setChecked(True)

        self.lbl_new = hint(
            tr("ui.dialog.crypto.keys_saved_contitool_keys_next_dumps_json")
        )
        self.body.addWidget(self.lbl_new)
        self.sel_key = key_selector(private=False)
        self.body.addWidget(self.sel_key)

        self.btn_ok = button(tr("ui.dialog.crypto.embed_key"), "PrimaryBtn", slot=self.accept)
        self.finish(ok=self.btn_ok)
        for rb in (self.rb_new, self.rb_file):
            rb.toggled.connect(lambda _c: self._sync())
        self.sel_key.file_changed.connect(lambda _d: self._sync())
        self._sync()

    def _sync(self) -> None:
        use_file = self.rb_file.isChecked()
        self.sel_key.setVisible(use_file)
        self.lbl_new.setVisible(not use_file)
        self.btn_ok.setEnabled(not use_file or self.sel_key.is_valid_selection())

    @property
    def key_path(self) -> Path | None:
        return self.sel_key.current_path if self.rb_file.isChecked() else None


class FscDialog(Dialog):
    """Result: `key_path`, `fec_code`, `vcrn`, `vin` for one SWaP FSC certificate."""

    def __init__(
        self, vcrn: str = "", vin: str = "", key_path: Path | None = None, parent: QWidget | None = None
    ) -> None:
        super().__init__(
            parent,
            tr("ui.dialog.crypto.issue_feature_certificate"),
            tr("ui.dialog.crypto.swap_certificate_fsc_171_bytes_enables_feature"),
            width=720,
        )
        self.sel_key = key_selector(private=True, path=key_path)
        self.body.addWidget(self.sel_key)

        self.body.addWidget(group_label(tr("ui.dialog.crypto.parameters")))
        grid = QGridLayout()
        grid.setHorizontalSpacing(10)
        grid.setVerticalSpacing(8)
        grid.setColumnStretch(1, 1)
        grid.setColumnStretch(3, 1)

        self.cmb_fec = QComboBox()
        self.cmb_fec.setEditable(True)
        self.cmb_fec.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self.cmb_fec.setMinimumContentsLength(28)
        for code, (ru_d, en_d) in KNOWN_GATEWAY_FECS.items():
            self.cmb_fec.addItem(f"{code:08X} — {localized(ru_d, en_d)}", f"{code:08X}")
        grid.addWidget(QLabel(tr("ui.dialog.crypto.feature")), 0, 0)
        grid.addWidget(self.cmb_fec, 0, 1, 1, 3)

        self.ed_vcrn = QLineEdit(vcrn)
        self.ed_vcrn.setFont(mono_font(13))
        self.ed_vcrn.setPlaceholderText("0A1B2C3D4E")
        self.ed_vin = QLineEdit(vin)
        self.ed_vin.setFont(mono_font(13))
        self.ed_vin.setPlaceholderText("WVWZZZAUZJW000001")
        grid.addWidget(QLabel("VCRN"), 1, 0)
        grid.addWidget(self.ed_vcrn, 1, 1)
        grid.addWidget(QLabel("VIN"), 1, 2)
        grid.addWidget(self.ed_vin, 1, 3)
        self.body.addLayout(grid)

        self.chk_no_vin = QCheckBox(tr("ui.dialog.crypto.no_vin_binding"))
        self.chk_no_vin.toggled.connect(self._sync)
        self.body.addWidget(self.chk_no_vin)
        self.body.addWidget(
            hint(
                tr("ui.dialog.crypto.vcrn_vin_taken_ecus_dataflash_certificate_valid")
                if vcrn or vin
                else tr("ui.dialog.crypto.vcrn_5_bytes_vin_17_characters_come")
            )
        )

        self.btn_ok = button(tr("common.sign"), "PrimaryBtn", slot=self.accept)
        self.finish(ok=self.btn_ok)
        self.sel_key.file_changed.connect(lambda _d: self._sync())
        for ed in (self.ed_vcrn, self.ed_vin):
            ed.textChanged.connect(lambda _t: self._sync())
        self.cmb_fec.editTextChanged.connect(lambda _t: self._sync())
        self._sync()

    def _sync(self) -> None:
        self.ed_vin.setEnabled(not self.chk_no_vin.isChecked())
        ok = self.sel_key.is_valid_selection() and self.fec_code is not None and len(self.vcrn) == 5
        self.btn_ok.setEnabled(ok)

    @property
    def key_path(self) -> Path | None:
        return self.sel_key.current_path

    @property
    def fec_code(self) -> int | None:
        raw = self.cmb_fec.currentText().split("—", 1)[0].strip().removeprefix("0x")
        try:
            return int(raw, 16)
        except ValueError:
            return None

    @property
    def vcrn(self) -> bytes:
        try:
            return bytes.fromhex(self.ed_vcrn.text().strip().replace(" ", ""))
        except ValueError:
            return b""

    @property
    def vin(self) -> str:
        return "" if self.chk_no_vin.isChecked() else self.ed_vin.text().strip()


class OdxSignDialog(Dialog):
    """Result: `key_path` for signing the current CodeFlash as an ODX application."""

    def __init__(self, key_path: Path | None = None, parent: QWidget | None = None) -> None:
        super().__init__(
            parent,
            tr("ui.dialog.crypto.sign_firmware_odx"),
            tr("ui.dialog.crypto.computes_value_current_codeflash_paste_it_into"),
        )
        self.sel_key = key_selector(private=True, path=key_path)
        self.body.addWidget(self.sel_key)
        self.btn_ok = button(tr("common.sign"), "PrimaryBtn", slot=self.accept)
        self.finish(ok=self.btn_ok)
        self.sel_key.file_changed.connect(lambda _d: self._sync())
        self._sync()

    def _sync(self) -> None:
        self.btn_ok.setEnabled(self.sel_key.is_valid_selection())

    @property
    def key_path(self) -> Path | None:
        return self.sel_key.current_path


class MrrFscDialog(Dialog):
    """Issue a signed Bosch MRR SWaP FSC activation string (`11 02` single-FeC or `11 07` multi-FeC) from a private key."""

    def __init__(
        self,
        *,
        vcrn: str = "",
        vin: str = "",
        generation: int = 2,
        key_path: Path | None = None,
        zero_signature: bool = False,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(
            parent,
            tr("ui.dialog.crypto.mrr_issue_swap_fsc_title"),
            tr("ui.dialog.crypto.mrr_issue_swap_fsc_subtitle"),
            width=760,
        )
        self._fecs: list[int] = list(MRR_KNOWN_SWAP_FECS)
        default_checked = {0x10003800} if generation == 1 else {0x10009008, 0x10009103, 0x10009204, 0x10009307}

        self.chk_zero_sig = QCheckBox(tr("ui.dialog.crypto.mrr_zero_signature_mode"))
        self.chk_zero_sig.setChecked(bool(zero_signature))
        self.body.addWidget(self.chk_zero_sig)

        self.sel_key = key_selector(private=True, path=key_path)
        self.body.addWidget(self.sel_key)

        self.btn_preset_gen2 = button(
            tr("ui.dialog.crypto.mrr_preset_gen2_max"),
            "Chip",
            slot=lambda: self._set_checked_set({0x10009008, 0x10009103, 0x10009204, 0x10009307}),
        )
        self.btn_preset_gen1 = button(
            tr("ui.dialog.crypto.mrr_preset_gen1_max"),
            "Chip",
            slot=lambda: self._set_checked_set({0x10003800}),
        )
        self.btn_none = button(tr("common.clear_2"), "Chip", slot=lambda: self._set_checked_set(set()))
        self.body.addLayout(
            row(
                group_label(tr("ui.dialog.crypto.1_swap_fec_features")),
                1,
                self.btn_preset_gen2,
                self.btn_preset_gen1,
                self.btn_none,
            )
        )

        self.tbl = QTableWidget(len(self._fecs), 2)
        self.tbl.setHorizontalHeaderLabels(
            [
                tr("ui.dialog.crypto.fec"),
                tr("ui.dialog.crypto.feature"),
            ]
        )
        self.tbl.verticalHeader().setVisible(False)
        self.tbl.verticalHeader().setDefaultSectionSize(_SWAP_ROW_H)
        self.tbl.setShowGrid(False)
        self.tbl.setAlternatingRowColors(True)
        self.tbl.setWordWrap(False)
        self.tbl.setSelectionMode(QTableWidget.SelectionMode.NoSelection)
        self.tbl.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        hh = self.tbl.horizontalHeader()
        hh.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        hh.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        hh.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)

        for r, code in enumerate(self._fecs):
            it_code = QTableWidgetItem(f"  {code:08X}")
            it_code.setFlags(Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsUserCheckable)
            it_code.setCheckState(Qt.CheckState.Checked if code in default_checked else Qt.CheckState.Unchecked)
            it_code.setFont(mono_font(12, bold=True))

            ru_lbl, en_lbl = mrr_fsid_label(code)
            it_name = QTableWidgetItem(localized(ru_lbl, en_lbl))
            it_name.setFlags(Qt.ItemFlag.ItemIsEnabled)
            self.tbl.setItem(r, 0, it_code)
            self.tbl.setItem(r, 1, it_name)

        self.tbl.setFixedHeight(_SWAP_ROW_H * 9 + 32)
        self.tbl.itemChanged.connect(lambda _it: self._sync())
        self.tbl.cellClicked.connect(self._toggle_row)
        self.body.addWidget(self.tbl)

        self.ed_custom_fecs = QLineEdit()
        self.ed_custom_fecs.setFont(mono_font(12))
        self.ed_custom_fecs.setPlaceholderText(tr("ui.dialog.crypto.mrr_custom_fecs_placeholder"))
        self.body.addLayout(row(QLabel(tr("ui.dialog.crypto.mrr_extra_fec_codes")), self.ed_custom_fecs, 1))

        self.body.addWidget(group_label(tr("ui.dialog.crypto.2_ecu_identity")))
        grid = QGridLayout()
        grid.setHorizontalSpacing(10)
        grid.setVerticalSpacing(8)
        grid.setColumnStretch(1, 1)
        grid.setColumnStretch(3, 1)

        self.ed_vcrn = QLineEdit(vcrn.strip().upper())
        self.ed_vcrn.setFont(mono_font(13))
        self.ed_vcrn.setPlaceholderText("0A1B2C3D4E")
        self.ed_vin = QLineEdit(vin.strip().upper())
        self.ed_vin.setFont(mono_font(13))
        self.ed_vin.setPlaceholderText("WVWZZZAUZJW000001")
        grid.addWidget(QLabel("VCRN"), 0, 0)
        grid.addWidget(self.ed_vcrn, 0, 1)
        grid.addWidget(QLabel("VIN"), 0, 2)
        grid.addWidget(self.ed_vin, 0, 3)
        self.body.addLayout(grid)

        self.chk_no_vin = QCheckBox(tr("ui.dialog.crypto.no_vin_binding"))
        self.chk_no_vin.setChecked(not bool(vin.strip()))
        self.body.addWidget(self.chk_no_vin)
        self.lbl_format_hint = hint()
        self.body.addWidget(self.lbl_format_hint)

        self.btn_ok = button(tr("common.sign"), "PrimaryBtn", slot=self.accept)
        self.finish(ok=self.btn_ok)

        self.sel_key.file_changed.connect(lambda _d: self._sync())
        self.chk_zero_sig.toggled.connect(lambda _c: self._sync())
        self.chk_no_vin.toggled.connect(lambda _c: self._sync())
        for ed in (self.ed_vcrn, self.ed_vin, self.ed_custom_fecs):
            ed.textChanged.connect(lambda _t: self._sync())
        self._sync()

    def _toggle_row(self, r: int, c: int) -> None:
        if c != 0:
            it = self.tbl.item(r, 0)
            it.setCheckState(
                Qt.CheckState.Unchecked if it.checkState() == Qt.CheckState.Checked else Qt.CheckState.Checked
            )

    def _set_checked_set(self, wanted: set[int]) -> None:
        self.tbl.blockSignals(True)
        try:
            for r, code in enumerate(self._fecs):
                self.tbl.item(r, 0).setCheckState(
                    Qt.CheckState.Checked if code in wanted else Qt.CheckState.Unchecked
                )
        finally:
            self.tbl.blockSignals(False)
        self._sync()

    @property
    def key_path(self) -> Path | None:
        return self.sel_key.current_path

    @property
    def zero_signature(self) -> bool:
        return bool(self.chk_zero_sig.isChecked())

    def _parse_custom_fecs(self) -> tuple[bool, list[int]]:
        raw = self.ed_custom_fecs.text().strip()
        if not raw:
            return True, []
        out: list[int] = []
        for tok in raw.replace(",", " ").replace(";", " ").split():
            clean = tok.strip().removeprefix("0x").removeprefix("0X")
            if not clean or len(clean) > 8 or not all(c in "0123456789abcdefABCDEF" for c in clean):
                return False, []
            out.append(int(clean, 16))
        return True, out

    @property
    def selected_fecs(self) -> list[int]:
        codes: list[int] = [
            code
            for r, code in enumerate(self._fecs)
            if self.tbl.item(r, 0).checkState() == Qt.CheckState.Checked
        ]
        ok, extra = self._parse_custom_fecs()
        if ok:
            for c in extra:
                if c not in codes:
                    codes.append(c)
        return codes

    @property
    def vcrn(self) -> bytes:
        cleaned = "".join(self.ed_vcrn.text().split()).removeprefix("0x").removeprefix("0X")
        try:
            return bytes.fromhex(cleaned)
        except ValueError:
            return b""

    @property
    def vin(self) -> str:
        return "" if self.chk_no_vin.isChecked() else self.ed_vin.text().strip().upper()

    def _vin_valid(self) -> bool:
        v = self.vin
        if not v:
            return True
        return len(v) == 17 and all(0x20 <= ord(ch) <= 0x7E for ch in v)

    def _sync(self) -> None:
        zero_sig = self.zero_signature
        self.sel_key.setEnabled(not zero_sig)
        self.btn_ok.setText(tr("ui.dialog.crypto.generate_fsc_zero_btn") if zero_sig else tr("common.sign"))
        self.ed_vin.setEnabled(not self.chk_no_vin.isChecked())
        custom_ok, _ = self._parse_custom_fecs()
        fecs = self.selected_fecs
        if len(fecs) == 1:
            self.lbl_format_hint.setText(
                tr("ui.dialog.crypto.mrr_fsc_format_single_1102", fec=f"{fecs[0]:08X}")
            )
        elif len(fecs) > 1:
            self.lbl_format_hint.setText(
                tr("ui.dialog.crypto.mrr_fsc_format_multi_1107", count=len(fecs), byte_len=35 + 4 * len(fecs) + 128)
            )
        else:
            self.lbl_format_hint.setText(tr("ui.dialog.crypto.mrr_fsc_select_at_least_one"))
        ok = (
            (zero_sig or self.sel_key.is_valid_selection())
            and custom_ok
            and 1 <= len(fecs) <= 55
            and len(self.vcrn) == 5
            and self._vin_valid()
        )
        self.btn_ok.setEnabled(ok)
