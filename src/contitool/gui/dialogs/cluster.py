"""Standalone file and fault dialogs for both cluster families."""

from __future__ import annotations

import contextlib
from collections.abc import Callable
from pathlib import Path
from typing import Any

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QGuiApplication
from PySide6.QtWidgets import (
    QComboBox,
    QFileDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QSizePolicy,
    QWidget,
)
from shiboken6 import isValid as _qt_valid

from contitool.gui.diagnostics import display_fault
from contitool.gui.dialogs.crypto import key_selector
from contitool.gui.theme import mono_font, set_tone
from contitool.gui.widgets.page import Callout, Dialog, Section, button
from contitool.i18n import localized, source_pair, tr


class _FpkeOdxSignDialog(Dialog):
    """Dialog for signing an FPK_E ODX `<FLASHDATA>` block (`SHA-1(BE32(addr) || BE32(usize) || data)`, RSA-1024 `e = 3`)."""

    _ADDR_PRESETS: tuple[tuple[str, str, int | None], ...] = (
        ("RH850 Application SW_2 (0x00070000)", "RH850 Application SW_2 (0x00070000)", 0x00070000),
        ("FD_01 Erase/Prog Routine (0x000000F0)", "FD_01 Erase/Prog Routine (0x000000F0)", 0x000000F0),
        (*source_pair("labels.dialog.cluster.custom_address_manual_input"), None),
    )

    def __init__(
        self,
        key_path: Path | None = None,
        default_dir: Path | None = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(
            parent,
            tr("ui.dialog.cluster.sign_fpk_e_firmware_block_odx"),
            tr("ui.dialog.cluster.computes_rsa_1024_e_3_sha_1"),
            width=620,
        )
        self._default_dir = default_dir or Path.home()
        self._data_path: Path | None = None

        self.sel_key = key_selector(private=True, path=key_path)
        self.body.addWidget(self.sel_key)

        grid = QGridLayout()
        grid.setHorizontalSpacing(10)
        grid.setVerticalSpacing(8)

        lbl_data = QLabel(tr("ui.dialog.cluster.block_bin"))
        lbl_data.setObjectName("FieldKey")
        self.ed_data = QLineEdit()
        self.ed_data.setReadOnly(True)
        self.ed_data.setPlaceholderText(tr("ui.dialog.cluster.select_binary_datablock_file"))
        self.ed_data.setFont(mono_font(11))
        btn_browse = button(tr("ui.dialog.cluster.browse"), "InlineBtn", slot=self._pick_data)
        grid.addWidget(lbl_data, 0, 0)
        grid.addWidget(self.ed_data, 0, 1)
        grid.addWidget(btn_browse, 0, 2)

        lbl_preset = QLabel(tr("ui.dialog.cluster.address_preset"))
        lbl_preset.setObjectName("FieldKey")
        self.cmb_preset = QComboBox()
        for ru_lbl, en_lbl, addr in self._ADDR_PRESETS:
            self.cmb_preset.addItem(localized(ru_lbl, en_lbl), addr)
        self.cmb_preset.currentIndexChanged.connect(self._on_preset)
        grid.addWidget(lbl_preset, 1, 0)
        grid.addWidget(self.cmb_preset, 1, 1, 1, 2)

        lbl_addr = QLabel("SOURCE-START-ADDRESS")
        lbl_addr.setObjectName("FieldKey")
        self.ed_addr = QLineEdit("0x00070000")
        self.ed_addr.setFont(mono_font(11))
        self.ed_addr.textChanged.connect(self._sync)
        grid.addWidget(lbl_addr, 2, 0)
        grid.addWidget(self.ed_addr, 2, 1, 1, 2)

        lbl_usize = QLabel("UNCOMPRESSED-SIZE")
        lbl_usize.setObjectName("FieldKey")
        self.ed_usize = QLineEdit()
        self.ed_usize.setFont(mono_font(11))
        self.ed_usize.setPlaceholderText(
            tr("ui.dialog.cluster.auto_filled_file_size_dec_0xhex")
        )
        self.ed_usize.textChanged.connect(self._sync)
        grid.addWidget(lbl_usize, 3, 0)
        grid.addWidget(self.ed_usize, 3, 1, 1, 2)

        grid.setColumnStretch(1, 1)
        self.body.addLayout(grid)

        self.btn_ok = button(tr("common.sign"), "PrimaryBtn", slot=self.accept)
        self.finish(ok=self.btn_ok)
        self.sel_key.file_changed.connect(lambda _d: self._sync())
        self._sync()

    def _pick_data(self) -> None:
        picked, _ = QFileDialog.getOpenFileName(
            self,
            tr("ui.dialog.cluster.select_binary_file"),
            str(self._default_dir),
            "Binary (*.bin);;All files (*)",
        )
        if not picked:
            return
        p = Path(picked)
        self._data_path = p
        self._default_dir = p.parent
        self.ed_data.setText(str(p))
        with contextlib.suppress(OSError):
            sz = p.stat().st_size
            if sz > 0:
                self.ed_usize.setText(f"0x{sz:X}")
        self._sync()

    def _on_preset(self, idx: int) -> None:
        val = self.cmb_preset.itemData(idx)
        if isinstance(val, int):
            self.ed_addr.setText(f"0x{val:08X}")
        self._sync()

    @staticmethod
    def _parse_u32(text: str, *, allow_zero: bool) -> int | None:
        s = text.strip()
        if not s:
            return None
        try:
            v = int(s, 0)
        except ValueError:
            return None
        low = 0 if allow_zero else 1
        return v if low <= v <= 0xFFFFFFFF else None

    def _sync(self) -> None:
        ok = (
            self.sel_key.is_valid_selection()
            and self._data_path is not None
            and self._data_path.is_file()
            and self.source_start_address is not None
            and self.uncompressed_size is not None
        )
        self.btn_ok.setEnabled(ok)

    @property
    def key_path(self) -> Path | None:
        return self.sel_key.current_path

    @property
    def data_path(self) -> Path | None:
        return self._data_path

    @property
    def source_start_address(self) -> int | None:
        return self._parse_u32(self.ed_addr.text(), allow_zero=True)

    @property
    def uncompressed_size(self) -> int | None:
        return self._parse_u32(self.ed_usize.text(), allow_zero=False)


class FpkeDtcDialog(Dialog):
    """Structured human-readable trouble-code viewer for Continental FPK_E instrument clusters."""

    cleared = Signal(str)

    def __init__(
        self,
        dtcs: list[dict[str, Any]],
        *,
        part_number: str = "83A920700E",
        family: str = "fpke",
        clear_callback: Callable[[], str | None] | None = None,
        reset_b2000_callback: Callable[[], str | None] | None = None,
        parent: QWidget | None = None,
    ) -> None:
        rows = [display_fault(item, family) for item in dtcs]
        active = [d for d in rows if d.get("active")]
        stored = [d for d in rows if not d.get("active")]
        subtitle = tr(
            "ui.dialog.cluster.part_number_active_active_count_stored_stored",
            part_number=part_number,
            active_count=len(active),
            stored_count=len(stored),
        )
        super().__init__(parent, tr("common.fault_codes"), subtitle, width=720)
        self._part_number = part_number
        self._family = family
        self._dtcs = rows
        self._clear_callback = clear_callback
        self._reset_b2000_callback = reset_b2000_callback
        self._scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.body.setContentsMargins(22, 16, 22, 14)
        self.body.setSpacing(10)

        self._partial_banner = Callout("warn")
        self._partial_banner.setVisible(False)
        self.body.addWidget(self._partial_banner)
        self._groups_widgets: list[QWidget] = []
        self._populate_dtc_groups(active, stored)

        btn_copy = button(tr("common.copy"), slot=self._copy_all)
        left_btns: list[QWidget] = [btn_copy]
        if clear_callback is not None:
            self.btn_clear = button(tr("common.clear_fault_codes"), "DangerBtn", slot=self._on_clear)
            left_btns.append(self.btn_clear)
        has_b2000 = any(
            str(d.get("display") or "").upper().startswith("B2000")
            or str(d.get("code") or "").upper().startswith("0XA0")
            or str(d.get("code") or "").upper() == "0X0100E4"
            for d in rows
        )
        if reset_b2000_callback is not None and has_b2000:
            self.btn_reset_b2000 = button(
                tr("ui.dialog.cluster.reset_b2000_fdff"),
                "PrimaryBtn",
                slot=self._on_reset_b2000,
            )
            left_btns.append(self.btn_reset_b2000)
        self.finish(*left_btns, cancel_text=tr("common.close"))
        self.resize(740, min(580, max(340, self.height() + 8)))
        self._fit_screen()

    @staticmethod
    def _build_dtc_group(title: str, items: list[dict[str, Any]], *, is_active: bool) -> QWidget:
        sec = Section()
        sec.head.setContentsMargins(16, 10, 16, 4)
        sec.body.setContentsMargins(0, 2, 0, 8)
        sec.body.setSpacing(0)
        sec.set_text(title)

        for idx, item in enumerate(items):
            row_f = QFrame()
            row_f.setObjectName("TableRow")
            if idx == len(items) - 1:
                row_f.setProperty("last", True)
            rl = QHBoxLayout(row_f)
            rl.setContentsMargins(16, 7, 16, 7)
            rl.setSpacing(12)

            lbl_code = QLabel(str(item.get("display") or item.get("code") or "—"))
            lbl_code.setFont(mono_font(12, bold=True))
            lbl_code.setFixedWidth(78)
            lbl_code.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            set_tone(lbl_code, "warn" if is_active else "muted")

            lbl_desc = QLabel(str(item.get("description") or "—"))
            lbl_desc.setWordWrap(True)
            lbl_desc.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
            lbl_desc.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)

            raw_code = str(item.get("code") or "").replace("0x", "")
            st_lbl = QLabel(raw_code)
            st_lbl.setFont(mono_font(11))
            set_tone(st_lbl, "muted")
            if item.get("status_text"):
                row_f.setToolTip(f"{item['status_text']} ({item.get('code', '')})")

            rl.addWidget(lbl_code, 0, Qt.AlignmentFlag.AlignTop)
            rl.addWidget(lbl_desc, 1)
            rl.addWidget(st_lbl, 0, Qt.AlignmentFlag.AlignTop)
            sec.body.addWidget(row_f)
        return sec

    def format_plain_text(self) -> str:
        lines: list[str] = []
        for d in self._dtcs:
            tag = tr("common.active_2") if d.get("active") else tr("common.stored_2")
            disp = d.get("display") or d.get("code") or "—"
            desc = d.get("description") or ""
            lines.append(f"[{tag}] {disp} ({d.get('code', '')}) — {desc}")
        return "\n".join(lines)

    def _copy_all(self) -> None:
        cb = QGuiApplication.clipboard()
        if cb is not None:
            cb.setText(self.format_plain_text())

    def _populate_dtc_groups(self, active: list[dict[str, Any]], stored: list[dict[str, Any]]) -> None:
        for w in self._groups_widgets:
            self.body.removeWidget(w)
            w.deleteLater()
        self._groups_widgets.clear()
        if active:
            w_act = self._build_dtc_group(
                tr("ui.dialog.cluster.active_fault_present_now"),
                active,
                is_active=True,
            )
            self.body.addWidget(w_act)
            self._groups_widgets.append(w_act)
        if stored:
            w_sto = self._build_dtc_group(
                tr("ui.dialog.cluster.stored_fault_occurred_earlier"),
                stored,
                is_active=False,
            )
            self.body.addWidget(w_sto)
            self._groups_widgets.append(w_sto)

    def show_partial_result(self, summary: str, dtcs: list[dict[str, Any]]) -> None:
        self.reset_clear_button()
        if not _qt_valid(self):
            return
        if summary and _qt_valid(self._partial_banner):
            self._partial_banner.label.setText(summary)
            self._partial_banner.setVisible(True)
        rows = [display_fault(item, self._family) for item in dtcs]
        self._dtcs = rows
        active = [d for d in rows if d.get("active")]
        stored = [d for d in rows if not d.get("active")]
        self._populate_dtc_groups(active, stored)

    def finish_clear(self, msg: str) -> None:
        if _qt_valid(self) and msg:
            self.cleared.emit(msg)
            self.accept()

    def reset_clear_button(self) -> None:
        if _qt_valid(self) and hasattr(self, "btn_clear") and _qt_valid(self.btn_clear):
            self.btn_clear.setEnabled(True)
        if _qt_valid(self) and hasattr(self, "btn_reset_b2000") and _qt_valid(self.btn_reset_b2000):
            self.btn_reset_b2000.setEnabled(True)

    def _disable_action_buttons(self) -> None:
        if hasattr(self, "btn_clear") and _qt_valid(self.btn_clear):
            self.btn_clear.setEnabled(False)
        if hasattr(self, "btn_reset_b2000") and _qt_valid(self.btn_reset_b2000):
            self.btn_reset_b2000.setEnabled(False)

    def _on_clear(self) -> None:
        if self._clear_callback is None:
            return
        self._disable_action_buttons()
        msg = self._clear_callback()
        if msg:
            self.finish_clear(msg)

    def _on_reset_b2000(self) -> None:
        if self._reset_b2000_callback is None:
            return
        self._disable_action_buttons()
        msg = self._reset_b2000_callback()
        if msg:
            self.finish_clear(msg)
