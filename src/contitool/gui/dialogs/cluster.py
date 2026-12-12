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

from contitool.gui.dialogs.crypto import key_selector
from contitool.gui.theme import mono_font, set_tone
from contitool.gui.widgets.page import Dialog, Section, button
from contitool.i18n import tr


class _FpkeOdxSignDialog(Dialog):
    """Dialog for signing an FPK_E ODX `<FLASHDATA>` block (`SHA-1(BE32(addr) || BE32(usize) || data)`, RSA-1024 `e = 3`)."""

    _ADDR_PRESETS: tuple[tuple[str, str, int | None], ...] = (
        ("RH850 Application SW_2 (0x00070000)", "RH850 Application SW_2 (0x00070000)", 0x00070000),
        ("FD_01 Erase/Prog Routine (0x000000F0)", "FD_01 Erase/Prog Routine (0x000000F0)", 0x000000F0),
        ("Произвольный адрес (ввести вручную)", "Custom address (manual input)", None),
    )

    def __init__(
        self,
        key_path: Path | None = None,
        default_dir: Path | None = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(
            parent,
            tr("Подписать блок прошивки FPK_E для ODX", "Sign FPK_E firmware block for ODX"),
            tr(
                "Вычисляет <FW-SIGNATURE> (RSA-1024, e=3, SHA-1) для блока <FLASHDATA> процессора RH850 под ваш ключ .FBL_RSAKEY.",
                "Computes <FW-SIGNATURE> (RSA-1024, e=3, SHA-1) for an RH850 <FLASHDATA> block under your .FBL_RSAKEY.",
            ),
            width=620,
        )
        self._default_dir = default_dir or Path.home()
        self._data_path: Path | None = None

        self.sel_key = key_selector(private=True, path=key_path)
        self.body.addWidget(self.sel_key)

        grid = QGridLayout()
        grid.setHorizontalSpacing(10)
        grid.setVerticalSpacing(8)

        lbl_data = QLabel(tr("Блок <FLASHDATA> (.bin)", "<FLASHDATA> block (.bin)"))
        lbl_data.setObjectName("FieldKey")
        self.ed_data = QLineEdit()
        self.ed_data.setReadOnly(True)
        self.ed_data.setPlaceholderText(tr("Выберите бинарный файл блока данных…", "Select binary datablock file…"))
        self.ed_data.setFont(mono_font(11))
        btn_browse = button(tr("Выбрать…", "Browse…"), "InlineBtn", slot=self._pick_data)
        grid.addWidget(lbl_data, 0, 0)
        grid.addWidget(self.ed_data, 0, 1)
        grid.addWidget(btn_browse, 0, 2)

        lbl_preset = QLabel(tr("Пресет адреса", "Address preset"))
        lbl_preset.setObjectName("FieldKey")
        self.cmb_preset = QComboBox()
        for ru_lbl, en_lbl, addr in self._ADDR_PRESETS:
            self.cmb_preset.addItem(tr(ru_lbl, en_lbl), addr)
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
            tr("Автоматически из размера файла (dec или 0xHEX)", "Auto-filled from file size (dec or 0xHEX)")
        )
        self.ed_usize.textChanged.connect(self._sync)
        grid.addWidget(lbl_usize, 3, 0)
        grid.addWidget(self.ed_usize, 3, 1, 1, 2)

        grid.setColumnStretch(1, 1)
        self.body.addLayout(grid)

        self.btn_ok = button(tr("Подписать", "Sign"), "PrimaryBtn", slot=self.accept)
        self.finish(ok=self.btn_ok)
        self.sel_key.file_changed.connect(lambda _d: self._sync())
        self._sync()

    def _pick_data(self) -> None:
        picked, _ = QFileDialog.getOpenFileName(
            self,
            tr("Выберите бинарный файл блока <FLASHDATA>", "Select <FLASHDATA> binary file"),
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
        clear_callback: Callable[[], str | None] | None = None,
        parent: QWidget | None = None,
    ) -> None:
        active = [d for d in dtcs if d.get("active")]
        stored = [d for d in dtcs if not d.get("active")]
        subtitle = tr(
            f"{part_number} • Активных: {len(active)}, в памяти: {len(stored)}",
            f"{part_number} • Active: {len(active)}, stored: {len(stored)}",
        )
        super().__init__(parent, tr("Ошибки блока", "Fault codes"), subtitle, width=720)
        self._dtcs = list(dtcs)
        self._clear_callback = clear_callback
        self._scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.body.setContentsMargins(22, 16, 22, 14)
        self.body.setSpacing(10)

        if active:
            self.body.addWidget(
                self._build_dtc_group(
                    tr("Активные — неисправность присутствует сейчас", "Active — fault present now"),
                    active,
                    is_active=True,
                )
            )
        if stored:
            self.body.addWidget(
                self._build_dtc_group(
                    tr("Сохранённые — неисправность была ранее", "Stored — fault occurred earlier"),
                    stored,
                    is_active=False,
                )
            )

        btn_copy = button(tr("Копировать", "Copy"), slot=self._copy_all)
        left_btns: list[QWidget] = [btn_copy]
        if clear_callback is not None:
            self.btn_clear = button(tr("Стереть ошибки", "Clear fault codes"), "DangerBtn", slot=self._on_clear)
            left_btns.append(self.btn_clear)
        self.finish(*left_btns, cancel_text=tr("Закрыть", "Close"))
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
            tag = tr("Активна", "Active") if d.get("active") else tr("В памяти", "Stored")
            disp = d.get("display") or d.get("code") or "—"
            desc = d.get("description") or ""
            lines.append(f"[{tag}] {disp} ({d.get('code', '')}) — {desc}")
        return "\n".join(lines)

    def _copy_all(self) -> None:
        cb = QGuiApplication.clipboard()
        if cb is not None:
            cb.setText(self.format_plain_text())

    def finish_clear(self, msg: str) -> None:
        if _qt_valid(self) and msg:
            self.cleared.emit(msg)
            self.accept()

    def reset_clear_button(self) -> None:
        if _qt_valid(self) and hasattr(self, "btn_clear") and _qt_valid(self.btn_clear):
            self.btn_clear.setEnabled(True)

    def _on_clear(self) -> None:
        if self._clear_callback is None:
            return
        if hasattr(self, "btn_clear") and _qt_valid(self.btn_clear):
            self.btn_clear.setEnabled(False)
        msg = self._clear_callback()
        if msg:
            self.finish_clear(msg)
