"""Reusable form and readout widgets for ARS4B pages."""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING, Any

from PySide6.QtCore import Qt, QUrl
from PySide6.QtGui import QDesktopServices, QGuiApplication
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)

from contitool.gui import theme
from contitool.gui.theme import mono_font, set_tone
from contitool.gui.widgets.page import Section, group_label, status_readout
from contitool.i18n import tr

if TYPE_CHECKING:
    from contitool.gui.screens.ars4b import Ars4bScreen


def compact_section(title: str, desc: str = "") -> Section:
    sec = Section()
    sec.set_text(title, desc)
    sec.lbl_title.setWordWrap(True)
    sec.lbl_title.setMinimumWidth(0)
    sec.head.setStretch(0, 1)
    sec.head.setStretch(1, 0)
    sec.head.setContentsMargins(16, 10, 16, 2)
    sec.body.setContentsMargins(16, 4, 16, 12)
    sec.body.setSpacing(9)
    return sec


def kv_cell(label_txt: str, val_txt: str, *, mono: bool = True, tone: str = "") -> QWidget:
    cell = QWidget()
    lay = QVBoxLayout(cell)
    lay.setContentsMargins(0, 0, 0, 0)
    lay.setSpacing(2)
    lk = group_label(label_txt)
    lk.setWordWrap(True)
    lv = QLabel(val_txt or "—")
    if mono:
        lv.setFont(mono_font(12, bold=(tone in ("ok", "warn", "err"))))
    lv.setWordWrap(True)
    lv.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
    if tone:
        set_tone(lv, tone)
    lay.addWidget(lk)
    lay.addWidget(lv)
    return cell


def bind_hex_validator(ed: QLineEdit, badge: QLabel, expected_bytes: int, *, allow_empty: bool = True) -> None:
    def _check(txt: str) -> None:
        raw = "".join(txt.split()).replace("0x", "").replace("0X", "")
        if not raw:
            set_tone(ed, "")
            badge.setText(tr("common.auto_empty") if allow_empty else f"0/{expected_bytes * 2}")
            set_tone(badge, "muted" if allow_empty else "err")
            if badge.parent() is not None:
                badge.setVisible(True)
            return
        hex_ok = all(c in "0123456789abcdefABCDEF" for c in raw)
        exact = hex_ok and len(raw) == expected_bytes * 2
        set_tone(ed, "" if exact else "err")
        badge.setText(
            f"{len(raw) // 2}/{expected_bytes} B" if len(raw) % 2 == 0 else f"{len(raw)}/{expected_bytes * 2}"
        )
        set_tone(badge, "ok" if exact else "err")
        if badge.parent() is not None:
            badge.setVisible(True)

    ed.textChanged.connect(_check)
    _check(ed.text())


def build_swap_table(decoded_rows: list[dict[str, Any]]) -> QFrame:
    wrap = QFrame()
    wrap.setObjectName("ResultStrip")
    tlay = QVBoxLayout(wrap)
    tlay.setContentsMargins(0, 4, 0, 4)
    tlay.setSpacing(0)

    hdr = QFrame()
    hdr.setObjectName("TableHead")
    hl = QHBoxLayout(hdr)
    hl.setContentsMargins(14, 5, 14, 6)
    hl.setSpacing(12)
    for h_txt, stretch, fix_w in (
        (tr("ui.ars4b.fields.fec_code"), 0, 96),
        (tr("common.status"), 0, 108),
        (tr("ui.ars4b.fields.radar_feature_swap"), 1, 0),
    ):
        lbl_h = group_label(h_txt)
        if fix_w:
            lbl_h.setFixedWidth(fix_w)
        hl.addWidget(lbl_h, stretch)
    tlay.addWidget(hdr)

    for idx, row in enumerate(decoded_rows):
        rf = QFrame()
        rf.setObjectName("TableRow")
        if idx == len(decoded_rows) - 1:
            rf.setProperty("last", True)
        rl = QHBoxLayout(rf)
        rl.setContentsMargins(14, 7, 14, 7)
        rl.setSpacing(12)

        active = bool(row.get("licensed") and int(row.get("level") or 0) > 0)
        lbl_code = QLabel(str(row.get("code") or "—"))
        lbl_code.setFont(mono_font(12, bold=active))
        lbl_code.setFixedWidth(96)
        set_tone(lbl_code, "ok" if active else "muted")

        badge = status_readout(str(row.get("status_text") or "—"), "ok" if active else "muted")
        badge.setFixedWidth(108)
        badge.setAlignment(Qt.AlignmentFlag.AlignCenter)

        lbl_desc = QLabel(
            f"<b>{row.get('label', '—')}</b><br><span style='color:{theme.TEXT_MUTED};'>{row.get('group_title', '')}</span>"
        )
        lbl_desc.setTextFormat(Qt.TextFormat.RichText)
        lbl_desc.setWordWrap(True)
        lbl_desc.setMinimumWidth(0)
        lbl_desc.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)

        rl.addWidget(lbl_code, 0, Qt.AlignmentFlag.AlignVCenter)
        rl.addWidget(badge, 0, Qt.AlignmentFlag.AlignVCenter)
        rl.addWidget(lbl_desc, 1)
        tlay.addWidget(rf)
    return wrap


def copy_text(screen: Ars4bScreen, value: str, label: str) -> None:
    cleaned = value.strip()
    if not cleaned or cleaned == "—":
        return
    cb = QGuiApplication.clipboard()
    if cb is not None:
        cb.setText(cleaned)
        screen.note.emit(tr("ui.ars4b.fields.copied_clipboard_label", label=label))


def open_folder_on_disk(folder: Path) -> None:
    if folder.exists():
        QDesktopServices.openUrl(QUrl.fromLocalFile(str(folder)))
