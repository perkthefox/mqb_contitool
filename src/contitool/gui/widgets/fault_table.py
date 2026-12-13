"""Shared, selectable fault list for radar and central electrics workspaces."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QFrame, QHBoxLayout, QLabel, QSizePolicy, QVBoxLayout

from contitool.gui.diagnostics import display_fault
from contitool.gui.theme import mono_font, set_tone
from contitool.gui.widgets.page import group_label, hint, status_readout
from contitool.i18n import tr

_CODE_WIDTH = 86
_RAW_WIDTH = 76
_STATUS_WIDTH = 126


def fault_summary(records: Sequence[Mapping[str, Any]]) -> QLabel:
    active = sum(1 for row in records if row.get("active"))
    summary = tr(
        "ui.ars4b.diagnostics.found_dtcs_count_n_active_active_n",
        dtcs_count=len(records),
        n_active=active,
        n_stored=len(records) - active,
    )
    return status_readout(summary, "err" if active else "warn")


def _header(description: str) -> QFrame:
    header = QFrame()
    header.setObjectName("TableHead")
    layout = QHBoxLayout(header)
    layout.setContentsMargins(14, 5, 14, 6)
    layout.setSpacing(12)
    for title, width in (
        (tr("common.odis_code"), _CODE_WIDTH),
        (tr("common.uds"), _RAW_WIDTH),
        (tr("common.status"), _STATUS_WIDTH),
    ):
        label = group_label(title)
        label.setWordWrap(True)
        label.setFixedWidth(width)
        layout.addWidget(label)
    caption = group_label(description)
    caption.setWordWrap(True)
    layout.addWidget(caption, 1)
    return header


def _code(text: str, width: int, *, primary: bool) -> QLabel:
    label = QLabel(text)
    label.setTextFormat(Qt.TextFormat.PlainText)
    label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
    label.setFont(mono_font(12 if primary else 11, bold=primary))
    label.setWordWrap(True)
    label.setFixedWidth(width)
    return label


def _row(item: dict[str, Any], *, highlighted: frozenset[str], inline_status: bool) -> QFrame:
    row = QFrame()
    row.setObjectName("TableRow")
    layout = QHBoxLayout(row)
    layout.setContentsMargins(14, 8, 14, 8)
    layout.setSpacing(12)
    align = Qt.AlignmentFlag.AlignTop if inline_status else Qt.AlignmentFlag.AlignVCenter
    active = bool(item.get("active"))
    tone = "err" if active else "warn"

    raw = str(item.get("code") or item.get("code_hex") or "")
    display = str(item.get("display") or raw or "—")
    code = _code(display, _CODE_WIDTH, primary=True)
    if display in highlighted:
        set_tone(code, tone)
    layout.addWidget(code, 0, align)
    uds = _code(raw, _RAW_WIDTH, primary=False)
    set_tone(uds, "muted")
    layout.addWidget(uds, 0, align)

    byte = str(item.get("status") or item.get("status_hex") or "")
    detail = str(item.get("status_text") or "")
    state = tr("common.active") if active else tr("common.stored")
    badge = status_readout(f"{state} · {byte}" if byte else state, tone)
    badge.setFixedWidth(_STATUS_WIDTH)
    badge.setAlignment(Qt.AlignmentFlag.AlignCenter)
    badge.setToolTip(detail)
    layout.addWidget(badge, 0, align)

    description = QVBoxLayout()
    description.setSpacing(2)
    message = QLabel(str(item.get("description") or "—"))
    message.setTextFormat(Qt.TextFormat.PlainText)
    message.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
    message.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
    message.setWordWrap(True)
    description.addWidget(message)
    if detail and inline_status:
        description.addWidget(hint(detail))
    layout.addLayout(description, 1)
    return row


def fault_table(
    records: Sequence[Mapping[str, Any]],
    family: str,
    *,
    highlighted: frozenset[str] = frozenset(),
    inline_status: bool = True,
) -> QFrame:
    table = QFrame()
    table.setObjectName("ResultStrip")
    layout = QVBoxLayout(table)
    layout.setContentsMargins(0, 4, 0, 4)
    layout.setSpacing(0)
    title = tr("ui.ars4b.diagnostics.odis_description") if family == "ars4b" else tr("common.description")
    layout.addWidget(_header(title))
    for index, record in enumerate(records):
        row = _row(display_fault(record, family), highlighted=highlighted, inline_status=inline_status)
        if index == len(records) - 1:
            row.setProperty("last", True)
        layout.addWidget(row)
    return table
