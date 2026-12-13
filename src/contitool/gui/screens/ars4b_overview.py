"""Read-only ARS4B summary. The draft settings never supply the observed values."""

from __future__ import annotations

from typing import Any

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)

from contitool.core.ars4b import ars4b_describe_patched_swap, ars4b_describe_swap_table
from contitool.gui import icons, theme
from contitool.gui.widgets.page import Callout, Section, hint, status_readout
from contitool.i18n import tr


def protection_badge(state: dict[str, Any]) -> QLabel:
    active = state.get("cp_active")
    if active is True:
        return status_readout(tr("common.cp_active"), "err")
    if active is False or state.get("cp_counter") is not None:
        return status_readout(tr("common.ok_2"), "ok")
    return status_readout(tr("common.not_read_3"), "muted")


def _firmware_summary(patch: dict[str, Any], *, locked: bool) -> str:
    if patch.get("swap_legacy_caller"):
        groups = ", ".join(map(str, patch.get("swap_legacy_groups") or []))
        return tr("ui.ars4b_overview.legacy_swap") + (f" ({groups})" if groups else "")
    if patch.get("swap_patched"):
        values = ", ".join(map(str, patch.get("swap_groups") or []))
        name = "CP OFF + SWaP" if patch.get("cp_patched") else "SWaP"
        return name + (f" ({values})" if values else "")
    if patch.get("cp_patched"):
        return tr("common.cp_off_only")
    if not patch:
        return tr("ui.ars4b_overview.factory_51cc") if locked else tr("ui.ars4b_overview.not_checked")
    changed = int(patch.get("patched_sites") or 0)
    if not changed:
        return tr("ui.ars4b_overview.factory")
    total = patch.get("total_sites", 8)
    return tr("ui.ars4b_overview.partial_patch_changed_total", changed=changed, total=total)


def _enabled(row: dict[str, Any]) -> bool:
    return bool(row.get("licensed") and int(row.get("level") or 0) > 0)


def _feature_row(entry: dict[str, Any], *, last: bool) -> QFrame:
    """Keep the full description and identifier readable at laptop widths."""
    active = _enabled(entry)
    code = str(entry.get("code") or "—")
    label = str(entry.get("label") or "—")
    status = str(entry.get("status_text") or "")
    group = str(entry.get("group_title") or "")
    if not active and group and (not entry.get("level") or label == "—"):
        label = group.removesuffix(f" ({code})")
    line = QFrame()
    line.setAccessibleName(f"{label} · {code} · {status}")
    line.setObjectName("TableRow")
    line.setProperty("last", last)
    line.setToolTip("\n".join(filter(None, (group, status))))
    layout = QHBoxLayout(line)
    layout.setContentsMargins(0, 11, 0, 11)
    layout.setSpacing(12)
    mark = QLabel()
    mark.setFixedWidth(18)
    mark.setAlignment(Qt.AlignmentFlag.AlignCenter)
    if active:
        mark.setPixmap(icons.pixmap("check", theme.OK, 17))
    else:
        mark.setText("—")
        theme.set_tone(mark, "muted")
    mark.setAccessibleName(status)
    layout.addWidget(mark)
    text = QLabel()
    text.setTextFormat(Qt.TextFormat.PlainText)
    text.setText(label)
    text.setWordWrap(True)
    text.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
    text.setAccessibleDescription("\n".join(filter(None, (group, status))))
    if not active:
        theme.set_tone(text, "muted")
    layout.addWidget(text, 1)
    if not active and status:
        detail = hint(status)
        detail.setWordWrap(detail.fontMetrics().horizontalAdvance(status) > 140)
        detail.setMaximumWidth(150)
        layout.addWidget(detail)
    value = QLabel(code)
    value.setTextFormat(Qt.TextFormat.PlainText)
    value.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
    value.setFont(theme.mono_font(12))
    theme.set_tone(value, "muted")
    layout.addWidget(value)
    return line


def _feature_list(rows: list[dict[str, Any]], *, firmware: bool, offline: bool) -> Section:
    section = Section()
    if not rows:
        section.set_text(
            tr("ui.ars4b_overview.radar_features"),
            tr("ui.ars4b_overview.report_has_no_radar_feature_data")
            if offline
            else tr("ui.ars4b_overview.radar_features_have_not_been_read_yet"),
        )
        return section

    section.set_text(
        tr("ui.ars4b_overview.features_firmware")
        if firmware
        else tr("ui.ars4b_overview.features_radar_memory")
    )
    count = sum(map(_enabled, rows))
    total = len(rows)
    summary = tr("ui.ars4b_overview.count_total", count=count, total=total)
    if not firmware:
        summary = tr("ui.ars4b_overview.count_total_active", count=count, total=total)
    count_label = hint(summary)
    count_label.setWordWrap(False)
    section.lbl_title.setWordWrap(False)
    section.head.setStretch(0, 0)
    section.head.addWidget(count_label)
    section.head.addStretch(1)
    section.head.addWidget(hint(tr("ui.ars4b_overview.fec_code")))
    section.body.setSpacing(0)
    section.body.setContentsMargins(18, 5, 18, 5)
    for index, entry in enumerate(rows):
        section.body.addWidget(_feature_row(entry, last=index == len(rows) - 1))
    return section


def _details(
    state: dict[str, Any], patch: dict[str, Any], live: list[dict[str, Any]], version: str
) -> Section:
    section = Section()
    section.set_text(tr("ui.ars4b_overview.technical_details"))
    if version:
        section.head.addWidget(hint(tr("ui.ars4b_overview.sw_version", version=version)))

    counter = state.get("cp_counter")
    active = [str(row["code"]) for row in live if _enabled(row)]
    live_codes = ", ".join(active) or (
        tr("ui.ars4b_overview.none_active") if live else tr("common.not_read_3")
    )
    if counter is not None:
        cp = (tr("ui.ars4b_overview.cp_counter"), str(counter))
    else:
        status = tr("common.not_read_3")
        if state.get("cp_active") is not None:
            status = "U110100" if state["cp_active"] else tr("ui.ars4b_overview.ok_uds")
        cp = (tr("ui.ars4b_overview.cp_status"), status)
    fields = [
        cp,
        ("Code Flash", _firmware_summary(patch, locked=bool(state.get("xcp_gate_locked")))),
        (tr("ui.ars4b_overview.active_fecs_ram_3c00"), live_codes),
    ]
    grid = QGridLayout()
    grid.setHorizontalSpacing(22)
    grid.setVerticalSpacing(9)
    grid.setColumnStretch(1, 1)
    for index, (caption, value) in enumerate(fields):
        key = hint(caption)
        key.setWordWrap(False)
        grid.addWidget(key, index, 0)
        data = QLabel()
        data.setTextFormat(Qt.TextFormat.PlainText)
        data.setFont(theme.mono_font(12))
        data.setWordWrap(True)
        data.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        data.setText(value)
        grid.addWidget(data, index, 1)
    section.body.addLayout(grid)
    return section


class RadarOverview(QWidget):
    """Separate the firmware's feature list from the response read from the unit."""

    def __init__(self, state: dict[str, Any], *, version: str, offline: bool) -> None:
        super().__init__()
        live = ars4b_describe_swap_table(state.get("swap_table") or [])
        patch = state.get("code_flash_patch")
        patch = patch if isinstance(patch, dict) else {}
        firmware = []
        if patch.get("swap_patched"):
            firmware = patch.get("swap_rows") or ars4b_describe_patched_swap(patch.get("swap_groups") or [])

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(12)
        self.features = _feature_list(firmware or live, firmware=bool(firmware), offline=offline)
        self.details = _details(state, patch, live, version)
        layout.addWidget(self.features)
        if firmware and live:
            expected = {row.get("code") for row in firmware if _enabled(row)}
            observed = {row.get("code") for row in live if _enabled(row)}
            if expected != observed:
                notice = Callout("warn")
                notice.label.setText(tr("ui.ars4b_overview.codes_read_radar_memory_differ_firmware_see"))
                layout.addWidget(notice)
        layout.addWidget(self.details)
