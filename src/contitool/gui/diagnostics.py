"""Display text for recorded fault codes. Reopening a page never changes the session data."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from contitool.core.dtc import status_text
from contitool.i18n import tr
from contitool.localization.catalog import bundled

RADAR_CP_CODES = frozenset({"U110100", "U110000", "U111400"})


def confirmed_dtcs(result: Mapping[str, Any], field: str = "dtcs") -> list[dict[str, Any]] | None:
    """Keep unknown separate from empty, including legacy reports with [] and a warning."""
    rows = result.get(field)
    if not isinstance(rows, list) or result.get("dtc_warning") or not result.get("ok", True):
        return None
    return list(rows) if all(isinstance(row, dict) for row in rows) else None


def _number(value: object, *, base: int) -> int | None:
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        try:
            return int(value, base)
        except ValueError:
            pass
    return None


def display_fault(record: Mapping[str, Any], family: str) -> dict[str, Any]:
    """Refresh known descriptions and tooltips, retaining vendor text for unknown codes."""
    row = dict(record)
    code = _number(row.get("code_int"), base=16)
    if code is None:
        code = _number(row.get("code_hex") or row.get("code"), base=16)
    if code is not None and 0 <= code <= 0xFFFFFF:
        catalog = "fpke" if family == "kombi" else family
        key = f"dtc.{catalog}.{code:06x}"
        if key in bundled()["en"].messages:
            row["description"] = tr(key)
    status = _number(row.get("status", row.get("status_hex")), base=0)
    if status is not None and 0 <= status <= 0xFF:
        row["status_text"] = status_text(status)
    return row


@dataclass(frozen=True)
class ScanFaults:
    """One ECU's result. The enclosing scan owns its lifetime and the view owns the language."""

    rows: tuple[dict[str, Any], ...] | None = ()
    active: int = 0
    stored: int = 0
    cleared: bool = False

    @classmethod
    def from_read(cls, result: Mapping[str, Any]) -> ScanFaults:
        rows = confirmed_dtcs(result)
        if rows is None:
            return cls(rows=None)
        return cls(
            tuple(rows),
            int(result.get("active_count", 0)),
            int(result.get("stored_count", 0)),
        )

    @property
    def tone(self) -> str:
        if self.rows is None:
            return "warn"
        if not self.rows:
            return "ok"
        return "warn" if self.active else "info"

    def summary(self, address: str, family: str) -> str:
        if self.rows is None:
            return f"[{address}] " + tr("can.ecus.incomplete_dtc_response")
        if self.cleared:
            return f"[{address}] " + tr("ui.bus.dtcs_cleared")
        if not self.rows:
            return tr("ui.bus.diag_addr_no_fault_codes", diag_addr=address)
        preview = " · ".join(
            f"{row['display']} — {display_fault(row, family)['description']}" for row in self.rows[:2]
        )
        return tr(
            "ui.bus.diag_addr_dtcs_count_dtc_s_act",
            diag_addr=address,
            dtcs_count=len(self.rows),
            act=self.active,
            sto=self.stored,
            preview=preview,
        )
