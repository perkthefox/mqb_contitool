"""Display text for recorded fault codes. Reopening a page never changes the session data."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from contitool.core.dtc import status_text
from contitool.i18n import tr
from contitool.localization.catalog import bundled

RADAR_CP_CODES = frozenset({"U110100", "U110000", "U111400"})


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
