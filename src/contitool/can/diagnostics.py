"""Failure-only CAN counters for problem reports, including sessions without a frame log."""

from __future__ import annotations

import contextlib
from typing import Any


class _CanNote(str):
    """Distinguish our numeric summaries from arbitrary driver exception notes."""


def can_failure_summary(exc: BaseException) -> str:
    """Find the nearest transport summary even when a workflow translated the error."""
    seen: set[int] = set()
    current: BaseException | None = exc
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        for note in getattr(current, "__notes__", ()):
            if isinstance(note, _CanNote):
                return note
        current = current.__cause__ or current.__context__
    return ""


def annotate_can_failure(exc: BaseException | None, link: Any) -> None:
    """Snapshot counters before shutdown, without reading the driver or logging any payload."""
    if exc is None:
        return
    with contextlib.suppress(Exception):  # A partially opened or closing adapter must not hide the original error.
        bus = getattr(link, "bus", None)
        state = getattr(bus, "__dict__", {})
        values = [f"tx={link.tx_frames}", f"rx={link.rx_frames}"]
        for field in (
            "dropped", "invalid_frames", "resyncs", "bus_errors", "last_bus_error", "device_errors",
            "rx_queue_drops", "rx_frame_errors", "_tx_cop_count", "_tx_slow_streak",
        ):
            value = state.get(field)
            if type(value) is int:
                values.append(f"{field.lstrip('_')}={value}")
        for field in ("_pending", "_tx_in_flight"):
            queue = state.get(field)
            if queue is not None and hasattr(queue, "__len__"):
                values.append(f"{field.lstrip('_')}={len(queue)}")
        if state.get("spent") is True:
            values.append("spent=1")
        if getattr(exc, "delivery_uncertain", False):
            values.append("delivery_uncertain=1")
        exc.add_note(_CanNote("CAN | " + " ".join(values)))
