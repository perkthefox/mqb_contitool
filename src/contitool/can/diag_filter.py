"""J533 diagnostic filter status (`DID 0x539B`), read from the gateway itself.

While the filter is on, the gateway forwards only reads (`10`, `14`, `19`, `22`, `3E`) to the ECUs behind it and
silently drops `27`, `2E`, `2F`, `31` and `11`, so `27 03` to the cluster times out without an NRC. Opening the engine
bonnet switches the filter off for a limited distance; a closed bonnet alone does not mean the filter is on.
"""

from __future__ import annotations

import contextlib
import dataclasses
import re
from typing import Any

from contitool.i18n import tr
from contitool.progress import NULL_REPORTER, OperationReporter

DIAG_FILTER_STATUS_DID = 0x539B
DIAG_FILTER_HISTORY_DID = 0x539C
_DIAG_FILTER_REQ = b"\x22\x53\x9b"
_DIAG_FILTER_HISTORY_REQ = b"\x22\x53\x9c"
_HISTORY_SLOT = 31  # five text slots, e.g. `0012345*2026-01-02-03-04-05*1**`
_HISTORY_RE = re.compile(r"(\d+)\*(\d{4}-\d\d-\d\d)-(\d\d)-(\d\d)-(\d\d)\*(\d+)")


@dataclasses.dataclass(frozen=True)
class DiagFilterStatus:
    """Decoded `62 53 9B <function active> <filter on> <km left> <deactivation reason>`."""

    active: bool
    filter_on: bool
    km_left: int
    reason: int


def parse_diag_filter_status(data: bytes) -> DiagFilterStatus | None:
    """Decode the 4 data bytes of `DID 0x539B`; `None` for any other length or a non-boolean flag."""
    if len(data) != 4 or data[0] > 1 or data[1] > 1:
        return None
    return DiagFilterStatus(active=bool(data[0]), filter_on=bool(data[1]), km_left=data[2], reason=data[3])


@dataclasses.dataclass(frozen=True)
class DiagFilterEvent:
    """One time the filter was switched off: odometer, gateway clock and deactivation reason."""

    km: int
    when: str
    reason: int


def parse_diag_filter_history(data: bytes) -> list[DiagFilterEvent]:
    """Decode the slots of `DID 0x539C` in the gateway's order. Unused slots (reason 0) are left out."""
    if not data or len(data) % _HISTORY_SLOT:
        raise ValueError(f"539C: unexpected length {len(data)}")
    events = []
    for at in range(0, len(data), _HISTORY_SLOT):
        slot = data[at : at + _HISTORY_SLOT]
        if not slot.strip(b"\x00\xff "):
            continue
        m = _HISTORY_RE.match(slot.decode("latin-1"))
        if m is None:
            raise ValueError(f"539C: unexpected entry {slot.hex().upper()}")
        km, day, hh, mm, ss, reason = m.groups()
        if int(reason):
            events.append(DiagFilterEvent(int(km), f"{day} {hh}:{mm}:{ss}", int(reason)))
    return events


def can_read_diag_filter(
    port: str, *, interface: str = "slcan", bus: Any | None = None, reporter: OperationReporter = NULL_REPORTER
) -> dict[str, Any]:
    """Status (`22 539B`) and history (`22 539C`) of the gateway diagnostic filter. Read-only.

    `history` is `None` when the gateway reports its status but its history could not be read."""
    from contitool.can.transport import J533CanLink, UdsNegativeResponse
    from contitool.can.workflows import LINK_ERRORS

    with J533CanLink(port, interface=interface, bus=bus) as link:
        reporter.step(1, 2, tr("can.diag_filter.reading_status"))
        try:
            raw = link.request_uds(_DIAG_FILTER_REQ, 0x62, timeout=2.0)[3:]
        except UdsNegativeResponse as exc:
            if exc.nrc != 0x31:
                raise
            raise RuntimeError(tr("can.diag_filter.not_reported")) from exc
        status = parse_diag_filter_status(raw)
        if status is None:
            raise RuntimeError(tr("can.diag_filter.unexpected_answer", raw=raw.hex().upper()))
        report_diag_filter_status(status, reporter=reporter)

        reporter.step(2, 2, tr("can.diag_filter.reading_history"))
        history: list[DiagFilterEvent] | None = None
        try:
            history = parse_diag_filter_history(link.request_uds(_DIAG_FILTER_HISTORY_REQ, 0x62, timeout=2.0)[3:])
        except (*LINK_ERRORS, UdsNegativeResponse, ValueError) as exc:
            reporter.warning(tr("can.diag_filter.history_not_read", error=exc))
        for ev in history or []:
            reporter.can_log(f"  539C {ev.when}, {ev.km} km, {ev.reason}")
    return {"status": status, "history": history}


def read_diag_filter_status(link: Any, *, timeout: float = 0.6) -> DiagFilterStatus | None:
    """Read the filter status over a link already addressed to the gateway (`0x710 -> 0x77A`).

    `None` when the gateway does not answer or does not know the DID: the state is then unknown, not "off"."""
    from contitool.can.workflows import LINK_ERRORS

    with contextlib.suppress(*LINK_ERRORS):
        return parse_diag_filter_status(link.request_uds(_DIAG_FILTER_REQ, 0x62, timeout=timeout)[3:])
    return None


def report_diag_filter_status(status: DiagFilterStatus, *, reporter: OperationReporter = NULL_REPORTER) -> None:
    """Warn when the filter is on; otherwise only log its state."""
    if status.filter_on:
        reporter.warning(tr("can.diag_filter.on_advisory"))
    elif status.active and status.km_left:
        reporter.can_log("  " + tr("can.diag_filter.off_km_left", km=status.km_left))
    else:
        reporter.can_log("  " + tr("can.diag_filter.off"))
