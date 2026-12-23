"""J533 diagnostic filter status (`DID 0x539B`), read from the gateway itself.

While the filter is on, the gateway forwards only reads (`10`, `14`, `19`, `22`, `3E`) to the ECUs behind it and
silently drops `27`, `2E`, `2F`, `31` and `11`, so `27 03` to the cluster times out without an NRC. Opening the engine
bonnet switches the filter off for a limited distance; a closed bonnet alone does not mean the filter is on.
"""

from __future__ import annotations

import contextlib
import dataclasses
from typing import Any

from contitool.i18n import tr
from contitool.progress import NULL_REPORTER, OperationReporter

DIAG_FILTER_STATUS_DID = 0x539B
_DIAG_FILTER_REQ = b"\x22\x53\x9b"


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
