"""J533 diagnostic filter status (`DID 0x539B`) read from the gateway, with the BCM bonnet contact as fallback."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QLabel  # noqa: E402

from contitool.can.diag_filter import (  # noqa: E402
    DiagFilterEvent,
    DiagFilterStatus,
    can_read_diag_filter,
    parse_diag_filter_history,
    parse_diag_filter_status,
)
from contitool.can.ecus import _read_ident_dids
from contitool.can.kombi import _preflight_warn_diag_filter
from contitool.can.transport import UdsNegativeResponse
from contitool.gui.app import create_window
from contitool.i18n import get_lang, set_lang
from contitool.progress import OperationReporter
from test_identify import IDENT, FakeGateway

GW, BCM, KOMBI = (0x710, 0x77A), (0x70E, 0x778), (0x714, 0x77E)
FILTER_ON = b"\x62\x53\x9b\x01\x01\x00\x00"
FILTER_OFF_20KM = b"\x62\x53\x9b\x01\x00\x14\x01"
NOT_ACTIVATED = b"\x62\x53\x9b\x00\x00\x00\x00"
BONNET_CLOSED = b"\x62\x19\x61\xf0"


@pytest.fixture(autouse=True)
def _english():
    prev = get_lang()
    set_lang("en")
    yield
    set_lang(prev)


def _reporter() -> tuple[OperationReporter, list[tuple[str, str]]]:
    events: list[tuple[str, str]] = []
    return OperationReporter(on_log=lambda ev: events.append((ev.level, ev.message))), events


class _Link:
    """Answers `22 539B` only as the gateway and `22 1961` only as the BCM."""

    def __init__(self, ids: tuple[int, int], filter_reply: bytes | None, *, hw_uds: bool = False) -> None:
        self.UDS_TX_ID, self.UDS_RX_ID = ids
        self.UDS_FC_PAD = 0x55
        self.via_gateway = True
        self._hw_uds = hw_uds
        self.filter_reply = filter_reply
        self.reqs: list[tuple[tuple[int, int], bytes]] = []

    def request_uds(self, req: bytes, expected_sid: int | None = None, *, timeout: float = 2.0) -> bytes:
        ids = (self.UDS_TX_ID, self.UDS_RX_ID)
        self.reqs.append((ids, req))
        if req == b"\x22\x53\x9b" and ids == GW:
            if self.filter_reply is None:
                raise UdsNegativeResponse(0x22, 0x31, b"\x7f\x22\x31")
            return self.filter_reply
        if req == b"\x22\x19\x61" and ids == BCM:
            return BONNET_CLOSED
        raise TimeoutError("not mocked")


def _warnings(events: list[tuple[str, str]]) -> list[str]:
    return [msg for lvl, msg in events if lvl == "warning"]


def test_parse() -> None:
    assert parse_diag_filter_status(FILTER_ON[3:]) == DiagFilterStatus(True, True, 0, 0)
    assert parse_diag_filter_status(FILTER_OFF_20KM[3:]) == DiagFilterStatus(True, False, 20, 1)
    for bad in (b"", b"\x01\x01\x00", b"\x01\x01\x00\x00\x00", b"\xff\xff\xff\xff"):
        assert parse_diag_filter_status(bad) is None


@pytest.mark.parametrize(
    ("reply", "warning", "log"),
    [
        (FILTER_ON, "539B", None),
        (FILTER_OFF_20KM, None, "off, 20 km left"),
        (NOT_ACTIVATED, None, "539B Diagnostic filter: off"),
        (None, "1961", None),  # gateway without the DID: the BCM bonnet contact decides
    ],
)
def test_scan_and_preflight(reply: bytes | None, warning: str | None, log: str | None) -> None:
    # Bus scan: the gateway first, then the BCM over the same link. The bonnet reads closed throughout.
    rep, events = _reporter()
    link = _Link(GW, reply)
    _read_ident_dids(link, reporter=rep)  # type: ignore[arg-type]
    link.UDS_TX_ID, link.UDS_RX_ID = BCM
    _read_ident_dids(link, reporter=rep)  # type: ignore[arg-type]
    # Before a cluster read
    rep2, events2 = _reporter()
    link2 = _Link(KOMBI, reply)
    _preflight_warn_diag_filter(link2, reporter=rep2)

    for lnk, evs in ((link, events), (link2, events2)):
        warns = _warnings(evs)
        assert len(warns) == (1 if warning else 0)
        assert warning is None or warning in warns[0]
        assert log is None or any(log in msg for _lvl, msg in evs)
        assert ((BCM, b"\x22\x19\x61") in lnk.reqs) == (reply is None)
    assert (link2.UDS_TX_ID, link2.UDS_RX_ID, link2.UDS_FC_PAD) == (*KOMBI, 0x55)


HISTORY = [b"0012345*2026-01-02-03-04-05*1**", b"0012300*2026-01-01-10-20-30*1**"]
UNUSED = b"0000000*2000-01-01-00-00-00*0**"


def test_history_keeps_the_gateway_order_and_drops_unused_slots() -> None:
    assert parse_diag_filter_history(b"".join(HISTORY + [UNUSED] * 3)) == [
        DiagFilterEvent(12345, "2026-01-02 03:04:05", 1),
        DiagFilterEvent(12300, "2026-01-01 10:20:30", 1),
    ]
    assert parse_diag_filter_history(UNUSED * 5) == parse_diag_filter_history(bytes(155)) == []
    for bad in (b"", HISTORY[0][:-1], b"x" * 31):
        with pytest.raises(ValueError):
            parse_diag_filter_history(bad)


def _gateway(monkeypatch: pytest.MonkeyPatch, status: bytes | None, history: bytes | None) -> FakeGateway:
    for did, value in ((0x539B, status), (0x539C, history)):
        if value is None:
            monkeypatch.delitem(IDENT, did, raising=False)
        else:
            monkeypatch.setitem(IDENT, did, value)
    return FakeGateway()


def test_read_over_can(monkeypatch: pytest.MonkeyPatch) -> None:
    full = b"".join(HISTORY + [UNUSED] * 3)
    res = can_read_diag_filter("fake", bus=_gateway(monkeypatch, bytes(4), full))
    assert res["status"] == DiagFilterStatus(False, False, 0, 0) and [e.km for e in res["history"]] == [12345, 12300]
    rep, events = _reporter()
    res = can_read_diag_filter("fake", bus=_gateway(monkeypatch, FILTER_ON[3:], None), reporter=rep)
    assert res["status"].filter_on and res["history"] is None and "history could not be read" in _warnings(events)[-1]
    with pytest.raises(RuntimeError, match="does not report"):
        can_read_diag_filter("fake", bus=_gateway(monkeypatch, None, full))


def test_gateway_page(synth_cflash: bytes, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import contitool.gui.screens.ecu as screen

    app, win = create_window()
    (tmp_path / "Cflash.bin").write_bytes(synth_cflash)
    win.open_folder(str(tmp_path))
    scr = win.ecu_screen
    scr.select("filter")
    app.processEvents()
    assert scr._state("filter").tone == "muted" and "filter_read" in scr.actions
    answers = [
        (DiagFilterStatus(True, True, 0, 0), None, "warn", "readable history"),
        (DiagFilterStatus(True, False, 2, 1), parse_diag_filter_history(b"".join(HISTORY)), "ok", "2026-01-02 03:04:05"),
        (DiagFilterStatus(False, False, 0, 0), [], "ok", "history is empty"),
    ]
    monkeypatch.setattr(screen, "ensure_ready", lambda *_a: True)
    monkeypatch.setattr(scr.runner, "run_task", lambda _t, task, on_success=None, **_k: on_success(task(None)))
    for status, history, tone, text in answers:
        monkeypatch.setattr(screen, "can_read_diag_filter", lambda *_a, **_k: {"status": status, "history": history})
        scr.actions["filter_read"].click()
        app.processEvents()
        assert scr._state("filter").tone == tone
        assert any(text in lbl.text() for lbl in scr.findChildren(QLabel)), text
    win.close()


def test_preflight_sends_nothing_on_a_hardware_link_bound_to_the_cluster() -> None:
    rep, events = _reporter()
    link = _Link(KOMBI, FILTER_ON, hw_uds=True)
    _preflight_warn_diag_filter(link, reporter=rep)
    assert link.reqs == [] and events == []
