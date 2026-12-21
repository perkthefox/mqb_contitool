"""VAS 6154 / VNCI over the VW D-PDU API: monitor link for receiving, RawMode link for sending."""

from __future__ import annotations

import ctypes as C
from pathlib import Path
import threading
import time
from collections import defaultdict

import can
import pytest

from contitool.can import can_identify
from contitool.can import dpdu
from contitool.can.dpdu import (
    COPT_SENDRECV,
    COPT_STARTCOMM,
    COPT_STOPCOMM,
    IT_ERROR,
    IT_RESULT,
    IT_STATUS,
    MAX_TX_IN_FLIGHT,
    RAWCAN_OBD6_14,
    DPduBus,
    EcuUniqueRespData,
    EventItem,
    FlagData,
    ModuleData,
    ModuleItem,
    ParamItem,
    ResultData,
    UridTable,
)
from contitool.can.payloads import LOADER_SYNC
from contitool.i18n import set_lang
from test_identify import FakeGateway

U8 = C.c_uint8


@pytest.fixture(autouse=True)
def _no_kept_link():
    """A kept-open D-PDU link is process-wide: never let one leak from a failed test into the next."""
    dpdu.close_session()
    dpdu._prime_modules.clear()
    yield
    dpdu.close_session()
    dpdu._prime_modules.clear()


class FakePduApi:
    """PDUAPI_VW.dll as a real VCI behaves: the monitor link gets every bus frame, our own ones flagged 00 00 00 01."""

    def __init__(self) -> None:
        self._lock = threading.RLock()  # the real DLL is called from the receive thread and the caller's at once
        self.gw = FakeGateway()
        self.links: dict[int, tuple[int, ...]] = {}
        self.params: dict[int, dict[int, int]] = {}
        self.events: dict[int, list] = {}
        self.keep: list = []
        self.monitor = 0
        self.monitor_started = False
        self.extra_rx: list[tuple[int, bytes, bytes]] = []  # (id, data, flags) injected by a test
        self.destructed = False
        self.next_cop = 1
        self.tx_open: dict[int, list[int]] = defaultdict(list)  # pending send primitives per logical link
        self.max_open = 0
        self.fail_next_send = False
        self.fail_connects = 0  # PDUConnect calls that answer PDU_ERR_COMM_PC_TO_VCI_FAILED
        self.calls: list[tuple] = []
        # (ModuleTypeId, hMod, VendorModuleName) as PDUGetModuleIds reports them; 14 is a VW VCI, 12 a J2534 driver
        self.modules = [(14, 0x10000001, b"VendorName='Volkswagen AG' ModuleName='VAS6154A' IP='192.168.13.69'")]
        self.connect_ok = {0x10000001}
        self.connect_rc: dict[int, int] = {}  # per-module PDUModuleConnect result other than 0 / 0x01
        self.connected: list[int] = []
        self.create_rc = 0  # what PDUCreateComLogicalLink answers (0x50: the module has no such resource)
        self.create_rc_for: dict[int, int] = {}  # per-module refusal, keyed by hMod
        self.rawmode_ok = True  # False: the adapter refuses RawMode, as the VCI of issue #12 does
        self.nonraw_ok = True  # False: it refuses the ODIS-style link as well
        self.nonraw_silent = False  # True: the links open but carry nothing — the guess was wrong
        self.nonraw_links: dict[int, dict[str, int]] = {}  # link -> ids written into its URID table
        # Numbered as the VW MDF really numbers them: the bus type and the HI pin are 0 (bench run 2026-11-08).
        self.objects = {"ISO_11898_2_DWCAN": 0, "ISO_11898_RAW": 0x11, "HI": 0, "LOW": 1,
                        "CP_CanPhysReqId": 0x1A, "CP_CanRespUUDTId": 0x1B}

    def PDUConstruct(self, *_a) -> int:  # noqa: N802 (D-PDU names)
        return 0

    def PDUGetModuleIds(self, out) -> int:  # noqa: N802
        md = (ModuleData * len(self.modules))(*(ModuleData(t, h, n, b"", 0x8063) for t, h, n in self.modules))
        item = ModuleItem(0x1600, len(self.modules), C.cast(md, C.POINTER(ModuleData)))
        self.keep += [md, item]
        out._obj.contents = item
        return 0

    def PDUDestroyItem(self, _item) -> int:  # noqa: N802
        return 0

    def PDUModuleConnect(self, hmod) -> int:  # noqa: N802
        self.connected.append(hmod)
        if hmod in self.connect_rc:
            return self.connect_rc[hmod]
        return 0 if hmod in self.connect_ok else 0x01  # PDU_ERR_FCT_FAILED, as a driver whose service is down

    # ---- the ODIS-style fallback an adapter without RawMode has to offer
    def PDUGetObjectId(self, _kind, name, out) -> int:  # noqa: N802
        # As the driver does: a name this MDF knows succeeds, whatever its id. The VW MDF numbers
        # ISO_11898_2_DWCAN and the HI pin 0, so refusing id 0 here would hide exactly that case.
        oid = self.objects.get(name.decode())
        if oid is None:
            return 0x62  # PDU_ERR_ID_NOT_SUPPORTED
        out._obj.value = oid
        return 0

    def PDUGetUniqueRespIdTable(self, _hmod, hcll, out) -> int:  # noqa: N802
        vals = (C.c_uint32 * 2)(0, 0)
        params = (ParamItem * 2)(  # indexing a ctypes array yields an int, so address the slots, not the values
            ParamItem(0x1200, 0x1A, 0x105, 1, C.cast(vals, C.c_void_p)),
            ParamItem(0x1200, 0x1B, 0x105, 1, C.cast(C.byref(vals, C.sizeof(C.c_uint32)), C.c_void_p)),
        )
        entry = (EcuUniqueRespData * 1)(EcuUniqueRespData(0, 2, C.cast(params, C.POINTER(ParamItem))))
        table = UridTable(0x1700, 1, C.cast(entry, C.POINTER(EcuUniqueRespData)))
        self.keep += [vals, params, entry, table, hcll]
        out._obj.contents = table
        return 0

    def PDUSetUniqueRespIdTable(self, _hmod, hcll, table) -> int:  # noqa: N802
        t = table._obj if hasattr(table, "_obj") else table.contents
        entry = t.pUniqueData[0]
        ids = {entry.pParams[i].ComParamId: C.cast(entry.pParams[i].pComParamData, C.POINTER(C.c_uint32)).contents.value
               for i in range(entry.NumParamItems)}
        self.nonraw_links[hcll] = {"phys": ids.get(0x1A, 0), "resp": ids.get(0x1B, 0)}
        return 0

    def PDUCreateComLogicalLink(self, _hmod, rsc, resource, _tag, phcll, flag) -> int:  # noqa: N802
        if _hmod in self.create_rc_for:
            return self.create_rc_for[_hmod]
        if self.create_rc:
            return self.create_rc
        if rsc is not None:  # RscData path: bus + protocol + pins, resource PDU_ID_UNDEF
            if not self.nonraw_ok:
                return 0x01
            assert resource == 0xFFFFFFFE and rsc._obj.ProtocolId == self.objects["ISO_11898_RAW"]
            h = 0x20010000 + len(self.links)
            self.links[h] = tuple(flag._obj.pFlagData[i] for i in range(4))
            self.params[h], self.events[h] = {}, []
            self.nonraw_links[h] = {"phys": 0, "resp": 0}
            phcll._obj.value = h
            return 0
        if not self.rawmode_ok:
            return 0x01  # PDU_ERR_FCT_FAILED, exactly as the issue #12 adapter answers
        assert rsc is None and resource == RAWCAN_OBD6_14 and flag._obj.NumFlagBytes == 4
        h = 0x20010000 + len(self.links)
        self.links[h] = tuple(flag._obj.pFlagData[i] for i in range(4))
        self.params[h], self.events[h] = {}, []
        if self.links[h] == (0x80, 0, 0, 1):
            self.monitor = h
        phcll._obj.value = h
        return 0

    def PDUSetComParam(self, _hmod, hcll, item) -> int:  # noqa: N802
        # byref(ParamItem) for a param we build, or the POINTER that PDUGetComParam handed out and we edited
        p = item._obj if hasattr(item, "_obj") else item.contents
        self.params[hcll][p.ComParamId] = C.cast(p.pComParamData, C.POINTER(C.c_uint32)).contents.value
        return 0

    def PDUConnect(self, _hmod, hcll) -> int:  # noqa: N802
        if self.fail_connects:
            self.fail_connects -= 1
            return 0x11
        self.calls.append(("connect", hcll))
        return 0

    def PDUStartComPrimitive(self, *args) -> int:  # noqa: N802
        with self._lock:
            return self._start_cop(*args)

    def _start_cop(self, _hmod, hcll, cop, size, data, ctrl, _tag, hcop) -> int:
        c = ctrl._obj
        assert c.TxFlag.NumFlagBytes == 4
        if hcll in self.nonraw_links:  # fixed-id link: the payload travels alone, the ids come from its URID table
            hcop._obj.value = self.next_cop
            self.next_cop += 1
            if cop == COPT_STOPCOMM:
                # The fixed-ID fake must complete STOPCOMM on its own link,
                # just as the raw and ISO-TP fakes already do.
                self._queue_status(hcll, hcop._obj.value, dpdu.COPST_DONE[0])
            if cop != COPT_SENDRECV or not size:
                return 0  # STARTCOMM/STOPCOMM and the receive-only primitive
            self.tx_open[hcll].append(hcop._obj.value)
            if self.nonraw_silent:
                return 0
            ids = self.nonraw_links[hcll]
            self.gw.send(can.Message(arbitration_id=ids["phys"], data=bytes(data[:size]), is_extended_id=False))
            while (m := self.gw.recv()) is not None:
                if m.arbitration_id == ids["resp"]:
                    self._result(bytes(m.data), b"\x00\x00\x00\x00", link=hcll)
            return 0
        if hcll == self.monitor:
            assert cop == COPT_SENDRECV and (c.NumSendCycles, c.NumReceiveCycles) == (0, -1)
            assert c.NumPossibleExpectedResponses >= 1  # the exported API refuses an empty list
            self.monitor_started = True
            hcop._obj.value = 0x01
            return 0
        elif cop in (COPT_STARTCOMM, COPT_STOPCOMM):
            assert (c.NumSendCycles, c.NumReceiveCycles) == (0, 0)  # 1 makes the VCI send an empty frame
            self.calls.append(("stopcomm" if cop == COPT_STOPCOMM else "startcomm", hcll))
            if cop == COPT_STOPCOMM:
                hcop._obj.value = self.next_cop
                self.tx_open[hcll].append(self.next_cop)
                self.next_cop += 1
                return 0
        else:
            hcop._obj.value = self.next_cop
            self.tx_open[hcll].append(self.next_cop)
            self.max_open = max(self.max_open, len(self.tx_open[hcll]))
            self.next_cop += 1
            raw = bytes(data[:size])
            self._result(raw, b"\x00\x00\x00\x01")  # echo of our own frame
            self.gw.send(can.Message(arbitration_id=int.from_bytes(raw[:4], "big"), data=raw[4:], is_extended_id=False))
            while (m := self.gw.recv()) is not None:
                self._result(m.arbitration_id.to_bytes(4, "big") + bytes(m.data), b"\x00\x00\x00\x00")
            return 0
        hcop._obj.value = 0
        return 0

    def _queue_status(self, link: int, operation: int, status: int) -> None:
        st = C.c_uint32(status)
        self.keep.append(st)
        self.events.setdefault(link, []).append(EventItem(IT_STATUS, operation, None, 0, C.cast(C.pointer(st), C.c_void_p)))

    def _result(self, raw: bytes, flags: bytes, link: int | None = None) -> None:
        with self._lock:
            data, fl = (U8 * len(raw)).from_buffer_copy(raw), (U8 * 4).from_buffer_copy(flags)
            r = ResultData(FlagData(4, fl), 0, 1, FlagData(0, None), 0, 0, None, len(raw), C.cast(data, C.POINTER(U8)))
            ev = EventItem(IT_RESULT, 1, None, 0, C.cast(C.pointer(r), C.c_void_p))
            self.keep += [data, fl, r, ev]
            self.events[self.monitor if link is None else link].append(ev)

    def PDUGetEventItem(self, *args) -> int:  # noqa: N802
        with self._lock:
            return self._get_event(*args)

    def _get_event(self, _hmod, hcll, out) -> int:
        if hcll != self.monitor and self.tx_open[hcll] and not self.events[hcll]:
            # the VCI finishes one send primitive per poll (it really takes ~3.5 ms each)
            cop = self.tx_open[hcll].pop(0)
            if self.fail_next_send:
                self.fail_next_send = False
                self.events[hcll].append(EventItem(IT_ERROR, cop, None, 0, None))
            else:
                self._queue_status(hcll, cop, dpdu.COPST_DONE[0])
        for cid, data, flags in self.extra_rx:
            self._result(cid.to_bytes(4, "big") + data, flags)
        self.extra_rx.clear()
        if not self.events[hcll]:
            return 0x71
        out._obj.contents = self.events[hcll].pop(0)
        return 0

    def PDUCancelComPrimitive(self, _hmod, hcll, hcop) -> int:  # noqa: N802
        self.calls.append(("cancel", hcll, hcop))
        with self._lock:  # as the driver does: the cancelled primitive reports PDU_COPST_CANCELLED on its link
            if hcop in self.tx_open[hcll]:
                self.tx_open[hcll].remove(hcop)
            self._queue_status(hcll, hcop, dpdu.COPST_DONE[1])
        return 0

    def PDUDisconnect(self, _hmod, hcll) -> int:  # noqa: N802
        self.calls.append(("disconnect", hcll))
        return 0

    def PDUDestroyComLogicalLink(self, *_a) -> int:  # noqa: N802
        return 0

    def PDUModuleDisconnect(self, hmod=None, *_a) -> int:  # noqa: N802
        self.calls.append(("module_disconnect", hmod))
        return 0

    def PDUDestruct(self) -> int:  # noqa: N802
        self.destructed = True
        return 0


def test_identification_runs_over_the_vas6154_monitor_and_rawmode_links() -> None:
    set_lang("en")
    api = FakePduApi()
    bus = DPduBus("VW_D_PDU_API_OE", dll=api)
    assert api.monitor_started
    assert sorted(api.links.values()) == [(0x80, 0, 0, 0), (0x80, 0, 0, 1)]
    assert api.params[api.monitor] == {165: 1, 163: 2300, 164: 10, 126: 500_000}
    res = can_identify("VW_D_PDU_API_OE", bus=bus)  # ISO-TP is ours; echoes of our frames must not confuse it
    assert {i["did"]: i["value"] for i in res["ident"]}["F187"] == "3Q0907530AA"
    bus.shutdown()
    assert api.destructed


def test_monitor_frames_keep_their_29_bit_flag_and_own_echoes_are_dropped() -> None:
    api = FakePduApi()
    bus = DPduBus(dll=api)
    api.extra_rx += [(0x710, bytes(8), b"\x00\x00\x00\x01"),
                     (0x17F00010, bytes.fromhex("2010000000000080"), b"\x00\x00\x01\x00")]
    msg = bus.recv(0.1)
    assert (msg.arbitration_id, msg.is_extended_id, bytes(msg.data)) == (0x17F00010, True, bytes.fromhex("2010000000000080"))
    assert bus.recv(0.01) is None
    bus.shutdown()


def test_only_a_rawmode_vci_that_hears_every_id_can_carry_the_j533_bridge() -> None:
    from contitool.can.bridge import bridge_bus_ok

    bus = DPduBus(dll=FakePduApi())
    assert bridge_bus_ok("dpdu", bus)
    bus._raw_needs_prime = True  # its monitor now passes only the priming link's response id
    assert not bridge_bus_ok("dpdu", bus)
    bus.shutdown()
    api = FakePduApi()
    api.rawmode_ok = False
    bus = DPduBus(dll=api)
    assert bus.nonraw and not bridge_bus_ok("dpdu", bus)
    bus.shutdown()
    assert bridge_bus_ok("slcan") and not bridge_bus_ok("dpdu") and not bridge_bus_ok("j2534")


def test_a_vnci_found_to_need_can1_primed_in_the_loader_does_not_start_the_bridge(monkeypatch) -> None:
    from contitool.can import workflows
    from contitool.can.bridge import j533_can_bridge

    set_lang("en")
    api = FakePduApi()
    sent: list[can.Message] = []
    gw_send = api.gw.send
    api.gw.send = lambda msg, timeout=None: (sent.append(msg), gw_send(msg, timeout))  # type: ignore[method-assign]
    bus = DPduBus(dll=api)
    monkeypatch.setattr(dpdu, "open_session", lambda *a, **k: bus)
    monkeypatch.setattr(dpdu, "release_session", lambda *a, **k: None)
    resets: list[object] = []

    def enter_loader(link, **kw):
        bus._raw_needs_prime = True  # entering the loader showed CAN1 must be started by an ISO-TP link
        return {"loader_ready": True}

    monkeypatch.setattr(workflows, "enter_ram_loader", enter_loader)
    monkeypatch.setattr(workflows, "_reset_to_application", lambda link, **kw: resets.append(link))
    bridge = j533_can_bridge("VAS6154", interface="dpdu")
    with pytest.raises(RuntimeError, match="arbitrary raw CAN"):
        bridge.start()
    assert not bridge.active and len(resets) == 1  # the gateway sat in the RAM loader: sent back to its application
    assert not [m for m in sent if m.arbitration_id == 0x6F0]  # no applet byte went out
    bus.shutdown()


def test_full_send_queue_is_waited_out() -> None:
    api = FakePduApi()
    bus = DPduBus(dll=api)
    real, calls = api.PDUStartComPrimitive, []

    def busy_twice(*args):
        calls.append(1)
        return 0x70 if len(calls) <= 2 else real(*args)  # PDU_ERR_TX_QUEUE_FULL

    api.PDUStartComPrimitive = busy_twice
    bus.send(can.Message(arbitration_id=0x6F0, data=bytes(8), is_extended_id=False))
    assert len(calls) == 3
    bus.shutdown()


def test_bursts_are_paced_to_the_vci_queue_and_a_lost_frame_fails_at_once() -> None:
    api = FakePduApi()
    bus = DPduBus(dll=api)
    for _ in range(80):  # a RAM-loader payload once overflowed the VCI queue with 52 waiting
        bus.send(can.Message(arbitration_id=0x6F0, data=bytes(8), is_extended_id=False))
    assert api.max_open <= MAX_TX_IN_FLIGHT
    api.fail_next_send = True
    with pytest.raises(can.CanOperationError):
        for _ in range(MAX_TX_IN_FLIGHT + 2):
            bus.send(can.Message(arbitration_id=0x6F0, data=bytes(8), is_extended_id=False))
    bus.shutdown()


def test_short_frames_keep_their_length_and_a_packed_result_is_an_error() -> None:
    """The loader's 2-byte closing frame must arrive as 2 bytes; a result longer than one frame is never guess-split."""
    set_lang("en")
    api = FakePduApi()
    bus = DPduBus(dll=api)
    api._result((0x6F1).to_bytes(4, "big") + b"\x00\x00", b"\x00\x00\x00\x00")
    msg = bus.recv(0.1)
    assert (msg.arbitration_id, bytes(msg.data)) == (0x6F1, b"\x00\x00")
    api._result((0x6F1).to_bytes(4, "big") + bytes(5) + (0x6F1).to_bytes(4, "big") + b"\x00\x00", b"\x00\x00\x00\x00")
    with pytest.raises(can.CanOperationError, match="more than one CAN frame"):
        bus.recv(1.0)
    # read_memory_area retries exactly this error, so the link has to stay alive for the retry to have a chance
    api._result((0x6F1).to_bytes(4, "big") + b"\x11\x22", b"\x00\x00\x00\x00")
    assert bytes(bus.recv(1.0).data) == b"\x11\x22" and not bus.spent
    bus.shutdown()


def test_close_stops_the_send_link_and_cancels_the_monitor_before_disconnecting() -> None:
    """Driver 30.x: without STOPCOMM / cancel the next session's monitor PDUConnect dropped the VCI every second time."""
    api = FakePduApi()
    bus = DPduBus(dll=api)
    tx = next(h for h, f in api.links.items() if f == (0x80, 0, 0, 0))
    api.calls.clear()
    bus.shutdown()
    assert api.calls == [("stopcomm", tx), ("cancel", api.monitor, 0x01), ("disconnect", api.monitor), ("disconnect", tx),
                         ("module_disconnect", 0x10000001)]
    assert api.destructed


def test_a_vci_that_drops_on_connect_is_retried_once(monkeypatch) -> None:
    monkeypatch.setattr(dpdu, "VCI_RESTART_WAIT", 0)
    api = FakePduApi()
    api.fail_connects = 1
    bus = DPduBus(dll=api)
    assert api.monitor_started
    api.extra_rx += [(0x17F00010, bytes(8), b"\x00\x00\x00\x00")]
    assert bus.recv(1.0) is not None  # the retry must come up fully alive, receive thread included
    assert not bus.spent  # and be keepable: attempt 1's error must not condemn the link that worked
    bus.shutdown()
    api = FakePduApi()
    api.fail_connects = 2
    with pytest.raises(can.CanError):  # an initialization failure now: no module produced a usable link
        DPduBus(dll=api)
    assert api.destructed


def test_only_known_driver_versions_run_without_confirmation(monkeypatch) -> None:
    set_lang("en")
    monkeypatch.setattr(dpdu, "accepted_drivers", set())
    dpdu.check_driver("27.2.0")
    for unstable in ("30.3.0", "31.0.0", "31.1.2", "34.0.0"):  # the VCI hangs partway through a UDS flash on these
        with pytest.raises(can.CanInitializationError, match="unstable.*27.2.*comes with ContiTool"):
            dpdu.check_driver(unstable)
    for unknown in ("24.1.0", ""):
        with pytest.raises(can.CanInitializationError, match="not verified"):
            dpdu.check_driver(unknown)
    dpdu.accepted_drivers.add("30.3.0")
    dpdu.check_driver("30.3.0")


def test_the_driver_that_ships_with_contitool_is_the_64_bit_27_2_with_its_vci_files() -> None:
    folder = Path(dpdu.__file__).resolve().parents[3] / "dpdu" / "VW_PDUAPI_27.2"
    assert dpdu._is_x64_dll(folder / "PDUAPI_VW.dll")
    assert 'FILE_VERSION="27.2.0"' in (folder / "MDF_VW.xml").read_text(encoding="utf-8")[:400]
    para = dict(line.split("=", 1) for line in (folder / "VAS6154/VAS6154-D-PDU_API-27.2.0.para").read_text().splitlines())
    para = {k.strip(): v.strip() for k, v in para.items()}
    assert para["Module Version"] == "27.2.0"
    # what the driver flashes into the adapter on connect: without these two it cannot bring the VCI to its version
    assert (folder / "VAS6154" / para["Image File"]).stat().st_size > 1_000_000
    assert (folder / "VAS6154" / para["Module File"]).stat().st_size > 100_000


def test_odis_and_vctool_must_be_closed_before_the_vci_is_touched(monkeypatch) -> None:
    set_lang("en")
    tasklist = '"explorer.exe","4321","Console","1","90 K"\n"OffboardDiagLauncher.exe","777","Console","1","1 K"\n' \
               '"VCTool.exe","778","Console","1","1 K"\n'
    monkeypatch.setattr(dpdu.sys, "platform", "win32")
    monkeypatch.setattr(dpdu.subprocess, "run", lambda *a, **k: type("R", (), {"stdout": tasklist})())
    assert dpdu.vci_programs_running() == ["OffboardDiagLauncher.exe", "VCTool.exe"]
    with pytest.raises(can.CanInitializationError, match="Close ODIS and VCTool.*OffboardDiagLauncher.exe, VCTool.exe"):
        dpdu.check_vci_free()
    monkeypatch.setattr(dpdu.subprocess, "run", lambda *a, **k: type("R", (), {"stdout": tasklist.splitlines()[0]})())
    dpdu.check_vci_free()  # neither is running

    def no_tasklist(*a, **k):
        raise OSError("tasklist is missing")

    monkeypatch.setattr(dpdu.subprocess, "run", no_tasklist)
    dpdu.check_vci_free()  # cannot tell: the dialog's note still says to close them


XHORSE = (12, 0x10000007, b"VendorName='XHorse ELECTRONICS Co.,Ltd.' ModuleName='XHorse - MVCI - 1.4.8'")
DENSO = (12, 0x10000002, b"VendorName='DENSO CORPORATION' ModuleName='TIS Techstream VIM'")
VAS6154 = (14, 0x10000001, b"VendorName='Volkswagen AG' ModuleName='VAS6154A' SerialNumber='6003982'")
SOFTING = (12, 0x10000004, b"VendorName='Softing' ModuleName='VAS5054A#083600808'")


def test_the_vw_vci_is_picked_out_of_every_j2534_driver_installed_on_the_pc() -> None:
    """PDUGetModuleIds lists every D-PDU and J2534 driver on the PC, in an order that changes between calls.

    Taking the first entry connected a foreign driver, whose own service refused on 127.0.0.1:4500 (0x01), and the
    same PC then worked or failed depending on that order."""
    api = FakePduApi()
    api.modules = [XHORSE, DENSO, VAS6154, SOFTING]
    bus = DPduBus(dll=api)
    assert api.connected == [0x10000001]  # the foreign drivers are never even connected
    assert bus.module_label == "VAS6154A"
    bus.shutdown()


def test_every_module_tried_is_named_when_none_of_them_connects() -> None:
    set_lang("en")
    api = FakePduApi()
    api.modules = [VAS6154, (14, 0x10000009, b"VendorName='Volkswagen AG' ModuleName='VAS6154A-WLAN'")]
    api.connect_ok = set()
    with pytest.raises(can.CanError, match="VAS6154A, VAS6154A-WLAN"):
        DPduBus(dll=api)
    assert api.connected == [0x10000001, 0x10000009] and api.destructed


def test_a_module_without_the_raw_can_resource_says_so() -> None:
    """A real VAS 5054A connects and then has no 0x30030003 resource: name that, don't just report error 0x50."""
    set_lang("en")
    api = FakePduApi()
    api.modules = [SOFTING]  # no VW VCI on this PC at all, so the J2534 module is the only candidate
    api.connect_ok = {0x10000004}
    api.create_rc = 0x50
    with pytest.raises(can.CanError, match="VAS5054A#083600808.*raw CAN"):
        DPduBus(dll=api)
    assert api.destructed


def test_one_link_serves_every_operation_and_only_one_at_a_time(monkeypatch) -> None:
    """Reopening asks for the module list again, so the link is opened once and handed back, not closed."""
    set_lang("en")
    api = FakePduApi()
    monkeypatch.setattr(dpdu, "DPduBus", lambda channel, bitrate: DPduBus(channel, bitrate, dll=api))
    first = dpdu.open_session("VW_D_PDU_API_OE")
    dpdu.release_session(first)
    assert dpdu.open_session("VW_D_PDU_API_OE") is first and api.connected == [0x10000001]
    assert not api.destructed
    with pytest.raises(can.CanError, match="busy"):  # two operations at once would interleave their frames
        dpdu.open_session("VW_D_PDU_API_OE")
    dpdu.release_session(first)  # closing while an operation holds it is a separate test
    dpdu.close_session()
    assert api.destructed


def _fake_dll(path, machine: int = 0x8664) -> None:
    """Just enough of a PE header for the bit-width check (0x8664 = x64, 0x14C = x86)."""
    buf = bytearray(0x80)
    buf[:2] = b"MZ"
    buf[0x3C:0x40] = (0x40).to_bytes(4, "little")
    buf[0x40:0x44] = b"PE\0\0"
    buf[0x44:0x46] = machine.to_bytes(2, "little")
    path.write_bytes(bytes(buf))


def test_a_driver_copied_next_to_contitool_is_offered_first_and_only_64_bit(monkeypatch, tmp_path) -> None:
    """A PC without the driver installed (no registry key) can still use a copy put in `dpdu/`.

    The VW package ships both builds; a 32-bit DLL cannot load into our process and must not shadow a working one."""
    monkeypatch.setattr(dpdu.sys, "platform", "win32")  # the registry read then fails on its own
    monkeypatch.setattr(dpdu, "bundled_dpdu_dir", lambda: tmp_path / "dpdu")
    (tmp_path / "dpdu/VW_PDUAPI_OE").mkdir(parents=True)
    (tmp_path / "dpdu/VW_PDUAPI_x86").mkdir(parents=True)
    _fake_dll(tmp_path / "dpdu/VW_PDUAPI_OE/PDUAPI_VW.dll")
    _fake_dll(tmp_path / "dpdu/VW_PDUAPI_x86/PDUAPI_VW.dll", machine=0x14C)

    found = dpdu.discover_dpdu()
    assert [a["name"] for a in found] == ["ContiTool · VW_PDUAPI_OE"]
    assert found[0]["dll"].endswith("PDUAPI_VW.dll")


def test_the_driver_the_user_picked_wins_over_a_longer_name_containing_it(monkeypatch) -> None:
    api = FakePduApi()
    loaded: list[str] = []
    monkeypatch.setattr(dpdu, "discover_dpdu", lambda: [
        {"name": "VW_D_PDU_API_OE_2", "dll": "b.dll", "version": "27.2.0"},
        {"name": "VW_D_PDU_API_OE", "dll": "a.dll", "version": "27.2.0"},
    ])
    monkeypatch.setattr(dpdu.C, "WinDLL", lambda path: (loaded.append(path), api)[1], raising=False)
    bus = DPduBus("VW_D_PDU_API_OE")
    assert loaded == ["a.dll"] and bus.channel_key == "VW_D_PDU_API_OE" and bus.driver_version == "27.2.0"
    bus.shutdown()


def test_the_monitor_link_stays_drained_while_no_operation_runs(monkeypatch) -> None:
    """The link is held open like ODIS holds it, so somebody has to keep taking the driver's events: a quiet spell
    must not leave a backlog for the next operation to chew through before it sees its own answer."""
    api = FakePduApi()
    monkeypatch.setattr(dpdu, "DPduBus", lambda channel, bitrate: DPduBus(channel, bitrate, dll=api))
    bus = dpdu.open_session("")
    dpdu.release_session(bus)  # idle, as between two operations

    api.extra_rx += [(0x17F00010, bytes(8), b"\x00\x00\x00\x00")] * 3
    end = time.monotonic() + 2.0
    while len(bus._pending) < 3 and time.monotonic() < end:
        time.sleep(0.005)
    assert len(bus._pending) == 3 and not api.events[api.monitor]  # taken with nobody polling

    assert dpdu.open_session("") is bus and not bus._pending  # and the next operation starts on a clean queue
    dpdu.release_session(bus)
    dpdu.close_session()
    assert api.destructed


def test_a_module_failing_in_an_unexpected_way_does_not_hide_the_vci_behind_it() -> None:
    """Only 0x01 was tolerated before, so any other answer aborted the search at the first module."""
    set_lang("en")
    api = FakePduApi()
    api.modules = [(14, 0x10000009, b"VendorName='Volkswagen AG' ModuleName='VAS6154A-WLAN'"), VAS6154]
    api.connect_ok = {0x10000001}
    api.connect_rc = {0x10000009: 0xA3}  # PDU_ERR_MODULE_NOT_CONNECTED, not the 0x01 we had expected
    bus = DPduBus(dll=api)
    assert api.connected == [0x10000009, 0x10000001]
    assert bus.module_label == "VAS6154A" and not bus.spent
    bus.shutdown()


def test_a_module_that_connects_but_gives_no_raw_can_is_not_the_one_we_keep() -> None:
    """Issue #12: connecting proves nothing — a foreign driver accepts the connect and only then refuses the
    raw-CAN resource, which reached users as a bare `PDUCreateComLogicalLink: D-PDU error 0x01`."""
    set_lang("en")
    api = FakePduApi()
    api.modules = [(14, 0x10000009, b"VendorName='Volkswagen AG' ModuleName='VAS6154A-STALE'"), VAS6154]
    api.connect_ok = {0x10000009, 0x10000001}  # both connect happily
    api.create_rc_for = {0x10000009: 0x01}  # but only the second one has a raw CAN channel

    bus = DPduBus(dll=api)
    assert api.connected == [0x10000009, 0x10000001]
    assert bus.module_label == "VAS6154A" and bus.hmod == 0x10000001 and not bus.spent
    bus.shutdown()


def test_the_last_module_refusing_raw_can_is_reported_in_words() -> None:
    set_lang("en")
    api = FakePduApi()
    api.modules = [SOFTING]  # no VW VCI on this PC at all
    api.connect_ok = {0x10000004}
    api.create_rc = 0x01  # not only 0x50: another vendor's driver answers 0x01 here
    with pytest.raises(can.CanError, match="VAS5054A#083600808.*raw CAN"):
        DPduBus(dll=api)
    assert api.destructed


def test_an_adapter_without_rawmode_falls_back_to_fixed_id_links() -> None:
    """Issue #12: a genuine VAS6154A refuses RawMode on every driver. Try the ODIS-style link instead, and only
    keep it when it actually carries a 10 03 — a wrong guess must end as "not supported", not half working."""
    set_lang("en")
    api = FakePduApi()
    api.rawmode_ok = False

    bus = DPduBus(dll=api)
    assert bus.nonraw and sorted(bus.nonraw) == [0x6F0, 0x710]  # both pairs opened
    assert {v["phys"] for v in api.nonraw_links.values()} >= {0x710, 0x6F0}  # ids really written to the URID table
    res = can_identify("", bus=bus)  # the whole UDS stack now runs over the fallback
    assert {i["did"]: i["value"] for i in res["ident"]}["F187"] == "3Q0907530AA"
    bus.shutdown()


def test_a_frame_to_an_id_the_fallback_has_no_link_for_is_refused() -> None:
    set_lang("en")
    api = FakePduApi()
    api.rawmode_ok = False
    bus = DPduBus(dll=api)
    with pytest.raises(can.CanError, match="only on identifiers"):
        bus.send(can.Message(arbitration_id=0x123, data=bytes(8), is_extended_id=False))
    bus.shutdown()


def test_a_fallback_link_that_opens_but_carries_nothing_is_refused(monkeypatch) -> None:
    """Opening proves nothing. If 10 03 brings nothing back, the adapter is reported unsupported rather than
    left half working — that is the whole point of verifying instead of guessing."""
    set_lang("en")
    monkeypatch.setattr(dpdu, "NONRAW_VERIFY_WAIT", 0.2)
    api = FakePduApi()
    api.rawmode_ok = False
    api.nonraw_silent = True
    with pytest.raises(can.CanError, match="no raw CAN channel"):
        DPduBus(dll=api)
    assert api.destructed


def test_an_adapter_that_gives_neither_rawmode_nor_the_fallback_reports_the_refusal() -> None:
    set_lang("en")
    api = FakePduApi()
    api.rawmode_ok = api.nonraw_ok = False
    with pytest.raises(can.CanError, match="no raw CAN channel"):
        DPduBus(dll=api)
    assert api.destructed


def test_closing_never_pulls_the_handles_out_from_under_a_running_operation(monkeypatch) -> None:
    """Quitting mid-write: PDUDisconnect/PDUDestruct while a worker sits in a ctypes call takes the driver down."""
    api = FakePduApi()
    monkeypatch.setattr(dpdu, "CLOSE_WAIT", 0.1)
    monkeypatch.setattr(dpdu, "DPduBus", lambda channel, bitrate: DPduBus(channel, bitrate, dll=api))
    bus = dpdu.open_session("")  # claimed, as by a running operation

    dpdu.close_session()
    assert not api.destructed  # left alone…
    assert bus.spent  # …but never handed to anyone again

    dpdu.release_session(bus)
    bus.shutdown()
    assert api.destructed


def test_a_link_that_saw_a_vci_error_is_not_handed_out_again(monkeypatch) -> None:
    api = FakePduApi()
    monkeypatch.setattr(dpdu, "DPduBus", lambda channel, bitrate: DPduBus(channel, bitrate, dll=api))
    bus = dpdu.open_session("")
    bus.spent = True  # set wherever the VCI drops a link or refuses a frame
    dpdu.release_session(bus)
    fresh = dpdu.open_session("")
    assert fresh is not bus
    dpdu.release_session(fresh)
    dpdu.close_session()
    assert fresh._rx_thread is None


class UdsCapablePduApi(FakePduApi):
    """FakePduApi extended with ISO 22900-2 `ISO_15765_3_on_ISO_15765_2` UDS link + VAG FBL responder."""

    UDS_RSC_ID = 0x30010001

    def __init__(self, *, require_resource_lookup: bool = False, silent_uds: bool = False,
                 finish_on_78: bool = False) -> None:
        super().__init__()
        self.require_resource_lookup = require_resource_lookup
        self.silent_uds = silent_uds
        self.finish_on_78 = finish_on_78
        self.uds_links: set[int] = set()
        self.uds_urid: dict[int, dict[int, int]] = {}
        self.uds_sendrecv_count = 0
        self.flashed_app = bytearray()
        self._unlocked = False
        self.objects.update({
            "ISO_15765_3_on_ISO_15765_2": 0x30,
            "CP_Baudrate": 126,
            "CP_CanFillerByteHandling": 0x41,
            "CP_CanFillerByte": 0x42,
            "CP_TesterPresentHandling": 0x43,
            "CP_BlockSize": 0x44,
            "CP_StMin": 0x45,
            "CP_P2Max": 0x46,
            "CP_P2Star": 0x47,
            "CP_RC78CompletionTimeout": 0x48,
            "CP_RC78Handling": 0x49,
            # the rest with their MDF_VW ids (as ODIS's driver log prints them)
            "CP_CanTransmissionTime": 1, "CP_ModifyTiming": 11, "CP_RC21CompletionTimeout": 18,
            "CP_RC21Handling": 19, "CP_Br": 49, "CP_CanMaxNumWaitFrames": 58, "CP_RepeatReqCountApp": 27,
            "CP_CanPhysReqFormat": 0x1C,
            "CP_CanRespUSDTId": 0x1D,
            "CP_CanRespUSDTFormat": 0x1E,
        })

    def PDUGetComParam(self, _hmod, hcll, param_id, out) -> int:  # noqa: N802
        val = C.c_uint32(self.params.get(hcll, {}).get(param_id, 0))
        item = ParamItem(0x1200, param_id, 0x105, 2, C.cast(C.pointer(val), C.c_void_p))
        self.keep += [val, item]
        out._obj.contents = item
        return 0

    def PDUGetResourceIds(self, hmod, rsc, out) -> int:  # noqa: N802
        assert rsc._obj.ProtocolId == self.objects["ISO_15765_3_on_ISO_15765_2"]
        rids = (C.c_uint32 * 1)(self.UDS_RSC_ID)
        mod_entry = (dpdu.RscIdItemData * 1)(dpdu.RscIdItemData(hmod, 1, C.cast(rids, C.POINTER(C.c_uint32))))
        top = dpdu.RscIdItem(0x1100, 1, C.cast(mod_entry, C.POINTER(dpdu.RscIdItemData)))
        self.keep += [rids, mod_entry, top]
        out._obj.contents = top
        return 0

    def PDUGetUniqueRespIdTable(self, hmod, hcll, out) -> int:  # noqa: N802
        if hcll not in self.uds_links:
            return super().PDUGetUniqueRespIdTable(hmod, hcll, out)
        pids = (0x1A, 0x1C, 0x1D, 0x1E, 0x1B)
        # what the real driver hands out for a fresh UDS link (probe v6 on a VNCI): 0x7E0/0x7E8, formats 5, no UUDT
        vals = (C.c_uint32 * len(pids))(0x7E0, 5, 0x7E8, 5, 0xFFFFFFFF)
        params = (ParamItem * len(pids))(*(
            ParamItem(0x1200, pid, 0x105, 1, C.cast(C.byref(vals, idx * C.sizeof(C.c_uint32)), C.c_void_p))
            for idx, pid in enumerate(pids)
        ))
        entry = (EcuUniqueRespData * 1)(EcuUniqueRespData(0, len(pids), C.cast(params, C.POINTER(ParamItem))))
        table = UridTable(0x1700, 1, C.cast(entry, C.POINTER(EcuUniqueRespData)))
        self.keep += [vals, params, entry, table]
        out._obj.contents = table
        return 0

    def PDUSetUniqueRespIdTable(self, hmod, hcll, table) -> int:  # noqa: N802
        if hcll not in self.uds_links:
            return super().PDUSetUniqueRespIdTable(hmod, hcll, table)
        t = table._obj if hasattr(table, "_obj") else table.contents
        entry = t.pUniqueData[0]
        self.uds_urid_number = entry.UniqueRespIdentifier
        self.uds_urid[hcll] = {
            entry.pParams[i].ComParamId: C.cast(entry.pParams[i].pComParamData, C.POINTER(C.c_uint32)).contents.value
            for i in range(entry.NumParamItems)
        }
        return 0

    def PDUCreateComLogicalLink(self, hmod, rsc, resource, tag, phcll, flag) -> int:  # noqa: N802
        is_uds_rsc = rsc is not None and rsc._obj.ProtocolId == self.objects["ISO_15765_3_on_ISO_15765_2"]
        if is_uds_rsc and self.require_resource_lookup and resource == 0xFFFFFFFE:
            return 0x50
        if is_uds_rsc or resource == self.UDS_RSC_ID:
            h = 0x20020000 + len(self.links)
            self.links[h] = tuple(flag._obj.pFlagData[i] for i in range(4))
            self.params[h], self.events[h] = {}, []
            self.uds_links.add(h)
            phcll._obj.value = h
            return 0
        return super().PDUCreateComLogicalLink(hmod, rsc, resource, tag, phcll, flag)

    def _queue_uds_result(self, hcll: int, hcop: int, payload: bytes) -> None:
        buf = (U8 * len(payload)).from_buffer_copy(payload)
        fl = (U8 * 4)(0, 0, 0, 0)
        r = ResultData(FlagData(4, fl), 0, 1, FlagData(0, None), 0, 0, None, len(payload), C.cast(buf, C.POINTER(U8)))
        ev = EventItem(IT_RESULT, hcop, None, 0, C.cast(C.pointer(r), C.c_void_p))
        self.keep += [buf, fl, r, ev]
        self.events[hcll].append(ev)

    def _queue_uds_done(self, hcll: int, hcop: int) -> None:
        st = C.c_uint32(0x8012)
        ev = EventItem(IT_STATUS, hcop, None, 0, C.cast(C.pointer(st), C.c_void_p))
        self.keep += [st, ev]
        self.events[hcll].append(ev)

    def _start_cop(self, hmod, hcll, cop, size, data, ctrl, tag, hcop) -> int:
        if hcll not in self.uds_links:
            return super()._start_cop(hmod, hcll, cop, size, data, ctrl, tag, hcop)
        c = ctrl._obj
        cid = self.next_cop
        self.next_cop += 1
        hcop._obj.value = cid
        if cop in (COPT_STARTCOMM, COPT_STOPCOMM):
            self._queue_uds_done(hcll, cid)
            return 0
        assert cop == COPT_SENDRECV and c.NumPossibleExpectedResponses == 2
        # as ODIS's kernel fills them: Time 0, acceptance ids 0 (positive) and 1 (negative)
        assert c.Time == 0
        assert (c.pExpectedResponseArray[0].AcceptanceId, c.pExpectedResponseArray[1].AcceptanceId) == (0, 1)
        if self.silent_uds:
            return 0
        if c.NumSendCycles == 0:
            # Follow-up receive-only primitive after a driver finished early on 7F 31 78
            self._queue_uds_result(hcll, cid, bytes.fromhex("7101ff0000"))
            self._queue_uds_done(hcll, cid)
            return 0

        self.uds_sendrecv_count += 1
        req = bytes(data[:size])
        req_sid = req[0]
        exp0, exp1 = c.pExpectedResponseArray[0], c.pExpectedResponseArray[1]
        from contitool.can.transport import positive_prefix

        # as ODIS matches on this VCI: SID + 0x40 and the echoed DID / routine / block counter (76 <seq>)
        n = exp0.NumMaskPatternBytes
        assert exp0.ResponseType == 0 and bytes(exp0.pPatternData[:n]) == positive_prefix(req)
        assert bytes(exp0.pMaskData[:n]) == b"\xff" * n
        assert exp1.ResponseType == 1 and exp1.pPatternData[0] == 0x7F and exp1.pPatternData[1] == req_sid

        from contitool.can.payloads import fbl_sa2

        if req == b"\x3e\x00":
            self._queue_uds_result(hcll, cid, b"\x7e\x00")
            self._queue_uds_done(hcll, cid)
        elif req == b"\x10\x03":
            self._queue_uds_result(hcll, cid, b"\x7f\x10\x7e")
            self._queue_uds_done(hcll, cid)
        elif req == b"\x10\x02":
            self._queue_uds_result(hcll, cid, bytes.fromhex("5002003201f4"))
            self._queue_uds_done(hcll, cid)
        elif req == b"\x27\x11":
            self._queue_uds_result(hcll, cid, bytes.fromhex("671112345678"))
            self._queue_uds_done(hcll, cid)
        elif req[:2] == b"\x27\x12":
            assert int.from_bytes(req[2:6], "big") == fbl_sa2(0x12345678)
            self._unlocked = True
            self._queue_uds_result(hcll, cid, b"\x67\x12")
            self._queue_uds_done(hcll, cid)
        elif req[:3] == b"\x2e\xf1\x5a":
            self.fingerprint = req[3:]
            self._queue_uds_result(hcll, cid, b"\x6e\xf1\x5a")
            self._queue_uds_done(hcll, cid)
        elif req == bytes.fromhex("3101ff000101"):
            assert self._unlocked
            self.flashed_app.clear()
            self._queue_uds_result(hcll, cid, bytes.fromhex("7f3178"))
            if not self.finish_on_78:
                self._queue_uds_result(hcll, cid, bytes.fromhex("7101ff0000"))
            self._queue_uds_done(hcll, cid)
        elif req[:3] == b"\x34\x00\x44":
            self._queue_uds_result(hcll, cid, bytes.fromhex("74200f02"))
            self._queue_uds_done(hcll, cid)
        elif req[0] == 0x36:
            self.flashed_app.extend(req[2:])
            self._queue_uds_result(hcll, cid, bytes([0x76, req[1]]))
            self._queue_uds_done(hcll, cid)
        elif req == b"\x37":
            self._queue_uds_result(hcll, cid, b"\x77")
            self._queue_uds_done(hcll, cid)
        elif req[:4] == bytes.fromhex("31010202"):
            self._queue_uds_result(hcll, cid, bytes.fromhex("7101020200"))
            self._queue_uds_done(hcll, cid)
        elif req == bytes.fromhex("3101ff01"):
            self._queue_uds_result(hcll, cid, bytes.fromhex("7101ff0100"))
            self._queue_uds_done(hcll, cid)
        elif req == b"\x11\x01":
            err = dpdu.ErrorData(dpdu.ERR_EVT_RX_TIMEOUT, 0)
            ev = EventItem(IT_ERROR, cid, None, 0, C.cast(C.pointer(err), C.c_void_p))
            self.keep += [err, ev]
            self.events[hcll].append(ev)
            self._queue_uds_done(hcll, cid)
        return 0


def test_uds_application_flash_uses_one_isotp_primitive_per_514b_block_and_restores_rawmode(monkeypatch) -> None:
    """1.52 MB Application UDS write sends 2,975 ISO-TP primitives (not 220,150 raw frames) and restores RawMode."""
    from contitool.can import J533CanLink, workflows
    from contitool.core.constants import APP_SIZE

    monkeypatch.setattr(workflows.time, "sleep", lambda _s: None)
    api = UdsCapablePduApi(require_resource_lookup=True, finish_on_78=True)
    bus = DPduBus(dll=api)
    app_image = bytes(((i * 37) ^ (i >> 8)) & 0xFF for i in range(APP_SIZE))

    with J533CanLink("", bus=bus) as link:
        res = workflows._program_application_uds(link, app_image)
        assert res["hardware_isotp"] is True
        assert res["bytes_transferred"] == APP_SIZE
        assert res["reset_response"] == "no response after reset"
        assert bytes(api.flashed_app) == app_image
        # The bootloader keeps this fingerprint (+ a status byte) as the last F15B record, and the RAM-loader
        # entry's stage 1 lands record bytes 5..9 on 0xFEDE0C62..66. 2.0.1d wrote serial 01 02 03 04 05 06, put
        # 03 on 0C62 (suppress-positive-response) and every later entry went unanswered at stage 1.
        assert len(api.fingerprint) == 9 and api.fingerprint[5:9] == bytes(4)
        # 2,975 TransferData blocks + ~10 setup/check/reset primitives (vs 220,150 RawMode primitives!), all on one
        # link of one module session: reconnecting the module mid-transfer (2.0.3b) reset nothing in the VCI
        assert 2980 <= api.uds_sendrecv_count <= 2995
        assert len(api.uds_urid) == 1 and not any(c[0] == "module_disconnect" for c in api.calls)
        urid = next(iter(api.uds_urid.values()))
        assert urid[0x1A] == 0x710 and urid[0x1D] == 0x77A
        assert urid[0x1C] == urid[0x1E] == 5 and urid[0x1B] == 0xFFFFFFFF
        assert api.uds_urid_number == 1  # ODIS numbers the gateway's entry 1
        # the link as ODIS-E's kernel opens it from its ODX data (spec + PR_UDSOnCAN + BV_GatewUDS)
        uds_link = next(iter(api.uds_urid))
        prm = api.params[uds_link]
        o = api.objects
        assert prm[o["CP_CanFillerByte"]] == 0x55 and prm[o["CP_CanFillerByteHandling"]] == 1
        assert prm[o["CP_RC78Handling"]] == 1 and prm[o["CP_RC78CompletionTimeout"]] == 100_000_000
        assert prm[o["CP_RC21Handling"]] == 1 and prm[o["CP_RC21CompletionTimeout"]] == 60_000_000
        assert prm[o["CP_Br"]] == 0 and prm[o["CP_ModifyTiming"]] == 1 and prm[o["CP_CanMaxNumWaitFrames"]] == 15
        assert prm[o["CP_P2Max"]] == 200_000 and prm[o["CP_P2Star"]] == 5_150_000
        assert prm[o["CP_TesterPresentHandling"]] == 1 and prm[o["CP_CanTransmissionTime"]] == 150_000
        # ODIS's own flash sequence switches the VCI's request repeats off before the first `36`
        assert prm[o["CP_RepeatReqCountApp"]] == 0
        # After _program_application_uds exits, RawMode (0x6F0/0x6F1 + monitor) is immediately live again
        assert not bus.spent and bus.h_rx and bus.h_tx
        api._result((0x6F1).to_bytes(4, "big") + b"\x84\x00\x00\x00\x00", b"\x00\x00\x00\x00")
        assert bytes(link.receive_frame(0x6F1, timeout=1.0).data) == b"\x84\x00\x00\x00\x00"
    bus.shutdown()


class CallbackPduApi(UdsCapablePduApi):
    """The driver as ODIS uses it: one callback per link, called whenever an event is queued on that link."""

    def __init__(self, **kwargs) -> None:
        super().__init__(**kwargs)
        self.callbacks: dict[int, object] = {}

    def PDURegisterEventCallback(self, _hmod, hcll, cb) -> int:  # noqa: N802
        self.calls.append(("callback", hcll, cb is not None))
        if cb is None:
            self.callbacks.pop(hcll, None)
        else:
            self.callbacks[hcll] = cb
        return 0

    def notify(self, hcll: int) -> None:
        if (cb := self.callbacks.get(hcll)) is not None:
            cb(0x0801, 0x10000001, hcll, None, None)  # PDU_EVT_DATA_AVAILABLE

    def _result(self, raw, flags, link=None) -> None:
        super()._result(raw, flags, link)
        self.notify(self.monitor if link is None else link)

    def _queue_uds_done(self, hcll: int, hcop: int) -> None:
        super()._queue_uds_done(hcll, hcop)
        self.notify(hcll)

    def _start_cop(self, hmod, hcll, *rest) -> int:
        rc = super()._start_cop(hmod, hcll, *rest)
        self.notify(hcll)  # a send primitive is finished by the "VCI" right away and reported
        return rc


def test_monitor_and_uds_links_get_a_callback_before_connect_and_lose_it_after_disconnect(monkeypatch) -> None:
    """ODIS registers PDURegisterEventCallback on each link before PDUConnect and clears it (NULL) after
    PDUDisconnect, before destroying it — on a connected link the driver refuses NULL (0x84, #21). A reader sleeps
    until the driver calls, instead of polling the event queue. The RawMode send link keeps its verified poll."""
    from contitool.can import J533CanLink, workflows
    from contitool.core.constants import APP_SIZE

    monkeypatch.setattr(workflows.time, "sleep", lambda _s: None)
    api = CallbackPduApi(require_resource_lookup=True, finish_on_78=True)
    bus = DPduBus(dll=api)
    assert api.calls.index(("callback", bus.h_rx, True)) < api.calls.index(("connect", bus.h_rx))
    assert not any(c[:2] == ("callback", bus.h_tx) for c in api.calls)

    # a reader sleeping on a watched link is woken by the callback, not by its timeout
    bus._watch(0x2FFF0000)
    bus._wake[0x2FFF0000].clear()
    threading.Timer(0.05, api.notify, args=(0x2FFF0000,)).start()
    t0 = time.monotonic()
    bus._wait(0x2FFF0000, 5.0, cap=5.0)
    assert 0.03 < time.monotonic() - t0 < 1.0
    bus._unwatch(0x2FFF0000)

    app_image = bytes(((i * 37) ^ (i >> 8)) & 0xFF for i in range(APP_SIZE))
    with J533CanLink("", bus=bus) as link:
        res = workflows._program_application_uds(link, app_image)
        assert res["hardware_isotp"] is True and bytes(api.flashed_app) == app_image
    uds = next(iter(api.uds_urid))
    assert api.calls.index(("callback", uds, True)) < api.calls.index(("connect", uds))
    assert api.calls.index(("disconnect", uds)) < api.calls.index(("callback", uds, False))
    first_mon = next(c[1] for c in api.calls if c[0] == "cancel")  # the monitor paused for the flash
    assert (api.calls.index(("cancel", first_mon, 1)) < api.calls.index(("disconnect", first_mon))
            < api.calls.index(("callback", first_mon, False)))
    assert set(api.callbacks) == {bus.h_rx}  # RawMode back: the new monitor is watched again
    bus.shutdown()
    assert not api.callbacks


def test_a_driver_that_takes_the_callback_but_never_calls_back_leaves_the_links_on_polling(monkeypatch) -> None:
    from contitool.can import J533CanLink, workflows

    class SilentCallbackPduApi(CallbackPduApi):
        def notify(self, hcll: int) -> None:
            pass

    monkeypatch.setattr(workflows.time, "sleep", lambda _s: None)
    api = SilentCallbackPduApi()
    bus = DPduBus(dll=api)
    assert bus.h_rx and bus.h_rx not in bus._wake and not api.callbacks
    with J533CanLink("", bus=bus) as link, link.uds_session() as hw:
        assert hw and bus._uds_link not in bus._wake  # fell back after STARTCOMM brought no callback
        assert link.request_uds(b"\x10\x02", 0x50, timeout=2.0)[:2] == b"\x50\x02"
    bus.shutdown()


def test_a_bus_abandoned_mid_operation_at_exit_drops_its_callbacks(monkeypatch) -> None:
    api = CallbackPduApi()
    monkeypatch.setattr(dpdu, "DPduBus", lambda channel, bitrate: DPduBus(channel, bitrate, dll=api))
    monkeypatch.setattr(dpdu, "CLOSE_WAIT", 0.05)
    bus = dpdu.open_session("")  # claimed, as by an operation that does not let go
    assert api.callbacks
    dpdu.close_session()
    assert bus.spent and not api.callbacks and not api.destructed  # handles left alone, callbacks gone
    bus.claimed = False
    bus.shutdown()


def test_a_vci_that_dies_mid_flash_is_reported_plainly_not_as_a_switch_to_the_software_path(monkeypatch) -> None:
    """#21/#22: the VCI rebooted at block 553; the user was told "continuing on the verified software path", then
    "this link no longer works". With the VCI gone there is no software path: say what happened and what to do."""
    from contitool.can import J533CanLink, workflows
    from contitool.core.constants import APP_SIZE

    class DyingVci(UdsCapablePduApi):
        def _start_cop(self, hmod, hcll, cop, size, data, ctrl, tag, hcop) -> int:
            if hcll in self.uds_links and cop == COPT_SENDRECV and size > 2 and data[0] == 0x36 and data[1] == 40:
                hcop._obj.value = self.next_cop
                self.next_cop += 1
                st = C.c_uint32(dpdu.CLLST_OFFLINE)  # the driver's last word on the link before the TCP loss
                self.keep.append(st)
                self.events[hcll].append(EventItem(IT_STATUS, 0, None, 0, C.cast(C.pointer(st), C.c_void_p)))
                self.connect_ok, self.create_rc = set(), 0x11  # and nothing reconnects any more
                return 0
            return super()._start_cop(hmod, hcll, cop, size, data, ctrl, tag, hcop)

    set_lang("en")
    monkeypatch.setattr(workflows.time, "sleep", lambda _s: None)
    monkeypatch.setattr(dpdu, "VCI_RESTART_WAIT", 0.0)
    from contitool.progress import OperationReporter

    warnings: list[str] = []

    class Rep(OperationReporter):
        def warning(self, message: str) -> None:
            warnings.append(message)

    api = DyingVci(require_resource_lookup=True, finish_on_78=True)
    bus = DPduBus(dll=api)
    app_image = bytes(((i * 37) ^ (i >> 8)) & 0xFF for i in range(APP_SIZE))
    with J533CanLink("", bus=bus) as link:
        with pytest.raises(can.CanOperationError, match="Lost the VCI mid-transfer.*FBL.*power-cycle"):
            workflows._program_application_uds(link, app_image, reporter=Rep())
    assert not any("software path" in w for w in warnings)
    assert bus.spent
    bus.shutdown()


def test_uds_session_falls_back_to_rawmode_when_isotp_probe_stays_silent() -> None:
    from contitool.can import J533CanLink

    api = UdsCapablePduApi(silent_uds=True)
    bus = DPduBus(dll=api)
    with J533CanLink("", bus=bus) as link:
        with link.uds_session() as hw_active:
            assert hw_active is False
        assert bus.uds_refusal.startswith("3E 00")  # why goes into the flash result: a report can tell
        assert not bus.spent and bus.h_rx and bus.h_tx
        res = can_identify("", bus=bus)
        assert {i["did"]: i["value"] for i in res["ident"]}["F187"] == "3Q0907530AA"
    bus.shutdown()


def test_rawmode_tx_link_is_never_recycled_in_the_middle_of_a_frame_stream(monkeypatch) -> None:
    """A STOPCOMM wait between two frames of one packet outlives the receiver, so send() must never recycle."""
    monkeypatch.setattr(dpdu, "MAX_RAW_TX_COPS_BEFORE_RECYCLE", 25)
    api = FakePduApi()
    bus = DPduBus(dll=api)
    first_tx = bus.h_tx
    mon = bus.h_rx
    for i in range(60):
        bus.send(can.Message(arbitration_id=0x6F0, data=i.to_bytes(8, "little"), is_extended_id=False))
    assert bus.h_tx == first_tx and bus._tx_cop_count == 60  # the stream ran on one link, untouched
    assert bus.h_rx == mon and not bus.spent
    bus.shutdown()


def test_rawmode_tx_link_recycles_at_a_boundary_before_vci_primitive_table_overflows(monkeypatch) -> None:
    monkeypatch.setattr(dpdu, "MAX_RAW_TX_COPS_BEFORE_RECYCLE", 25)
    api = FakePduApi()
    bus = DPduBus(dll=api)
    first_tx = bus.h_tx
    mon = bus.h_rx
    for i in range(20):
        bus.send(can.Message(arbitration_id=0x6F0, data=i.to_bytes(8, "little"), is_extended_id=False))
    bus.maybe_recycle_tx()
    assert bus.h_tx == first_tx and bus._tx_cop_count == 20  # not due yet: 20 < 25
    for i in range(10):
        bus.send(can.Message(arbitration_id=0x6F0, data=i.to_bytes(8, "little"), is_extended_id=False))
    bus.maybe_recycle_tx()
    assert bus.h_tx != first_tx and bus._tx_cop_count == 0  # due at 30, reopened and counted from scratch
    assert bus.h_rx == mon and not bus.spent
    bus.shutdown()


def test_the_isotp_and_loader_paths_ask_for_a_recycle_at_their_own_boundaries(monkeypatch) -> None:
    from contitool.can import J533CanLink

    monkeypatch.setattr(dpdu, "MAX_RAW_TX_COPS_BEFORE_RECYCLE", 1)
    api = FakePduApi()
    bus = DPduBus(dll=api)
    with J533CanLink("", bus=bus) as link:
        link.send_uds(b"\x3e\x80")  # one frame out, so one COP is now on the clock
        before = bus.h_tx
        link.send_uds(b"\x3e\x80")  # the next request begins: a boundary, so the worn link is replaced first
        assert bus.h_tx != before
        before = bus.h_tx
        with pytest.raises(TimeoutError):  # no loader to answer the sync frame; the recycle still happened
            link.send_loader_payload(b"\x00" * 8)
        assert bus.h_tx != before
        before = bus.h_tx
        with link.no_link_recycle():  # the RAM-loader entry: due or not, nothing may pause it
            link.send_uds(b"\x3e\x80")
            link.send_uds(b"\x3e\x80")
        assert bus.h_tx == before
    bus.shutdown()


def test_stuck_send_primitive_reports_lost_vci_ack_instead_of_fake_queue_full() -> None:
    """Reproduces #113.log hCoP=0x1e8f0: a primitive stuck in IDLE without 0x70 means nothing acknowledged it."""
    set_lang("en")
    api = FakePduApi()
    bus = DPduBus(dll=api)
    api._get_event = lambda *_a: 0x71  # the primitive sits in IDLE: no COPST_FINISHED, no CLLST_OFFLINE either
    bus.send(can.Message(arbitration_id=0x6F0, data=bytes(8), is_extended_id=False), timeout=0.05)
    # From the PC side a missing CAN acknowledge and a hung VCI look the same, so the message names both.
    with pytest.raises(can.CanOperationError, match="never went out.*bus.*VCI itself hung"):
        bus.send(can.Message(arbitration_id=0x6F0, data=bytes(8), is_extended_id=False), timeout=0.05)
    assert any(c[0] == "cancel" for c in api.calls)
    assert bus.spent
    bus.shutdown()


def test_a_spent_link_refuses_the_next_frame_at_once_instead_of_waiting_out_the_timeout() -> None:
    """A retry loop around an ECU reset sends many frames; each one must not cost another full timeout."""
    set_lang("en")
    api = FakePduApi()
    bus = DPduBus(dll=api)
    api._get_event = lambda *_a: 0x71
    bus.send(can.Message(arbitration_id=0x6F0, data=bytes(8), is_extended_id=False), timeout=0.05)
    with pytest.raises(can.CanOperationError):
        bus.send(can.Message(arbitration_id=0x6F0, data=bytes(8), is_extended_id=False), timeout=0.05)
    started = time.monotonic()
    for _ in range(5):
        with pytest.raises(can.CanOperationError, match="no longer works"):
            bus.send(can.Message(arbitration_id=0x6F0, data=bytes(8), is_extended_id=False), timeout=2.0)
    assert time.monotonic() - started < 0.5  # five frames, not five two-second waits
    bus.shutdown()


def test_a_stuck_primitive_on_a_fixed_id_adapter_is_cancelled_on_its_own_link() -> None:
    """Without raw CAN each id has its own link; cancelling a stuck cop on the wrong one leaves it stuck."""
    set_lang("en")
    api = FakePduApi()
    api.rawmode_ok = False
    bus = DPduBus(dll=api)
    assert bus.nonraw and len(bus.nonraw) >= 2
    link_710 = bus.nonraw[0x710]
    api._get_event = lambda *_a: 0x71  # from here on nothing finishes
    tester_present = b"\x02\x3e\x80" + b"\xaa" * 5
    bus.send(can.Message(arbitration_id=0x710, data=tester_present, is_extended_id=False), timeout=0.05)
    other = next(i for i in sorted(bus.nonraw) if i != 0x710)
    with pytest.raises(can.CanOperationError):
        bus.send(can.Message(arbitration_id=other, data=tester_present, is_extended_id=False), timeout=0.05)
    cancels = [c for c in api.calls if c[0] == "cancel"]
    assert cancels and all(c[1] == link_710 for c in cancels)  # the link the stuck frame was started on
    bus.shutdown()


def test_leaving_hardware_iso_tp_on_a_fixed_id_adapter_comes_back_even_after_an_error_marked_the_bus_spent() -> None:
    """A failed 36 can set `spent`; the reopened fixed-id links are new and must not inherit it, or their own
    check frame is refused and the software retry of that block never gets a link."""
    set_lang("en")
    api = FakePduApi()
    api.rawmode_ok = False
    bus = DPduBus(dll=api)
    assert bus.nonraw and bus._nonraw_verified
    bus._pause_raw()
    bus.spent = True  # what CLLST_OFFLINE / a failed _call on the hardware link leaves behind
    bus._nonraw_verified = False  # as after a VCI restart: the links are checked again with a real 10 03
    bus._resume_raw()
    assert not bus.spent and sorted(bus.nonraw) == [0x6F0, 0x710]
    bus.shutdown()


def test_reopening_a_proven_fixed_id_fallback_does_not_ask_a_rebooting_ecu_again() -> None:
    """After `11 01` the ECU is silent for a while; a reopen that insisted on a `10 03` answer would call a
    successful flash failed. The fallback proved itself when the session opened, so the reopen does not ask."""
    set_lang("en")
    api = FakePduApi()
    api.rawmode_ok = False
    bus = DPduBus(dll=api)
    bus._pause_raw()
    api.gw.answers = False  # rebooting
    bus._resume_raw()
    assert not bus.spent and bus.nonraw
    bus.shutdown()


def test_a_bus_that_cannot_reopen_after_a_refused_hardware_link_is_marked_spent_not_handed_out_again() -> None:
    set_lang("en")
    api = UdsCapablePduApi(silent_uds=True)
    bus = DPduBus(dll=api)
    api.rawmode_ok = api.nonraw_ok = False  # the adapter gives nothing back once the links are closed
    with pytest.raises(can.CanError):
        with bus.uds_session():
            pass
    assert bus.spent
    bus.shutdown()


def test_a_j2534_driver_behind_the_vw_driver_is_named_and_kept_away_from_memory(monkeypatch) -> None:
    """Issue #17: no VW VCI on the PC, only OpenVCX32 (a VCX's J2534 driver) wrapped by the VW driver. It refused
    RawMode, and the memory stream lost four frames in five. Name the module, say what to pick instead, and refuse
    the RAM-Loader before anything is sent instead of failing a read after 20 s."""
    from contitool.can import j2534, workflows
    from contitool.report import environment

    set_lang("en")
    api = FakePduApi()
    api.modules = [(12, 0x10000001, b"VendorName='OpenVCX' ModuleName='OpenVCX32' J2534 Standard Version='4.04'")]
    api.rawmode_ok = False
    monkeypatch.setattr(dpdu, "DPduBus", lambda channel, bitrate: DPduBus(channel, bitrate, dll=api))
    monkeypatch.setattr(j2534, "discover_j2534", lambda: [j2534.J2534Device("VXDIAG OpenVCX", "VXDIAG", r"C:\x\OpenVCX32.dll", 32)])
    bus = dpdu.open_session("", 500_000)
    try:
        assert bus.j2534_wrapper and bus.nonraw
        assert bus.describe() == "OpenVCX32 (OpenVCX), J2534 through the VW driver, no raw CAN"
        assert environment("dpdu")["D-PDU module"] == bus.describe()

        warnings: list[str] = []

        class Rep:
            def warning(self, msg):
                warnings.append(msg)

            def __getattr__(self, _name):
                return lambda *a, **k: None

        can_identify("", interface="dpdu", bus=bus, reporter=Rep())
        assert len(warnings) == 1 and "not a VAS 6154" in warnings[0] and "32-bit" in warnings[0]

        monkeypatch.setattr(j2534, "discover_j2534", lambda: [j2534.J2534Device("VCX", "OpenVCX", r"C:\x\v64.dll", 64)])
        assert "Pick the J2534 adapter “VCX” directly" in workflows._j2534_wrapper_problem(bus)

        monkeypatch.setattr(workflows, "_enter_ram_loader_once", lambda *_a: pytest.fail("no RAM-Loader entry"))
        link = workflows.J533CanLink("", interface="dpdu", bus=bus)
        with pytest.raises(RuntimeError, match="cannot be read or written"):
            workflows.enter_ram_loader(link)
    finally:
        dpdu.release_session(bus)
        dpdu.close_session()


def test_vci_firmware_update_returning_0x01_on_module_connect_retries_and_connects(monkeypatch) -> None:
    """Issue #23: when PDUAPI_VW.dll reflashes the VCI inside PDUModuleConnect (~15-50 s), it logs 'UPDATE complete'
    and returns 0x01 (PDU_ERR_FCT_FAILED); a fresh PDUConstruct/PDUModuleConnect after the VCI restarts succeeds."""
    monkeypatch.setattr(dpdu, "VCI_RESTART_WAIT", 0.0)
    monkeypatch.setattr(dpdu, "VCI_UPDATE_MIN_WAIT", 0.0)

    class UpdatingVciApi(FakePduApi):
        def __init__(self) -> None:
            super().__init__()
            self.constructs = 0

        def PDUConstruct(self, *_a) -> int:  # noqa: N802
            self.constructs += 1
            return 0

        def PDUModuleConnect(self, hmod) -> int:  # noqa: N802
            self.connected.append(hmod)
            return 0x01 if len(self.connected) == 1 else 0

    api = UpdatingVciApi()
    bus = DPduBus(dll=api)
    assert api.constructs == 2 and api.connected == [0x10000001, 0x10000001]
    assert api.monitor_started and not bus.spent
    bus.shutdown()


def test_rawcan_resource_lookup_and_0x10000_refusal_fallback() -> None:
    """Issues #10 & #23: D-PDU 30.3 / 31.1 returns 0x10000 for 0x30030003. Look up the MDF's raw-CAN resource ID via
    PDUGetResourceIds first, and if RawMode is still refused with 0x10000, fall back cleanly to fixed-id links."""
    set_lang("en")

    # 1. MDF renumbered RawCAN resource to 0x30030099 -> PDUGetResourceIds resolves it and RawMode opens cleanly
    class RenumberedRawCanApi(FakePduApi):
        NEW_RAW_RSC = 0x30030099

        def PDUGetResourceIds(self, hmod, rsc, out) -> int:  # noqa: N802
            assert rsc._obj.ProtocolId == self.objects["ISO_11898_RAW"]
            rids = (C.c_uint32 * 1)(self.NEW_RAW_RSC)
            mod_entry = (dpdu.RscIdItemData * 1)(dpdu.RscIdItemData(hmod, 1, C.cast(rids, C.POINTER(C.c_uint32))))
            top = dpdu.RscIdItem(0x1100, 1, C.cast(mod_entry, C.POINTER(dpdu.RscIdItemData)))
            self.keep += [rids, mod_entry, top]
            out._obj.contents = top
            return 0

        def PDUCreateComLogicalLink(self, hmod, rsc, resource, tag, phcll, flag) -> int:  # noqa: N802
            if rsc is None and resource == RAWCAN_OBD6_14:
                return 0x10000
            if rsc is None and resource == self.NEW_RAW_RSC:
                return super().PDUCreateComLogicalLink(hmod, None, RAWCAN_OBD6_14, tag, phcll, flag)
            return super().PDUCreateComLogicalLink(hmod, rsc, resource, tag, phcll, flag)

    api_renum = RenumberedRawCanApi()
    bus_renum = DPduBus(dll=api_renum)
    assert api_renum.monitor_started and not bus_renum.nonraw
    bus_renum.shutdown()

    # 2. Adapter refuses RawMode altogether with vendor code 0x10000 -> falls back to _open_nonraw fixed-id links
    class VendorRefusalApi(FakePduApi):
        def PDUCreateComLogicalLink(self, hmod, rsc, resource, tag, phcll, flag) -> int:  # noqa: N802
            if rsc is None:
                return 0x10000
            return super().PDUCreateComLogicalLink(hmod, rsc, resource, tag, phcll, flag)

    api_fallback = VendorRefusalApi()
    bus_fallback = DPduBus(dll=api_fallback)
    assert bus_fallback.nonraw and sorted(bus_fallback.nonraw) == [0x6F0, 0x710]
    res = can_identify("", bus=bus_fallback)
    assert {i["did"]: i["value"] for i in res["ident"]}["F187"] == "3Q0907530AA"
    bus_fallback.shutdown()


def test_deaf_rawmode_monitor_switches_to_fixed_id_nonraw_with_uudt_format_5_and_stays_off_rawmode() -> None:
    """VNCI 6154A + D-PDU 27.2 report: RawMode 0x80000001 + 0x80000000 open with rc=0 and echo TX frames, yet the
    monitor never delivers bus responses on 0x77A. Automatically switch to ODIS fixed-ID ISO_11898_RAW links
    (writing CP_CanRespUUDTFormat=5 as required by MDF_VW.xml, where default is 0) and keep RawMode disabled."""
    set_lang("en")

    class DeafMonitorPduApi(UdsCapablePduApi):
        def __init__(self) -> None:
            super().__init__()
            self.objects["CP_CanRespUUDTFormat"] = 0x1F

        def PDUGetUniqueRespIdTable(self, hmod, hcll, out) -> int:  # noqa: N802
            if hcll in self.uds_links:
                return super().PDUGetUniqueRespIdTable(hmod, hcll, out)
            # MDF_VW.xml ISO_11898_RAW defaults: CP_CanPhysReqFormat=5, CP_CanRespUUDTFormat=0 (disabled!)
            pids = (0x1A, 0x1C, 0x1B, 0x1F)
            vals = (C.c_uint32 * len(pids))(0x7E0, 5, 0xFFFFFFFF, 0)
            params = (ParamItem * len(pids))(*(
                ParamItem(0x1200, pid, 0x105, 1, C.cast(C.byref(vals, idx * C.sizeof(C.c_uint32)), C.c_void_p))
                for idx, pid in enumerate(pids)
            ))
            entry = (EcuUniqueRespData * 1)(EcuUniqueRespData(0, len(pids), C.cast(params, C.POINTER(ParamItem))))
            table = UridTable(0x1700, 1, C.cast(entry, C.POINTER(EcuUniqueRespData)))
            self.keep += [vals, params, entry, table, hcll]
            out._obj.contents = table
            return 0

        def PDUSetUniqueRespIdTable(self, hmod, hcll, table) -> int:  # noqa: N802
            if hcll in self.uds_links:
                return super().PDUSetUniqueRespIdTable(hmod, hcll, table)
            t = table._obj if hasattr(table, "_obj") else table.contents
            entry = t.pUniqueData[0]
            ids = {
                entry.pParams[i].ComParamId: C.cast(entry.pParams[i].pComParamData, C.POINTER(C.c_uint32)).contents.value
                for i in range(entry.NumParamItems)
            }
            self.nonraw_links[hcll] = {
                "phys": ids.get(0x1A, 0),
                "phys_fmt": ids.get(0x1C, 0),
                "resp": ids.get(0x1B, 0),
                "resp_fmt": ids.get(0x1F, 0),
            }
            return 0

        def _result(self, raw: bytes, flags: bytes, link: int | None = None) -> None:
            if link is None and not (len(flags) >= 4 and flags[3] & 0x01):
                return  # RawMode monitor is deaf to ECU responses (only TX echoes come back)
            if link in self.nonraw_links and self.nonraw_links[link].get("resp_fmt") != 5:
                return  # MDF_VW ISO_11898_RAW ignores UUDT responses while CP_CanRespUUDTFormat == 0
            super()._result(raw, flags, link=link)

    api = DeafMonitorPduApi()
    bus = DPduBus(dll=api)
    assert bus.h_rx and bus.h_tx and not bus.nonraw  # RawMode opened with rc=0 initially

    res = can_identify("", bus=bus)
    assert {i["did"]: i["value"] for i in res["ident"]}["F187"] == "3Q0907530AA"
    assert bus.nonraw and sorted(bus.nonraw) == [0x6F0, 0x710] and not bus.h_rx
    assert all(v["resp_fmt"] == 5 and v["phys_fmt"] == 5 for v in api.nonraw_links.values())
    assert "no raw CAN" in bus.describe()

    # Entering and leaving hardware ISO-TP must reopen nonraw, never the deaf RawMode monitor
    with bus.uds_session() as hw:
        assert hw is True
    assert bus.nonraw and sorted(bus.nonraw) == [0x6F0, 0x710] and not bus.h_rx
    bus.shutdown()


def test_deaf_rawmode_monitor_falls_back_to_odis_uds_only_when_nonraw_fails_and_blocks_ram_loader() -> None:
    """When both RawMode monitor and ISO_11898_RAW fixed-ID links stay silent, fall back to ODIS's hardware ISO_15765
    link for UDS operations (identify, FRF/ODX flash, ZDC upload) and refuse RAM-Loader cleanly up front."""
    from contitool.can import J533CanLink, workflows
    from test_identify import IDENT

    set_lang("en")

    class OdisIsoTpOnlyApi(UdsCapablePduApi):
        def __init__(self) -> None:
            super().__init__()
            self.nonraw_ok = False

        def _result(self, raw: bytes, flags: bytes, link: int | None = None) -> None:
            if link is None and not (len(flags) >= 4 and flags[3] & 0x01):
                return  # RawMode monitor is deaf
            super()._result(raw, flags, link=link)

        def _start_cop(self, hmod, hcll, cop, size, data, ctrl, tag, hcop) -> int:
            if hcll in self.uds_links and cop == COPT_SENDRECV and size:
                req = bytes(data[:size])
                if req == b"\x10\x03":
                    cid = self.next_cop
                    self.next_cop += 1
                    hcop._obj.value = cid
                    self._queue_uds_result(hcll, cid, b"\x50\x03\x00\x32\x01\xf4")
                    self._queue_uds_done(hcll, cid)
                    return 0
                if req[0] == 0x22 and len(req) == 3:
                    cid = self.next_cop
                    self.next_cop += 1
                    hcop._obj.value = cid
                    did = int.from_bytes(req[1:3], "big")
                    ans = (b"\x62" + req[1:3] + IDENT[did]) if did in IDENT else b"\x7f\x22\x31"
                    self._queue_uds_result(hcll, cid, ans)
                    self._queue_uds_done(hcll, cid)
                    return 0
                if req[0] not in (0x3E, 0x10, 0x27, 0x2E, 0x31, 0x34, 0x36, 0x37, 0x11):
                    cid = self.next_cop
                    self.next_cop += 1
                    hcop._obj.value = cid
                    self._queue_uds_result(hcll, cid, bytes([0x7F, req[0], 0x11]))
                    self._queue_uds_done(hcll, cid)
                    return 0
            return super()._start_cop(hmod, hcll, cop, size, data, ctrl, tag, hcop)

    api = OdisIsoTpOnlyApi()
    bus = DPduBus(dll=api)
    res = can_identify("", bus=bus)
    assert bus.uds_only and bus._uds_link
    assert {i["did"]: i["value"] for i in res["ident"]}["F187"] == "3Q0907530AA"
    assert "UDS ISO-TP only" in bus.describe()

    with J533CanLink("", interface="dpdu", bus=bus) as link:
        with pytest.raises(RuntimeError, match="no factory RAM-Loader channel"):
            workflows.enter_ram_loader(link)
    bus.shutdown()


class _TesterPresentGateway(FakeGateway):
    """FakeGateway that also answers `3E 00`, as the gateway does."""

    def send(self, msg: can.Message, timeout: float | None = None) -> None:
        if self.answers and msg.arbitration_id == 0x710 and bytes(msg.data[:3]) == b"\x02\x3e\x00":
            self._reply(b"\x7e\x00")
            return
        super().send(msg, timeout)


class UnstartedCan1PduApi(UdsCapablePduApi):
    """A VCI whose RawMode frames only come back as echoes until a protocol link has been started on CAN1 while the
    raw links are open; the unlock is lost once every raw link is closed."""

    def __init__(self, *, needs_start: bool = True) -> None:
        super().__init__()
        self.gw = _TesterPresentGateway()
        self.raw_links: set[int] = set()
        self.needs_start = needs_start  # False: an adapter whose RawMode reaches the bus straight away
        self.acks = True  # False: nothing on the bus acknowledges a frame (ECU unpowered), so it never finishes
        self.can1_started = False
        self.primes = 0
        self.lost_frames = 0
        self.unacked = 0
        # The monitor only passes frames with the last priming link's response id.
        self.rx_filter: int | None = None
        self.filtered = 0
        self.loader_running = False  # in the RAM-Loader: the sync on 0x6F0 is answered on 0x6F1, 0x710 is ignored

    def PDUSetUniqueRespIdTable(self, hmod, hcll, table) -> int:  # noqa: N802
        if hcll in self.uds_links:
            t = table._obj if hasattr(table, "_obj") else table.contents
            if t.NumEntries > 1:
                return 0x50  # single-URID-only VCI refuses multi-entry tables
        return super().PDUSetUniqueRespIdTable(hmod, hcll, table)

    def PDUCreateComLogicalLink(self, hmod, rsc, resource, tag, phcll, flag) -> int:  # noqa: N802
        rc = super().PDUCreateComLogicalLink(hmod, rsc, resource, tag, phcll, flag)
        if rc == 0 and rsc is None and resource == RAWCAN_OBD6_14:
            self.raw_links.add(phcll._obj.value)
        return rc

    def _start_cop(self, hmod, hcll, cop, size, data, ctrl, tag, hcop) -> int:
        if hcll in self.uds_links and cop == COPT_STARTCOMM and self.raw_links:
            self.can1_started = True
            self.primes += 1
            self.rx_filter = self.uds_urid.get(hcll, {}).get(0x1D)  # CP_CanRespUSDTId of the priming link
        if self.loader_running and hcll in self.raw_links and hcll != self.monitor and cop == COPT_SENDRECV and size:
            raw = bytes(data[:size])
            if self.can1_started or not self.needs_start:
                hcop._obj.value = self.next_cop
                self.tx_open[hcll].append(self.next_cop)
                self.next_cop += 1
                self._result(raw, b"\x00\x00\x00\x01")
                if raw[:4] == (0x6F0).to_bytes(4, "big") and raw[4:] == LOADER_SYNC:
                    self._result((0x6F1).to_bytes(4, "big") + b"\x84\x00", b"\x00\x00\x00\x00")
                return 0
        raw_tx = hcll in self.raw_links and hcll != self.monitor and cop == COPT_SENDRECV and size
        if raw_tx and not self.acks and (self.can1_started or not self.needs_start):
            hcop._obj.value = self.next_cop  # on the bus, retried for ever: no echo, no COPST_FINISHED
            self.next_cop += 1
            self.unacked += 1
            return 0
        if raw_tx and self.needs_start and not self.can1_started:
            hcop._obj.value = self.next_cop
            self.tx_open[hcll].append(self.next_cop)
            self.next_cop += 1
            self._result(bytes(data[:size]), b"\x00\x00\x00\x01")  # echoed, never on the bus
            self.lost_frames += 1
            return 0
        return super()._start_cop(hmod, hcll, cop, size, data, ctrl, tag, hcop)

    def _result(self, raw: bytes, flags: bytes, link: int | None = None) -> None:
        received = len(flags) >= 4 and not flags[3] & 0x01 and link is None and len(raw) >= 4
        if received and self.rx_filter is not None and self.raw_links:
            if int.from_bytes(raw[:4], "big") != self.rx_filter:
                self.filtered += 1
                return
        super()._result(raw, flags, link)

    def PDUDestroyComLogicalLink(self, _hmod, hcll, *_a) -> int:  # noqa: N802
        self.raw_links.discard(hcll)
        if not self.raw_links:
            self.can1_started = False
            self.rx_filter = None
        return 0


def test_rawmode_kept_off_the_bus_until_can1_is_started_is_primed_and_stays_on_rawmode(monkeypatch) -> None:
    from contitool.can import J533CanLink, workflows

    set_lang("en")
    monkeypatch.setattr(dpdu, "NONRAW_VERIFY_WAIT", 0.5)
    api = UnstartedCan1PduApi()
    bus = DPduBus(dll=api)
    assert bus.h_rx and bus.h_tx and not api.can1_started

    res = can_identify("", bus=bus)
    assert {i["did"]: i["value"] for i in res["ident"]}["F187"] == "3Q0907530AA"
    assert api.lost_frames and api.primes == 1 and api.can1_started
    assert bus._raw_needs_prime and bus._raw_rx_verified
    assert not bus.nonraw and not bus.uds_only and not bus._uds_link and bus.h_rx and bus.h_tx
    assert "raw CAN after starting an ISO-TP link" in bus.describe()
    with J533CanLink("", interface="dpdu", bus=bus) as link:
        workflows._refuse_memory_via_j2534_wrapper(link)  # the RAM-Loader is no longer refused

    bus._recycle_raw_tx()  # the monitor stays open, so CAN1 stays started without another prime
    assert api.can1_started and api.primes == 1

    with bus.uds_session() as hw:  # closes every raw link: reopening them must prime CAN1 again
        assert hw is True
    assert api.can1_started and api.primes == 2 and bus.h_rx and bus.h_tx and not bus.uds_only
    lost = api.lost_frames
    res = can_identify("", bus=bus)
    assert {i["did"]: i["value"] for i in res["ident"]}["F187"] == "3Q0907530AA"
    assert api.lost_frames == lost
    bus.shutdown()


def test_a_vci_whose_rawmode_already_reaches_the_bus_is_never_primed() -> None:
    """The verified RawMode path stays as it was: no ISO_15765 link is started unless RawMode got no answer."""
    api = UdsCapablePduApi()
    bus = DPduBus(dll=api)
    res = can_identify("", bus=bus)
    assert {i["did"]: i["value"] for i in res["ident"]}["F187"] == "3Q0907530AA"
    with bus.uds_session() as hw:
        assert hw is True
    created_uds = len(api.uds_links)
    bus._pause_raw()
    bus._resume_raw()
    assert not bus._raw_needs_prime and len(api.uds_links) == created_uds == 1
    assert bus.describe().endswith(", raw CAN")
    bus.shutdown()


def test_a_vci_proven_to_need_priming_starts_primed_on_every_later_link_of_the_process(monkeypatch) -> None:
    """A rebuilt link must not depend on the ECU confirming it again: it may be sitting in the RAM-Loader by then."""
    set_lang("en")
    monkeypatch.setattr(dpdu, "NONRAW_VERIFY_WAIT", 0.5)
    first = DPduBus(dll=UnstartedCan1PduApi())
    can_identify("", bus=first)
    assert first._raw_needs_prime
    first.shutdown()

    api = UnstartedCan1PduApi()
    api.gw.answers = False  # in the RAM-Loader nothing answers on 0x710
    bus = DPduBus(dll=api)
    assert bus._raw_needs_prime and api.can1_started and api.primes == 1
    bus.send(can.Message(arbitration_id=0x6F0, is_extended_id=False, data=bytes.fromhex("8400000000")))
    assert api.lost_frames == 0
    assert "raw CAN after starting an ISO-TP link" in bus.describe()
    bus.shutdown()


def test_a_silent_ecu_leaves_rawmode_primed_so_the_loader_channel_still_reaches_it(monkeypatch) -> None:
    """Fresh process, ECU silent on 0x710 (unpowered or already in the RAM-Loader): priming cannot be proven, yet
    the raw links restored afterwards must be on the bus, or a running loader could never be found again."""
    set_lang("en")
    monkeypatch.setattr(dpdu, "NONRAW_VERIFY_WAIT", 0.05)
    api = UnstartedCan1PduApi()
    api.gw.answers = False
    api.silent_uds = True  # the hardware ISO-TP link gets no answer from a silent ECU either
    bus = DPduBus(dll=api)
    assert bus.fallback_from_silent_raw() is False
    assert not bus.nonraw and not bus.uds_only and bus.h_rx and bus.h_tx and not bus.spent
    assert api.can1_started and bus._raw_prime_unproven and not bus._raw_needs_prime
    assert bus.describe().endswith(", raw CAN") and not dpdu._prime_modules

    lost = api.lost_frames
    bus.send(can.Message(arbitration_id=0x6F0, is_extended_id=False, data=bytes.fromhex("8400000000")))
    api.gw.answers, api.silent_uds = True, False  # powered on within the retry cooldown: no second probe needed
    res = can_identify("", bus=bus)
    assert {i["did"]: i["value"] for i in res["ident"]}["F187"] == "3Q0907530AA"
    assert api.lost_frames == lost
    bus.shutdown()


def _unpowered(api: UnstartedCan1PduApi, off: bool = True) -> None:
    api.acks, api.gw.answers, api.silent_uds = not off, not off, off


def test_a_healthy_rawmode_adapter_with_an_unpowered_ecu_is_never_primed(monkeypatch) -> None:
    """Its frame goes onto the bus and stays unacknowledged, which the echo-only VCI never shows: no ISO_15765
    link is started next to the raw links, now or on any later reopen, and the check frame is not queued behind
    the stuck one (that alone cost the 5 s send timeout)."""
    set_lang("en")
    monkeypatch.setattr(dpdu, "NONRAW_VERIFY_WAIT", 0.05)
    api = UnstartedCan1PduApi(needs_start=False)
    _unpowered(api)
    bus = DPduBus(dll=api)
    bus.send(can.Message(arbitration_id=0x710, is_extended_id=False, data=bytes.fromhex("021003AAAAAAAAAA")))
    t = time.monotonic()
    assert bus.fallback_from_silent_raw() is False
    assert time.monotonic() - t < 6.0 and api.unacked == 1
    assert api.primes == 0 and not bus._raw_prime_unproven and not bus._raw_needs_prime
    assert not bus.nonraw and not bus.uds_only and bus.h_rx and bus.h_tx and not bus.spent

    _unpowered(api, False)
    res = can_identify("", bus=bus)
    assert {i["did"]: i["value"] for i in res["ident"]}["F187"] == "3Q0907530AA"
    with bus.uds_session() as hw:
        assert hw is True
    assert api.primes == 0 and bus.describe().endswith(", raw CAN") and not dpdu._prime_modules
    bus.shutdown()


def test_a_healthy_rawmode_adapter_meeting_an_ecu_silent_on_0x710_is_primed_once_per_reopen_and_keeps_working(
        monkeypatch) -> None:
    """The one case that cannot be told apart from the VCI needing it: the ECU acknowledges frames but answers
    nothing on 0x710 (it sits in the RAM-Loader). The price on an adapter that did not need it is one short
    ISO_15765 start per reopen of the raw links — never per frame, per TX recycle or per operation."""
    set_lang("en")
    monkeypatch.setattr(dpdu, "NONRAW_VERIFY_WAIT", 0.05)
    api = UnstartedCan1PduApi(needs_start=False)
    api.gw.answers, api.silent_uds = False, True
    bus = DPduBus(dll=api)
    assert bus.fallback_from_silent_raw() is False
    assert api.primes == 2 and bus._raw_prime_unproven and not bus._raw_needs_prime  # the check, then the reopen
    assert bus.describe().endswith(", raw CAN") and not dpdu._prime_modules

    api.gw.answers, api.silent_uds = True, False
    for _ in range(2):
        res = can_identify("", bus=bus)
        assert {i["did"]: i["value"] for i in res["ident"]}["F187"] == "3Q0907530AA"
    bus._recycle_raw_tx()
    bus.maybe_recycle_tx(0)
    assert bus.fallback_from_silent_raw() is False  # RawMode has answered: nothing is probed any more
    assert api.primes == 2 and api.lost_frames == 0
    with bus.uds_session() as hw:
        assert hw is True
    assert api.primes == 3
    res = can_identify("", bus=bus)
    assert {i["did"]: i["value"] for i in res["ident"]}["F187"] == "3Q0907530AA"
    bus.shutdown()


def test_the_vci_needing_priming_with_an_unpowered_ecu_works_as_soon_as_the_ecu_is_powered(monkeypatch) -> None:
    set_lang("en")
    monkeypatch.setattr(dpdu, "NONRAW_VERIFY_WAIT", 0.05)
    monkeypatch.setattr(dpdu, "SILENT_RAW_RETRY_COOLDOWN", 0.0)
    api = UnstartedCan1PduApi()
    _unpowered(api)
    bus = DPduBus(dll=api)
    bus.send(can.Message(arbitration_id=0x710, is_extended_id=False, data=bytes.fromhex("021003AAAAAAAAAA")))
    assert bus.fallback_from_silent_raw() is False  # echoed only, then primed, then unacknowledged
    assert api.lost_frames == 1 and api.unacked == 1 and bus._raw_prime_unproven and api.can1_started

    bus.send(can.Message(arbitration_id=0x710, is_extended_id=False, data=bytes.fromhex("021003AAAAAAAAAA")))
    t = time.monotonic()
    assert bus.fallback_from_silent_raw() is False  # second try, still unpowered: the stuck frame is not queued behind
    assert time.monotonic() - t < 6.0 and api.can1_started and not bus.spent

    _unpowered(api, False)
    res = can_identify("", bus=bus)
    assert {i["did"]: i["value"] for i in res["ident"]}["F187"] == "3Q0907530AA"
    assert api.lost_frames == 1
    bus.shutdown()


def test_a_reopen_that_cannot_prime_a_vci_needing_it_is_spent_instead_of_left_mute(monkeypatch) -> None:
    monkeypatch.setattr(dpdu, "NONRAW_VERIFY_WAIT", 0.5)
    api = UnstartedCan1PduApi()
    bus = DPduBus(dll=api)
    can_identify("", bus=bus)
    assert bus._raw_needs_prime
    tries: list[int] = []
    monkeypatch.setattr(bus, "_prime_raw", lambda: bool(tries.append(1)))
    bus._pause_raw()
    with pytest.raises(can.CanOperationError, match="ISO-TP"):
        bus._resume_raw()
    assert len(tries) == 2 and bus.spent
    bus.shutdown()


def test_unpowered_ecu_on_healthy_rawmode_restores_rawmode_after_silent_probe(monkeypatch) -> None:
    set_lang("en")
    monkeypatch.setattr(dpdu, "NONRAW_VERIFY_WAIT", 0.05)
    api = FakePduApi()
    api.gw.answers = False
    bus = DPduBus(dll=api)
    assert bus.fallback_from_silent_raw() is False
    assert not bus.nonraw and not bus.uds_only and bus.h_rx and bus.h_tx and not bus.spent

    api.gw.answers = True
    res = can_identify("", bus=bus)
    assert {i["did"]: i["value"] for i in res["ident"]}["F187"] == "3Q0907530AA"
    assert bus._raw_rx_verified and not bus.nonraw
    bus.shutdown()


def test_issue_28_dpdu_stream_pacing_exact_end_frame_and_auto_return_to_app(monkeypatch, tmp_path: Path) -> None:
    """Issue #28 (2019 Passat GTE, VAS6154A + D-PDU 27.2): verify 16 KB D-PDU bursts without RX monitor reopening,
    zero per-frame JSONL trace starvation, exact 2-byte `00 00` end-frame check, dropped-frame detection, and
    automatic return to Application when an in-car backup fails after entering RAM-Loader."""
    import json

    from contitool.can import J533CanLink, workflows
    from contitool.can.transport import LOADER_SYNC
    from contitool.can.workflows import DPDU_FED_READS_PER_PAYLOAD, READ_CHUNK_BYTES

    # 1. D-PDU RawMode splits a 64 KB region into 4 x 16 KB bursts, keeps h_rx open untouched, and logs 1 summary/burst
    api = FakePduApi()
    bus = DPduBus(dll=api)
    initial_mon = bus.h_rx
    burst_sizes: list[int] = []

    def fake_stream(link, _payload, addr, size, **_kw) -> bytes:
        burst_sizes.append(size)
        with link.suspend_rx_trace():
            api._result((0x6F1).to_bytes(4, "big") + b"\xaa" * 8, b"\x00\x00\x00\x00")
            msg = link.receive_frame(0x6F1, timeout=1.0)
            assert bytes(msg.data) == b"\xaa" * 8
        link.write_stream_summary(addr, size, size, size // 8)
        return bytes((addr + i) & 0xFF for i in range(size))

    monkeypatch.setattr(workflows, "_stream_loader_read_payload", fake_stream)
    trace_path = tmp_path / "can.jsonl"
    out_64k = tmp_path / "cflash_64k.bin"
    with J533CanLink("", interface="dpdu", bus=bus, log_path=trace_path) as link:
        rep = workflows.read_memory_area(link, 0x00000000, 64 * 1024, out_64k, label="Cflash.bin")
    assert rep["complete"] and len(out_64k.read_bytes()) == 64 * 1024
    assert burst_sizes == [DPDU_FED_READS_PER_PAYLOAD * READ_CHUNK_BYTES] * 4
    assert bus.h_rx == initial_mon and not bus.spent
    trace_rows = [json.loads(line) for line in trace_path.read_text(encoding="utf-8").splitlines()]
    assert [r["direction"] for r in trace_rows] == ["rx_stream"] * 4

    # 2. _consume_loader_end_frame rejects an 8-byte `00 00 xx...` flash data frame and accepts exact 2-byte `00 00`
    monkeypatch.undo()
    with J533CanLink("", interface="dpdu", bus=bus) as link:
        api._result((0x6F1).to_bytes(4, "big") + b"\x00\x00\xff\xff\xff\xff\xff\xff", b"\x00\x00\x00\x00")
        with pytest.raises(RuntimeError, match="Unexpected reader closing frame on 0x6F1: 0000ffffffffffff"):
            workflows._consume_loader_end_frame(link, timeout=0.5, label="reader")
        api._result((0x6F1).to_bytes(4, "big") + b"\x00\x00", b"\x00\x00\x00\x00")
        assert workflows._consume_loader_end_frame(link, timeout=0.5, label="reader") == b"\x00\x00"

    # 3. _stream_loader_read_payload fails immediately when an 8-byte frame was lost and early 2-byte `00 00` arrives
    class DroppedFrameBus:
        def __init__(self) -> None:
            self.rx: list[can.Message] = []

        def send(self, msg: can.Message, timeout: float | None = None) -> None:
            if bytes(msg.data) == LOADER_SYNC:
                self.rx = [
                    can.Message(arbitration_id=0x6F1, data=LOADER_SYNC, is_extended_id=False),
                    can.Message(arbitration_id=0x6F1, data=b"\xff" * 8, is_extended_id=False),
                    can.Message(arbitration_id=0x6F1, data=b"\x00\x00", is_extended_id=False),
                ]

        def recv(self, timeout: float | None = None) -> can.Message | None:
            return self.rx.pop(0) if self.rx else None

        def shutdown(self) -> None:
            pass

    with J533CanLink("", bus=DroppedFrameBus()) as link:
        with pytest.raises(TimeoutError, match=r"stopped after 8/16 bytes"):
            workflows._stream_loader_read_payload(link, b"\x01\x02\x03\x04", 0x00130000, 16, frame_timeout=0.2)

    # 4. Failed can_backup after entering RAM-Loader automatically returns gateway to Application (#28 roaring fans)
    reset_calls: list[bool] = []
    monkeypatch.setattr(dpdu, "open_session", lambda *_a, **_kw: bus)
    monkeypatch.setattr(dpdu, "release_session", lambda *_a, **_kw: None)
    monkeypatch.setattr(workflows, "enter_ram_loader", lambda _link, **_kw: {"loader_ready": True})
    monkeypatch.setattr(
        workflows,
        "read_memory_area",
        lambda *_a, **_kw: (_ for _ in ()).throw(TimeoutError("Stream from 0x6F1 stopped")),
    )
    monkeypatch.setattr(workflows, "_reset_to_application", lambda _link, **_kw: reset_calls.append(True) or {})
    with pytest.raises(TimeoutError, match="Stream from 0x6F1 stopped"):
        workflows.can_backup("VAS6154A", interface="dpdu", session_dir=tmp_path / "failed_backup", areas=("cflash",))
    assert reset_calls == [True]
    bus.shutdown()


def test_vci_echoes_of_short_frames_are_logged_for_diagnosis(tmp_path) -> None:
    """The loader sync is the first frame shorter than 8 bytes: the trace must show what the VCI echoed for it.
    Full 8-byte frames to 0x710 and 0x6F0 leave no echo line."""
    import json

    from contitool.can.transport import J533CanLink

    api = FakePduApi()
    bus = DPduBus(dll=api)
    assert bus.echo_trace is None  # nothing is kept unless a logging link asks for it
    log = tmp_path / "can.jsonl"
    link = J533CanLink("", bus=bus, log_path=log)
    assert bus.echo_trace is not None
    link.send_frame(0x710, bytes.fromhex("023e00"), pad=0xAA)  # ordinary padded UDS: no echo line
    link.send_frame(0x6F0, bytes.fromhex("8400000000"))  # loader sync, DLC 5
    link.send_frame(0x6F0, bytes(8))  # loader packet data: no echo line
    deadline = time.monotonic() + 1.0
    while len(bus.echo_trace) < 3 and time.monotonic() < deadline:
        bus.recv(0.01)
    link.close()
    assert bus.echo_trace is None  # handed back clean to the kept-open session
    rows = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
    echoes = [r for r in rows if r["direction"] == "tx_echo"]
    assert echoes == [{"time": echoes[0]["time"], "direction": "tx_echo", "id": "0x6f0", "dlc": 5,
                       "data": "8400000000", "flags": "00000001"}]
    bus.shutdown()


def test_a_primed_vci_switches_its_receive_filter_so_the_ram_loader_answer_on_0x6f1_arrives(monkeypatch) -> None:
    """A VCI primed with 0x710/0x77A drops 0x6F1, so the RAM-Loader looked dead after `27 12`.
    A frame to 0x6F0 primes CAN1 with the loader pair first, a frame to 0x710 switches it back."""
    set_lang("en")
    monkeypatch.setattr(dpdu, "NONRAW_VERIFY_WAIT", 0.5)
    api = UnstartedCan1PduApi()
    bus = DPduBus(dll=api)
    can_identify("", bus=bus)
    assert bus._raw_needs_prime and api.primes == 1 and api.rx_filter == 0x77A
    sync = can.Message(arbitration_id=0x6F0, is_extended_id=False, data=LOADER_SYNC)
    api.loader_running = True

    real_prime_for = bus._prime_for
    bus._prime_for = lambda _tx_id: None  # what ContiTool did before: the loader answers, the VCI drops it
    bus.send(sync)
    assert bus.recv(0.3) is None and api.filtered == 1
    bus._prime_for = real_prime_for

    bus.send(sync)
    msg = bus.recv(1.0)
    assert (msg.arbitration_id, bytes(msg.data)) == (0x6F1, b"\x84\x00")
    assert api.primes == 2 and api.rx_filter == 0x6F1 and bus._primed_ids == (0x6F0, 0x6F1)
    bus.send(sync)  # staying on the loader costs nothing more
    assert bus.recv(1.0).arbitration_id == 0x6F1 and api.primes == 2

    api.loader_running = False  # back in the application: the next UDS frame switches the filter back
    res = can_identify("", bus=bus)
    assert {i["did"]: i["value"] for i in res["ident"]}["F187"] == "3Q0907530AA"
    assert api.primes == 3 and api.rx_filter == 0x77A and bus._primed_ids == (0x710, 0x77A)
    assert not bus.spent
    bus.shutdown()


def test_a_failed_receive_filter_switch_marks_the_link_spent_instead_of_leaving_it_deaf(monkeypatch) -> None:
    set_lang("en")
    monkeypatch.setattr(dpdu, "NONRAW_VERIFY_WAIT", 0.5)
    api = UnstartedCan1PduApi()
    bus = DPduBus(dll=api)
    can_identify("", bus=bus)
    assert bus._raw_needs_prime
    monkeypatch.setattr(bus, "_prime_raw", lambda ids=(0x710, 0x77A): False)
    with pytest.raises(can.CanOperationError, match="could not switch CAN1 reception to 0x6F1"):
        bus.send(can.Message(arbitration_id=0x6F0, is_extended_id=False, data=LOADER_SYNC))
    assert bus.spent
    bus.shutdown()


def test_a_priming_link_the_vci_refuses_to_start_is_not_taken_for_a_switched_filter(monkeypatch) -> None:
    """Connecting the priming link is not enough: only its STARTCOMM moves the receive filter."""
    set_lang("en")
    monkeypatch.setattr(dpdu, "NONRAW_VERIFY_WAIT", 0.5)

    class RefusedStart(UnstartedCan1PduApi):
        refuse = False

        def _start_cop(self, hmod, hcll, cop, size, data, ctrl, tag, hcop) -> int:
            if self.refuse and hcll in self.uds_links and cop == COPT_STARTCOMM:
                return 0x01
            return super()._start_cop(hmod, hcll, cop, size, data, ctrl, tag, hcop)

    api = RefusedStart()
    bus = DPduBus(dll=api)
    can_identify("", bus=bus)
    assert bus._raw_needs_prime and api.rx_filter == 0x77A
    api.refuse = True
    with pytest.raises(can.CanOperationError, match="could not switch CAN1 reception to 0x6F1"):
        bus.send(can.Message(arbitration_id=0x6F0, is_extended_id=False, data=LOADER_SYNC))
    assert bus.spent and bus._primed_ids == (0x710, 0x77A) and api.rx_filter == 0x77A
    bus.shutdown()


def test_a_vci_that_needs_no_priming_is_not_primed_for_the_loader_either() -> None:
    api = UdsCapablePduApi()
    bus = DPduBus(dll=api)
    can_identify("", bus=bus)
    bus.send(can.Message(arbitration_id=0x6F0, is_extended_id=False, data=LOADER_SYNC))
    assert not api.uds_links and bus._primed_ids is None
    bus.shutdown()


def test_drop_module_resets_priming_flags_and_prime_for_preserves_pending_rx_errors(monkeypatch) -> None:
    from contitool.can.dpdu import FrameError

    set_lang("en")
    monkeypatch.setattr(dpdu, "NONRAW_VERIFY_WAIT", 0.5)
    api = UnstartedCan1PduApi()
    bus = DPduBus(dll=api)
    can_identify("", bus=bus)
    assert bus._raw_needs_prime and bus._primed_ids == (0x710, 0x77A)

    # 1. A pending FrameError from dpdu-rx must be raised by send() instead of wiped by _prime_for/_prime_paused
    bus._rx_error = FrameError("packed result")
    with pytest.raises(FrameError, match="packed result"):
        bus.send(can.Message(arbitration_id=0x6F0, is_extended_id=False, data=LOADER_SYNC))
    assert not bus.spent and bus._primed_ids == (0x710, 0x77A)

    # 2. _drop_module clears module-scoped priming flags so another candidate starts clean
    bus._raw_prime_unproven = True
    bus._drop_module()
    assert not bus._raw_needs_prime and not bus._raw_prime_unproven and bus._primed_ids is None
    bus.shutdown()


def test_closing_link_while_echoes_arrive_never_races_echo_trace(tmp_path) -> None:
    from contitool.can.transport import J533CanLink

    api = FakePduApi()
    bus = DPduBus(dll=api)
    log = tmp_path / "can.jsonl"
    for _ in range(8):
        with J533CanLink("", bus=bus, log_path=log) as link:
            for _ in range(16):
                api._result((0x6F0).to_bytes(4, "big") + LOADER_SYNC, b"\x00\x00\x00\x01")
            link.send_frame(0x6F0, LOADER_SYNC)
    assert not bus.spent and bus._rx_error is None and bus.echo_trace is None
    bus.shutdown()


def test_vci_programs_running_survives_non_utf8_and_none_stdout(monkeypatch) -> None:
    """Issue #47: Turkish Windows `tasklist` writes OEM codepage bytes that killed subprocess's reader thread
    and left `.stdout` as None, crashing Link check with `'NoneType' object has no attribute 'splitlines'`."""
    seen_kwargs: list[dict] = []

    def fake_run(*_args, **kwargs):
        seen_kwargs.append(kwargs)
        return type("R", (), {"stdout": None})()

    monkeypatch.setattr(dpdu.sys, "platform", "win32")
    monkeypatch.setattr(dpdu.subprocess, "run", fake_run)
    assert dpdu.vci_programs_running() == []
    dpdu.check_vci_free()
    assert seen_kwargs and seen_kwargs[0].get("errors") == "replace"

    # Also survives bytes containing non-UTF-8 OEM sequences and UnicodeDecodeError
    raw_oem = b'"sistem\x8d.exe","4","Services","0","12 K"\r\n"VCTool.exe","778","Console","1","1 K"\r\n'
    monkeypatch.setattr(dpdu.subprocess, "run", lambda *a, **k: type("R", (), {"stdout": raw_oem})())
    assert dpdu.vci_programs_running() == ["VCTool.exe"]

    def bad_decode(*_a, **_k):
        raise UnicodeDecodeError("cp1254", b"\x8d", 0, 1, "invalid")

    monkeypatch.setattr(dpdu.subprocess, "run", bad_decode)
    assert dpdu.vci_programs_running() == []


def test_slow_rawmode_vci_raises_tx_window_and_drops_back_on_queue_full(monkeypatch) -> None:
    """Issue #49: a VNCI whose RawMode TX primitives take ~150 ms exceeds the RAM-Loader's inter-frame timeout at
    window=1; DPduBus pipelines up to SLOW_TX_IN_FLIGHT once waited TX RTT is slow, ignores idle caller pauses,
    and drops immediately back to MAX_TX_IN_FLIGHT on ERR_TX_QUEUE_FULL."""
    clock = [100.0]

    class SlowRawApi(FakePduApi):
        def __init__(self) -> None:
            super().__init__()
            self.pending_due: list[tuple[int, float]] = []
            self.delay = 0.0
            self.queue_full_once = False

        def _start_cop(self, hmod, hcll, cop, size, data, ctrl, tag, hcop) -> int:
            if hcll != self.monitor and cop == COPT_SENDRECV and self.queue_full_once:
                self.queue_full_once = False
                return dpdu.ERR_TX_QUEUE_FULL
            rc = super()._start_cop(hmod, hcll, cop, size, data, ctrl, tag, hcop)
            if rc == 0 and hcll != self.monitor and cop == COPT_SENDRECV and self.tx_open[hcll]:
                self.pending_due.append((self.tx_open[hcll].pop(), clock[0] + self.delay))
                self.max_open = max(self.max_open, len(self.pending_due))
            return rc

        def _get_event(self, hmod, hcll, out) -> int:
            if hcll != self.monitor:
                ready = [item for item in self.pending_due if item[1] <= clock[0]]
                if ready:
                    cop, _ = ready[0]
                    self.pending_due.remove(ready[0])
                    st = C.c_uint32(0x8012)
                    self.keep.append(st)
                    self.events[hcll].append(EventItem(IT_STATUS, cop, None, 0, C.cast(C.pointer(st), C.c_void_p)))
            return super()._get_event(hmod, hcll, out)

    api = SlowRawApi()
    bus = DPduBus(dll=api)
    monkeypatch.setattr(dpdu.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(dpdu.time, "sleep", lambda dt: clock.__setitem__(0, clock[0] + max(dt, 0.02)))

    # 1. Idle gap between fast frames must NOT falsely expand the TX window
    api.delay = 0.002
    bus.send(can.Message(arbitration_id=0x6F0, data=bytes(8), is_extended_id=False))
    clock[0] += 0.25  # caller paused between requests; primitive already finished at +2 ms
    bus.send(can.Message(arbitration_id=0x6F0, data=bytes(8), is_extended_id=False))
    assert bus._tx_window == MAX_TX_IN_FLIGHT

    # 2. Genuine 140 ms RawMode TX RTT during a back-to-back burst expands window to SLOW_TX_IN_FLIGHT
    clock[0] += 0.1
    api.delay = 0.14
    api.max_open = 0
    for _ in range(6):
        bus.send(can.Message(arbitration_id=0x6F0, data=bytes(8), is_extended_id=False))
    assert bus._tx_window == dpdu.SLOW_TX_IN_FLIGHT
    assert api.max_open == dpdu.SLOW_TX_IN_FLIGHT

    # 3. ERR_TX_QUEUE_FULL immediately clamps window back to MAX_TX_IN_FLIGHT
    clock[0] += 0.2
    api.queue_full_once = True
    bus.send(can.Message(arbitration_id=0x6F0, data=bytes(8), is_extended_id=False))
    assert bus._tx_window == MAX_TX_IN_FLIGHT
    bus.shutdown()


def test_transient_hw_isotp_0x105_on_transfer_data_retries_without_dropping_hw_uds(monkeypatch) -> None:
    """Issue #44: a single PDU_ERR_EVT_PROT_ERR (0x105) on `36 2F` leaves the D-PDU ISO_15765 link ONLINE.
    ContiTool must retry the idempotent `36` block on hardware ISO-TP instead of permanently dropping to RawMode."""
    from contitool.can import J533CanLink, transport, workflows
    from contitool.core.constants import APP_SIZE
    from contitool.progress import OperationReporter

    class GlitchOnceUdsApi(UdsCapablePduApi):
        def __init__(self) -> None:
            super().__init__(require_resource_lookup=True, finish_on_78=True)
            self.glitched = False

        def _start_cop(self, hmod, hcll, cop, size, data, ctrl, tag, hcop) -> int:
            if (
                hcll in self.uds_links
                and cop == COPT_SENDRECV
                and size > 2
                and data[0] == 0x36
                and data[1] == 0x2F
                and not self.glitched
            ):
                self.glitched = True
                cid = self.next_cop
                self.next_cop += 1
                hcop._obj.value = cid
                err = dpdu.ErrorData(0x105, 0x208)  # PDU_ERR_EVT_PROT_ERR, ExtraError=520
                ev = EventItem(IT_ERROR, cid, None, 0, C.cast(C.pointer(err), C.c_void_p))
                self.keep += [err, ev]
                self.events[hcll].append(ev)
                self._queue_uds_done(hcll, cid)
                return 0
            return super()._start_cop(hmod, hcll, cop, size, data, ctrl, tag, hcop)

    set_lang("en")
    monkeypatch.setattr(workflows.time, "sleep", lambda _s: None)
    monkeypatch.setattr(transport.time, "sleep", lambda _s: None)
    warnings: list[str] = []

    class Rep(OperationReporter):
        def warning(self, message: str) -> None:
            warnings.append(message)

    api = GlitchOnceUdsApi()
    bus = DPduBus(dll=api)
    app_image = bytes(((i * 53) ^ (i >> 7)) & 0xFF for i in range(APP_SIZE))
    with J533CanLink("", bus=bus) as link:
        res = workflows._program_application_uds(link, app_image, reporter=Rep())
    assert api.glitched is True
    assert res["hardware_isotp"] is True
    assert "hardware_isotp_fell_back_at" not in res
    assert not any("software path" in w for w in warnings)
    assert bytes(api.flashed_app) == app_image
    bus.shutdown()


def test_primed_vnci_switches_filter_for_slave_uds_pairs_during_bus_scan(monkeypatch) -> None:
    """H4: PRIME_PAIRS includes slave diagnostic pairs (0x714/0x77E, 0x70E/0x778, 0x757/0x7C1) so a primed VNCI
    re-primes CAN1's RX filter per slave instead of silently dropping slave UDS answers during can_scan_bus."""
    from contitool.can.ecus import can_scan_bus
    from test_gateway_bridge_and_bus_scan import FakeMultiEcuBus

    set_lang("en")
    monkeypatch.setattr(dpdu, "NONRAW_VERIFY_WAIT", 0.5)
    assert dpdu.PRIME_PAIRS[0x714] == (0x714, 0x77E)
    assert dpdu.PRIME_PAIRS[0x70E] == (0x70E, 0x778)
    assert dpdu.PRIME_PAIRS[0x757] == (0x757, 0x7C1)

    class MultiSlavePrimedApi(UnstartedCan1PduApi):
        def __init__(self) -> None:
            super().__init__()
            self.gw = FakeMultiEcuBus(has_j533=True, has_fpke=True, has_bcm=True)
            self.seen_filters: list[int] = []

        def _start_cop(self, hmod, hcll, cop, size, data, ctrl, tag, hcop) -> int:
            rc = super()._start_cop(hmod, hcll, cop, size, data, ctrl, tag, hcop)
            if hcll in self.uds_links and cop == COPT_STARTCOMM and self.rx_filter is not None:
                self.seen_filters.append(self.rx_filter)
            return rc

    api = MultiSlavePrimedApi()
    # FakeMultiEcuBus needs to answer 3E 00 for _raw_answers_after_prime
    orig_send = api.gw.send

    def send_with_3e(msg: can.Message, timeout: float | None = None) -> None:
        if msg.arbitration_id == 0x710 and bytes(msg.data[:3]) == b"\x02\x3e\x00":
            api.gw._enqueue_isotp(0x77A, b"\x7e\x00")
            return
        orig_send(msg, timeout=timeout)

    api.gw.send = send_with_3e  # type: ignore[method-assign]
    bus = DPduBus(dll=api)
    try:
        scan = can_scan_bus("VAS6154", interface="dpdu", targets=("j533", "fpke", "bcm"), bus=bus)
        assert bus._raw_needs_prime is True
        assert scan.gateway_bridge_capable is False
        assert [e.kind for e in scan.ecus] == ["j533", "fpke", "bcm"]
        assert 0x77A in api.seen_filters and 0x77E in api.seen_filters and 0x778 in api.seen_filters
        assert not bus.spent
    finally:
        bus.shutdown()


def test_uds_only_and_nonraw_dpdu_scan_slaves_via_uds_session_and_restore_primary_link(monkeypatch) -> None:
    """H4: When a D-PDU adapter runs in uds_only or nonraw mode, can_scan_bus opens temporary ISO_15765 uds_session
    links for slave ECUs and cleanly restores the primary 0x710/0x77A link afterwards."""
    from contitool.can.ecus import can_scan_bus

    set_lang("en")
    monkeypatch.setattr(dpdu, "NONRAW_VERIFY_WAIT", 0.3)

    slave_idents = {
        0x710: {0xF187: b"3Q0907530AR", 0xF189: b"5388", 0xF197: b"GW MQB High", 0xF19E: b"EV_GatewConti"},
        0x70E: {0xF187: b"5Q0937084CG", 0xF189: b"0253", 0xF197: b"BCM MQBAB H", 0xF19E: b"EV_BCMMQB"},
    }

    class MultiSlaveUdsOnlyApi(UdsCapablePduApi):
        def __init__(self, *, nonraw_ok: bool) -> None:
            super().__init__()
            self.nonraw_ok = nonraw_ok

        def _result(self, raw: bytes, flags: bytes, link: int | None = None) -> None:
            if link is None and not (len(flags) >= 4 and flags[3] & 0x01):
                return  # RawMode monitor is deaf
            super()._result(raw, flags, link=link)

        def _start_cop(self, hmod, hcll, cop, size, data, ctrl, tag, hcop) -> int:
            if hcll in self.uds_links and cop == COPT_SENDRECV and size:
                tx_id = self.uds_urid.get(hcll, {}).get(0x1A, 0)
                req = bytes(data[:size])
                if tx_id not in slave_idents:
                    # Unconnected slave (e.g. 0x714): time out on 3E 00
                    cid = self.next_cop
                    self.next_cop += 1
                    hcop._obj.value = cid
                    err = dpdu.ErrorData(dpdu.ERR_EVT_RX_TIMEOUT, 0)
                    ev = EventItem(IT_ERROR, cid, None, 0, C.cast(C.pointer(err), C.c_void_p))
                    self.keep += [err, ev]
                    self.events[hcll].append(ev)
                    self._queue_uds_done(hcll, cid)
                    return 0
                cid = self.next_cop
                self.next_cop += 1
                hcop._obj.value = cid
                if req == b"\x3e\x00":
                    ans = b"\x7e\x00"
                elif req == b"\x10\x03":
                    ans = b"\x50\x03\x00\x32\x01\xf4"
                elif req[0] == 0x22 and len(req) == 3:
                    did = int.from_bytes(req[1:3], "big")
                    dmap = slave_idents[tx_id]
                    ans = (b"\x62" + req[1:3] + dmap[did]) if did in dmap else b"\x7f\x22\x31"
                else:
                    ans = bytes([0x7F, req[0], 0x11])
                self._queue_uds_result(hcll, cid, ans)
                self._queue_uds_done(hcll, cid)
                return 0
            return super()._start_cop(hmod, hcll, cop, size, data, ctrl, tag, hcop)

    # 1. uds_only mode: discovers J533 + BCM (0x70E), skips absent FPK_E (0x714), restores 0x710/0x77A
    api_uds = MultiSlaveUdsOnlyApi(nonraw_ok=False)
    bus_uds = DPduBus(dll=api_uds)
    try:
        scan_uds = can_scan_bus("VAS6154", interface="dpdu", targets=("j533", "fpke", "bcm"), bus=bus_uds)
        assert bus_uds.uds_only is True
        assert [e.kind for e in scan_uds.ecus] == ["j533", "bcm"]
        assert scan_uds.find("bcm").part_number == "5Q0937084CG"
        assert bus_uds._uds_ids == (0x710, 0x77A) and bus_uds._uds_link != 0 and not bus_uds.spent
        assert scan_uds.gateway_bridge_capable is False
    finally:
        bus_uds.shutdown()

    # 2. nonraw mode: discovers J533 + BCM (0x70E) via uds_session and restores nonraw links afterwards
    api_nr = MultiSlaveUdsOnlyApi(nonraw_ok=True)
    bus_nr = DPduBus(dll=api_nr)
    try:
        scan_nr = can_scan_bus("VAS6154", interface="dpdu", targets=("j533", "bcm"), bus=bus_nr)
        assert bool(bus_nr.nonraw) is True and not bus_nr.uds_only
        assert [e.kind for e in scan_nr.ecus] == ["j533", "bcm"]
        assert scan_nr.find("bcm").part_number == "5Q0937084CG"
        assert sorted(bus_nr.nonraw) == [0x6F0, 0x710] and not bus_nr.spent
    finally:
        bus_nr.shutdown()


def test_j533_bridge_checks_dpdu_priming_before_entering_ram_loader(monkeypatch) -> None:
    """M5a: A fresh D-PDU RawMode session on a VNCI needing CAN1 priming must fail fast BEFORE entering 10 02 /
    RAM-Loader, without disturbing the gateway."""
    from contitool.can import workflows
    from contitool.can.bridge import j533_can_bridge

    set_lang("en")
    monkeypatch.setattr(dpdu, "NONRAW_VERIFY_WAIT", 0.3)
    api = UnstartedCan1PduApi()
    bus = DPduBus(dll=api)
    monkeypatch.setattr(dpdu, "open_session", lambda *a, **k: bus)
    monkeypatch.setattr(dpdu, "release_session", lambda *a, **k: None)

    loader_called: list[bool] = []
    resets: list[bool] = []
    monkeypatch.setattr(workflows, "enter_ram_loader", lambda *_a, **_k: loader_called.append(True) or {"loader_ready": True})
    monkeypatch.setattr(workflows, "_reset_to_application", lambda *_a, **_k: resets.append(True))

    bridge = j533_can_bridge("VAS6154", interface="dpdu")
    try:
        with pytest.raises(RuntimeError, match="arbitrary raw CAN"):
            bridge.start()
        assert bus._raw_needs_prime is True
        assert loader_called == []  # refused before 10 02 / RAM-Loader was ever attempted
        assert resets == []  # gateway was never disturbed
        assert bridge.active is False
    finally:
        bus.shutdown()


class MultiUridCan1PduApi(UnstartedCan1PduApi):
    """Simulates a VAS6154A whose ISO_15765 priming link programs a multi-entry RX allowlist (verified on 27.2)."""

    def __init__(self) -> None:
        super().__init__()
        self.rx_allowlist: set[int] = set()
        self.uds_urids_multi: dict[int, list[dict[int, int]]] = {}

    def PDUSetUniqueRespIdTable(self, hmod, hcll, table) -> int:  # noqa: N802
        if hcll not in self.uds_links:
            return super().PDUSetUniqueRespIdTable(hmod, hcll, table)
        t = table._obj if hasattr(table, "_obj") else table.contents
        entries: list[dict[int, int]] = []
        for idx in range(t.NumEntries):
            e = t.pUniqueData[idx]
            entries.append({
                e.pParams[i].ComParamId: C.cast(e.pParams[i].pComParamData, C.POINTER(C.c_uint32)).contents.value
                for i in range(e.NumParamItems)
            })
        self.uds_urids_multi[hcll] = entries
        self.uds_urid[hcll] = entries[0]
        return 0

    def _start_cop(self, hmod, hcll, cop, size, data, ctrl, tag, hcop) -> int:
        if hcll in self.uds_links and cop == COPT_STARTCOMM and self.raw_links:
            entries = self.uds_urids_multi.get(hcll, [])
            if entries:
                self.can1_started = True
                self.primes += 1
                self.rx_allowlist = {e[0x1D] for e in entries if 0x1D in e}
                self.rx_filter = None
                return super(UnstartedCan1PduApi, self)._start_cop(hmod, hcll, cop, size, data, ctrl, tag, hcop)
        return super()._start_cop(hmod, hcll, cop, size, data, ctrl, tag, hcop)

    def _result(self, raw: bytes, flags: bytes, link: int | None = None) -> None:
        received = len(flags) >= 4 and not flags[3] & 0x01 and link is None and len(raw) >= 4
        if received and self.rx_allowlist and self.raw_links:
            if int.from_bytes(raw[:4], "big") not in self.rx_allowlist:
                self.filtered += 1
                return
            super(UnstartedCan1PduApi, self)._result(raw, flags, link)
            return
        super()._result(raw, flags, link)

    def PDUDestroyComLogicalLink(self, _hmod, hcll, *_a) -> int:  # noqa: N802
        self.raw_links.discard(hcll)
        if not self.raw_links:
            self.can1_started = False
            self.rx_allowlist = set()
            self.rx_filter = None
        return 0


def test_multi_urid_primed_vci_allows_all_configured_ids_without_repriming(monkeypatch) -> None:
    """Verified on VAS6154A (VW_PDUAPI_27.2): a multi-entry URID prime programs an RX allowlist covering
    gateway (0x77A), loader/stream (0x6F1), and slave UDS ids simultaneously with no re-priming."""
    from contitool.can.bridge import bridge_bus_ok

    monkeypatch.setattr(dpdu, "NONRAW_VERIFY_WAIT", 0.5)
    api = MultiUridCan1PduApi()
    bus = DPduBus(dll=api)
    try:
        can_identify("", bus=bus)
        assert bus._raw_needs_prime is True
        assert api.primes == 1
        assert {0x77A, 0x6F1, 0x77E, 0x778, 0x7C1, 0x79B, 0x01A}.issubset(bus._prime_allowlist)
        assert bus._prime_allowlist == api.rx_allowlist
        # Honest capability: still NOT promiscuous every_id_raw, yet bridge_bus_ok passes for known allowlisted ids.
        assert bus.every_id_raw is False
        assert bridge_bus_ok("dpdu", bus) is True

        # Unlisted 29-bit FPK_E ids are NOT covered until prime_allowlist adds them.
        fpke_filter = ((0x77E, False), (0x6F1, False), (0x1BFCA2EE, True), (0x17FA0E14, True))
        assert bridge_bus_ok("dpdu", bus, fpke_filter) is False

        # Switching to the loader (0x6F0 -> 0x6F1) needs NO extra prime!
        api.loader_running = True
        bus.send(can.Message(arbitration_id=0x6F0, is_extended_id=False, data=LOADER_SYNC))
        msg = bus.recv(1.0)
        assert msg is not None and (msg.arbitration_id, bytes(msg.data)) == (0x6F1, b"\x84\x00")
        assert api.primes == 1

        # Upgrading allowlist with FPK_E 29-bit ids succeeds and unlocks bridge_bus_ok for fpke_filter.
        assert bus.prime_allowlist(fpke_filter) is True
        assert api.primes == 2
        assert bridge_bus_ok("dpdu", bus, fpke_filter) is True
        assert {0x1BFCA2EE, 0x17FA0E14}.issubset(api.rx_allowlist)
        # Extended entries use PRIME_EXT29_FORMAT, 11-bit entries use format 5.
        last_entries = list(api.uds_urids_multi.values())[-1]
        fmts = {e[0x1D]: e.get(0x1C) for e in last_entries}
        assert fmts[0x77A] == 5 and fmts[0x6F1] == 5 and fmts[0x77E] == 5
        assert fmts[0x1BFCA2EE] == dpdu.PRIME_EXT29_FORMAT
        assert fmts[0x17FA0E14] == dpdu.PRIME_EXT29_FORMAT

        # Reopening the bus on a cached multi-URID module primes the allowlist directly on open.
        bus._pause_raw()
        assert bus._prime_allowlist == frozenset()
        bus._resume_raw()
        assert {0x77A, 0x6F1, 0x77E}.issubset(bus._prime_allowlist)
    finally:
        bus.shutdown()


def test_j533_bridge_upgrades_multi_urid_allowlist_for_target_rx_filter(monkeypatch) -> None:
    """When J533CanBridge starts on a multi-URID primed DPduBus with 29-bit target_rx_filter ids, it upgrades
    the allowlist to cover those ids before entering the loader."""
    from contitool.can import workflows
    from contitool.can.bridge import j533_can_bridge

    monkeypatch.setattr(dpdu, "NONRAW_VERIFY_WAIT", 0.3)
    api = MultiUridCan1PduApi()
    bus = DPduBus(dll=api)
    monkeypatch.setattr(dpdu, "open_session", lambda *a, **k: bus)
    monkeypatch.setattr(dpdu, "release_session", lambda *a, **k: None)
    seen_before_loader: list[frozenset[int]] = []

    def _enter_loader(_link, **_kw):
        seen_before_loader.append(bus._prime_allowlist)
        raise RuntimeError("stop-after-check")

    monkeypatch.setattr(workflows, "enter_ram_loader", _enter_loader)
    monkeypatch.setattr(workflows, "_reset_to_application", lambda *_a, **_k: None)

    fpke_filter = ((0x77E, False), (0x6F1, False), (0x1BFCA2EE, True), (0x17FA0E14, True))
    bridge = j533_can_bridge("VAS6154", interface="dpdu", target_rx_filter=fpke_filter)
    try:
        with pytest.raises(RuntimeError, match="stop-after-check"):
            bridge.start()
        assert seen_before_loader
        assert {0x77A, 0x6F1, 0x77E, 0x1BFCA2EE, 0x17FA0E14}.issubset(seen_before_loader[0])
    finally:
        bus.shutdown()


def test_primed_allowlist_re_primes_after_tx_recycle_and_long_idle(monkeypatch) -> None:
    """After 5,000+ TX frames maybe_recycle_tx() drops and recreates h_tx, which can wipe CAN1's prime on
    VAS6154A (VW_PDUAPI_27.2). Both maybe_recycle_tx() and claim() after >=30s idle must re-prime and preserve
    the full allowlist (including 29-bit ids)."""
    monkeypatch.setattr(dpdu, "NONRAW_VERIFY_WAIT", 0.3)
    api = MultiUridCan1PduApi()
    bus = DPduBus(dll=api)
    try:
        can_identify("", bus=bus)
        fpke_filter = ((0x77E, False), (0x6F1, False), (0x1BFCA2EE, True), (0x17FA0E14, True))
        assert bus.prime_allowlist(fpke_filter) is True
        primes_before = api.primes

        # 1. TX recycle at idle threshold must re-prime and keep 29-bit ids in the allowlist.
        bus._tx_cop_count = dpdu.RAW_TX_IDLE_RECYCLE_THRESHOLD
        bus.maybe_recycle_tx(dpdu.RAW_TX_IDLE_RECYCLE_THRESHOLD)
        assert api.primes == primes_before + 1
        assert {0x77A, 0x6F1, 0x77E, 0x1BFCA2EE, 0x17FA0E14}.issubset(bus._prime_allowlist)

        # 2. Long idle gap (>= 30s) before claim() must also re-prime and preserve the allowlist.
        bus.claimed = False
        bus._idle_since = time.monotonic() - 45.0
        bus.claim()
        assert api.primes == primes_before + 2
        assert {0x77A, 0x6F1, 0x77E, 0x1BFCA2EE, 0x17FA0E14}.issubset(bus._prime_allowlist)
    finally:
        bus.shutdown()


def test_claim_and_recycle_reprime_guards_and_failure_handling(monkeypatch) -> None:
    """claim() must skip re-priming on nonraw / uds_only links even if _raw_needs_prime was cached,
    and re-prime failures on RawMode must mark the bus spent (and release claim in claim())."""
    monkeypatch.setattr(dpdu, "NONRAW_VERIFY_WAIT", 0.3)
    api = MultiUridCan1PduApi()
    bus = DPduBus(dll=api)
    try:
        can_identify("", bus=bus)
        assert bus._raw_needs_prime is True
        primes_before = api.primes

        # 1. uds_only / nonraw fallback after a cached _raw_needs_prime must NOT be torn down by claim().
        bus.uds_only = True
        bus.claimed = False
        bus._idle_since = time.monotonic() - 45.0
        bus.claim()
        assert api.primes == primes_before
        bus.uds_only = False

        bus.nonraw = {0x710: 1}
        bus.claimed = False
        bus._idle_since = time.monotonic() - 45.0
        bus.claim()
        assert api.primes == primes_before
        bus.nonraw.clear()

        # 2. Re-prime failure in claim() releases claim, sets spent=True, and raises CanOperationError.
        monkeypatch.setattr(bus, "prime_allowlist", lambda *_a, **_k: False)
        bus.claimed = False
        bus._idle_since = time.monotonic() - 45.0
        with pytest.raises(can.CanOperationError):
            bus.claim()
        assert bus.spent is True
        assert bus.claimed is False

        # 3. Re-prime failure in maybe_recycle_tx() also marks the bus spent.
        bus.spent = False
        bus._tx_cop_count = dpdu.RAW_TX_IDLE_RECYCLE_THRESHOLD
        bus.maybe_recycle_tx(dpdu.RAW_TX_IDLE_RECYCLE_THRESHOLD)
        assert bus.spent is True
    finally:
        bus.shutdown()


def test_set_uds_urids_rejects_missing_required_comparams_and_empty_entries(monkeypatch) -> None:
    """_set_uds_urids() must fail cleanly when entries are empty or a required ComParam id is missing."""
    api = MultiUridCan1PduApi()
    bus = DPduBus(dll=api)
    try:
        api.uds_links.add(99)
        entries = ((0x710, 0x77A, 5), (0x714, 0x77E, 5))
        assert bus._set_uds_urids(99, ()) is False

        # Control: valid required ComParams succeed and call PDUSetUniqueRespIdTable.
        assert bus._set_uds_urids(99, entries) is True
        assert 99 in api.uds_urids_multi

        orig_object_id = bus._object_id

        def _missing_resp_id(kind, name):
            if kind == dpdu.OBJT_COMPARAM and name == "CP_CanRespUSDTId":
                return None
            return orig_object_id(kind, name)

        monkeypatch.setattr(bus, "_object_id", _missing_resp_id)
        api.uds_urids_multi.clear()
        assert bus._set_uds_urids(99, entries) is False
        assert 99 not in api.uds_urids_multi
    finally:
        bus.shutdown()


def test_raw_answers_after_prime_restarts_rx_thread_once(monkeypatch) -> None:
    """When a single-URID VCI refuses multi-URID, _raw_answers_after_prime() stops RX once and restarts it."""
    monkeypatch.setattr(dpdu, "NONRAW_VERIFY_WAIT", 0.3)
    api = UnstartedCan1PduApi()
    bus = DPduBus(dll=api)
    try:
        stop_calls: list[int] = []
        orig_stop = bus._stop_receiver

        def _counted_stop() -> bool:
            stop_calls.append(1)
            return orig_stop()

        monkeypatch.setattr(bus, "_stop_receiver", _counted_stop)
        bus._stop_receiver()
        assert bus._rx_thread is None
        stop_calls.clear()

        assert bus._raw_answers_after_prime() is True
        assert len(stop_calls) == 1
        assert bus._rx_thread is not None and bus._rx_thread.is_alive()
    finally:
        bus.shutdown()


def test_fpke_cold_dpdu_session_probes_gateway_not_cluster(monkeypatch) -> None:
    """On a fresh D-PDU session with an awake gateway (0x710) and silent cluster (0x714), _managed_fpke_session()
    must verify RawMode against 0x710 so healthy RawMode VCIs are never falsely primed."""
    from contitool.can import fpke, transport

    sent_ids: list[int] = []

    class _HealthyRawBus:
        _raw_rx_verified = False
        fallback_calls = 0

        def fallback_from_silent_raw(self) -> bool:
            self.fallback_calls += 1
            return False

    fake_bus = _HealthyRawBus()

    class _FakeFpkeLink:
        def __init__(self, *_a, **_k) -> None:
            self.bus = fake_bus
            self.is_closed = False

        def request_uds(self, *_a, **_k) -> bytes:
            sent_ids.append(0x714)
            raise TimeoutError("cluster silent")

        def close(self) -> None:
            self.is_closed = True

    class _FakeGwLink:
        UDS_TX_ID = 0x710
        UDS_RX_ID = 0x77A

        def __init__(self, *_a, **kw) -> None:
            assert kw.get("bus") is fake_bus

        def __enter__(self):
            return self

        def __exit__(self, *_a) -> None:
            return None

        def request_uds(self, req: bytes, expected_sid: int | None = None, **_k) -> bytes:
            sent_ids.append(0x710)
            assert req == b"\x10\x03" and expected_sid == 0x50
            fake_bus._raw_rx_verified = True
            return b"\x50\x03"

    monkeypatch.setattr(fpke, "close_active_fpke_link", lambda: None)
    monkeypatch.setattr(fpke, "FpkeCanLink", _FakeFpkeLink)
    monkeypatch.setattr(fpke, "fpke_check_level8", lambda *_a, **_k: None)
    monkeypatch.setattr(fpke, "_read_sw_profile", lambda *_a, **_k: None)
    monkeypatch.setattr(fpke, "_check_fpke_link_support", lambda *_a, **_k: {})
    monkeypatch.setattr(transport, "J533CanLink", _FakeGwLink)

    with pytest.raises(RuntimeError):
        with fpke._managed_fpke_session(
            "VW_PDUAPI_27.2",
            interface="dpdu",
            via_gateway=True,
            gateway_bridge=True,
        ):
            pass

    assert sent_ids == [0x710]
    assert fake_bus._raw_rx_verified is True
    assert fake_bus.fallback_calls == 0
