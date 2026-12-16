"""J2534 PassThru bus: PASSTHRU_MSG encoding, echo skipping, pass filters, and a UDS identification through it."""

from __future__ import annotations

import ctypes

import can
import pytest

from contitool.can import can_identify
from contitool.can.j2534 import (
    CAN_29BIT_ID, CAN_ID_BOTH, ERR_BUFFER_EMPTY, ERR_TIMEOUT, TX_INDICATION, J2534Bus, PassThruMsg, dll_bits,
)
from contitool.i18n import set_lang
from test_identify import FakeGateway


class FakePassThru:
    """The DLL side of J2534 in Python: frames go to / come from a FakeGateway; byref() args are unwrapped via _obj."""

    def __init__(self, gw: FakeGateway, id_both: bool = True) -> None:
        self.gw, self.id_both = gw, id_both
        self.filters: list[int] = []
        self.rx: list[PassThruMsg] = [PassThruMsg(5, TX_INDICATION, 0, 0, 4)]  # must be skipped
        self.closed = False

    def PassThruOpen(self, _name, dev) -> int:  # noqa: N802 (J2534 names)
        dev._obj.value = 1
        return 0

    def PassThruConnect(self, _dev, proto, flags, baud, chan) -> int:  # noqa: N802
        assert proto == 5 and baud == 500_000
        if flags & CAN_ID_BOTH and not self.id_both:
            return 0x06  # ERR_INVALID_FLAGS
        chan._obj.value = 7
        return 0

    def PassThruStartMsgFilter(self, chan, ftype, mask, pattern, flow, fid) -> int:  # noqa: N802
        assert chan == 7 and ftype == 1 and flow is None and mask._obj.DataSize == 4
        self.filters.append(pattern._obj.TxFlags)
        return 0

    def PassThruWriteMsgs(self, chan, msg, n, _timeout) -> int:  # noqa: N802
        m = msg._obj
        raw = bytes(m.Data[: m.DataSize])
        self.gw.send(can.Message(arbitration_id=int.from_bytes(raw[:4], "big"), data=raw[4:],
                                 is_extended_id=bool(m.TxFlags & CAN_29BIT_ID)))
        return 0

    def PassThruReadMsgs(self, chan, buf, n, _timeout) -> int:  # noqa: N802
        while (m := self.gw.recv()) is not None:
            out = PassThruMsg(5, 0, 0, 0, 4 + len(m.data))
            out.Data[: out.DataSize] = list(m.arbitration_id.to_bytes(4, "big") + bytes(m.data))
            self.rx.append(out)
        count = min(n._obj.value, len(self.rx))
        for i in range(count):
            ctypes.memmove(ctypes.byref(buf._obj[i]), ctypes.byref(self.rx.pop(0)), ctypes.sizeof(PassThruMsg))
        n._obj.value = count
        return 0 if count else 0x10  # ERR_BUFFER_EMPTY

    def PassThruGetLastError(self, _text) -> int:  # noqa: N802
        return 0

    def PassThruDisconnect(self, _chan) -> int:  # noqa: N802
        return 0

    def PassThruClose(self, _dev) -> int:  # noqa: N802
        self.closed = True
        return 0


def test_identification_runs_over_a_j2534_device() -> None:
    set_lang("en")
    dll = FakePassThru(FakeGateway())
    bus = J2534Bus("fake.dll", dll=dll)
    assert dll.filters == [0, CAN_29BIT_ID]  # 11- and 29-bit pass-all filters
    res = can_identify("fake.dll", bus=bus)
    assert {i["did"]: i["value"] for i in res["ident"]}["F187"] == "3Q0907530AA"
    bus.shutdown()
    bus.shutdown()  # second call is a no-op
    assert dll.closed


def test_device_without_mixed_ids_connects_11_bit_and_29_bit_frames_keep_their_flag() -> None:
    dll = FakePassThru(FakeGateway(), id_both=False)
    bus = J2534Bus("fake.dll", dll=dll)
    frame = PassThruMsg(5, CAN_29BIT_ID, 0, 0, 12)
    frame.Data[:12] = list(bytes.fromhex("17F00010 2010000000000080"))
    dll.rx.append(frame)
    msg = bus.recv(0)
    assert msg.is_extended_id and msg.arbitration_id == 0x17F00010 and msg.data == bytes.fromhex("2010000000000080")
    assert bus.recv(0) is None
    bus.shutdown()


def test_failed_open_reports_the_driver_error() -> None:
    dll = FakePassThru(FakeGateway())
    dll.PassThruOpen = lambda *_a: 0x08  # ERR_DEVICE_NOT_CONNECTED
    with pytest.raises(can.CanOperationError, match="PassThruOpen: J2534 error 0x08"):
        J2534Bus("fake.dll", dll=dll)


@pytest.mark.parametrize("rc", [ERR_TIMEOUT, ERR_BUFFER_EMPTY])
@pytest.mark.parametrize("fn", ["PassThruOpen", "PassThruConnect", "PassThruStartMsgFilter"])
def test_read_status_during_adapter_setup_is_a_driver_error(fn: str, rc: int) -> None:
    dll = FakePassThru(FakeGateway())
    setattr(dll, fn, lambda *_a: rc)
    with pytest.raises(can.CanOperationError, match=fn) as err:
        J2534Bus("fake.dll", dll=dll)
    assert err.value.error_code == rc
    assert dll.closed == (fn != "PassThruOpen")


@pytest.mark.parametrize("empty_rc", [ERR_BUFFER_EMPTY, ERR_TIMEOUT])
def test_partial_read_and_empty_read_with_unchanged_count(empty_rc: int) -> None:
    class PartialRead(FakePassThru):
        def PassThruReadMsgs(self, chan, buf, n, timeout) -> int:
            if not self.rx:
                # Some DLLs leave both the old messages and the requested count untouched.
                return empty_rc
            assert n._obj.value > len(self.rx)
            super().PassThruReadMsgs(chan, buf, n, timeout)
            return ERR_TIMEOUT

    dll = PartialRead(FakeGateway())
    for data in (b"\x01", b"\x02"):
        frame = PassThruMsg(5, 0, 0, 0, 5)
        frame.Data[:5] = list((0x77A).to_bytes(4, "big") + data)
        dll.rx.append(frame)
    with J2534Bus("fake.dll", dll=dll) as bus:
        assert [bytes(bus.recv(timeout=0).data) for _ in range(2)] == [b"\x01", b"\x02"]
        assert bus.recv(timeout=0) is None


@pytest.mark.parametrize("empty_rc", [ERR_BUFFER_EMPTY, ERR_TIMEOUT])
def test_iso15765_empty_read_cannot_replay_last_reply(empty_rc: int) -> None:
    class EmptyRead(FakePassThru):
        polls = 0

        def PassThruReadMsgs(self, chan, buf, n, timeout) -> int:
            self.polls += 1
            if self.polls == 1:  # Stale reply consumed during the pre-request drain.
                frame = buf._obj[0]
                frame.DataSize = 8
                frame.Data[:8] = [0, 0, 7, 0x7A, 0x62, 0xF1, 0x87, 0]
                n._obj.value = 1
                return 0
            if timeout and self.polls >= 4:
                buf._obj[0].Data[7] = 1
                n._obj.value = 1
                return 0
            return empty_rc  # pNumMsgs unchanged, no new data.

        def PassThruWriteMsgs(self, *args) -> int:
            return 0

    dll = EmptyRead(FakeGateway())
    with J2534Bus("fake.dll", dll=dll) as bus:
        bus._uds_chan = 9
        assert bus.request_uds(b"\x22\xf1\x87") == b"\x62\xf1\x87\x01"
        assert dll.polls == 4


@pytest.mark.parametrize("rc", [ERR_TIMEOUT, ERR_BUFFER_EMPTY])
@pytest.mark.parametrize("size", [1, 4])
def test_write_failure_neither_counts_as_success_nor_replays_a_partial_batch(rc: int, size: int) -> None:
    writes = []

    class FailedWrite(FakePassThru):
        def PassThruWriteMsgs(self, chan, msg, n, timeout) -> int:
            writes.append(n._obj.value)
            n._obj.value = 1  # Unchanged on a single write, ambiguous partial delivery on a batch.
            return rc

    frame = can.Message(arbitration_id=0x710, data=b"\x03\x22\xf1\x87", is_extended_id=False)
    with J2534Bus("fake.dll", dll=FailedWrite(FakeGateway())) as bus:
        with pytest.raises(can.CanOperationError, match="PassThruWriteMsgs") as err:
            bus.send_batch([frame] * size)
        assert err.value.error_code == rc
        assert writes == [size]


def test_driver_cannot_claim_more_than_requested() -> None:
    class InvalidCount(FakePassThru):
        def PassThruReadMsgs(self, chan, buf, n, timeout) -> int:
            n._obj.value += 1
            return 0

        PassThruWriteMsgs = PassThruReadMsgs

    with J2534Bus("fake.dll", dll=InvalidCount(FakeGateway())) as bus:
        with pytest.raises(can.CanOperationError, match="PassThruReadMsgs"):
            bus.recv(timeout=0)
        with pytest.raises(can.CanOperationError, match="PassThruWriteMsgs"):
            bus.send_batch([can.Message()] * 2)


@pytest.mark.parametrize("rc", [0x07, 0x08, ERR_TIMEOUT, ERR_BUFFER_EMPTY, 0x11, 0x12, 0xFE])
def test_uncertain_iso15765_write_survives_cleanup_errors_without_raw_replay(rc: int) -> None:
    from contitool.can import J533CanLink
    from contitool.can.j2534 import PROTOCOL_ISO15765

    writes = []

    class FailedIsoWrite(FakePassThru):
        def PassThruConnect(self, dev, proto, flags, baud, chan) -> int:
            if proto == PROTOCOL_ISO15765:
                chan._obj.value = 9
                return 0
            if writes:
                return 0x08  # Adapter lost when restoring raw CAN.
            return super().PassThruConnect(dev, proto, flags, baud, chan)

        def PassThruStartMsgFilter(self, chan, *args) -> int:
            return 0 if chan == 9 else super().PassThruStartMsgFilter(chan, *args)

        def PassThruWriteMsgs(self, chan, msg, n, timeout) -> int:
            writes.append(chan)
            if len(writes) == 1:  # Answer the initial TesterPresent probe.
                frame = PassThruMsg(PROTOCOL_ISO15765, 0, 0, 0, 6)
                frame.Data[:6] = [0, 0, 7, 0x7A, 0x7E, 0]
                self.rx.append(frame)
                return 0
            return rc

        def PassThruDisconnect(self, chan) -> int:
            if chan == 9:
                raise OSError("adapter disconnected")
            return 0

    with J2534Bus("fake.dll", dll=FailedIsoWrite(FakeGateway())) as bus, J533CanLink("x", bus=bus) as link:
        with pytest.raises(can.CanOperationError, match="PassThruWriteMsgs") as err, link.uds_session() as active:
            assert active
            link.request_uds(b"\x22\xf1\x87", 0x62, timeout=0.05)
        assert err.value.error_code == rc
        assert writes == [9, 9]
        assert bus._uds_chan == bus._chan.value == 0


@pytest.mark.parametrize("rc", [0x01, 0x06, 0x0A, 0x15, 0x17])
def test_explicit_driver_rejection_does_not_disable_fallback(rc: int) -> None:
    dll = FakePassThru(FakeGateway())
    dll.PassThruWriteMsgs = lambda *_a: rc
    with J2534Bus("fake.dll", dll=dll) as bus:
        bus._uds_chan = 9
        with pytest.raises(can.CanOperationError, match="PassThruWriteMsgs") as err:
            bus.request_uds(b"\x22\xf1\x87")
        assert err.value.error_code == rc
        assert not getattr(err.value, "delivery_uncertain", False)


def test_iso15765_oversized_request_fails_before_driver_io() -> None:
    dll = FakePassThru(FakeGateway())
    dll.PassThruReadMsgs = dll.PassThruWriteMsgs = lambda *_a: pytest.fail("unexpected I/O")
    with J2534Bus("fake.dll", dll=dll) as bus:
        bus._uds_chan = 9
        with pytest.raises(ValueError, match="4095"):
            bus.request_uds(bytes(4096))


@pytest.mark.parametrize("data_size", [4100, 4129])
def test_iso15765_invalid_response_length_cannot_be_truncated_to_success(data_size: int) -> None:
    from contitool.can.j2534 import PROTOCOL_ISO15765

    class OversizedReply(FakePassThru):
        def PassThruWriteMsgs(self, chan, msg, n, timeout) -> int:
            frame = PassThruMsg(PROTOCOL_ISO15765, 0, 0, 0, data_size)
            frame.Data[:7] = b"\x00\x00\x07\x7a\x62\xf1\x87"
            self.rx.append(frame)
            return 0

    with J2534Bus("fake.dll", dll=OversizedReply(FakeGateway())) as bus:
        bus._uds_chan = 9
        with pytest.raises(RuntimeError, match="4095"):
            bus.request_uds(b"\x22\xf1\x87")


@pytest.mark.parametrize(
    ("start_id", "response_at", "expected_end", "pending"),
    [(0x77A, 3.0, 3.0, False), (0x77E, 3.0, 2.5, False), (0x77A, 7.0, 6.0, False), (0x77A, 7.0, 6.0, True)],
)
def test_iso15765_response_start_observes_rx_id_and_request_deadline(
    monkeypatch, start_id: int, response_at: float, expected_end: float, pending: bool,
) -> None:
    from types import SimpleNamespace

    from contitool.can import J533CanLink, j2534

    payload = b"\x62\xf1\x87" + bytes(4092)
    first = (0, b"\x7f\x22\x78") if pending else (j2534.START_OF_MESSAGE, b"")
    events = [(0.05, start_id, *first), (response_at, 0x77A, 0, payload)]
    clock = 0.0
    writes = []
    monkeypatch.setattr(j2534, "time", SimpleNamespace(monotonic=lambda: clock, time=lambda: clock))

    class DelayedResponse(FakePassThru):
        def PassThruWriteMsgs(self, chan, msg, n, timeout) -> int:
            writes.append(chan)
            assert writes == [9], "replayed a request while the driver was assembling its response"
            return 0

        def PassThruReadMsgs(self, chan, buf, n, timeout) -> int:
            nonlocal clock
            end = clock + timeout / 1000
            if not events or events[0][0] > end:
                clock = end
                return ERR_BUFFER_EMPTY
            clock, rx_id, status, data = events.pop(0)
            raw = rx_id.to_bytes(4, "big") + data
            msg = buf._obj[0]
            msg.ProtocolID, msg.RxStatus, msg.DataSize = j2534.PROTOCOL_ISO15765, status, len(raw)
            msg.Data[: len(raw)] = raw
            n._obj.value = 1
            return 0

    with J2534Bus("fake.dll", dll=DelayedResponse(FakeGateway())) as bus, J533CanLink("x", bus=bus) as link:
        bus._uds_chan = 9
        with link.uds_session():
            if start_id != 0x77A:
                with pytest.raises(TimeoutError):
                    bus.request_uds(b"\x22\xf1\x87", timeout=6.0)
            elif response_at > 6.0:
                with pytest.raises(TimeoutError):
                    link.request_uds(b"\x22\xf1\x87", timeout=6.0)
            else:
                assert link.request_uds(b"\x22\xf1\x87", timeout=6.0) == payload
        assert clock == pytest.approx(expected_end, abs=0.001)
        assert writes == [9]


@pytest.mark.parametrize("rc", [0x07, 0x08, 0x12])
@pytest.mark.parametrize("pending", [True, False])
def test_receive_error_after_response_start_preserves_driver_error_without_replay(rc: int, pending: bool) -> None:
    from contitool.can import J533CanLink, j2534

    writes = []

    class InterruptedResponse(FakePassThru):
        def PassThruWriteMsgs(self, chan, msg, n, timeout) -> int:
            writes.append(chan)
            assert writes == [9]
            flags = 0 if pending else j2534.START_OF_MESSAGE
            raw = b"\x00\x00\x07\x7a" + (b"\x7f\x22\x78" if pending else b"")
            frame = PassThruMsg(j2534.PROTOCOL_ISO15765, flags, 0, 0, len(raw))
            frame.Data[: len(raw)] = raw
            self.rx.append(frame)
            return 0

        def PassThruReadMsgs(self, chan, buf, n, timeout) -> int:
            if chan == 9 and writes and not self.rx:
                return rc
            return super().PassThruReadMsgs(chan, buf, n, timeout)

    with J2534Bus("fake.dll", dll=InterruptedResponse(FakeGateway())) as bus, J533CanLink("x", bus=bus) as link:
        bus._uds_chan = 9
        with link.uds_session(), pytest.raises(can.CanOperationError, match="PassThruReadMsgs") as err:
            link.request_uds(b"\x22\xf1\x87", timeout=1.0)
        assert err.value.error_code == rc and writes == [9]


def test_dll_bitness_comes_from_the_pe_header(tmp_path) -> None:
    def pe(machine: int) -> bytes:
        head = bytearray(0x100)
        head[:2], head[0x3C:0x40] = b"MZ", (0x80).to_bytes(4, "little")
        head[0x80:0x86] = b"PE\0\0" + machine.to_bytes(2, "little")
        return bytes(head)

    (tmp_path / "x86.dll").write_bytes(pe(0x014C))
    (tmp_path / "x64.dll").write_bytes(pe(0x8664))
    (tmp_path / "junk.dll").write_bytes(b"not a dll")
    assert dll_bits(str(tmp_path / "x86.dll")) == 32
    assert dll_bits(str(tmp_path / "x64.dll")) == 64
    assert dll_bits(str(tmp_path / "junk.dll")) is None
    assert dll_bits(str(tmp_path / "missing.dll")) is None


def test_j2534_hardware_iso15765_session_handles_514b_blocks_start_of_message_and_78_pending() -> None:
    from contitool.can import J533CanLink
    from contitool.can.j2534 import FLOW_CONTROL_FILTER, ISO15765_FRAME_PAD, PROTOCOL_ISO15765, START_OF_MESSAGE

    class IsoTpPassThru(FakePassThru):
        def __init__(self) -> None:
            super().__init__(FakeGateway())
            self.iso_rx: list[PassThruMsg] = []
            self.iso_writes: list[bytes] = []

        def PassThruConnect(self, _dev, proto, flags, baud, chan) -> int:  # noqa: N802
            if proto == PROTOCOL_ISO15765:
                assert baud == 500_000 and flags == 0
                chan._obj.value = 9
                return 0
            return super().PassThruConnect(_dev, proto, flags, baud, chan)

        def PassThruStartMsgFilter(self, chan, ftype, mask, pattern, flow, fid) -> int:  # noqa: N802
            if chan == 9:
                assert ftype == FLOW_CONTROL_FILTER
                assert bytes(pattern._obj.Data[:4]) == (0x77A).to_bytes(4, "big")
                assert bytes(flow._obj.Data[:4]) == (0x710).to_bytes(4, "big")
                return 0
            return super().PassThruStartMsgFilter(chan, ftype, mask, pattern, flow, fid)

        def PassThruWriteMsgs(self, chan, msg, n, _timeout) -> int:  # noqa: N802
            if chan == 9:
                m = msg._obj
                assert m.ProtocolID == PROTOCOL_ISO15765 and (m.TxFlags & ISO15765_FRAME_PAD)
                raw = bytes(m.Data[: m.DataSize])
                assert int.from_bytes(raw[:4], "big") == 0x710
                req = raw[4:]
                self.iso_writes.append(req)
                # Real J2534 drivers emit START_OF_MESSAGE (4-byte ID only) before the reassembled response
                som = PassThruMsg(PROTOCOL_ISO15765, START_OF_MESSAGE, 0, 0, 4)
                som.Data[:4] = list((0x77A).to_bytes(4, "big"))
                self.iso_rx.append(som)
                if req == b"\x3e\x00":
                    self._push_iso(b"\x7e\x00")
                elif req[0] == 0x36:
                    self._push_iso(b"\x7f\x36\x78")
                    self._push_iso(bytes([0x76, req[1]]))
                return 0
            return super().PassThruWriteMsgs(chan, msg, n, _timeout)

        def _push_iso(self, uds: bytes) -> None:
            raw = (0x77A).to_bytes(4, "big") + uds
            out = PassThruMsg(PROTOCOL_ISO15765, 0, 0, 0, len(raw))
            out.Data[: len(raw)] = list(raw)
            self.iso_rx.append(out)

        def PassThruReadMsgs(self, chan, buf, n, _timeout) -> int:  # noqa: N802
            if chan == 9:
                count = min(n._obj.value, len(self.iso_rx))
                for i in range(count):
                    ctypes.memmove(ctypes.byref(buf._obj[i]), ctypes.byref(self.iso_rx.pop(0)), ctypes.sizeof(PassThruMsg))
                n._obj.value = count
                return 0 if count else 0x10
            return super().PassThruReadMsgs(chan, buf, n, _timeout)

    dll = IsoTpPassThru()
    bus = J2534Bus("fake.dll", dll=dll)
    block = bytes([0x36, 0x01]) + bytes(range(256)) * 2  # 514-byte TransferData PDU
    with J533CanLink("fake.dll", bus=bus) as link:
        with link.uds_session() as active:
            assert active is True
            assert link.request_uds(block, 0x76, timeout=5.0) == b"\x76\x01"
        assert dll.iso_writes == [b"\x3e\x00", block]
        # Raw CAN channel (0x710/0x77A + 0x6F0/0x6F1) is reconnected immediately on exit
        res = can_identify("fake.dll", bus=bus)
        assert {i["did"]: i["value"] for i in res["ident"]}["F187"] == "3Q0907530AA"
    bus.shutdown()


def test_a_late_answer_to_an_earlier_request_is_never_returned_as_this_one() -> None:
    """A `11 02` that timed out leaves its `51 02` queued. The next request must not take that for its answer,
    or a reset is reported as a session change and the flow carries on with a wrong idea of the ECU's state."""
    from contitool.can import J533CanLink
    from contitool.can.j2534 import ISO15765_FRAME_PAD, PROTOCOL_ISO15765

    class StaleRxPassThru(FakePassThru):
        def __init__(self) -> None:
            super().__init__(FakeGateway())
            self.iso_rx: list[PassThruMsg] = []
            self.stale_pending = True

        def PassThruConnect(self, _dev, proto, flags, baud, chan) -> int:  # noqa: N802
            if proto == PROTOCOL_ISO15765:
                chan._obj.value = 9
                return 0
            return super().PassThruConnect(_dev, proto, flags, baud, chan)

        def PassThruStartMsgFilter(self, chan, ftype, mask, pattern, flow, fid) -> int:  # noqa: N802
            return 0 if chan == 9 else super().PassThruStartMsgFilter(chan, ftype, mask, pattern, flow, fid)

        def _push(self, uds: bytes) -> None:
            raw = (0x77A).to_bytes(4, "big") + uds
            out = PassThruMsg(PROTOCOL_ISO15765, 0, 0, 0, len(raw))
            out.Data[: len(raw)] = list(raw)
            self.iso_rx.append(out)

        def PassThruWriteMsgs(self, chan, msg, n, _timeout) -> int:  # noqa: N802
            if chan != 9:
                return super().PassThruWriteMsgs(chan, msg, n, _timeout)
            m = msg._obj
            assert m.TxFlags & ISO15765_FRAME_PAD
            req = bytes(m.Data[: m.DataSize])[4:]
            if req == b"\x3e\x00":
                if self.stale_pending:  # the orphan from a request that had already timed out
                    self.stale_pending = False
                    self._push(b"\x51\x02")
                self._push(b"\x7e\x00")
            elif req == b"\x10\x03":
                self._push(b"\x50\x03\x00\x32\x01\xf4")
            elif req[:2] == b"\x36\x02":  # block 1's answer came late: it sits in front of block 2's
                self._push(b"\x76\x01")
                self._push(b"\x76\x02")
            return 0

        def PassThruReadMsgs(self, chan, buf, n, _timeout) -> int:  # noqa: N802
            if chan != 9:
                return super().PassThruReadMsgs(chan, buf, n, _timeout)
            count = min(n._obj.value, len(self.iso_rx))
            for i in range(count):
                ctypes.memmove(ctypes.byref(buf._obj[i]), ctypes.byref(self.iso_rx.pop(0)), ctypes.sizeof(PassThruMsg))
            n._obj.value = count
            return 0 if count else 0x10

    dll = StaleRxPassThru()
    bus = J2534Bus("fake.dll", dll=dll)
    with J533CanLink("fake.dll", bus=bus) as link, link.uds_session() as active:
        assert active is True
        assert link.request_uds(b"\x10\x03", 0x50, timeout=2.0).startswith(b"\x50\x03")
        assert link.request_uds(b"\x36\x02" + bytes(512), 0x76, timeout=2.0) == b"\x76\x02"  # not 76 01
    bus.shutdown()


def test_j2534_fallback_and_send_batch_with_partial_driver_writes() -> None:
    from contitool.can import J533CanLink

    class BatchPassThru(FakePassThru):
        def __init__(self) -> None:
            super().__init__(FakeGateway())
            self.batch_sizes: list[int] = []
            self.reassembled = bytearray()
            self._expected = 0
            self._cf_in_block = 0

        def PassThruWriteMsgs(self, chan, msg, n, _timeout) -> int:  # noqa: N802
            obj = msg._obj
            items = [obj] if isinstance(obj, PassThruMsg) else list(obj[: n._obj.value])
            # Simulate a driver that accepts at most 8 frames per PassThruWriteMsgs call when given a 15-frame burst
            accepted = min(len(items), 8)
            self.batch_sizes.append(accepted)
            for m in items[:accepted]:
                raw = bytes(m.Data[: m.DataSize])
                arb, data = int.from_bytes(raw[:4], "big"), raw[4:]
                assert arb == 0x710
                pci = data[0] >> 4
                if pci == 1:
                    self._expected = ((data[0] & 0x0F) << 8) | data[1]
                    self.reassembled = bytearray(data[2:8])
                    self._cf_in_block = 0
                    self._push_can(0x77A, b"\x30\x0f\x00\xaa\xaa\xaa\xaa\xaa")
                elif pci == 2:
                    self.reassembled.extend(data[1:8])
                    self._cf_in_block += 1
                    if len(self.reassembled) >= self._expected:
                        self.reassembled = self.reassembled[: self._expected]
                        self._push_can(0x77A, bytes([0x02, 0x76, self.reassembled[1], 0xAA, 0xAA, 0xAA, 0xAA, 0xAA]))
                    elif self._cf_in_block == 15:
                        self._cf_in_block = 0
                        self._push_can(0x77A, b"\x30\x0f\x00\xaa\xaa\xaa\xaa\xaa")
            n._obj.value = accepted
            return 0

        def _push_can(self, arb: int, data: bytes) -> None:
            out = PassThruMsg(5, 0, 0, 0, 4 + len(data))
            out.Data[: 4 + len(data)] = list(arb.to_bytes(4, "big") + data)
            self.rx.append(out)

    dll = BatchPassThru()
    bus = J2534Bus("fake.dll", dll=dll)
    block = bytes([0x36, 0x2A]) + bytes((i & 0xFF) for i in range(512))
    with J533CanLink("fake.dll", bus=bus) as link:
        with link.uds_session() as active:
            assert active is False  # FakePassThru refuses PROTOCOL_ISO15765 -> automatic fallback to raw CAN + batch
            assert link.request_uds(block, 0x76, timeout=5.0) == b"\x76\x2a"
    assert bytes(dll.reassembled) == block
    # 1 FirstFrame + four 15-frame blocks (split 8+7) + final 13-frame block (split 8+5) = 11 calls instead of 74!
    assert dll.batch_sizes == [1, 8, 7, 8, 7, 8, 7, 8, 7, 8, 5]
    bus.shutdown()


def test_j2534_buffer_overflow_clears_rx_and_steps_down_read_burst(monkeypatch, tmp_path) -> None:
    """Issue #45: Scanmatik SM2 USB returned ERR_BUFFER_OVERFLOW (0x12) during 64 KB bursts and again inside
    `read_memory_area`'s retry `drain_rx`. J2534 must default to 16 KB bursts, clear the RX queue via
    CLEAR_RX_BUFFER on 0x12, survive 0x12 during retry drain, and step down to 4 KB bursts to finish cleanly."""
    from contitool.can import J533CanLink, transport, workflows
    from contitool.can.j2534 import ERR_BUFFER_OVERFLOW, IOCTL_CLEAR_RX_BUFFER, J2534BufferOverflowError

    class OverflowPassThru(FakePassThru):
        def __init__(self) -> None:
            super().__init__(FakeGateway())
            self.ioctls: list[tuple[int, int]] = []
            self.overflow_reads = 0

        def PassThruIoctl(self, chan, ioctl_id, _p_in, _p_out) -> int:  # noqa: N802
            self.ioctls.append((chan, ioctl_id))
            if ioctl_id == IOCTL_CLEAR_RX_BUFFER:
                self.rx.clear()
            return 0

        def PassThruReadMsgs(self, chan, buf, n, timeout) -> int:  # noqa: N802
            if self.overflow_reads > 0:
                self.overflow_reads -= 1
                n._obj.value = 0
                return ERR_BUFFER_OVERFLOW
            return super().PassThruReadMsgs(chan, buf, n, timeout)

    set_lang("en")
    monkeypatch.setattr(workflows.time, "sleep", lambda _s: None)
    monkeypatch.setattr(transport.time, "sleep", lambda _s: None)
    dll = OverflowPassThru()
    bus = J2534Bus("fake.dll", dll=dll)

    # 1. Direct read raises J2534BufferOverflowError (keeps message & error code); drain_rx clears and recovers
    dll.overflow_reads = 1
    with pytest.raises(J2534BufferOverflowError, match="PassThruReadMsgs: J2534 error 0x12"):
        bus.recv(0)
    dll.overflow_reads = 2
    with J533CanLink("fake.dll", interface="j2534", bus=bus) as link:
        assert link.drain_rx(max_frames=32) == 2
        assert (7, IOCTL_CLEAR_RX_BUFFER) in dll.ioctls

        # 2. read_memory_area starts at 16 KB on J2534, survives 0x12 inside retry drain, and steps down to 4 KB
        expected = bytes((i * 73 + 5) & 0xFF for i in range(65_536))
        seen_sizes: list[int] = []
        dll.ioctls.clear()

        def fake_stream(_link, _payload, addr, size, **_kw) -> bytes:
            seen_sizes.append(size)
            if len(seen_sizes) == 1:
                dll.overflow_reads = 2  # retry cleanup's drain_rx also hits 0x12 — must not abort retry
                raise J2534BufferOverflowError("PassThruReadMsgs: J2534 error 0x12", error_code=ERR_BUFFER_OVERFLOW)
            return expected[addr : addr + size]

        monkeypatch.setattr(workflows, "_stream_loader_read_payload", fake_stream)
        out = tmp_path / "Cflash.bin"
        res = workflows.read_memory_area(link, 0, 65_536, out, label="Cflash.bin")

    assert res["complete"] is True
    assert out.read_bytes() == expected
    assert seen_sizes[0] == workflows.J2534_FED_READS_PER_PAYLOAD * workflows.READ_CHUNK_BYTES  # 16 KB initial burst
    assert seen_sizes[1:] == [4096] * 16  # stepped down to 4 KB after 0x12
    assert (7, IOCTL_CLEAR_RX_BUFFER) in dll.ioctls
    bus.shutdown()


def test_j2534_request_uds_reads_one_pdu_and_nested_uds_session_checks_ids() -> None:
    from contitool.can import J533CanLink
    from contitool.can.j2534 import PROTOCOL_ISO15765

    class CheckingIsoTpPassThru(FakePassThru):
        def __init__(self) -> None:
            super().__init__(FakeGateway())
            self.iso_rx: list[PassThruMsg] = []
            self.iso_read_counts: list[int] = []
            self.disconnected: list[int] = []
            self.fail_raw_filter = False

        def PassThruConnect(self, _dev, proto, flags, baud, chan) -> int:  # noqa: N802
            if proto == PROTOCOL_ISO15765:
                chan._obj.value = 9
                return 0
            return super().PassThruConnect(_dev, proto, flags, baud, chan)

        def PassThruDisconnect(self, chan) -> int:  # noqa: N802
            self.disconnected.append(chan)
            return super().PassThruDisconnect(chan)

        def PassThruStartMsgFilter(self, chan, ftype, mask, pattern, flow, fid) -> int:  # noqa: N802
            if chan == 9:
                return 0
            if self.fail_raw_filter:
                return 0x08
            return super().PassThruStartMsgFilter(chan, ftype, mask, pattern, flow, fid)

        def PassThruWriteMsgs(self, chan, msg, n, _timeout) -> int:  # noqa: N802
            if chan != 9:
                return super().PassThruWriteMsgs(chan, msg, n, _timeout)
            m = msg._obj
            req = bytes(m.Data[: m.DataSize])[4:]
            resp = b"\x7e\x00" if req == b"\x3e\x00" else b"\x50\x03\x00\x32\x01\xf4"
            raw = (0x77A).to_bytes(4, "big") + resp
            out = PassThruMsg(PROTOCOL_ISO15765, 0, 0, 0, len(raw))
            out.Data[: len(raw)] = list(raw)
            self.iso_rx.append(out)
            return 0

        def PassThruReadMsgs(self, chan, buf, n, timeout) -> int:  # noqa: N802
            if chan != 9:
                return super().PassThruReadMsgs(chan, buf, n, timeout)
            if timeout > 0:
                self.iso_read_counts.append(n._obj.value)
            count = min(n._obj.value, len(self.iso_rx))
            for i in range(count):
                ctypes.memmove(ctypes.byref(buf._obj[i]), ctypes.byref(self.iso_rx.pop(0)), ctypes.sizeof(PassThruMsg))
            n._obj.value = count
            return 0 if count else 0x10

    dll = CheckingIsoTpPassThru()
    bus = J2534Bus("fake.dll", dll=dll)
    with J533CanLink("fake.dll", bus=bus) as link, link.uds_session() as active:
        assert active is True
        assert link.request_uds(b"\x10\x03", 0x50, timeout=1.0).startswith(b"\x50\x03")
        # Same IDs re-entry succeeds; mismatched IDs must yield False and report refusal rather than talking to wrong ECU
        with bus.uds_session(tx_id=0x710, rx_id=0x77A) as same_ok:
            assert same_ok is True
        with bus.uds_session(tx_id=0x714, rx_id=0x77E) as diff_ok:
            assert diff_ok is False
        assert "0x710/0x77A" in bus.uds_refusal
    assert dll.iso_read_counts and all(c == 1 for c in dll.iso_read_counts)
    bus.shutdown()

    # Partial raw CAN connect must disconnect its channel if PassThruStartMsgFilter fails
    dll2 = CheckingIsoTpPassThru()
    dll2.fail_raw_filter = True
    with pytest.raises(can.CanOperationError, match="PassThruStartMsgFilter"):
        J2534Bus("fake.dll", dll=dll2)
    assert 7 in dll2.disconnected

