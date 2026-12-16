"""Classic CAN transport regressions. All frames come from the in-process bus."""

from __future__ import annotations

import json
from collections import deque
from types import SimpleNamespace

import can
import pytest

from contitool.can.fpke import FpkeCanLink
from contitool.can.transport import J533CanLink, UdsNegativeResponse, _pop_slcan_line


def test_slcan_bulk_parser_preserves_bel_cr_order_and_partial_tail():
    pending = bytearray(b"z\rt123101\r\x07t123102\rbad\x07t1231")
    assert [_pop_slcan_line(pending) for _ in range(6)] == [
        "z\r", "t123101\r", "\x07", "t123102\r", "bad\x07", None,
    ]
    assert pending == b"t1231"
    pending.extend(b"03\r\x07")
    assert _pop_slcan_line(pending) == "t123103\r"
    assert _pop_slcan_line(pending) == "\x07"
    assert not pending


class ScriptedBus:
    def __init__(self) -> None:
        self.pending: deque[can.Message] = deque()
        self.sent: list[bytes] = []
        self.after_send: tuple[bytes, ...] = ()
        self.read_at: list[int] = []

    def queue(self, *frames: bytes) -> None:
        for data in frames:
            self.pending.append(can.Message(arbitration_id=self.rx_id, is_extended_id=False, data=data))

    def send(self, msg, timeout=None) -> None:
        self.sent.append(bytes(msg.data))
        self.queue(*self.after_send)
        self.after_send = ()

    def recv(self, timeout=None):
        if self.pending:
            self.read_at.append(len(self.sent))
            return self.pending.popleft()
        return None


class BatchBus(ScriptedBus):
    def send_batch(self, messages, timeout=None) -> None:
        self.sent.extend(bytes(msg.data) for msg in messages)


def test_busy_bus_respects_original_receive_deadline(monkeypatch):
    now = [0.0]
    monkeypatch.setattr("contitool.can.transport.time", SimpleNamespace(monotonic=lambda: now[0]))

    class BusyBus:
        def recv(self, timeout):
            now[0] += 0.003
            return can.Message(arbitration_id=0x456, is_extended_id=False, data=b"noise")

    with J533CanLink("sim", bus=BusyBus()) as link:
        with pytest.raises(TimeoutError):
            link.receive_frame(0x321, timeout=0.1)
        assert link.rx_frames == 34
        assert now[0] == pytest.approx(0.102)


def test_receive_fast_path_avoids_payload_copy_without_losing_driver_echoes(tmp_path):
    class GuardedData(bytearray):
        def __bytes__(self) -> bytes:
            raise AssertionError("payload copied without an active RX trace")

    msg = can.Message(arbitration_id=0x321, is_extended_id=False, data=b"frame")
    msg.data = GuardedData(msg.data)
    bus = ScriptedBus()
    bus.pending.extend([msg, msg])
    with J533CanLink("sim", bus=bus) as link:
        assert link.receive_frame(0x321) is msg

    bus.echo_trace = None
    log = tmp_path / "can.jsonl"
    with J533CanLink("sim", bus=bus, log_path=log) as link:
        with link.suspend_rx_trace(), link.suspend_rx_trace():
            bus.echo_trace.append((1.0, b"\x00\x00\x02\x34abc", b""))
            assert link.receive_frame(0x321) is msg
            assert not bus.echo_trace
        bus.pending.append(SimpleNamespace(arbitration_id=0x321, data=b"can"))
        assert link.receive_frame(0x321).data == b"can"
        assert link.rx_frames == 2
    entries = [json.loads(line) for line in log.read_text().splitlines()]
    assert [(e["direction"], e["dlc"]) for e in entries] == [("tx_echo", 3), ("rx", 3)]


@pytest.fixture(params=[J533CanLink, FpkeCanLink])
def link_factory(request):
    def make(bus):
        link = request.param("test", bus=bus)
        bus.rx_id = link.UDS_RX_ID
        return link

    return make


@pytest.mark.parametrize("bus_type", [ScriptedBus, BatchBus])
def test_each_flow_control_starts_a_new_block_without_resetting_sequence(link_factory, bus_type):
    bus = bus_type()
    with link_factory(bus) as link:
        # Two CF, WAIT, three CF paced individually, then unlimited. Sequence wraps at 16.
        bus.queue(b"\x30\x02\x00", b"\x31\x00\x00", b"\x30\x03\x01", b"\x30\x00\x00")
        payload = bytes(range(153))
        link.send_uds(payload)
        assert bus.read_at == [1, 3, 3, 6]
        assert [f[0] for f in bus.sent[1:]] == [0x20 | (i % 16) for i in range(1, 22)]
        assert bus.sent[0][2:] + b"".join(f[1:] for f in bus.sent[1:]) == payload
        assert link.tx_frames == 22


@pytest.mark.parametrize("bus_type", [ScriptedBus, BatchBus])
def test_block_size_can_shrink_during_transfer(link_factory, bus_type):
    bus = bus_type()
    with link_factory(bus) as link:
        bus.queue(b"\x30\x03\x00", b"\x30\x02\x00", b"\x30\x00\x00")
        link.send_uds(bytes(48))
        assert bus.read_at == [1, 4, 6]
        assert link.tx_frames == 7


def test_no_truncated_flow_control_or_oversized_request(link_factory):
    bus = ScriptedBus()
    with link_factory(bus) as link:
        with pytest.raises(ValueError, match="4095"):
            link.send_uds(bytes(4096))
        assert bus.sent == []
        bus.queue(b"\x30\x08")
        with pytest.raises(RuntimeError, match="FlowControl"):
            link.send_uds(bytes(15))
        assert len(bus.sent) == 1


@pytest.mark.parametrize("frames", [
    (b"\x07\x62\xf1\x87",),
    (b"\x10",),
    (b"\x10\x07abcdef",),
    (b"\x10\x0eabc",),
    (b"\x10\x0eabcdef", b"\x21", b"\x22ghijklm", b"\x23n"),
    (b"\x10\x0eabcdef", b"\x21ghi", b"\x22jklmn"),
])
def test_truncated_frames_cannot_be_assembled_as_success(link_factory, frames):
    bus = ScriptedBus()
    with link_factory(bus) as link:
        bus.queue(*frames)
        with pytest.raises(RuntimeError, match="ISO-TP"):
            link.receive_uds(timeout=0.02)


def test_unpadded_final_frame_is_accepted(link_factory):
    bus = ScriptedBus()
    with link_factory(bus) as link:
        bus.queue(b"\x10\x0eabcdef", b"\x21ghijklm", b"\x22n")
        assert link.receive_uds(timeout=0.1) == b"abcdefghijklmn"


@pytest.mark.parametrize("flags", [{"is_rx": False}, {"is_error_frame": True}, {"is_remote_frame": True}])
def test_non_data_frames_are_visible_to_monitors_but_never_answers(link_factory, flags):
    bus = ScriptedBus()
    with link_factory(bus) as link:
        for _ in range(2):
            bus.pending.append(can.Message(
                arbitration_id=bus.rx_id, is_extended_id=False, data=b"\x03\x7f\x22\x31", **flags,
            ))
        bus.queue(b"\x04\x62\xf1\x87A")
        observed = link.receive_frame(timeout=0.1)
        assert all(getattr(observed, key) == value for key, value in flags.items())
        assert link.receive_uds(timeout=0.1) == b"\x62\xf1\x87A"


@pytest.mark.parametrize("extended, dlc", [(True, 5), (False, 8)])
def test_wrong_id_format_or_partial_slcan_line_cannot_be_a_reply(link_factory, extended, dlc):
    bus = ScriptedBus()
    with link_factory(bus) as link:
        bus.pending.append(can.Message(
            arbitration_id=bus.rx_id, is_extended_id=extended, dlc=dlc, data=b"\x04\x62\xf1\x87Z",
        ))
        bus.queue(b"\x04\x62\xf1\x87A")
        assert link.receive_uds(timeout=0.1) == b"\x62\xf1\x87A"


def test_late_other_service_reply_does_not_end_the_current_request(link_factory):
    bus = ScriptedBus()
    with link_factory(bus) as link:
        bus.after_send = (b"\x03\x7f\x10\x78", b"\x02\x7e\x00", b"\x04\x62\xf1\x89B", b"\x04\x62\xf1\x87A")
        assert link.request_uds(b"\x22\xf1\x87", timeout=0.1) == b"\x62\xf1\x87A"
        bus.after_send = (b"\x03\x7f\x22\x31", b"\x04\x62\xf1\x87A")
        with pytest.raises(UdsNegativeResponse) as rejected:
            link.request_uds(b"\x22\xf1\x87", timeout=0.1)
        assert rejected.value.nrc == 0x31
        assert len(bus.sent) == 2


@pytest.mark.parametrize("stmin", [0x80, 0xF0, 0xFA, 0xFF])
def test_reserved_stmin_does_not_enable_batch_mode(link_factory, monkeypatch, stmin):
    bus = BatchBus()
    waits = []
    monkeypatch.setattr("contitool.can.transport.time.sleep", waits.append)
    with link_factory(bus) as link:
        bus.queue(bytes([0x30, 0, stmin]))
        link.send_uds(bytes(20))
    assert waits == [0.127]


@pytest.mark.parametrize("reply", [b"\x03\x7f\x22\x78", b"\x10\x0a\x62\xf1\x87ABC"])
def test_a_started_response_does_not_trigger_silent_bus_fallback(reply):
    class SwitchableBus(ScriptedBus):
        switched = False

        def fallback_from_silent_raw(self):
            self.switched = True
            return True

    bus = SwitchableBus()
    with J533CanLink("test", bus=bus) as link:
        bus.rx_id = link.UDS_RX_ID
        bus.after_send = (reply,)
        with pytest.raises(TimeoutError):
            link.request_uds(b"\x22\xf1\x87", timeout=0.02)
        assert not bus.switched
        assert sum(data.startswith(b"\x03\x22") for data in bus.sent) == 1


@pytest.mark.parametrize("shutdown_raises", [False, True])
def test_gs_usb_scan_then_reopen_releases_owned_device_only(monkeypatch, shutdown_raises):
    import usb.util

    events = []
    claimed = set()

    class ExclusiveBus:
        def __init__(self, **kwargs):
            if claimed:
                raise PermissionError("USB handle still open")
            dev = object()
            self.gs_usb = SimpleNamespace(gs_usb=dev)
            claimed.add(dev)
            events.append("open")

        def shutdown(self):
            events.append("shutdown")
            if shutdown_raises:
                raise OSError("driver stopped")

    def dispose(device):
        events.append("dispose")
        claimed.remove(device)

    monkeypatch.setattr(can.interface, "Bus", ExclusiveBus)
    monkeypatch.setattr(usb.util, "dispose_resources", dispose)
    with J533CanLink("0", interface="gs_usb") as scan:
        pass
    with FpkeCanLink("0", interface="gs_usb", ecu_kind="kombi") as read:
        with J533CanLink("0", interface="gs_usb", bus=read.bus):
            pass
        assert claimed == {read.bus.gs_usb.gs_usb}
    scan.close()
    read.close()
    assert events == ["open", "shutdown", "dispose"] * 2
    assert not claimed
