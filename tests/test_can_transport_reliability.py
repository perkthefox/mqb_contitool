"""Classic CAN transport regressions. All frames come from the in-process bus."""

from __future__ import annotations

import json
from collections import deque
from types import SimpleNamespace

import can
import pytest

from contitool.can.fpke import FpkeCanLink
from contitool.can.transport import J533CanLink, UdsNegativeResponse, _pop_slcan_line, _tune_slcan_bus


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


def test_slcan_tuned_bus_discards_bel_aborted_corrupt_and_truncated_lines():
    """Tuned `slcanBus` must never crash on BEL-aborted (`bad\\x07`, `T1BFD8\\x07`), invalid-hex, or DLC-truncated
    ASCII lines, and must raise `delivery_uncertain=True` on incomplete serial writes.
    """
    from queue import SimpleQueue
    from can.interfaces.slcan import slcanBus

    stream = bytearray(
        b"Z\r"
        b"bad\x07"
        b"T1BFD8\x07"
        b"t123101\x07"
        b"T1BFD8A0A8ZZZZZZZZZZZZZZZZ\r"
        b"T1BFD8A0A81122\r"
        b"T1BFD8A0A80102030405060708\r"
    )

    class _FakeSerial:
        write_timeout = None
        partial_write = False

        @property
        def in_waiting(self) -> int:
            return len(stream)

        def read(self, n: int = 1) -> bytes:
            chunk = bytes(stream[:n])
            del stream[:n]
            return chunk

        def write(self, data: bytes) -> int:
            return len(data) - 1 if self.partial_write else len(data)

    bus = slcanBus.__new__(slcanBus)
    bus.serialPortOrig = _FakeSerial()
    bus._buffer = bytearray()
    bus._queue = SimpleQueue()
    _tune_slcan_bus(bus)

    # Corrupt / BEL-terminated / truncated lines return (None, False) cleanly; the valid 8-byte frame arrives intact
    seen = []
    for _ in range(8):
        msg, _ = bus._recv_internal(0.01)
        if msg is not None:
            seen.append(msg)
    assert len(seen) == 1
    assert seen[0].arbitration_id == 0x1BFD8A0A
    assert seen[0].is_extended_id is True
    assert seen[0].dlc == 8
    assert bytes(seen[0].data) == bytes.fromhex("0102030405060708")

    # Partial serial write raises CanOperationError with delivery_uncertain=True
    bus._write("T1BFD8A0B80080000008")
    bus.serialPortOrig.partial_write = True
    with pytest.raises(can.CanOperationError) as exc_info:
        bus._write("T1BFD8A0B80080000008")
    assert getattr(exc_info.value, "delivery_uncertain", False) is True


def test_slcan_skips_setupcomm_on_stm32_vcp_clears_flags_and_drains_rx_during_tx(monkeypatch):
    """`_tune_slcan_bus` must skip `SetupComm >= 64 KiB` on ST `0483:5740` (`stmcdc.sys`), clear latched Lawicel
    status flags (`F\\r` + `reset_input_buffer`), and drain pending RX bytes into `_buffer` during TX bursts.
    """
    from queue import SimpleQueue
    from can.interfaces.slcan import slcanBus
    from contitool.can.canhacker import CanHackerBus
    import serial.tools.list_ports as lp

    monkeypatch.setattr(
        lp,
        "comports",
        lambda: [
            SimpleNamespace(device="COM24", vid=0x0483, pid=0x5740, description="STMicroelectronics Virtual COM Port", manufacturer="STMicroelectronics"),
            SimpleNamespace(device="COM4", vid=0x16D0, pid=0x117E, description="USB Serial Device", manufacturer="Microsoft"),
        ],
    )

    class _TrackedSerial:
        def __init__(self, port: str) -> None:
            self.port = port
            self.write_timeout = None
            self.buf_sizes: list[tuple[int, int]] = []
            self.writes: list[bytes] = []
            self.resets = 0
            self.rx = bytearray(b"O\rF00\r")

        @property
        def in_waiting(self) -> int:
            return len(self.rx)

        def set_buffer_size(self, rx_size: int = 0, tx_size: int = 0) -> None:
            self.buf_sizes.append((rx_size, tx_size))

        def reset_input_buffer(self) -> None:
            self.resets += 1
            self.rx.clear()

        def read(self, n: int = 1) -> bytes:
            out = bytes(self.rx[:n])
            del self.rx[:n]
            return out

        def write(self, data: bytes) -> int:
            self.writes.append(bytes(data))
            # Simulate STM32 queueing a `Z\r` TX ACK plus an incoming CAN frame during a TX burst
            if data.startswith(b"T"):
                self.rx.extend(b"Z\rt77E3023E00\r")
            return len(data)

    # 1. ST 0483:5740 (`COM24`): no set_buffer_size >= 64 KiB, sends `F\r` + reset_input_buffer, drains RX during TX
    bus_stm = slcanBus.__new__(slcanBus)
    bus_stm._listen_only = False
    bus_stm.serialPortOrig = _TrackedSerial("COM24")
    bus_stm._buffer = bytearray(b"stale\r")
    bus_stm._queue = SimpleQueue()
    _tune_slcan_bus(bus_stm)
    assert bus_stm.serialPortOrig.buf_sizes == []
    assert bus_stm.serialPortOrig.writes == [b"F\r"]
    assert bus_stm.serialPortOrig.resets == 1
    assert bus_stm._buffer == b""

    bus_stm._write("T1BFD8A0B80080000008")
    assert bus_stm.serialPortOrig.in_waiting == 0
    assert b"t77E3023E00\r" in bus_stm._buffer

    # 2. Native usbser.sys CANable (`COM4`, 16D0:117E): enlarges SetupComm to 256 KiB / 64 KiB
    bus_usbser = slcanBus.__new__(slcanBus)
    bus_usbser._listen_only = False
    bus_usbser.serialPortOrig = _TrackedSerial("COM4")
    bus_usbser._buffer = bytearray()
    bus_usbser._queue = SimpleQueue()
    _tune_slcan_bus(bus_usbser)
    assert bus_usbser.serialPortOrig.buf_sizes == [(262_144, 65_536)]

    # 3. CanHackerBus.send_batch paces >16-frame STmin=0 blocks into <=16-frame USB writes
    import queue as _q
    import threading as _th

    ch_bus = CanHackerBus.__new__(CanHackerBus)
    ch_bus.channel_no = 1
    ch_bus._seq = 0
    ch_bus._lock = _th.Lock()
    ch_bus._wlock = _th.Lock()
    ch_bus._stop = _th.Event()
    ch_bus._pending = {}
    ch_bus._io_failure = None
    ch_bus._rx_queue = _q.Queue()
    ch_bus.dropped = 0
    ch_bus.ser = _TrackedSerial("COM24")
    ch_bus.ser.writes.clear()
    sleeps: list[float] = []
    monkeypatch.setattr("contitool.can.canhacker.time.sleep", lambda dt: sleeps.append(dt))
    ch_bus.send_batch([can.Message(arbitration_id=0x710, data=b"\x21" + bytes(7)) for _ in range(40)])
    assert len(ch_bus.ser.writes) == 3  # 16 + 16 + 8
    assert len(sleeps) == 2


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


def test_gs_usb_string_channel_opens_real_gsusbbus_and_stil_jump_without_typeerror(monkeypatch) -> None:
    """Regression test: `GsUsbBus.__init__` compares `len(devs) <= index`; string ports (`"0"`, `""`, `"can0"`) must convert to `int`."""
    import can.interfaces.gs_usb as gs_mod
    from contitool.can.mrr import can_mrr_stil_jump_fblv
    from contitool.can.ports import discover_gs_usb

    class _FakeCap:
        fclk_can = 48_000_000
        tseg1_min = 1
        tseg1_max = 16
        tseg2_min = 1
        tseg2_max = 8
        sjw_max = 4
        brp_min = 1
        brp_max = 1024
        brp_inc = 1

    class _FakeRawUsb:
        product = "CANable candleLight"
        bus = 1
        address = 7

    class _FakeGsUsbHandle:
        def __init__(self) -> None:
            self.gs_usb = _FakeRawUsb()
            self.device_capability = _FakeCap()
            self.device_flags = 0
            self.timings: list[tuple[int, int, int, int, int]] = []
            self.rx: list[Any] = []

        def set_timing(self, prop_seg: int, phase_seg1: int, phase_seg2: int, sjw: int, brp: int) -> bool:
            self.timings.append((prop_seg, phase_seg1, phase_seg2, sjw, brp))
            return True

        def set_bitrate(self, bitrate: int) -> bool:
            return True

        def start(self, flags: int = 0) -> None:
            self.device_flags = flags

        def stop(self) -> None:
            pass

        def send(self, frame: Any) -> bool:
            # Answer 0x757 10 02 probe immediately with 0x7C1 50 02 (already in VAG FBLv)
            if getattr(frame, "can_id", None) == 0x757:
                from gs_usb.gs_usb_frame import GsUsbFrame

                ans = GsUsbFrame(can_id=0x7C1, data=bytes([0x06, 0x50, 0x02, 0x00, 0x32, 0x01, 0xF4, 0x55]))
                ans.echo_id = 0xFFFF_FFFF
                self.rx.append(ans)
            return True

        def read(self, frame: Any, timeout_ms: int) -> bool:
            if not self.rx:
                return False
            src = self.rx.pop(0)
            frame.can_id = src.can_id
            frame.can_dlc = src.can_dlc
            frame.data = src.data
            frame.echo_id = src.echo_id
            frame.timestamp_us = 0
            return True

    fake_dev = _FakeGsUsbHandle()

    class _FakeGsUsbCls:
        def __new__(cls, raw_dev: Any = None) -> Any:
            return fake_dev

        @classmethod
        def scan(cls) -> list[_FakeGsUsbHandle]:
            return [fake_dev]

        @staticmethod
        def is_gs_usb_device(dev: Any) -> bool:
            return dev is fake_dev.gs_usb

    def _fake_usb_find(
        *,
        find_all: bool = False,
        custom_match: Any = None,
        bus: int | None = None,
        address: int | None = None,
        **_kwargs: Any,
    ) -> Any:
        cands = [fake_dev.gs_usb]
        if bus is not None:
            cands = [d for d in cands if d.bus == bus]
        if address is not None:
            cands = [d for d in cands if d.address == address]
        if callable(custom_match):
            cands = [d for d in cands if custom_match(d)]
        if find_all:
            return cands
        return cands[0] if cands else None

    monkeypatch.setattr(gs_mod, "GsUsb", _FakeGsUsbCls)
    monkeypatch.setattr("gs_usb.gs_usb.GsUsb", _FakeGsUsbCls)
    monkeypatch.setattr("usb.core.find", _fake_usb_find)
    monkeypatch.setattr("usb.util.dispose_resources", lambda _dev: None)

    found_gs = discover_gs_usb()
    assert len(found_gs) == 1
    assert found_gs[0].interface == "gs_usb" and found_gs[0].channel == "0"

    for ch_str in ("0", "", "can0", "gs_usb:0"):
        res = can_mrr_stil_jump_fblv(ch_str, part_number="3QF907572A", interface="gs_usb")
        assert res["complete"] is True
        assert res["stil_recovery"]["fblv_session_entered"] is True

    with pytest.raises(RuntimeError, match="gs_usb"):
        J533CanLink("invalid_port", interface="gs_usb")
    with pytest.raises(RuntimeError, match="gs_usb"):
        J533CanLink("-1", interface="gs_usb")


def test_slcan_concurrent_keepalive_tx_and_rx_never_reenter_win32_overlapped_read() -> None:
    """Reproduce Windows `serialwin32.Serial` single-`OVERLAPPED` crash/frame-loss when `fpke-keepalive` writes during `recv`."""
    import collections
    import queue
    import threading
    import time

    import can
    from contitool.can.transport import _tune_slcan_bus

    class _Win32SingleOverlappedSerial:
        """Simulates `serial.serialwin32.Serial` where concurrent `.read()` or `.write()` corrupts a single OVERLAPPED struct."""

        def __init__(self) -> None:
            self.port = "COM10"
            self.write_timeout = 1.0
            self._wire_lock = threading.Lock()
            self._rx_bytes = bytearray()
            self._in_read = False
            self._in_write = False
            self.concurrent_read_violations = 0
            self.concurrent_write_violations = 0
            self.tx_writes = 0

        def push_rx(self, data: bytes) -> None:
            with self._wire_lock:
                self._rx_bytes.extend(data)

        @property
        def in_waiting(self) -> int:
            with self._wire_lock:
                return len(self._rx_bytes)

        def reset_input_buffer(self) -> None:
            with self._wire_lock:
                self._rx_bytes.clear()

        def read(self, size: int = 1) -> bytes:
            if self._in_read:
                self.concurrent_read_violations += 1
                raise RuntimeError("Win32 OVERLAPPED_READ reentry (causes 0xC0000374 / 0xC0000005 on Windows!)")
            self._in_read = True
            try:
                # Hold `_in_read` across a short sleep when polling 1 byte, just like Win32 GetOverlappedResult
                with self._wire_lock:
                    avail = len(self._rx_bytes)
                if avail == 0:
                    time.sleep(0.003)
                with self._wire_lock:
                    take = min(size, len(self._rx_bytes))
                    out = bytes(self._rx_bytes[:take])
                    del self._rx_bytes[:take]
                    return out
            finally:
                self._in_read = False

        def write(self, data: bytes) -> int:
            if self._in_write:
                self.concurrent_write_violations += 1
                raise RuntimeError("Win32 OVERLAPPED_WRITE reentry!")
            self._in_write = True
            try:
                time.sleep(0.0004)
                self.tx_writes += 1
                return len(data)
            finally:
                self._in_write = False

    class _FakeSlcanBus:
        LINE_TERMINATOR = b"\r"

        def __init__(self, ser: _Win32SingleOverlappedSerial) -> None:
            self.serialPortOrig = ser
            self._buffer = bytearray()
            self._queue: queue.Queue[str] = queue.Queue()
            self._listen_only = False

        def _read(self, timeout: float | None) -> str | None:
            raise NotImplementedError

        def _write(self, string: str) -> None:
            raise NotImplementedError

        def _recv_internal(self, timeout: float | None) -> tuple[can.Message | None, bool]:
            line = self._queue.get_nowait() if self._queue.qsize() else self._read(timeout)
            if not line or not line.startswith("t") or not line.endswith("\r"):
                return None, False
            arb_id = int(line[1:4], 16)
            dlc = int(line[4], 16)
            raw = bytes.fromhex(line[5 : 5 + dlc * 2])
            return can.Message(arbitration_id=arb_id, data=raw, is_extended_id=False), False

        def recv(self, timeout: float | None = None) -> can.Message | None:
            msg, _ = self._recv_internal(timeout)
            return msg

        def send(self, msg: can.Message, timeout: float | None = None) -> None:
            self._write(f"t{msg.arbitration_id:03X}{len(msg.data)}{msg.data.hex().upper()}")

    ser = _Win32SingleOverlappedSerial()
    bus = _FakeSlcanBus(ser)
    _tune_slcan_bus(bus)

    # 1. Single-threaded TX burst (no reader holding rx_lock) still opportunistically drains RX into `_buffer`
    ser.push_rx(b"t77E8027E00AAAAAAAAAA\r")
    bus.send(can.Message(arbitration_id=0x3C0, data=b"\x01\x02\x03\x00", is_extended_id=False))
    assert ser.in_waiting == 0
    m0 = bus.recv(timeout=0.05)
    assert m0 is not None and m0.arbitration_id == 0x77E and bytes(m0.data[:3]) == b"\x02\x7e\x00"

    # 2. Multi-threaded stress: reader thread + 2 concurrent keepalive TX threads + producer pushing 250 `0x77E` frames
    total_rx_expected = 250
    received_seqs: list[int] = []
    errors: list[BaseException] = []
    stop_tx = threading.Event()

    def _producer() -> None:
        for i in range(total_rx_expected):
            payload = bytes([0x20 | (i & 0x0F)]) + i.to_bytes(3, "big") + b"\xaa\xaa\xaa\xaa"
            frame_ascii = f"t77E8{payload.hex().upper()}\r".encode("ascii")
            # Push in split halves to test partial-line integrity under concurrent TX!
            ser.push_rx(frame_ascii[:9])
            time.sleep(0.0002)
            ser.push_rx(frame_ascii[9:])
            if i % 10 == 0:
                time.sleep(0.001)

    def _keepalive_writer(cid: int) -> None:
        try:
            while not stop_tx.is_set():
                bus.send(can.Message(arbitration_id=cid, data=b"\x10\x40\x00\x00\x00\x00\x00\x00", is_extended_id=False))
                time.sleep(0.0005)
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    def _reader() -> None:
        try:
            deadline = time.monotonic() + 5.0
            while len(received_seqs) < total_rx_expected and time.monotonic() < deadline:
                msg = bus.recv(timeout=0.02)
                if msg is not None and msg.arbitration_id == 0x77E:
                    idx_val = int.from_bytes(bytes(msg.data[1:4]), "big")
                    received_seqs.append(idx_val)
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    t_prod = threading.Thread(target=_producer)
    t_rd = threading.Thread(target=_reader)
    t_w1 = threading.Thread(target=_keepalive_writer, args=(0x3C0,))
    t_w2 = threading.Thread(target=_keepalive_writer, args=(0x585,))
    t_rd.start()
    t_w1.start()
    t_w2.start()
    t_prod.start()
    t_prod.join(timeout=5.0)
    t_rd.join(timeout=5.0)
    stop_tx.set()
    t_w1.join(timeout=2.0)
    t_w2.join(timeout=2.0)

    assert errors == [], f"Concurrent SLCAN errors: {errors}"
    assert ser.concurrent_read_violations == 0
    assert ser.concurrent_write_violations == 0
    assert received_seqs == list(range(total_rx_expected))


def test_kombi_0x23_recovers_from_dropped_slcan_cf_and_drains_inflight_burst_before_retry() -> None:
    """Reproduce `contitool_report_20261216_214317.zip`: dropped `CF 29/2a` at 19.500s + trailing `CF 2c..21` burst + `STmin=1ms`."""
    import collections
    import can
    from contitool.can.fpke import FpkeCanLink, fpke_read_memory_0x23

    expected_data = bytes((i * 7 + 0x31) & 0xFF for i in range(0x76))  # 118 B EEL chunk -> 119 B UDS 0x63 response

    class _HalfDuplexKombiSlcanMockBus:
        def __init__(self) -> None:
            self.serialPortOrig = object()  # marks bus as slcan so FlowControl requests STmin = 0x01
            self.rx_queue: collections.deque[can.Message] = collections.deque()
            self.fc_frames: list[bytes] = []
            self.read_attempts = 0
            self.pending_req_first: bytes | None = None
            self.ignored_overlapping_ff = 0

        def _has_unread_0x77e_cfs(self) -> bool:
            return any(m.arbitration_id == 0x77E and (m.data[0] >> 4) == 2 for m in self.rx_queue)

        def recv(self, timeout: float | None = None) -> can.Message | None:
            if self.rx_queue:
                return self.rx_queue.popleft()
            return None

        def send(self, msg: can.Message, timeout: float | None = None) -> None:
            if msg.arbitration_id != 0x714:
                return
            raw = bytes(msg.data)
            pci = raw[0] >> 4
            if pci == 3:
                self.fc_frames.append(raw[:3])
                return
            if pci == 0 and raw[1:3] == b"\x3e\x00":
                self.rx_queue.append(can.Message(arbitration_id=0x77E, data=b"\x02\x7e\x00\xaa\xaa\xaa\xaa\xaa", is_extended_id=False))
                return
            if pci == 1:
                # Exact AUTOSAR Dcm single-buffer behavior: if host sends a new FirstFrame BEFORE draining the
                # previous burst's trailing ConsecutiveFrames (2c..21), Dcm drops the request silently!
                if self._has_unread_0x77e_cfs():
                    self.ignored_overlapping_ff += 1
                    self.pending_req_first = None
                    return
                self.pending_req_first = raw[2:8]
                self.rx_queue.append(can.Message(arbitration_id=0x77E, data=b"\x30\x0f\x00\xaa\xaa\xaa\xaa\xaa", is_extended_id=False))
                return
            if pci == 2 and self.pending_req_first is not None:
                req = self.pending_req_first + raw[1:5]
                self.pending_req_first = None
                assert req == b"\x23\x44\xef\x00\x08\x80\x00\x00\x00\x76"
                self.read_attempts += 1
                uds_resp = b"\x63" + expected_data  # 119 B (0x77)
                ff = bytes([0x10, len(uds_resp)]) + uds_resp[:6]
                self.rx_queue.append(can.Message(arbitration_id=0x77E, data=ff, is_extended_id=False))
                pos = 6
                sn = 1
                while pos < len(uds_resp):
                    chunk = uds_resp[pos : pos + 7]
                    cf = (bytes([0x20 | sn]) + chunk).ljust(8, b"\xaa")
                    # On attempt #1, drop CF 0x29 and CF 0x2A mid-burst while queueing trailing CFs 0x2B..0x21!
                    if not (self.read_attempts == 1 and sn in (0x09, 0x0A)):
                        self.rx_queue.append(can.Message(arbitration_id=0x77E, data=cf, is_extended_id=False))
                    pos += 7
                    sn = (sn + 1) & 0x0F

        def shutdown(self) -> None:
            pass

    mock_bus = _HalfDuplexKombiSlcanMockBus()
    with FpkeCanLink("COM10", interface="slcan", bus=mock_bus, ecu_kind="kombi") as link:
        got = fpke_read_memory_0x23(link, 0xEF000880, 0x76, timeout=1.0)
        assert got == expected_data
        assert mock_bus.read_attempts == 2
        assert mock_bus.ignored_overlapping_ff == 0
        # Verified STmin = 1 ms (0x30 0x00 0x01) sent for >48 B response over slcan!
        assert mock_bus.fc_frames == [b"\x30\x00\x01", b"\x30\x00\x01"]
