"""CAN Hacker 3.x adapter: protocol parsing, packet framing, terminator, discovery and CLI wiring."""

from __future__ import annotations

import os
import queue
import struct
import threading

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import can
import pytest

from contitool.can.canhacker import (
    CMD_CHANNEL_CONFIG,
    CMD_MESSAGE,
    FLAG_CONFIG_TERMINATOR,
    CanHackerBus,
    _is_canhacker_serial,
    parse_device_info,
)
from contitool.can.ports import DetectedCanPort, FoundAdapter, discover_adapters


class FakeSerial:
    """Records writes; `read` never returns data (only used for framing tests)."""

    def __init__(self) -> None:
        self.writes: list[bytes] = []
        self.in_waiting = 0
        self.write_timeout = None

    def write(self, data: bytes) -> int:
        self.writes.append(bytes(data))
        return len(data)

    def reset_input_buffer(self) -> None:
        pass

    def read(self, n: int) -> bytes:
        return b""

    def flush(self) -> None:
        pass

    def close(self) -> None:
        pass


def _bare_bus(channel_no: int = 1) -> CanHackerBus:
    bus = CanHackerBus.__new__(CanHackerBus)
    bus.ser = FakeSerial()
    bus.channel_no = channel_no
    bus._seq = 0
    bus._lock = threading.Lock()
    bus._wlock = threading.Lock()
    bus._stop = threading.Event()
    bus._pending = {}
    bus._io_failure = None
    bus._reader = None
    bus._ts_last = None
    bus._ts_wraps = 0
    bus._ts_anchor = None
    bus._rx_queue = queue.Queue()
    bus.dropped = 0
    bus.bus_errors = 0
    bus.last_bus_error = 0
    bus.resyncs = 0
    bus.invalid_frames = 0
    bus.device_errors = 0
    bus.last_device_error_seq = None
    return bus


def _device_info_payload() -> bytes:
    hw = 0x01000000 | 0x06  # HW_FDL2_M02
    fw_data = b"2.2.4.61"
    while len(fw_data) % 4:
        fw_data += b"\0"
    fw_words = struct.unpack("<" + "I" * (len(fw_data) // 4), fw_data)
    fw = 0x02000000 | (len(fw_words) << 16) | 0x80000000
    ch = 0x12000000 | 0x01  # channel 1 = CAN
    term = 0x13000000 | (1 << 16) | 0x02  # channel 1 has TERMINATOR
    return struct.pack("<I", hw) + struct.pack("<I", fw) + struct.pack("<" + "I" * len(fw_words), *fw_words) \
        + struct.pack("<I", ch) + struct.pack("<I", term)


def test_parse_device_info() -> None:
    info = parse_device_info(_device_info_payload())
    assert info["hardware"] == "HW_FDL2_M02"
    assert info["firmware"] == "2.2.4.61"
    assert info["channels"][1] == "CAN"
    assert info["channel_features"][1] == ["TERMINATOR"]


def test_parse_message_11bit() -> None:
    bus = _bare_bus()
    payload = struct.pack("<IIIII", 0, 123_456, 0, 0x714, 3) + b"\x02\x3e\x00"
    msg = bus._parse_message(0x2000, payload)  # 0x2000 -> channel 1
    assert msg is not None
    assert msg.arbitration_id == 0x714
    assert msg.is_extended_id is False
    assert msg.data == b"\x02\x3e\x00"
    assert msg.channel == 1


def test_parse_message_extended() -> None:
    bus = _bare_bus()
    payload = struct.pack("<IIIII", 1, 0, 0, 0x1BFCA2EC, 2) + b"\xaa\xbb"
    msg = bus._parse_message(0x4000, payload)  # 0x4000 -> channel 2
    assert msg is not None
    assert msg.arbitration_id == 0x1BFCA2EC
    assert msg.is_extended_id is True
    assert msg.channel == 2


def test_send_frames_message_packet() -> None:
    bus = _bare_bus(channel_no=2)
    bus.send(can.Message(arbitration_id=0x714, is_extended_id=False, data=b"\x02\x3e\x00"))
    raw = b"".join(bus.ser.writes)
    assert raw[0] == CMD_MESSAGE
    flags, dsize = struct.unpack_from("<HH", raw, 2)
    assert flags == 0x4000  # channel 2
    assert dsize == 16 + 3
    assert raw[6:] == struct.pack("<IIII", 0x30000000, 0, 0x714, 3) + b"\x02\x3e\x00"


def test_send_batch_writes_one_blob() -> None:
    bus = _bare_bus()
    bus.send_batch([
        can.Message(arbitration_id=0x123, data=b"\x01"),
        can.Message(arbitration_id=0x124, data=b"\x02"),
    ])
    assert len(bus.ser.writes) == 1
    raw = bus.ser.writes[0]
    assert raw.count(bytes([CMD_MESSAGE])) == 2


@pytest.mark.parametrize("batch", [False, True])
def test_partial_serial_write_stops_the_stream_without_replay(batch) -> None:
    bus = _bare_bus()
    msg = can.Message(arbitration_id=0x456, is_extended_id=False, data=b"\x01")
    writes = []

    def short_write(data):
        writes.append(bytes(data))
        return len(data) - 1

    bus.ser.write = short_write
    with pytest.raises(can.CanOperationError, match="CAN Hacker TX") as error:
        if batch:
            bus.send_batch([msg, msg], timeout=0.25)
        else:
            bus.send(msg, timeout=0.25)
    assert error.value.delivery_uncertain is True
    # The port-level write timeout is never rewritten: pyserial reconfigures (and stalls) the STM32 VCP on change.
    assert bus.ser.write_timeout is None
    with pytest.raises(can.CanOperationError, match="CAN Hacker TX"):
        bus.send(msg)
    assert len(writes) == 1


def test_reader_failure_wakes_receivers_and_command_waiters() -> None:
    from contitool.can.canhacker import CMD_DEVICE_INFO

    bus = _bare_bus()
    waiting = threading.Barrier(3, timeout=3.0)
    reads = []
    errors = []

    class WaitingQueue(queue.Queue):
        def get(self, *args, **kwargs):
            waiting.wait()
            return super().get(*args, **kwargs)

    def disconnected(_size):
        raise OSError("USB disconnected")

    def wait_for_frame():
        try:
            reads.append(bus._recv_internal(timeout=5.0))
        except can.CanOperationError as exc:
            errors.append(str(exc))

    def lose_port(data):
        bus._reader_loop()
        return len(data)

    bus.ser.read = disconnected
    bus.ser.write = lose_port
    bus._rx_queue = WaitingQueue()
    waiters = [threading.Thread(target=wait_for_frame) for _ in range(2)]
    for waiter in waiters:
        waiter.start()
    try:
        waiting.wait()
        with pytest.raises(can.CanOperationError, match="CAN Hacker RX.*USB disconnected"):
            bus.request(CMD_DEVICE_INFO, timeout=0.5)
        for waiter in waiters:
            waiter.join(timeout=1.0)
            assert not waiter.is_alive()
        assert not reads and len(errors) == 2 and all("USB disconnected" in err for err in errors)
        assert not bus._pending
        with pytest.raises(can.CanOperationError, match="USB disconnected"):
            bus.send(can.Message(arbitration_id=1))
    finally:
        for waiter in waiters:
            waiter.join(timeout=6.0)


def test_failed_command_write_releases_its_pending_slot() -> None:
    from contitool.can.canhacker import CMD_DEVICE_INFO

    bus = _bare_bus()

    def failed_write(data):
        raise OSError("port busy")

    bus.ser.write = failed_write
    with pytest.raises(can.CanOperationError, match="CAN Hacker TX.*port busy"):
        bus.request(CMD_DEVICE_INFO)
    assert not bus._pending


def test_unrelated_ack_cannot_complete_a_command_after_sequence_wrap() -> None:
    from contitool.can.canhacker import CMD_DEVICE_CLOSE, CMD_DEVICE_INFO

    bus = _bare_bus()
    bus._seq = 255

    def reply(data):
        seq = data[1]
        assert seq == 1
        bus._dispatch(CMD_DEVICE_CLOSE | 0x80, seq, 0, b"")
        assert not bus._pending[seq][0].is_set()
        bus._dispatch(CMD_DEVICE_INFO, seq, 0, _device_info_payload())
        return len(data)

    bus.ser.write = reply
    assert bus.device_info()["hardware"] == "HW_FDL2_M02"
    assert not bus._pending


def test_batch_sequence_wrap_skips_pending_command() -> None:
    bus = _bare_bus()
    bus._pending[1] = (threading.Event(), CMD_CHANNEL_CONFIG, 0, b"")
    bus._seq = 254
    msg = can.Message(arbitration_id=0x456, is_extended_id=False, data=b"\x01")
    bus.send_batch([msg, msg])
    assert len(bus.ser.writes) == 1
    first, second = bus.ser.writes[0][:23], bus.ser.writes[0][23:]
    assert first[1] == 255 and second[1] == 2
    assert first[2:] == second[2:]


def test_invalid_dlc_tx_echo_and_foreign_channel_do_not_reach_diagnostics() -> None:
    from contitool.can.canhacker import CMD_ERROR, MF_TX

    bus = _bare_bus()

    def packet(flags=0, channel=1, dlc=2, data=b"\x02\x03"):
        payload = struct.pack("<IIIII", flags, 0, 0, 0x456, dlc) + data
        return struct.pack("<BBHH", CMD_MESSAGE, 1, channel << 13, len(payload)) + payload

    stream = (
        packet(dlc=8)
        + packet(dlc=9, data=b"\xf1" * 9)
        + packet(flags=0x01000000)  # CarBUS ERROR_FRAME with otherwise valid data
        + packet(flags=MF_TX)
        + packet(channel=2)
        + bytes((CMD_ERROR, 22, 0, 0))
        + packet(data=b"\xaa\xbb")
    )
    buf = bytearray()
    for octet in stream:
        buf.append(octet)
        bus._parse_packets(buf)
    assert not buf
    assert bus.invalid_frames == 2
    assert bus.bus_errors == 1
    assert bus.device_errors == 1 and bus.last_device_error_seq == 22
    assert bus._rx_queue.qsize() == 1
    assert bus._rx_queue.get_nowait().data == b"\xaa\xbb"


def test_canhacker_fragmented_64k_burst_preserves_order() -> None:
    bus = _bare_bus()
    expected = bytes((off * 31 + off // 256) & 0xFF for off in range(65536))
    stream = bytearray()
    for off in range(0, len(expected), 8):
        stream.extend(struct.pack("<BBHHIIIII", CMD_MESSAGE, (off // 8) % 256, 0x2000, 28,
                                  0, (0xfffff000 + off * 31) & 0xffffffff, 0, 0x456, 8))
        stream.extend(expected[off:off + 8])
        if off % 512 == 0:
            stream.extend(b"\x00\x00\x00\x00")
    buf = bytearray()
    for start in range(0, len(stream), 4096):
        buf.extend(stream[start:start + 4096])
        bus._parse_packets(buf)
    assert not buf and not bus.resyncs and not bus.dropped
    assert bus._ts_wraps == 1
    assert bus._rx_queue.qsize() == 8192
    assert b"".join(bus._rx_queue.get_nowait().data for _ in range(8192)) == expected


def test_carbus_packet_splits_preserve_flags_data_and_control_reply() -> None:
    from contitool.can.canhacker import CMD_DEVICE_INFO, MF_BRS, MF_FDF, MF_RTR

    def packet(flags, dlc, data):
        return struct.pack("<BBHHIIIII", CMD_MESSAGE, 3, 0x2000, 20 + len(data), flags, 0, 0, 0x456, dlc) + data

    stream = (
        packet(0, 2, b"ab" + bytes(6))  # adapter padding
        + packet(MF_RTR, 8, b"")
        + packet(MF_FDF | MF_BRS, 64, bytes(range(64)))
        + bytes((CMD_DEVICE_INFO, 9, 0, 3)) + b"ack"
    )
    for cut in range(len(stream) + 1):
        bus = _bare_bus()
        ev = threading.Event()
        bus._pending[9] = (ev, CMD_DEVICE_INFO, 0, b"")
        buf = bytearray(stream[:cut])
        bus._parse_packets(buf)
        buf.extend(stream[cut:])
        bus._parse_packets(buf)
        assert not buf and not bus.resyncs and not bus.invalid_frames
        assert ev.is_set() and bus._pending[9][3] == b"ack" and isinstance(bus._pending[9][3], bytes)
        ordinary, remote, fd = (bus._rx_queue.get_nowait() for _ in range(3))
        assert ordinary.dlc == 2 and ordinary.data == b"ab" and not ordinary.is_fd
        assert remote.is_remote_frame and remote.dlc == 8 and not remote.data
        assert fd.is_fd and fd.bitrate_switch and fd.data == bytes(range(64))
        assert bus._rx_queue.empty()


def test_rx_queue_overflow_stops_data_until_the_adapter_is_reopened(monkeypatch) -> None:
    from contitool.can import canhacker

    ports = []

    class SerialPort(FakeSerial):
        def __init__(self, *args, **kwargs):
            super().__init__()
            assert not ports or ports[-1].closed
            ports.append(self)
            self.closed = False
            self.in_waiting = 64
            self.incoming = queue.Queue()
            self.received = threading.Event()
            self.rx_started = False

        def read(self, n):
            if self.rx_started:
                self.received.set()  # the previous chunk has been fully parsed
            try:
                chunk = self.incoming.get(timeout=0.05)
            except queue.Empty:
                return b""
            assert len(chunk) <= n
            self.rx_started = chunk[0] == CMD_MESSAGE
            return chunk

        def write(self, data):
            if data[0] == canhacker.CMD_SYNC:
                self.incoming.put(bytes.fromhex("5a 00 5a 00"))
            else:
                self.incoming.put(bytes((data[0] | 0x80, data[1], 0, 0)))
            return super().write(data)

        def close(self):
            self.closed = True

    def packet(value):
        return struct.pack("<BBHHIIIIIB", CMD_MESSAGE, 1, 0x2000, 21, 0, 0, 0, 0x456, 1, value)

    monkeypatch.setattr(canhacker.serial, "Serial", SerialPort)
    with CanHackerBus("COM8", channel_no=1, terminator=False) as bus:
        reader = bus._reader
        bus._rx_queue = queue.Queue(maxsize=1)
        bus.ser.incoming.put(packet(1) + packet(2))
        assert bus.ser.received.wait(2.0) and bus.dropped == 1
        with pytest.raises(can.CanOperationError, match="CAN Hacker") as error:
            bus.recv(timeout=0)
        assert error.value.delivery_uncertain is True
        with pytest.raises(can.CanOperationError):
            bus.send(can.Message(arbitration_id=0x456, data=b"\x01"))
        with pytest.raises(can.CanOperationError):
            bus.send_batch([can.Message()])
        assert not any(data[0] == CMD_MESSAGE for data in bus.ser.writes)
    assert ports[0].closed and not reader.is_alive()
    assert ports[0].writes[-1][0] == canhacker.CMD_DEVICE_CLOSE

    with CanHackerBus("COM8", channel_no=1, terminator=False) as bus:
        bus.ser.incoming.put(packet(3))
        msg = bus.recv(timeout=1.0)
        assert msg is not None and bytes(msg.data) == b"\x03" and bus.dropped == 0
    assert ports[1].closed


def test_set_terminator_packet() -> None:
    bus = _bare_bus(channel_no=2)
    _set_terminator_direct(bus, 2, True)
    raw = b"".join(bus.ser.writes)
    assert raw[0] == CMD_CHANNEL_CONFIG
    assert raw[2] == ((2 & 0x0F) * 0x20) | FLAG_CONFIG_TERMINATOR
    assert raw[4] == 0x01


def _set_terminator_direct(bus: CanHackerBus, channel_no: int, enabled: bool) -> None:
    state = 0x01 if enabled else 0x00
    hflags = ((channel_no & 0x0F) * 0x20) | FLAG_CONFIG_TERMINATOR
    bus._write_packet(CMD_CHANNEL_CONFIG, bus._next_seq(), hflags, bytes((state,)))


def test_terminator_is_enabled_before_the_channel_opens(monkeypatch) -> None:
    """CHANNEL_CONFIG applies to the closed channel: the terminator goes out before CHANNEL_OPEN."""
    from contitool.can import canhacker

    class AckSerial(FakeSerial):
        def __init__(self, *args, **kwargs) -> None:
            super().__init__()
            self.incoming = queue.Queue()

        def read(self, n):
            try:
                return self.incoming.get(timeout=0.05)
            except queue.Empty:
                return b""

        def write(self, data):
            if data[0] == canhacker.CMD_SYNC:
                self.incoming.put(bytes.fromhex("5a 00 5a 00"))
            else:
                self.incoming.put(bytes((data[0] | 0x80, data[1], 0, 0)))
            return super().write(data)

    monkeypatch.setattr(canhacker.serial, "Serial", AckSerial)
    monkeypatch.setattr(canhacker, "_defaults_loaded", True)
    monkeypatch.setattr(canhacker, "default_terminator", True)
    with canhacker.CanHackerBus("COM8", channel_no=1) as bus:
        pass
    writes = list(bus.ser.writes)
    cmds = [w[0] for w in writes]
    assert cmds == [
        canhacker.CMD_SYNC,
        canhacker.CMD_DEVICE_OPEN,
        canhacker.CMD_CHANNEL_CONFIG,
        canhacker.CMD_CHANNEL_OPEN,
        canhacker.CMD_DEVICE_CLOSE,
    ]
    term = writes[2]
    assert term[2] == 0x25 and term[4:] == b"\x01"


def test_is_canhacker_serial() -> None:
    assert _is_canhacker_serial(0x0483, 0x5740, "CAN Hacker 3.x")
    assert _is_canhacker_serial(None, None, "CarBUS Analyzer")
    # `0483:5740` is the generic STM32 VCP shared with SLCAN CANables: on its own it proves nothing
    assert not _is_canhacker_serial(0x0483, 0x5740, "USB Serial Device")
    assert not _is_canhacker_serial(0x16D0, 0x117E, "CANable2")


def test_interface_lists_include_canhacker() -> None:
    from contitool.can import SUPPORTED_CAN_INTERFACES
    from contitool.can.bridge import BRIDGE_NATIVE_INTERFACES
    from contitool.can.fpke import FPKE_NATIVE_INTERFACES

    assert "canhacker" in {code for code, _, _ in SUPPORTED_CAN_INTERFACES}
    assert "canhacker" in FPKE_NATIVE_INTERFACES
    assert "canhacker" in BRIDGE_NATIVE_INTERFACES


def test_discover_adapters_lists_canhacker_as_its_own_interface(monkeypatch) -> None:
    from contitool.can import dpdu, j2534

    monkeypatch.setattr("contitool.can.ports.discover_serial_ports", lambda: [
        DetectedCanPort(device="COM7", description="CAN Hacker 3.x", manufacturer="STM32",
                        vid=0x0483, pid=0x5740, is_likely_can=True, is_canhacker=True),
        DetectedCanPort(device="COM8", description="CANable2", manufacturer="canable",
                        vid=0x16D0, pid=0x117E, is_likely_can=True, is_canhacker=False),
    ])
    monkeypatch.setattr(dpdu, "discover_dpdu", lambda: [])
    monkeypatch.setattr(j2534, "discover_j2534", lambda: [])
    monkeypatch.setattr(can, "detect_available_configs", lambda **k: [])

    found = discover_adapters()
    canhacker_rows = [a for a in found if a.interface == "canhacker"]
    slcan_rows = [a for a in found if a.interface == "slcan"]
    assert len(canhacker_rows) == 1
    assert canhacker_rows[0].channel == "COM7" and canhacker_rows[0].title == "CAN Hacker"
    assert len(slcan_rows) == 1 and slcan_rows[0].channel == "COM8"


def test_parse_packets_resyncs_after_garbage() -> None:
    bus = _bare_bus()
    payload = struct.pack("<IIIII", 0, 0, 0, 0x714, 2) + b"\x01\x02"
    packet = bytes((CMD_MESSAGE, 1)) + struct.pack("<HH", 0x2000, len(payload)) + payload
    bus._parse_packets(bytearray(b"\x13\x37" + packet))  # two stray bytes before the header
    assert bus.resyncs == 2
    msg = bus._rx_queue.get_nowait()
    assert msg.arbitration_id == 0x714 and msg.data == b"\x01\x02"


def test_discover_adapters_offers_both_protocols_for_generic_stm32_vcp(monkeypatch) -> None:
    from contitool.can import dpdu, j2534

    monkeypatch.setattr("contitool.can.ports.discover_serial_ports", lambda: [
        DetectedCanPort(device="COM9", description="STMicroelectronics Virtual COM Port",
                        manufacturer="STMicroelectronics", vid=0x0483, pid=0x5740,
                        is_likely_can=True, is_canhacker=False),
    ])
    monkeypatch.setattr(dpdu, "discover_dpdu", lambda: [])
    monkeypatch.setattr(j2534, "discover_j2534", lambda: [])
    monkeypatch.setattr(can, "detect_available_configs", lambda **k: [])

    rows = [a for a in discover_adapters() if a.channel == "COM9"]
    assert [a.interface for a in rows] == ["slcan", "canhacker"]  # SLCAN CANables must keep their entry


def test_bus_error_frames_are_short_headers() -> None:
    """Hardware: `48 seq ch 04 <error32>` — 8 bytes, not an extended header. Parsing it as extended desyncs the stream."""
    bus = _bare_bus()
    ev = threading.Event()
    bus._pending[7] = (ev, CMD_CHANNEL_CONFIG, 0, b"")

    stream = (
        bytes.fromhex("48 01 20 04 01 00 00 00")  # bus error, ACK error on channel 1
        + bytes.fromhex("00 00 00 00")  # exact 4-byte idle frame
        + bytes.fromhex("48 02 20 04 80 01 00 00")  # bus error 0x180
        + bytes((CMD_CHANNEL_CONFIG | 0x80, 7, 0x25, 0x00))  # pending ACK right after BUS_ERROR
        + bytes((CMD_MESSAGE, 3)) + struct.pack("<HH", 0x2000, 20 + 2) + struct.pack("<IIIII", 0, 0, 0, 0x714, 2)
        + b"\x02\x3e"
    )
    bus._parse_packets(bytearray(stream))
    assert bus.resyncs == 0
    assert bus.bus_errors == 2 and bus.last_bus_error == 0x180
    assert ev.is_set()
    msg = bus._rx_queue.get_nowait()
    assert msg.arbitration_id == 0x714 and msg.data == b"\x02\x3e"


def test_stray_zeros_and_invalid_dsize_resync_without_stalling_acks() -> None:
    """Stray 1..3 `0x00` bytes, `CMD_BUS_ERROR` with `dsize != 4`, and out-of-range `CMD_MESSAGE` dsize resync cleanly."""
    from contitool.can.canhacker import CMD_DEVICE_OPEN

    bus = _bare_bus()

    # 1. Two stray 0x00 bytes before CMD_DEVICE_OPEN ACK must resync, NOT consume ACK as NOP payload
    ev1 = threading.Event()
    bus._pending[1] = (ev1, CMD_DEVICE_OPEN, 0, b"")
    bus._parse_packets(bytearray(b"\x00\x00" + bytes((CMD_DEVICE_OPEN | 0x80, 1, 0, 0))))
    assert ev1.is_set()
    assert bus.resyncs == 2

    # 2. Three stray 0x00 bytes before valid CMD_MESSAGE must NOT treat 0x40 as dsize=64 and stall
    bus.resyncs = 0
    pkt = (
        bytes((CMD_MESSAGE, 2))
        + struct.pack("<HH", 0x2000, 20 + 2)
        + struct.pack("<IIIII", 0, 0, 0, 0x757, 2)
        + b"\x10\x03"
    )
    bus._parse_packets(bytearray(b"\x00\x00\x00" + pkt))
    assert bus.resyncs == 3
    m = bus._rx_queue.get_nowait()
    assert m.arbitration_id == 0x757 and m.data == b"\x10\x03"

    # 3. Stray 0x48 with invalid dsize (0x99) and stray 0x40 with invalid dsize (3000) resync cleanly
    bus.resyncs = 0
    ev2 = threading.Event()
    bus._pending[4] = (ev2, CMD_DEVICE_OPEN, 0, b"")
    garbage = bytes((0x48, 0x01, 0x02, 0x99)) + bytes((0x40, 0x01)) + struct.pack("<HH", 0, 3000)
    bus._parse_packets(bytearray(garbage + bytes((CMD_DEVICE_OPEN | 0x80, 4, 0, 0))))
    assert ev2.is_set()
    assert bus.resyncs == len(garbage)


def test_terminator_retries_a_lost_ack(monkeypatch) -> None:
    """An idempotent CHANNEL_CONFIG write is retried up to 3 times after a transient ACK timeout (PR #226)."""
    from contitool.can.canhacker import CMD_CHANNEL_CONFIG, CarBusError

    bus = _bare_bus()
    calls = 0

    def flaky_request(cmd, **_kw):
        nonlocal calls
        calls += 1
        if calls < 3:
            raise CarBusError("timeout")
        return CMD_CHANNEL_CONFIG | 0x80, 0, b""

    monkeypatch.setattr(bus, "request", flaky_request)
    bus.set_terminator(1, True)
    assert calls == 3
    assert bus._terminator is True


def test_cli_parser_registers_canhacker() -> None:
    from contitool.cli.main import build_arg_parser

    args = build_arg_parser().parse_args(["canhacker", "terminator", "--port", "COM7", "--on", "-c", "2"])
    assert args.canhacker_action == "terminator"
    assert args.port == "COM7"
    assert args.on is True and args.off is False
    assert args.channel == 2


def test_cli_canhacker_without_channel_uses_the_saved_default(monkeypatch) -> None:
    from contitool.can import canhacker
    from contitool.cli.main import build_arg_parser, cmd_canhacker

    used: dict[str, int] = {}

    class _Bus:
        def __init__(self, port: str, **kwargs) -> None:
            used["channel"] = kwargs["channel_no"]

        def __enter__(self) -> "_Bus":
            return self

        def __exit__(self, *_a) -> bool:
            return False

        def device_info(self) -> dict:
            return {"channel_features": {2: ["TERMINATOR"]}}

        def set_terminator(self, channel_no: int, enabled: bool) -> None:
            used["terminator"] = int(channel_no if enabled else -1)

    monkeypatch.setattr(canhacker, "CanHackerBus", _Bus)
    monkeypatch.setattr(canhacker, "load_defaults", lambda: None)
    monkeypatch.setattr(canhacker, "save_defaults", lambda: None)
    monkeypatch.setattr(canhacker, "default_channel", 2)

    args = build_arg_parser().parse_args(["canhacker", "terminator", "--port", "COM7", "--on"])
    assert cmd_canhacker(args) == 0
    assert used == {"channel": 2, "terminator": 2}  # no -c: the saved channel, not a TypeError


@pytest.fixture
def _gui_defaults(monkeypatch):
    from contitool.can import canhacker

    monkeypatch.setattr(canhacker, "_defaults_loaded", True)
    monkeypatch.setattr(canhacker, "default_terminator", False)
    monkeypatch.setattr(canhacker, "default_channel", 1)
    monkeypatch.setattr(canhacker, "save_defaults", lambda: None)
    return canhacker


def test_connection_dialog_shows_canhacker_terminator_checkbox(monkeypatch, _gui_defaults) -> None:
    from PySide6.QtCore import QEventLoop

    from contitool.gui import connection
    from contitool.gui.app import create_window

    connection.can_identify = lambda port, **k: {"responding": True, "ident": []}  # type: ignore[assignment]
    monkeypatch.setattr(connection, "discover_adapters", lambda: [
        FoundAdapter("canhacker", "COM7", "CAN Hacker", "CAN Hacker · COM7"),
        FoundAdapter("slcan", "COM8", "CANable2", "SLCAN · COM8"),
    ])
    app, win = create_window()
    win.conn.port = ""
    dlg = connection.ConnectionDialog(win.conn, win)
    while dlg._scan is not None:
        dlg._scan.wait(3000)
        app.processEvents()

    assert dlg.selection() == ("canhacker", "COM7", "CAN Hacker")
    assert dlg.chk_canhacker_term.isVisibleTo(dlg)
    assert not dlg.chk_canhacker_term.isChecked()
    assert dlg.chk_120ohm.isVisibleTo(dlg)  # built-in terminator is OFF: the line still needs confirmation
    assert not dlg.btn_ok.isEnabled()

    dlg.chk_120ohm.setChecked(True)  # car via OBD-II or an external 120 Ω resistor
    assert dlg.btn_ok.isEnabled()
    dlg.chk_120ohm.setChecked(False)
    assert not dlg.btn_ok.isEnabled()

    dlg.chk_canhacker_term.setChecked(True)
    assert _gui_defaults.default_terminator is True
    assert dlg.btn_ok.isEnabled()
    assert not dlg.chk_120ohm.isVisibleTo(dlg)  # the adapter terminates the bus itself

    dlg.list.setCurrentRow(1)  # CANable: the canhacker terminator control disappears, the reminder returns
    assert not dlg.chk_canhacker_term.isVisibleTo(dlg)
    assert dlg.chk_120ohm.isVisibleTo(dlg)

    loop = QEventLoop()
    dlg.done(0)
    loop.processEvents()
    win.close()


def test_canhacker_avoids_post_open_setupcomm_and_drains_wakeup_burst(monkeypatch) -> None:
    """CanHackerBus must not call SetupComm/set_buffer_size>=64KiB after opening VCP, and drains burst tail without sleeping."""
    from contitool.can import canhacker

    buf_calls: list[tuple[int, int]] = []
    reads: list[int] = []
    pkt = (
        bytes((CMD_MESSAGE, 1))
        + struct.pack("<HH", 0x2000, 20 + 8)
        + struct.pack("<IIIII", 0, 0, 0, 0x77E, 8)
        + b"\x01\x02\x03\x04\x05\x06\x07\x08"
    )

    class _BurstSerial:
        def __init__(self, *_a, **_kw) -> None:
            self._stream = bytearray(pkt)
            self._woke = False

        def set_buffer_size(self, rx_size: int = 4096, tx_size: int = 4096) -> None:
            buf_calls.append((rx_size, tx_size))

        @property
        def in_waiting(self) -> int:
            return len(self._stream) if self._woke else 0

        def read(self, n: int) -> bytes:
            reads.append(n)
            self._woke = True
            out = bytes(self._stream[:n])
            del self._stream[:n]
            return out

        def reset_input_buffer(self) -> None:
            pass

        def write(self, _data: bytes) -> None:
            pass

        def close(self) -> None:
            pass

    monkeypatch.setattr(canhacker.serial, "Serial", _BurstSerial)
    monkeypatch.setattr(CanHackerBus, "_sync", lambda self: None)
    monkeypatch.setattr(CanHackerBus, "_device_open", lambda self: None)
    monkeypatch.setattr(CanHackerBus, "_device_close", lambda self: None)
    with CanHackerBus(channel="COM8", open_channel=False) as bus:
        assert buf_calls == []
        msg = bus.recv(timeout=1.0)
        assert msg is not None and msg.arbitration_id == 0x77E and bytes(msg.data) == b"\x01\x02\x03\x04\x05\x06\x07\x08"
        assert reads[:2] == [1, len(pkt) - 1]

