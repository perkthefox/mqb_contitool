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

    def write(self, data: bytes) -> None:
        self.writes.append(bytes(data))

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
    bus._ts_last = None
    bus._ts_wraps = 0
    bus._ts_anchor = None
    bus._rx_queue = queue.Queue()
    bus.dropped = 0
    bus.bus_errors = 0
    bus.last_bus_error = 0
    bus.resyncs = 0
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
    import threading
    from contitool.can.canhacker import CMD_CHANNEL_CONFIG

    bus = _bare_bus()
    bus._pending = {}
    bus._lock = threading.Lock()
    ev = threading.Event()
    bus._pending[7] = (ev, 0, 0, b"")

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
    import threading
    from contitool.can.canhacker import CMD_DEVICE_OPEN

    bus = _bare_bus()
    bus._pending = {}
    bus._lock = threading.Lock()

    # 1. Two stray 0x00 bytes before CMD_DEVICE_OPEN ACK must resync, NOT consume ACK as NOP payload
    ev1 = threading.Event()
    bus._pending[1] = (ev1, 0, 0, b"")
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
    bus._pending[4] = (ev2, 0, 0, b"")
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


def test_canhacker_sets_large_usbser_rx_buffer_and_drains_wakeup_burst(monkeypatch) -> None:
    """Windows usbser.sys defaults to a 4 KiB RX buffer; CanHackerBus requests 256 KiB and drains burst tail on wakeup."""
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
        assert buf_calls == [(262_144, 65_536)]
        msg = bus.recv(timeout=1.0)
        assert msg is not None and msg.arbitration_id == 0x77E and bytes(msg.data) == b"\x01\x02\x03\x04\x05\x06\x07\x08"
        assert reads[:2] == [1, len(pkt) - 1]

