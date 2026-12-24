"""CAN Hacker 3.x (canhacker.ru) transport for ContiTool.

The adapter exposes an STM32 virtual COM port (`0483:5740`), the same VID:PID as STM32 CANables running SLCAN, so a
port is only recognised by name (`CAN Hacker` / `CarBUS Analyzer`); an unnamed `0483:5740` is offered as both.

The adapter speaks the native CarBUS Analyzer binary protocol, not textual Lawicel/SLCAN (on `V`/`v`/`N` it answers,
on everything else — BEL). This module re-implements the minimal protocol subset ContiTool needs — device info,
channel open, the built-in 120 Ω terminator, and raw 11/29-bit frames — on pure pyserial. The packet format comes
from the MIT-licensed open `carbus-lib` (github.com/controllerzz/carbus_lib), protocol version 22.

Packet layout:
  short header  cmd(1) seq(1) flags(1)    dsize(1)    + payload   (everything except the message stream)
  extended      cmd(1) seq(1) flags(2LE)  dsize(2LE)  + payload   (only 0x40 message frames)
  bus errors    48 seq(1) ch_flag(1) 04(1) + 4-byte error word
  response      cmd | 0x80 = ACK, 0xFF = ERROR; matched by seq.
  SYNC          A5 00 A5 00 -> 5A 00 5A 00

The adapter exposes an STM32 virtual COM port. Its built-in 120 Ω terminator is switchable per channel
(`CMD_CHANNEL_CONFIG` with `FLAG_CONFIG_TERMINATOR`); on a vehicle bus it must stay OFF.
"""

from __future__ import annotations

import contextlib
import json
import queue
import struct
import threading
import time
from pathlib import Path
from typing import Any

import can
import serial  # pyserial

from contitool.i18n import tr
from contitool import session_log as _session_log

# --------------------------------------------------------------------------- #
# Protocol constants
# --------------------------------------------------------------------------- #
CMD_SYNC = 0xA5
CMD_DEVICE_INFO = 0x06
CMD_DEVICE_OPEN = 0x08
CMD_DEVICE_CLOSE = 0x09
CMD_CHANNEL_CONFIG = 0x11
CMD_CHANNEL_OPEN = 0x18
CMD_MESSAGE = 0x40
CMD_BUS_ERROR = 0x48
CMD_ERROR = 0xFF
CMD_NOP = 0x00  # idle frame (`00 00 00 00`) the adapter emits between messages
# Only MESSAGE has the 6-byte header: on hardware BUS_ERROR (0x48) is a 4-byte short header with a 4-byte error word
# (`48 seq ch_flag 04 <error32>`), so parsing it as extended desyncs the whole stream.
EXT_HEADER_CMDS = {CMD_MESSAGE}
FLAG_CONFIG_TERMINATOR = 0x05  # CHANNEL_CONFIG header flag selecting the 120 Ω terminator
# Requests plus their ACK (`cmd | 0x80`) responses (CMD_NOP is matched strictly as `00 00 00 00` before this check).
KNOWN_CMDS = frozenset(
    {CMD_SYNC, CMD_DEVICE_INFO, CMD_DEVICE_OPEN, CMD_DEVICE_CLOSE, CMD_CHANNEL_CONFIG, CMD_CHANNEL_OPEN,
     CMD_MESSAGE, CMD_BUS_ERROR, CMD_ERROR}
) | frozenset(c | 0x80 for c in (CMD_SYNC, CMD_DEVICE_INFO, CMD_DEVICE_OPEN, CMD_DEVICE_CLOSE, CMD_CHANNEL_CONFIG,
                                 CMD_CHANNEL_OPEN, CMD_MESSAGE, CMD_BUS_ERROR, CMD_ERROR))
_MSG_FLAGS_SIZE = struct.Struct("<HH")
_MSG_HEADER = struct.Struct("<IIIII")
MIN_MSG_PAYLOAD = _MSG_HEADER.size
MAX_MSG_PAYLOAD = MIN_MSG_PAYLOAD + 64  # maximum CAN FD data length

MF_EXTID = 0x00000001
MF_RTR = 0x00000002
MF_FDF = 0x00000004
MF_BRS = 0x00000008
MF_ERROR_FRAME = 0x01000000
_OPTIONAL_MESSAGE_FLAGS = MF_ERROR_FRAME | MF_FDF | MF_BRS
MF_BLOCK_TX = 0x30000000  # do not echo the frame we sent back into the RX stream
MF_RX = 0x10000000
MF_TX = 0x20000000

BITRATE_INDEX = {
    10_000: 0, 20_000: 1, 33_300: 2, 50_000: 3, 62_500: 4, 83_300: 5,
    95_200: 6, 100_000: 7, 125_000: 8, 250_000: 9, 400_000: 10,
    500_000: 11, 800_000: 12, 1_000_000: 13,
}

HW_NAMES = {
    0xFF: "HW_CH30", 0x01: "HW_CH32", 0x02: "HW_ODB_OLD", 0x03: "HW_CHP",
    0x04: "HW_ODB", 0x06: "HW_FDL2_M02", 0x11: "HW_CH33", 0x13: "HW_CHPM03",
    0x14: "HW_ODB_FD", 0x16: "HW_FDL2_M05",
}
CHANNEL_TYPES = {0x00: "NONE", 0x01: "CAN", 0x02: "CANFD", 0x10: "LIN"}

CANHACKER_VID, CANHACKER_PID = 0x0483, 0x5740  # STM32 virtual COM port of canhacker.ru adapters
CANHACKER_BAUDRATE = 115_200
WRITE_TIMEOUT = 3.5  # Match FRAME_SEND_TIMEOUT so normal frame and sub-batch writes never reconfigure the VCP port

# Applied by `CanHackerBus` when it is opened without an explicit value: the GUI's terminator checkbox keeps these
# in sync for the running process, so a saved connection opens the channel already terminated.
default_channel = 1
default_terminator = False
_defaults_loaded = False


class CarBusError(can.CanError):
    """The adapter refused a command or did not answer at all."""


class CanHackerWriteError(can.CanOperationError):
    """A serial write may have delivered part or all of a CAN transfer."""

    delivery_uncertain = True


class CanHackerOverflowError(can.CanOperationError):
    """A missing RX frame may have been an acknowledgement. Reopen before any further data transfer."""

    delivery_uncertain = True


def _settings_path() -> Path:
    from contitool.storage import runs_root

    return runs_root() / "canhacker.json"


def load_defaults() -> None:
    """Load the persisted terminator/channel defaults (lazy, once per process)."""
    global default_channel, default_terminator, _defaults_loaded
    if _defaults_loaded:
        return
    _defaults_loaded = True
    try:
        doc = json.loads(_settings_path().read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, ValueError):
        return
    if isinstance(doc.get("channel"), int) and 1 <= doc["channel"] <= 2:
        default_channel = doc["channel"]
    default_terminator = bool(doc.get("terminator", False))


def save_defaults() -> None:
    """Persist the current terminator/channel defaults for the next process."""
    try:
        p = _settings_path()
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(
            json.dumps({"channel": int(default_channel), "terminator": bool(default_terminator)}),
            encoding="utf-8",
        )
    except OSError:
        pass


CANHACKER_NAME_HINTS = ("can hacker", "canhacker", "carbus", "car bus analyzer", "carhus analyzer")


def _is_canhacker_serial(vid: int | None, pid: int | None, description: str) -> bool:
    """True only when the port is *named* as a CAN Hacker.

    `0483:5740` is the generic STM32 virtual COM port shared with STM32 CANables running SLCAN, so the VID:PID alone
    proves nothing: such a port stays ambiguous and is offered by `discover_adapters` as both SLCAN and CAN Hacker.
    """
    del vid, pid  # see `is_ambiguous_stm32_vcp`: the VID:PID cannot tell a CAN Hacker from an STM32 CANable
    blob = (description or "").lower()
    return any(hint in blob for hint in CANHACKER_NAME_HINTS)


def is_ambiguous_stm32_vcp(vid: int | None, pid: int | None) -> bool:
    """True for `0483:5740`: a CAN Hacker or an STM32 CANable in SLCAN mode — the user has to pick the protocol."""
    return vid == CANHACKER_VID and pid == CANHACKER_PID


def parse_device_info(payload: bytes) -> dict[str, Any]:
    """Decode the `CMD_DEVICE_INFO` TLV blob into `{hardware, firmware, serial, channels, channel_features}`."""
    words = [int.from_bytes(payload[i:i + 4], "little") for i in range(0, len(payload) - len(payload) % 4, 4)]
    params: list[tuple[int, list[int]]] = []
    i = 0
    while i < len(words):
        h = words[i]
        i += 1
        data: list[int] = []
        if h & 0x80000000:
            n = (h >> 16) & 0xFF
            data = words[i:i + n]
            i += n
        params.append((h, data))

    def code(h: int) -> int:
        return h & 0x7F000000

    out: dict[str, Any] = {"channels": {}, "channel_features": {}, "raw": payload.hex(" ")}
    for h, data in params:
        c = code(h)
        blob = b"".join(w.to_bytes(4, "little") for w in data)
        if c == 0x01000000:
            out["hardware"] = HW_NAMES.get(h & 0xFF, f"0x{h & 0xFF:02X}")
        elif c == 0x02000000:
            out["firmware"] = blob.split(b"\0", 1)[0].decode("ascii", "ignore")
        elif c == 0x03000000:
            out["serial"] = int.from_bytes(blob, "big")
        elif c == 0x12000000:
            for idx in range(3):
                t = (h >> (8 * idx)) & 0xFF
                out["channels"][idx + 1] = CHANNEL_TYPES.get(t, f"0x{t:02X}")
        elif c == 0x13000000:
            ch = (h >> 16) & 0xFF
            m = h & 0xFFFF
            if ch:
                out["channel_features"][ch] = [
                    n for bit, n in (
                        (1, "ALC"), (2, "TERMINATOR"), (4, "PULLUP"), (8, "CSD"),
                        (16, "IDLE"), (32, "DSD"), (64, "NONISO"),
                    ) if m & bit
                ]
        elif c == 0x16000000:
            ch = (h >> 16) & 0xFF
            if ch:
                out.setdefault("can_clock_mhz", {})[ch] = h & 0xFFFF
    return out


class CanHackerBus(can.BusABC):
    """python-can `BusABC` for the CAN Hacker binary protocol, with per-channel 120 Ω terminator control.

    `channel` is the serial port (e.g. `COM7`), `channel_no` the adapter's CAN channel (1/2), `terminator` switches
    the built-in 120 Ω termination on after the channel opens. A reader thread parses the binary stream, matching
    request/response packets by sequence number and enqueueing bus frames for `recv()`.
    """

    _contitool_native_trace = True

    def __init__(
        self,
        channel: str = "",
        bitrate: int = 500_000,
        *,
        channel_no: int | None = None,
        terminator: bool | None = None,
        baudrate: int = CANHACKER_BAUDRATE,
        open_channel: bool = True,
        **kwargs: Any,
    ) -> None:
        super().__init__(channel=channel, **kwargs)
        load_defaults()
        self.channel_no = int(default_channel if channel_no is None else channel_no)
        self._terminator = bool(default_terminator if terminator is None else terminator)
        self._seq = 0
        self._pending: dict[int, tuple[threading.Event, int, int, bytes]] = {}
        self._lock = threading.Lock()
        self._wlock = threading.Lock()
        self._rx_queue: queue.Queue[can.Message | None] = queue.Queue(maxsize=200_000)
        self._io_failure: tuple[type[can.CanOperationError], str] | None = None
        self.dropped = 0
        self.bus_errors = 0
        self.last_bus_error = 0
        self.invalid_frames = 0
        self.device_errors = 0
        self.last_device_error_seq: int | None = None
        self.resyncs = 0
        self._stop = threading.Event()
        self._bus_opened = False
        self._reader: threading.Thread | None = None
        self._ts_last: int | None = None
        self._ts_wraps = 0
        self._ts_anchor: tuple[float, int] | None = None

        try:
            self.ser = serial.Serial(str(channel), baudrate, timeout=0.05, write_timeout=WRITE_TIMEOUT)
        except serial.SerialException:
            with contextlib.suppress(Exception):
                super().shutdown()
            raise
        except (OSError, ValueError) as exc:
            with contextlib.suppress(Exception):
                super().shutdown()
            raise can.CanInitializationError(tr(
                "can.canhacker.could_not_open_can_hacker_port_channel",
                channel=channel,
                exc=exc,
            )) from exc

        try:
            self._sync()
            self._reader = threading.Thread(target=self._reader_loop, name="canhacker-rx", daemon=True)
            self._reader.start()
            try:
                self._device_open()
            except CarBusError:
                # left open after a previous abnormal exit: close and retry once
                with contextlib.suppress(CarBusError, can.CanError):
                    self._device_close()
                self._device_open()
            if open_channel:
                self._open_channel(self.channel_no, bitrate, mode="normal")
                if self._terminator:
                    try:
                        self.set_terminator(self.channel_no, True)
                    except CarBusError as exc:
                        raise can.CanInitializationError(tr(
                            "can.canhacker.channel_channel_no_did_not_accept_built",
                            channel_no=self.channel_no,
                            exc=exc,
                        )) from exc
        except BaseException:
            self.shutdown()
            raise
        self._trace_tag = f"canhacker:{channel or 'default'}:ch{self.channel_no}"
        self._bus_opened = True
        _session_log.record_bus_event(
            "bus_open",
            bus=self._trace_tag,
            extra={"bitrate": bitrate, "channel_no": self.channel_no, "open_channel": open_channel},
        )

    # ---------------------------------------------------------------- low level
    def _sync(self, attempts: int = 5) -> None:
        for _ in range(attempts):
            self.ser.reset_input_buffer()
            self._write_serial(bytes((CMD_SYNC, 0, CMD_SYNC, 0)))
            buf = b""
            deadline = time.monotonic() + 0.5
            while time.monotonic() < deadline:
                buf += self.ser.read(4096)
                if b"\x5a\x00\x5a\x00" in buf:
                    return
        raise CarBusError(tr("can.canhacker.no_answer_sync_really_can_hacker_port"))

    def _next_seq(self, pending: tuple[threading.Event, int, int, bytes] | None = None) -> int:
        with self._lock:
            for _ in range(255):
                self._seq = (self._seq % 255) + 1
                if self._seq not in self._pending:
                    if pending is not None:
                        self._pending[self._seq] = pending
                    return self._seq
        raise can.CanOperationError(tr("can.canhacker.command_queue_full"))

    def _check_io(self, *, closing: bool = False) -> None:
        if self._io_failure is not None:
            error, detail = self._io_failure
            raise error(detail)
        if self._stop.is_set():
            raise can.CanOperationError(tr("can.canhacker.can_hacker_port_closed"))
        # Clearing only the Python queue would leave the rest of the response in
        # the serial driver and parser. Keep processing the DEVICE_CLOSE handshake.
        if self.dropped and not closing:
            raise CanHackerOverflowError(tr("can.canhacker.rx_queue_overflow", dropped=self.dropped))

    def _fail_io(self, error: type[can.CanOperationError], detail: str) -> None:
        """A lost reader or a partial binary packet requires reopening the port."""
        with self._lock:
            if self._io_failure is not None:
                return
            self._io_failure = (error, detail)
            for event, *_ in self._pending.values():
                event.set()
        self._wake_receiver()

    def _wake_receiver(self) -> None:
        # A full queue already has something to wake a blocked recv(None).
        with contextlib.suppress(queue.Full):
            self._rx_queue.put_nowait(None)

    def _write_serial(self, data: bytes, timeout: float | None = None) -> None:
        with self._wlock:
            self._check_io(closing=data[0] == CMD_DEVICE_CLOSE)
            try:
                # Changing this value on every frame reconfigures the Windows COM port.
                limit = WRITE_TIMEOUT if (timeout is None or timeout >= WRITE_TIMEOUT) else timeout
                if self.ser.write_timeout != limit:
                    self.ser.write_timeout = limit
                written = self.ser.write(data)
                if written != len(data):
                    raise serial.SerialTimeoutException(f"{written}/{len(data)} B")
            except OSError as exc:
                detail = f"CAN Hacker TX: {type(exc).__name__}: {exc}"
                self._fail_io(CanHackerWriteError, detail)
                raise CanHackerWriteError(detail) from exc

    def _write_packet(self, cmd: int, seq: int, flags: int, payload: bytes, timeout: float | None = None) -> None:
        if cmd in EXT_HEADER_CMDS:
            hdr = bytes((cmd, seq)) + struct.pack("<HH", flags, len(payload))
        else:
            if len(payload) > 255:
                raise ValueError("payload > 255 for a short header")
            hdr = bytes((cmd, seq, flags & 0xFF, len(payload)))
        self._write_serial(hdr + payload, timeout)

    def request(self, cmd: int, flags: int = 0, payload: bytes = b"", timeout: float = 1.0) -> tuple[int, int, bytes]:
        ev = threading.Event()
        seq = self._next_seq((ev, cmd, 0, b""))
        try:
            sub_timeout = (
                timeout
                if (timeout is not None and timeout < WRITE_TIMEOUT and not getattr(self, "_bus_opened", False))
                else None
            )
            self._write_packet(cmd, seq, flags, payload, sub_timeout)
            if not ev.wait(timeout):
                raise CarBusError(tr("can.canhacker.timeout_waiting_command_0x_cmd", cmd=f'{cmd:02X}'))
            self._check_io(closing=cmd == CMD_DEVICE_CLOSE)
        finally:
            with self._lock:
                _ev, r_cmd, r_flags, r_payload = self._pending.pop(seq)
        if r_cmd == CMD_ERROR:
            raise CarBusError(tr(
                "can.canhacker.adapter_returned_error_0x_cmd_r_payload",
                cmd=f'{cmd:02X}',
                r_payload=r_payload.hex(' '),
            ))
        return r_cmd, r_flags, r_payload

    def _reader_loop(self) -> None:
        buf = bytearray()
        try:
            while not self._stop.is_set() and self._io_failure is None:
                waiting = self.ser.in_waiting
                chunk = self.ser.read(waiting if waiting > 0 else 1)
                if chunk:
                    buf.extend(chunk)
                self._parse_packets(buf)
                if not chunk and not buf:
                    time.sleep(0.001)
        except Exception as exc:  # noqa: BLE001 - forward reader and parser failures to recv/request
            if not self._stop.is_set():
                self._fail_io(can.CanOperationError, f"CAN Hacker RX: {type(exc).__name__}: {exc}")

    def _parse_packets(self, buf: bytearray) -> None:
        while len(buf) >= 4:
            cmd = buf[0]
            if cmd == CMD_MESSAGE:
                if len(buf) < 6:
                    return
                flags, dsize = _MSG_FLAGS_SIZE.unpack_from(buf, 2)
                if not MIN_MSG_PAYLOAD <= dsize <= MAX_MSG_PAYLOAD:
                    del buf[:1]
                    self.resyncs += 1
                    continue
                total = 6 + dsize
                if len(buf) < total:
                    return
                # The slice owns its bytes. python-can accepts a bytearray directly.
                self._dispatch(cmd, buf[1], flags, buf[6:total])
                del buf[:total]
                continue
            if cmd == CMD_NOP:
                # Idle NOP frames are strictly `00 00 00 00`; stray 0x00 bytes before a real packet must resync.
                if buf[1] == 0 and buf[2] == 0 and buf[3] == 0:
                    del buf[:4]
                    continue
                del buf[:1]
                self.resyncs += 1
                continue
            if cmd not in KNOWN_CMDS:  # line noise or half a packet: drop one byte and resync on the next header
                del buf[:1]
                self.resyncs += 1
                continue
            seq, flags, dsize = buf[1], buf[2], buf[3]
            if cmd == CMD_BUS_ERROR and dsize != 4:
                del buf[:1]
                self.resyncs += 1
                continue
            total = 4 + dsize
            if len(buf) < total:
                return
            payload = buf[4:total]
            del buf[:total]
            self._dispatch(cmd, seq, flags, payload)

    def _dispatch(self, cmd: int, seq: int, flags: int, payload: bytes | bytearray) -> None:
        if cmd == CMD_MESSAGE:
            msg = self._parse_message(flags, payload)
            if msg is None:
                self.invalid_frames += 1
            elif msg.is_error_frame:
                self.bus_errors += 1
            elif msg.is_rx and (msg.channel == self.channel_no or msg.channel == 0):
                try:
                    self._rx_queue.put_nowait(msg)
                except queue.Full:
                    self.dropped += 1
        elif cmd >= 0x80 or cmd == CMD_DEVICE_INFO:
            if cmd == CMD_ERROR:
                # A late response with no waiting command cannot be attributed to the next request.
                self.device_errors += 1
                self.last_device_error_seq = seq
            with self._lock:
                pend = self._pending.get(seq)
                if pend is None or pend[0].is_set():
                    return
                expected = pend[1]
                if cmd not in (CMD_ERROR, expected | 0x80) and not (expected == cmd == CMD_DEVICE_INFO):
                    return
                self._pending[seq] = (pend[0], cmd, flags, bytes(payload))
                pend[0].set()
        elif cmd == CMD_BUS_ERROR:
            self.bus_errors += 1
            if len(payload) >= 4:  # 4-byte error word: the bench bus without ACKs reports these constantly
                self.last_bus_error = int.from_bytes(payload[:4], "little")

    def _unwrap_ts(self, ts: int) -> float:
        if self._ts_last is not None and ts < self._ts_last and (self._ts_last - ts) > 0x8000_0000:
            self._ts_wraps += 1
        self._ts_last = ts
        full = ts + (self._ts_wraps << 32)
        now = time.time()
        if self._ts_anchor is None:
            self._ts_anchor = (now, full)
        host_ts = self._ts_anchor[0] + (full - self._ts_anchor[1]) / 1e6
        if abs(host_ts - now) > 2.0:
            self._ts_anchor = (now, full)
            host_ts = now
        return host_ts

    def _parse_message(self, hflags: int, payload: bytes | bytearray) -> can.Message | None:
        if len(payload) < MIN_MSG_PAYLOAD:
            return None
        mflags, ts, _res, id_raw, dlc = _MSG_HEADER.unpack_from(payload)
        ext = bool(mflags & MF_EXTID)
        remote = bool(mflags & MF_RTR)
        if dlc > (64 if mflags & MF_FDF else 8) or (not remote and dlc > len(payload) - MIN_MSG_PAYLOAD):
            return None
        msg = can.Message(
            timestamp=self._unwrap_ts(ts),
            arbitration_id=id_raw & (0x1FFFFFFF if ext else 0x7FF),
            is_extended_id=ext,
            is_remote_frame=remote,
            dlc=dlc,
            data=payload[MIN_MSG_PAYLOAD:MIN_MSG_PAYLOAD + dlc],
            channel=(hflags >> 13) & 0x7,
            is_rx=(mflags & MF_BLOCK_TX) != MF_TX,
        )
        if mflags & _OPTIONAL_MESSAGE_FLAGS:
            msg.is_error_frame = bool(mflags & MF_ERROR_FRAME)
            msg.is_fd = bool(mflags & MF_FDF)
            msg.bitrate_switch = bool(mflags & MF_BRS)
        return msg

    # ---------------------------------------------------------------- high level
    def _device_open(self) -> None:
        self.request(CMD_DEVICE_OPEN, payload=struct.pack("<I", 0x01000001))  # CAN only

    def _device_close(self) -> None:
        self.request(CMD_DEVICE_CLOSE)

    def _open_channel(self, channel_no: int, bitrate: int, mode: str = "normal") -> None:
        mode_val = {"normal": 0, "listen": 1, "loopback": 2}[mode]
        if bitrate not in BITRATE_INDEX:
            raise ValueError(tr(
                "can.canhacker.unknown_bitrate_bitrate_available_bitrate_index",
                bitrate=bitrate,
                bitrate_index=sorted(BITRATE_INDEX),
            ))
        params = [0x11000000 | mode_val, 0x12000000, 0x01000000 | BITRATE_INDEX[bitrate]]
        self.request(
            CMD_CHANNEL_OPEN,
            flags=(channel_no & 0x0F) * 0x20,
            payload=b"".join(struct.pack("<I", p) for p in params),
        )

    def device_info(self) -> dict[str, Any]:
        _cmd, _fl, payload = self.request(CMD_DEVICE_INFO)
        return parse_device_info(payload)

    def has_terminator(self, channel_no: int | None = None) -> bool:
        """Whether the channel has a built-in 120 Ω terminator."""
        ch = self.channel_no if channel_no is None else channel_no
        feats = self.device_info().get("channel_features", {})
        return "TERMINATOR" in feats.get(ch, [])

    def set_terminator(self, channel_no: int | None = None, enabled: bool = True) -> None:
        """Switch the channel's built-in 120 Ω terminator. On a vehicle bus it must be OFF."""
        ch = self.channel_no if channel_no is None else channel_no
        state = 0x01 if enabled else 0x00
        hflags = ((ch & 0x0F) * 0x20) | FLAG_CONFIG_TERMINATOR
        for attempt in range(3):
            try:
                cmd, _fl, _payload = self.request(CMD_CHANNEL_CONFIG, flags=hflags, payload=bytes((state,)))
            except CarBusError:
                if attempt == 2:
                    raise
            else:
                if cmd != (CMD_CHANNEL_CONFIG | 0x80):
                    raise CarBusError(tr(
                        "can.canhacker.unexpected_terminator_response_0x_cmd",
                        cmd=f'{cmd:02X}',
                    ))
                self._terminator = enabled
                return

    # ---------------------------------------------------------------- BusABC
    def send(self, msg: can.Message, timeout: float | None = None) -> None:
        bus_tag = getattr(self, "_trace_tag", "canhacker")
        _session_log.record_can_frame(
            "tx",
            bus_tag,
            int(msg.arbitration_id),
            bool(msg.is_extended_id),
            bytes(msg.data),
        )
        mflags = (MF_EXTID if msg.is_extended_id else 0) | (MF_RTR if msg.is_remote_frame else 0) | MF_BLOCK_TX
        raw_id = msg.arbitration_id & (0x1FFFFFFF if msg.is_extended_id else 0x7FF)
        payload = struct.pack("<IIII", mflags, 0, raw_id, len(msg.data)) + bytes(msg.data)
        try:
            self._write_packet(CMD_MESSAGE, self._next_seq(), (self.channel_no & 0x07) << 13, payload, timeout)
        except BaseException as exc:
            _session_log.record_bus_event(
                "tx_err",
                bus=bus_tag,
                extra={
                    "id": f"0x{int(msg.arbitration_id):08X}" if msg.is_extended_id else f"0x{int(msg.arbitration_id):03X}",
                    "error": f"{type(exc).__name__}: {exc}",
                },
            )
            raise

    def send_batch(self, msgs: list[can.Message], timeout: float | None = None) -> None:
        """Send frames in wire-paced 16-frame USB-CDC sub-batches so `BS=0, STmin=0` blocks never overflow STM32 CAN TX."""
        self._check_io()
        if not msgs:
            return
        bus_tag = getattr(self, "_trace_tag", "canhacker")
        # Keep `ser.write_timeout` at `WRITE_TIMEOUT` (3.5 s) across 16-frame sub-batches instead of raising it to
        # `BLOCK_SEND_TIMEOUT` (15 s): pyserial's `write_timeout` setter calls `_reconfigure_port()` (`SetCommMask` +
        # `SetCommState`), which stalls STM32 USB-CDC VCP TX mid-ISO-TP transfer on Windows (#434).
        sub_timeout = timeout if (timeout is not None and timeout < WRITE_TIMEOUT) else None
        deadline = None if timeout is None else (time.monotonic() + max(0.0, timeout))
        max_sub = 16
        for start in range(0, len(msgs), max_sub):
            if start > 0 and deadline is not None and time.monotonic() >= deadline:
                detail = f"CAN Hacker TX: SerialTimeoutException: batch timed out after {timeout:.2f}s"
                self._fail_io(CanHackerWriteError, detail)
                raise CanHackerWriteError(detail)
            sub = msgs[start : start + max_sub]
            blobs: list[bytes] = []
            for msg in sub:
                _session_log.record_can_frame(
                    "tx",
                    bus_tag,
                    int(msg.arbitration_id),
                    bool(msg.is_extended_id),
                    bytes(msg.data),
                )
                mflags = (MF_EXTID if msg.is_extended_id else 0) | (MF_RTR if msg.is_remote_frame else 0) | MF_BLOCK_TX
                raw_id = msg.arbitration_id & (0x1FFFFFFF if msg.is_extended_id else 0x7FF)
                payload = struct.pack("<IIII", mflags, 0, raw_id, len(msg.data)) + bytes(msg.data)
                blobs.append(
                    bytes((CMD_MESSAGE, self._next_seq()))
                    + struct.pack("<HH", (self.channel_no & 0x07) << 13, len(payload))
                    + payload
                )
            try:
                self._write_serial(b"".join(blobs), sub_timeout)
            except BaseException as exc:
                _session_log.record_bus_event(
                    "tx_err",
                    bus=bus_tag,
                    extra={"batch_len": len(sub), "error": f"{type(exc).__name__}: {exc}"},
                )
                raise
            if start + max_sub < len(msgs):
                time.sleep(0.00028 * len(sub))

    def flush_tx_buffer(self) -> None:
        self.ser.flush()

    def _recv_internal(self, timeout: float | None) -> tuple[can.Message | None, bool]:
        if self._io_failure is not None or self.dropped or self._stop.is_set():
            self._check_io()
        try:
            msg = self._rx_queue.get(timeout=timeout)
        except queue.Empty:
            msg = None
        if self._io_failure is not None or self.dropped or self._stop.is_set():
            self._wake_receiver()  # hand the shutdown signal to another waiting receiver
            self._check_io()
        if msg is not None:
            _session_log.record_can_frame(
                "rx",
                getattr(self, "_trace_tag", "canhacker"),
                int(msg.arbitration_id),
                bool(msg.is_extended_id),
                bytes(msg.data),
            )
        return msg, False

    def shutdown(self) -> None:
        if self._stop.is_set():
            return
        if getattr(self, "_bus_opened", True):
            _session_log.record_bus_event("bus_close", bus=getattr(self, "_trace_tag", "canhacker"))
        if self._reader is not None and self._io_failure is None:
            with contextlib.suppress(CarBusError, can.CanError, OSError):
                self._device_close()
        self._stop.set()
        self._fail_io(can.CanOperationError, tr("can.canhacker.can_hacker_port_closed"))
        if self._reader is not None:
            self._reader.join(timeout=1.0)
            self._reader = None
        with contextlib.suppress(OSError):
            self.ser.close()
        with contextlib.suppress(Exception):
            super().shutdown()  # python-can marks the bus as shut down; without it `__del__` warns
