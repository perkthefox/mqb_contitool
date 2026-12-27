"""ISO-TP UDS (0x710/0x77A) and Factory RAM-Loader (0x6F0/0x6F1) CAN transport layer."""

from __future__ import annotations

import collections
from collections.abc import Iterator
import contextlib
import ctypes
import json
from pathlib import Path
import re
import sys
import threading
import time
from typing import Any

import can

from contitool.can.diagnostics import annotate_can_failure
from contitool.can.payloads import LOADER_SYNC, build_loader_packet
from contitool.i18n import tr
from contitool.progress import NULL_REPORTER, OperationReporter
from contitool import session_log as _session_log

P2_STAR_WAIT = 6.0  # P2*server 5.0 s + 1 s for adapter latency
# Handing one classic frame to the adapter: 0.25 ms on the wire at 500 kbit/s plus USB/TCP latency. A second is
# fifty times the worst latency we have measured, so anything slower is a fault, and waiting longer only delays
# saying so — a retry loop around an ECU reset multiplies this wait by every frame it tries.
FRAME_SEND_TIMEOUT = 1.0
BLOCK_SEND_TIMEOUT = 5.0  # a whole ISO-TP block in one adapter call, so up to 0x20 frames at once
TRANSPORT_ERRORS = (TimeoutError, can.CanError)  # the link failed — as opposed to the ECU answering "no"
# Transient hardware ISO-TP retries for idempotent 0x36 TransferData before giving up on hardware ISO-TP (#44).
HW_TRANSFER_DATA_RETRIES = 2
# Factory RAM-Loader (0x0100120E) 5-byte error frames on 0x6F1 (4-byte status + XOR checksum):
#   03 00 02 00 01 — packet receive timeout / framing abort (inter-frame gap > ~150 ms or dropped TX frame)
#   03 00 05 00 06 — unexpected frame / protocol desync (frame arrived while loader waited for 84 00 00 00 00)
LOADER_ERR_TIMEOUT = bytes.fromhex("0300020001")
LOADER_ERR_UNSYNC = bytes.fromhex("0300050006")
LOADER_ERR_FRAMES = (LOADER_ERR_TIMEOUT, LOADER_ERR_UNSYNC)


def describe_loader_error(raw: bytes) -> str | None:
    """Explain known 0x6F1 factory RAM-Loader abort frames (`0300020001` / `0300050006`), or None if unknown."""
    if not raw:
        return None
    if raw.startswith(LOADER_ERR_TIMEOUT) or LOADER_ERR_TIMEOUT in raw:
        return tr("can.transport.factory_ram_loader_aborted_packet_due_inter")
    if raw.startswith(LOADER_ERR_UNSYNC) or LOADER_ERR_UNSYNC in raw:
        return tr("can.transport.factory_ram_loader_lost_packet_sync_tx")
    return None


class UdsNegativeResponse(RuntimeError):
    """The ECU answered `7F <sid> <nrc>`: it heard the request and refused it. Never a transport failure."""

    def __init__(self, sid: int, nrc: int, resp: bytes) -> None:
        super().__init__(f"UDS negative response for 0x{sid:02X}: {resp.hex()}")
        self.sid, self.nrc, self.resp = sid, nrc, bytes(resp)


class UnexpectedUdsResponse(RuntimeError):
    """An answer arrived, but not to this request (wrong SID) — e.g. a late reply to an earlier one."""


class IsoTpConsecutiveFrameError(TimeoutError):
    """FirstFrame arrived, but a ConsecutiveFrame was dropped or arrived out of sequence."""


def is_data_reply(msg: Any, identifier: int) -> bool:
    """Local echoes, error indications and RTR frames cannot answer a diagnostic request."""
    if msg.arbitration_id != identifier:
        return False
    # python-can messages have slots for all four fields. Some injected buses
    # expose only a subset, so retain the permissive defaults for absent flags.
    if isinstance(msg, can.Message):
        return msg.is_rx and not msg.is_remote_frame and not msg.is_error_frame and msg.dlc == len(msg.data)
    return (
        getattr(msg, "is_rx", True)
        and not getattr(msg, "is_remote_frame", False)
        and not getattr(msg, "is_error_frame", False)
        and getattr(msg, "dlc", len(msg.data)) == len(msg.data)
    )


def parse_flow_control(data: bytes | bytearray, rx_id: int) -> tuple[int, int] | None:
    """Wait for CTS. Never infer unlimited transmission from a truncated FC."""
    if not data or data[0] >> 4 != 3 or data[0] == 0x31:
        return None
    if data[0] != 0x30:
        raise RuntimeError(f"ISO-TP FlowControl Overflow/Abort from 0x{rx_id:03X}: {bytes(data).hex()}")
    if not 3 <= len(data) <= 8:
        raise RuntimeError(tr("can.transport.invalid_flow_control", rx_id=f"{rx_id:03X}", dlc=len(data)))
    st_min = data[2]
    if st_min > 0x7F and not 0xF1 <= st_min <= 0xF9:
        st_min = 0x7F  # Reserved STmin values require conservative pacing.
    return data[1], st_min


def isotp_response_length(first: bytes, rx_id: int) -> int:
    """Validate a classic CAN SingleFrame or FirstFrame before acknowledging it."""
    if first and first[0] >> 4 == 0:
        size = first[0] & 0x0F
        if 1 <= size <= 7 and size < len(first) <= 8:
            return size
    elif len(first) == 8 and first[0] >> 4 == 1:
        size = ((first[0] & 0x0F) << 8) | first[1]
        if size > 7:
            return size
    raise RuntimeError(tr(
        "can.transport.invalid_first_frame", rx_id=f"{rx_id:03X}", dlc=len(first), pci=first[:2].hex() or "-",
    ))


def validate_consecutive_frame(cf: bytes, remaining: int, rx_id: int) -> None:
    # Only the last CF may be shorter. Otherwise a lost byte shifts all subsequent data.
    if not cf or cf[0] >> 4 != 2 or not (1 + min(7, remaining) <= len(cf) <= 8):
        raise RuntimeError(tr(
            "can.transport.invalid_consecutive_frame", rx_id=f"{rx_id:03X}",
            dlc=len(cf), pci=cf[:1].hex() or "-", remaining=remaining,
        ))


def _normalize_gs_usb_open_kwargs(kwargs: dict[str, Any]) -> dict[str, Any]:
    """Normalize string `channel` values (`"0"`, `""`, `"can0"`, `"bus:addr"`) to integers for `GsUsbBus`.

    `python-can`'s `GsUsbBus.__init__` assigns `index = channel` when `index/bus/address` are omitted and
    evaluates `if len(devs) <= index:`, which raises `TypeError: '<=' not supported between instances of 'int' and 'str'`
    whenever `channel` is passed as a `str`.
    """
    call_kwargs = dict(kwargs)
    raw_ch = call_kwargs.get("channel")
    port_str = "" if raw_ch is None else str(raw_ch).strip()
    if port_str.upper().startswith("COM") or port_str.startswith(("/dev/tty", "/dev/cu.")):
        raise RuntimeError(
            tr("can.transport.port_port_str_virtual_com_serial_port", port_str=port_str)
        )
    if (
        call_kwargs.get("index") is not None
        or call_kwargs.get("bus") is not None
        or call_kwargs.get("address") is not None
    ):
        return call_kwargs
    if isinstance(raw_ch, int) and not isinstance(raw_ch, bool):
        if raw_ch < 0:
            raise RuntimeError(
                tr("can.transport.invalid_gs_usb_channel_port_str_specify", port_str=str(raw_ch))
            )
        call_kwargs["channel"] = raw_ch
        call_kwargs["index"] = raw_ch
        return call_kwargs
    if not port_str:
        call_kwargs["channel"] = 0
        call_kwargs["index"] = 0
        return call_kwargs
    m_idx = re.fullmatch(r"(?:(?:can|gs_usb|usb|ch(?:annel)?):?)?(\d+)", port_str, re.IGNORECASE | re.ASCII)
    if m_idx is not None:
        idx = int(m_idx.group(1), 10)
        call_kwargs["channel"] = idx
        call_kwargs["index"] = idx
        return call_kwargs
    m_ba = re.fullmatch(r"(\d+):(\d+)", port_str, re.ASCII)
    if m_ba is not None:
        call_kwargs["channel"] = port_str
        call_kwargs["bus"] = int(m_ba.group(1), 10)
        call_kwargs["address"] = int(m_ba.group(2), 10)
        return call_kwargs
    raise RuntimeError(
        tr("can.transport.invalid_gs_usb_channel_port_str_specify", port_str=port_str)
    )


GS_USB_ECHO_DRAIN_TRIGGER = 12
GS_USB_ECHO_DRAIN_TARGET = 4


def _tune_gs_usb_bus(bus: Any) -> None:
    """Drain `gs_usb` USB Bulk IN TX-echo frames and suppress local `is_rx=False` echoes on `recv()` (#432, #455).

    `candleLight` / `gs_usb` STM32 firmware queues one `GsUsbFrame` TX echo (`msg.is_rx == False`) on USB Bulk IN `0x81`
    for every transmitted frame and shares a 64-slot `gs_host_frame` pool between Bulk OUT, Bulk IN echoes, and live
    CAN RX frames. Because `python-can`'s `GsUsbBus` only reads `0x81` inside `recv()` (and turns `timeout=0.0` into a
    1 ms blocking WinUSB read), draining ready echoes in tight batches while stashing `msg.is_rx == True` frames in
    FIFO order and filtering `is_rx == False` echoes inside `_recv_internal` keeps device pool occupancy bounded and
    prevents local TX echoes from polluting callers or trace logs.
    """
    if getattr(bus, "_contitool_gs_usb_tuned", False) or getattr(bus, "gs_usb", None) is None:
        return
    orig_send = getattr(bus, "send", None)
    orig_recv_internal = getattr(bus, "_recv_internal", None)
    if not callable(orig_send) or not callable(orig_recv_internal):
        return

    rx_lock = threading.Lock()
    tx_lock = threading.Lock()
    echo_lock = threading.Lock()
    rx_stash: collections.deque[Any] = collections.deque(maxlen=4096)
    pending_echoes = 0

    def _drain_ready_echoes_locked() -> None:
        nonlocal pending_echoes
        max_polls = 128
        polls = 0
        while polls < max_polls:
            with echo_lock:
                if pending_echoes <= GS_USB_ECHO_DRAIN_TARGET:
                    break
            polls += 1
            msg, _filtered = orig_recv_internal(0.001)
            if msg is None:
                # Frames may still be queued on the 500 kbit/s CAN wire; keep pending_echoes intact (#456).
                break
            if not getattr(msg, "is_rx", True):
                with echo_lock:
                    if pending_echoes > 0:
                        pending_echoes -= 1
            else:
                rx_stash.append(msg)

    def _tuned_send(msg: Any, *args: Any, **kwargs: Any) -> Any:
        nonlocal pending_echoes
        with tx_lock:
            res = orig_send(msg, *args, **kwargs)
            with echo_lock:
                pending_echoes += 1
                need_drain = pending_echoes >= GS_USB_ECHO_DRAIN_TRIGGER
        if need_drain and rx_lock.acquire(blocking=False):
            try:
                _drain_ready_echoes_locked()
            finally:
                rx_lock.release()
        return res

    def _tuned_recv_internal(timeout: float | None) -> tuple[Any, bool]:
        nonlocal pending_echoes
        has_deadline = timeout is not None and timeout > 0
        deadline = (time.monotonic() + float(timeout)) if has_deadline else 0.0
        with rx_lock:
            if rx_stash:
                return rx_stash.popleft(), False
            echo_budget = 512
            while echo_budget > 0:
                rem = max(0.001, deadline - time.monotonic()) if has_deadline else 0.0
                msg, filtered = orig_recv_internal(rem)
                if msg is None:
                    return None, filtered
                if not getattr(msg, "is_rx", True):
                    with echo_lock:
                        if pending_echoes > 0:
                            pending_echoes -= 1
                    echo_budget -= 1
                    if has_deadline and time.monotonic() >= deadline:
                        return None, filtered
                    continue
                return msg, filtered
            return None, False

    bus.send = _tuned_send
    bus._recv_internal = _tuned_recv_internal
    bus._gs_usb_has_stashed_rx = lambda: bool(rx_stash)
    bus._contitool_gs_usb_tuned = True


def _validate_and_open_can_bus(kwargs: dict[str, Any]) -> Any:
    """Open `can.interface.Bus(**kwargs)` with clear diagnostics for SLCAN vs gs_usb port/driver mismatches (#55)."""
    interface = str(kwargs.get("interface") or "")
    port_str = str(kwargs.get("channel") or "").strip()
    if interface == "gs_usb":
        from contitool.can.ports import ensure_libusb_backend

        ensure_libusb_backend()
    call_kwargs = _normalize_gs_usb_open_kwargs(kwargs) if interface == "gs_usb" else kwargs
    try:
        bus = can.interface.Bus(**call_kwargs)
    except (ModuleNotFoundError, ImportError) as exc:
        if interface == "gs_usb" or "usb" in str(exc).lower():
            raise RuntimeError(
                tr("can.transport.interface_gs_usb_candlelight_requires_pyusb_libusb", exc=exc)
            ) from exc
        raise
    except ValueError as exc:
        if interface == "gs_usb" and port_str and not port_str.isdigit():
            raise RuntimeError(
                tr("can.transport.invalid_gs_usb_channel_port_str_specify", port_str=port_str)
            ) from exc
        raise
    except Exception as exc:
        if interface == "gs_usb" and exc.__class__.__name__ == "NoBackendError":
            raise RuntimeError(
                tr("can.transport.interface_gs_usb_candlelight_requires_pyusb_libusb", exc=exc)
            ) from exc
        raise
    if interface == "gs_usb":
        _tune_gs_usb_bus(bus)
    return _session_log.attach_bus_trace(
        bus,
        f"{interface or 'can'}:{port_str or 'default'}",
        extra={"bitrate": call_kwargs.get("bitrate")},
    )


def shutdown_owned_bus(bus: Any, interface: str) -> None:
    """Release even when the previous scan still references the closed link (#362)."""
    device = None
    if interface == "gs_usb":
        # python-can 4.6.1 stops the CAN controller but retains its original PyUSB device.
        device = getattr(getattr(bus, "gs_usb", None), "gs_usb", None)
    try:
        bus.shutdown()
    finally:
        if device is not None:
            from usb.util import dispose_resources

            dispose_resources(device)


ECHO_BYTES = {0x22: 2, 0x2E: 2, 0x31: 3, 0x36: 1}  # DID, DID, sub-function + routine id, block sequence counter


def positive_prefix(req: bytes) -> bytes:
    """What a positive answer to `req` starts with: SID + 0x40 and the bytes it echoes back.

    The adapters' own ISO-TP paths match on this, as ODIS does on the same VCI (its flash, PDUAPI_VW_#48:
    `76 <seq>`, `71 01 FF 00`, `6E F1 5A`, `62 <DID>`), so a late answer to an earlier request — a `76` for the
    previous block — is never taken for this one. Multi-DID `0x22` requests (`len(req) != 3`) may omit
    unsupported leading DIDs and match only on `0x62`."""
    if req[0] == 0x22 and len(req) != 3:
        return b"\x62"
    return bytes([(req[0] + 0x40) & 0xFF]) + bytes(req[1 : 1 + ECHO_BYTES.get(req[0], 0)])


def _checked_response(
    req_sid: int,
    resp: bytes,
    expected_sid: int | None,
    req: bytes | None = None,
) -> bytes:
    if len(resp) >= 3 and resp[0] == 0x7F and resp[1] == req_sid:
        raise UdsNegativeResponse(req_sid, resp[2], resp)
    if resp and resp[0] == 0x7F:  # a refusal, but of some other request
        raise UnexpectedUdsResponse(f"Unexpected UDS response for 0x{req_sid:02X}: {resp.hex()}")
    if expected_sid is not None and (not resp or resp[0] != expected_sid):
        raise UnexpectedUdsResponse(
            f"Unexpected UDS response for 0x{req_sid:02X} (expected 0x{expected_sid:02X}): {resp.hex()}"
        )
    if req and (expected_sid is None or expected_sid == ((req_sid + 0x40) & 0xFF)):
        want = positive_prefix(req)
        if not resp.startswith(want):
            raise UnexpectedUdsResponse(
                f"Unexpected UDS response prefix for {req[:4].hex()} (expected {want.hex()}): {resp.hex()}"
            )
    return resp

_win_timer_lock = threading.Lock()
_win_timer_refs = 0


def _acquire_win_timer() -> bool:
    """Request 1 ms OS timer resolution on Windows so sub-millisecond CAN polls do not quantize to 15.6 ms."""
    global _win_timer_refs
    if sys.platform != "win32":
        return False
    with _win_timer_lock:
        if _win_timer_refs == 0:
            try:
                ctypes.windll.winmm.timeBeginPeriod(1)  # type: ignore[attr-defined]
            except Exception:
                return False
        _win_timer_refs += 1
        return True


def _release_win_timer() -> None:
    global _win_timer_refs
    if sys.platform != "win32":
        return
    with _win_timer_lock:
        if _win_timer_refs > 0:
            _win_timer_refs -= 1
            if _win_timer_refs == 0:
                try:
                    ctypes.windll.winmm.timeEndPeriod(1)  # type: ignore[attr-defined]
                except Exception:
                    pass


SLCAN_RX_BUFFER = 262_144  # 256 KB (>11,900 SLCAN frames = >93 KB of flash): keeps Windows usbser.sys from NAKing Bulk IN
SLCAN_TX_BUFFER = 65_536


def _pop_slcan_line(buf: bytearray) -> str | None:
    """Pop one complete `\\r`- or `\\x07`-terminated SLCAN line from `buf`, leaving any partial tail intact."""
    cr = buf.find(13)  # b"\r" (_OK / frame terminator)
    # A BEL after this CR belongs to a later line. Scanning the entire remaining
    # USB burst for every frame makes processing a clean SLCAN stream quadratic.
    bel = buf.find(7, 0, cr) if cr >= 0 else buf.find(7)
    if cr < 0 and bel < 0:
        return None
    cut = cr if bel < 0 else bel
    line = bytes(buf[: cut + 1]).decode("ascii", errors="replace")
    del buf[: cut + 1]
    return line


def _is_stm32_legacy_vcp(ser: Any) -> bool:
    """True for `0483:5740` / ST `stmcdc.sys` VCP ports where Win32 `SetupComm(>= 64 KiB)` corrupts the ring buffer (#RC27)."""
    port_name = getattr(ser, "port", None)
    if not isinstance(port_name, str) or not port_name:
        return False
    with contextlib.suppress(Exception):
        from serial.tools import list_ports

        target = port_name.strip().lower()
        for info in list_ports.comports():
            if (info.device or "").strip().lower() == target:
                if (info.vid, info.pid) == (0x0483, 0x5740):
                    return True
                meta = f"{info.description or ''} {info.manufacturer or ''}".lower()
                if "stmicroelectronics" in meta:
                    return True
    return False


def _tune_slcan_bus(bus: Any) -> None:
    """Replace python-can's byte-by-byte `serialPortOrig.read(1)` loop and enlarge Windows `usbser.sys` RX FIFO.

    `python-can`'s `slcanBus._read` calls `serialPortOrig.read(1)` once per ASCII byte — 22 Win32 overlapped `ReadFile`
    + `ClearCommError` + `GetOverlappedResult` kernel calls per 8-byte CAN frame (~70,000 IRPs/s during a 500 kbit/s
    RAM-Loader stream), capping Windows throughput around ~1,530 fps (~30 KB of a 64 KB block) and overflowing
    `usbser.sys`'s default 4 KB RX buffer even on a native USB-CDC CANable (`0x16D0:0x117E`). Reading `in_waiting`
    bytes in one bulk `ReadFile` and enlarging `SetupComm` to 256 KB (except on ST `0483:5740` `stmcdc.sys` where
    `SetupComm >= 64 KiB` breaks the VCP driver) cuts Win32 syscalls >100x so 64 KB bursts arrive with zero frame loss.
    """
    ser = getattr(bus, "serialPortOrig", None)
    buf = getattr(bus, "_buffer", None)
    if ser is None or not callable(getattr(ser, "read", None)) or not isinstance(buf, bytearray):
        return
    set_buf = getattr(ser, "set_buffer_size", None)
    if callable(set_buf) and not _is_stm32_legacy_vcp(ser):
        with contextlib.suppress(Exception):
            set_buf(rx_size=SLCAN_RX_BUFFER, tx_size=SLCAN_TX_BUFFER)

    from can.interfaces.slcan import error_check
    term = getattr(bus, "LINE_TERMINATOR", b"\r")
    rx_lock = threading.Lock()
    tx_lock = threading.Lock()
    bus._slcan_rx_lock = rx_lock
    bus._slcan_tx_lock = tx_lock
    bus._slcan_bel_count = 0
    last_rx_byte = 13

    def _extend_rx_buf(chunk: bytes) -> None:
        nonlocal last_rx_byte
        if not chunk:
            return
        # Count standalone BEL (0x07) NACKs emitted by SLCAN when all hardware TX mailboxes are full.
        prev = last_rx_byte
        bel_hits = 0
        for b in chunk:
            if b == 7 and prev in (13, 7):
                bel_hits += 1
            prev = b
        last_rx_byte = prev
        if bel_hits:
            bus._slcan_bel_count = int(getattr(bus, "_slcan_bel_count", 0)) + bel_hits
        buf.extend(chunk)

    def _poll_rx_nonblocking() -> int:
        if not rx_lock.acquire(blocking=False):
            return 0
        try:
            waiting = getattr(ser, "in_waiting", 0)
            if isinstance(waiting, int) and waiting > 0:
                chunk = ser.read(waiting)
                _extend_rx_buf(chunk)
                return len(chunk)
            return 0
        finally:
            rx_lock.release()

    bus._slcan_poll_rx = _poll_rx_nonblocking

    # Clear latched Lawicel CAN RX FIFO / Data Overrun flags (`F\r`) and purge startup ACKs on real serial ports.
    if isinstance(getattr(ser, "port", None), str) and ser.port and callable(getattr(ser, "reset_input_buffer", None)):
        with tx_lock, rx_lock, contextlib.suppress(Exception):
            if not getattr(bus, "_listen_only", False) and callable(getattr(ser, "write", None)):
                ser.write(b"F" + term)
                time.sleep(0.01)
            ser.reset_input_buffer()
            buf.clear()
            bus._slcan_bel_count = 0
            last_rx_byte = 13

    def _bulk_read(timeout: float | None) -> str | None:
        with rx_lock:
            line = _pop_slcan_line(buf)
            if line is not None:
                return line
            deadline = None if timeout is None else (time.monotonic() + max(0.0, timeout))
            with error_check("Could not read from serial device"):
                while True:
                    waiting = ser.in_waiting
                    chunk = ser.read(waiting if waiting > 0 else 1)
                    if chunk:
                        _extend_rx_buf(chunk)
                        if waiting == 0:
                            more = ser.in_waiting
                            if more > 0:
                                _extend_rx_buf(ser.read(more))
                        line = _pop_slcan_line(buf)
                        if line is not None:
                            return line
                    if deadline is not None and time.monotonic() >= deadline:
                        return None

    bus._read = _bulk_read

    # Avoid pyserial's Windows `flush()` (`while out_waiting: sleep(0.05)`) which stalls back-to-back TX for 50 ms
    # whenever usbser.sys has a packet in flight; overlapped `ser.write()` already waits for WriteFile completion.
    # Opportunistically drain pending RX bytes into `buf` during single-threaded TX bursts ONLY when no reader thread
    # holds `rx_lock` (`blocking=False`): pyserial's `serialwin32.Serial.read` shares a single Win32 `OVERLAPPED`
    # struct (`_overlapped_read`) without locking, so concurrent `ser.read()` calls from `fpke-keepalive` and a reader
    # thread corrupt `OVERLAPPED.InternalHigh` / heap buffers (`0xC0000374` / `0xC0000005`) and drop SLCAN frames.
    if callable(getattr(ser, "write", None)):
        with contextlib.suppress(Exception):
            if getattr(ser, "write_timeout", None) is None:
                ser.write_timeout = FRAME_SEND_TIMEOUT

        def _direct_write(string: str) -> None:
            raw = string.encode("ascii") + term
            with tx_lock, error_check("Could not write to serial device"):
                _poll_rx_nonblocking()
                written = ser.write(raw)
                _poll_rx_nonblocking()
            if isinstance(written, int) and written != len(raw):
                err = can.CanOperationError(f"Incomplete SLCAN serial write ({written}/{len(raw)} B)")
                err.delivery_uncertain = True  # type: ignore[attr-defined]
                raise err

        bus._write = _direct_write

    # Guard python-can's `slcanBus._recv_internal` against BEL-aborted lines (`\x07`, e.g. `bad\x07` or `T1BFD8\x07`),
    # corrupted hex digits, and truncated payloads (`len(data) != dlc`), discarding the corrupt single frame instead
    # of crashing an entire flash backup with an uncaught ValueError / IndexError.
    orig_recv_internal = getattr(bus, "_recv_internal", None)
    line_queue = getattr(bus, "_queue", None)
    if callable(orig_recv_internal) and line_queue is not None and callable(getattr(line_queue, "qsize", None)):

        def _safe_recv_internal(timeout: float | None) -> tuple[Any, bool]:
            string = line_queue.get_nowait() if line_queue.qsize() else bus._read(timeout)
            if not string or not string.endswith("\r"):
                return None, False
            line_queue.put_nowait(string)
            try:
                msg, filtered = orig_recv_internal(0.0)
            except (ValueError, IndexError, KeyError):
                return None, False
            if msg is not None and not getattr(msg, "is_remote_frame", False) and len(msg.data) != msg.dlc:
                return None, False
            return msg, filtered

        bus._recv_internal = _safe_recv_internal


# D-PDU: echoes kept on the bus between two trace writes, and `tx_echo` lines per link at most.
ECHO_TRACE_QUEUE = 512
ECHO_TRACE_LIMIT = 400


class J533CanLink:
    """Clean, logged CAN bus link for Continental J533 Diagnosis CAN (500 kbit/s)."""

    UDS_TX_ID = 0x710
    UDS_RX_ID = 0x77A
    UDS_FC_PAD = 0x00
    LOADER_TX_ID = 0x6F0
    LOADER_RX_ID = 0x6F1
    _untagged_read_interrupted = False
    _rx_trace_suspended = 0

    @contextlib.contextmanager
    def _untagged_read(self) -> Iterator[None]:
        """A quick drain on the same link cannot detect replies still in transit."""
        if self._untagged_read_interrupted:
            raise can.CanOperationError(tr("can.transport.read_session_interrupted"))
        try:
            yield
        except TRANSPORT_ERRORS:
            self._untagged_read_interrupted = True
            raise

    def __init__(
        self,
        port: str,
        *,
        interface: str = "slcan",
        bitrate: int = 500_000,
        tty_baudrate: int = 115_200,
        listen_only: bool = False,
        log_path: Path | None = None,
        bus: Any | None = None,
    ) -> None:
        self.port = port
        self.interface = interface
        self.tx_frames = 0
        self.rx_frames = 0
        self._hw_uds = False
        self._timer_held = False
        self._log_file = None
        self._borrowed: Any = None  # a kept-open bus this link only borrows, handed back in close()
        self.bus: Any = None
        self._owns_bus = False
        self._echo_lines = 0
        self._echo_owner = False
        self.on_hw_fallback: Any = None  # called with a short reason when hardware ISO-TP gives way to software
        self._recycle_held = 0  # >0 inside a window where no TX link reopen may pause the stream
        self._rx_trace_suspended = 0  # >0 while streaming 200k 0x6F1 memory frames so json.dumps never starves RX
        if log_path is not None:
            log_path.parent.mkdir(parents=True, exist_ok=True)
            self._log_file = log_path.open("a", encoding="utf-8", buffering=1)

        try:
            if bus is not None:
                self.bus = bus
                self._owns_bus = False
            else:
                from contitool.can.fpke import close_active_fpke_link

                close_active_fpke_link()
                if interface == "dpdu":
                    from contitool.can import dpdu

                    # Kept open between operations: reopening re-rolls which D-PDU module the driver hands out.
                    self._borrowed = dpdu.open_session(port or "", bitrate)
                    self.bus = self._borrowed
                    self._owns_bus = False
                elif interface == "j2534":
                    from contitool.can.j2534 import J2534Bus

                    self.bus = J2534Bus(port, bitrate)
                    self._owns_bus = True
                elif interface == "canhacker":
                    from contitool.can.canhacker import CanHackerBus

                    self.bus = CanHackerBus(port or "", bitrate)
                    self._owns_bus = True
                else:
                    import can

                    kwargs: dict[str, Any] = {
                        "interface": interface,
                        "channel": port,
                        "bitrate": bitrate,
                        "timeout": 0.1,
                    }
                    if interface == "slcan":
                        kwargs["tty_baudrate"] = tty_baudrate
                        kwargs["listen_only"] = listen_only
                    self.bus = _validate_and_open_can_bus(kwargs)
                    self._owns_bus = True
                    if interface == "slcan":
                        _tune_slcan_bus(self.bus)
            self._timer_held = _acquire_win_timer()
            # D-PDU: what the VCI echoes back for the frames we send, so the trace shows what it put on the bus.
            self._echo_owner = self._log_file is not None and "echo_trace" in getattr(self.bus, "__dict__", {})
            if self._echo_owner:
                self.bus.echo_trace = collections.deque(maxlen=ECHO_TRACE_QUEUE)
            self._attached_bus_trace = False
            self._link_open_logged = False
            if (
                bus is not None
                and _session_log.active_session() is not None
                and not getattr(self.bus, "_contitool_native_trace", False)
                and not getattr(self.bus, "_contitool_session_traced", False)
            ):
                _session_log.attach_bus_trace(
                    self.bus,
                    f"{interface or 'bus'}:{port or 'injected'}",
                    emit_open=False,
                )
                self._attached_bus_trace = bool(getattr(self.bus, "_contitool_session_traced", False))
            self._link_open_logged = True
            _session_log.record_bus_event(
                "link_open",
                bus=getattr(self.bus, "_trace_tag", f"{interface}:{port}"),
                extra={
                    "link": type(self).__name__,
                    "tx_id": f"0x{self.UDS_TX_ID:03X}",
                    "rx_id": f"0x{self.UDS_RX_ID:03X}",
                },
            )
        except BaseException:
            self.close()
            raise

    def _flush_echoes(self) -> None:
        """Write the VCI's echoes into `can.jsonl` as `tx_echo` lines (diagnostics, capped per link).

        Full 8-byte frames to 0x710 and 0x6F0 are skipped. What stays is short frames (the loader sync) and frames
        the VCI sent on its own, such as the `0x700 02 3E 80` of each CAN1 start."""
        echoes = getattr(self.bus, "echo_trace", None) if self._echo_owner else None
        if echoes is None or self._log_file is None:
            return
        while echoes:
            try:
                at, raw, flags = echoes.popleft()
            except IndexError:
                return
            arb_id = int.from_bytes(raw[:4], "big") & 0x1FFFFFFF if len(raw) >= 4 else None
            payload = raw[4:] if len(raw) >= 4 else raw
            if arb_id in (self.UDS_TX_ID, self.LOADER_TX_ID) and len(payload) == 8:
                continue
            if self._echo_lines >= ECHO_TRACE_LIMIT:
                continue
            self._echo_lines += 1
            self._log_file.write(
                json.dumps(
                    {
                        "time": at,
                        "direction": "tx_echo",
                        "id": f"0x{arb_id:x}" if arb_id is not None else None,
                        "dlc": len(payload),
                        "data": payload.hex(),
                        "flags": flags.hex(),
                    }
                )
                + "\n"
            )

    def close(self) -> None:
        if getattr(self, "_link_open_logged", False) and not getattr(self, "_link_close_logged", False):
            self._link_close_logged = True
            _session_log.record_bus_event(
                "link_close",
                bus=getattr(getattr(self, "bus", None), "_trace_tag", f"{getattr(self, 'interface', '')}:{getattr(self, 'port', '')}"),
                extra={"link": type(self).__name__, "tx_frames": getattr(self, "tx_frames", 0), "rx_frames": getattr(self, "rx_frames", 0)},
            )
        if getattr(self, "_attached_bus_trace", False) and getattr(self, "bus", None) is not None:
            _session_log.detach_bus_trace(self.bus)
            self._attached_bus_trace = False
        if getattr(self, "_echo_owner", False):
            try:
                self._flush_echoes()
            except Exception:
                pass
            try:
                self.bus.echo_trace = None
            except Exception:
                pass
            self._echo_owner = False
        if getattr(self, "_timer_held", False):
            _release_win_timer()
            self._timer_held = False
        if getattr(self, "_owns_bus", False) and getattr(self, "bus", None) is not None:
            try:
                shutdown_owned_bus(self.bus, self.interface)
            except Exception:
                pass
            self._owns_bus = False
        if getattr(self, "_borrowed", None) is not None:
            from contitool.can import dpdu

            dpdu.release_session(self._borrowed)
            self._borrowed = None
        if self._log_file is not None:
            try:
                self._log_file.close()
            except Exception:
                pass
            self._log_file = None

    def __enter__(self) -> J533CanLink:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        annotate_can_failure(exc, self)
        self.close()

    def _write_trace(self, direction: str, arb_id: int, dlc: int, data: bytes) -> None:
        if getattr(self, "_echo_owner", False):
            self._flush_echoes()
        if self._log_file is not None and not (direction == "rx" and self._rx_trace_suspended):
            self._log_file.write(
                json.dumps(
                    {
                        "time": time.time(),
                        "direction": direction,
                        "id": f"0x{arb_id:x}",
                        "dlc": dlc,
                        "data": data.hex(),
                    }
                )
                + "\n"
            )

    @contextlib.contextmanager
    def suspend_rx_trace(self) -> Iterator[None]:
        """Skip per-frame JSONL writes during 200k-frame memory streams so disk I/O / GIL never starves VCI RX (#28)."""
        bus_tag = getattr(
            getattr(self, "bus", None),
            "_trace_tag",
            f"{getattr(self, 'interface', '')}:{getattr(self, 'port', '')}",
        )
        self._rx_trace_suspended += 1
        _session_log.push_can_trace_suspend(reason="rx_stream", bus=bus_tag)
        try:
            yield
        finally:
            self._rx_trace_suspended -= 1
            _session_log.pop_can_trace_suspend(bus=bus_tag)

    def write_stream_summary(self, address: int, expected: int, received: int, frames: int) -> None:
        """Record one compact summary line in `can.jsonl` for a streamed `0x6F1` memory burst."""
        _session_log.record_bus_event(
            "rx_stream_summary",
            bus=getattr(
                getattr(self, "bus", None),
                "_trace_tag",
                f"{getattr(self, 'interface', '')}:{getattr(self, 'port', '')}",
            ),
            extra={
                "id": f"0x{self.LOADER_RX_ID:03X}",
                "address": f"0x{address:08X}",
                "expected_bytes": expected,
                "received_bytes": received,
                "frames": frames,
            },
        )
        if self._log_file is not None:
            self._log_file.write(
                json.dumps(
                    {
                        "time": time.time(),
                        "direction": "rx_stream",
                        "id": f"0x{self.LOADER_RX_ID:x}",
                        "address": f"0x{address:08x}",
                        "expected_bytes": expected,
                        "received_bytes": received,
                        "frames": frames,
                    }
                )
                + "\n"
            )

    def drain_rx(self, max_frames: int = 64, *, quick: bool = False, max_time: float | None = None) -> int:
        """Drain any stale buffered frames before starting a fresh handshake.

        `quick`: return at once when an slcan port has nothing waiting. python-can's slcan answers recv(timeout=0)
        only after one read at the serial port's own timeout (0.1 s) then; before every UDS request that was 0.1 s
        per `36` block (3.9 KB/s). The RAM-loader packets keep that read: their pacing on slcan was verified with it.
        Both frame count (`max_frames`) and wall-clock time (`max_time`) bound the loop on busy vehicle buses."""
        def _waiting(ser: Any) -> int:
            try:
                return int(ser.in_waiting)
            except can.CanError:
                raise
            except Exception as exc:
                raise can.CanOperationError(f"Could not inspect serial input queue: {exc}") from exc

        slcan_port = getattr(self.bus, "serialPortOrig", None)
        port = slcan_port if quick else None
        parsed = getattr(self.bus, "_queue", None)  # slcan: lines already read from the port
        raw_buf = getattr(self.bus, "_buffer", None)
        drained = 0
        polls = 0
        overflows = 0
        max_polls = max_frames * 4 + 256
        time_cap = (0.25 if quick else 1.0) if max_time is None else max(0.0, float(max_time))
        deadline = time.monotonic() + time_cap
        while drained < max_frames and polls < max_polls:
            if polls > 0 and time.monotonic() >= deadline:
                break
            polls += 1
            has_buf_line = isinstance(raw_buf, bytearray) and (13 in raw_buf or 7 in raw_buf)
            if port is not None and not _waiting(port) and not (parsed and parsed.qsize()) and not has_buf_line:
                break
            try:
                msg = self.bus.recv(timeout=0.0)
            except can.CanOperationError as exc:
                from contitool.can.dpdu import FrameError
                from contitool.can.j2534 import J2534BufferOverflowError

                if not isinstance(exc, (FrameError, J2534BufferOverflowError)):
                    raise
                if isinstance(exc, J2534BufferOverflowError):
                    clear_rx = getattr(self.bus, "clear_rx_buffer", None)
                    if callable(clear_rx):
                        clear_rx()
                    overflows += 1
                    drained += 1
                    if overflows >= 8:
                        break
                    continue
                drained += 1
                continue  # a result of the stale stream the bus could not interpret: thrown away with the rest
            if msg is None:
                still_queued = (
                    (isinstance(raw_buf, bytearray) and (13 in raw_buf or 7 in raw_buf))
                    or bool(parsed and parsed.qsize())
                    or (slcan_port is not None and callable(getattr(slcan_port, "read", None)) and _waiting(slcan_port) > 0)
                )
                if still_queued:
                    continue  # e.g. an slcan TX ack (`z\r` / `\r`) sat ahead of buffered or waiting RX frames
                break
            raw = bytes(msg.data)
            self.rx_frames += 1
            drained += 1
            if drained <= 32:
                self._write_trace("rx", msg.arbitration_id, msg.dlc, raw)
        return drained

    def drain_until_quiet(
        self,
        identifier: int | None = None,
        *,
        quiet_window: float = 0.08,
        max_wait: float = 2.5,
    ) -> int:
        """Drain frames until `identifier` (or the whole bus) stays silent for `quiet_window` seconds."""
        deadline = time.monotonic() + max_wait
        quiet_since = time.monotonic()
        discarded = 0
        while time.monotonic() < deadline:
            rem_quiet = quiet_window - (time.monotonic() - quiet_since)
            if rem_quiet <= 0:
                break
            wait = min(0.02, max(0.002, rem_quiet), max(0.001, deadline - time.monotonic()))
            try:
                msg = self.bus.recv(timeout=wait)
            except can.CanOperationError as exc:
                from contitool.can.dpdu import FrameError
                from contitool.can.j2534 import J2534BufferOverflowError

                if not isinstance(exc, (FrameError, J2534BufferOverflowError)):
                    raise
                if isinstance(exc, J2534BufferOverflowError):
                    clear_rx = getattr(self.bus, "clear_rx_buffer", None)
                    if callable(clear_rx):
                        clear_rx()
                    time.sleep(0.01)
                discarded += 1
                quiet_since = time.monotonic()
                continue
            if msg is None:
                continue
            self.rx_frames += 1
            if identifier is None or msg.arbitration_id == identifier:
                discarded += 1
                quiet_since = time.monotonic()
        return discarded

    def send_frame(self, identifier: int, data: bytes | bytearray, pad: int | None = None) -> None:
        import can

        raw = bytes(data)
        if pad is not None and len(raw) < 8:
            raw += bytes([pad]) * (8 - len(raw))
        message = can.Message(arbitration_id=identifier, data=raw, is_extended_id=bool(identifier > 0x7FF))
        self._write_trace("tx", identifier, message.dlc, raw)
        self.bus.send(message, timeout=FRAME_SEND_TIMEOUT)
        self.tx_frames += 1

    def receive_frame(self, identifier: int | None = None, timeout: float = 2.0) -> Any:
        deadline = time.monotonic() + timeout
        remaining = timeout
        while remaining > 0:
            msg = self.bus.recv(timeout=0.1 if remaining >= 0.1 else max(0.005, remaining))
            if msg is not None:
                self.rx_frames += 1
                if self._log_file is not None:
                    if not self._rx_trace_suspended:
                        raw = bytes(msg.data)
                        self._write_trace("rx", msg.arbitration_id, getattr(msg, "dlc", len(raw)), raw)
                    elif self._echo_owner:
                        self._flush_echoes()
                if identifier is None or (
                    is_data_reply(msg, identifier)
                    and (identifier > 0x7FF or not getattr(msg, "is_extended_id", False))
                ):
                    return msg
            # Only a miss needs another clock read. Background traffic never resets the deadline.
            remaining = deadline - time.monotonic()
        target = f"0x{identifier:X}" if identifier is not None else "any ID"
        raise TimeoutError(f"No CAN frame from {target} within {timeout:.1f}s")

    def receive_flow_control(self, timeout: float = 2.0) -> tuple[int, int]:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            msg = self.receive_frame(self.UDS_RX_ID, timeout=max(0.05, deadline - time.monotonic()))
            fc = parse_flow_control(msg.data, self.UDS_RX_ID)
            if fc is not None:
                return fc
        raise TimeoutError(f"Timed out waiting for ISO-TP FlowControl from 0x{self.UDS_RX_ID:03X}")

    @staticmethod
    def _st_min_seconds(st_min: int) -> float:
        if 0x01 <= st_min <= 0x7F:
            return st_min / 1000.0
        if 0xF1 <= st_min <= 0xF9:
            return (st_min - 0xF0) / 10_000.0
        return 0.0

    def _maybe_recycle_tx(self) -> None:
        """Let the bus reopen a worn-out TX link, but only here: between whole requests or packets.

        Reopening costs a stop-communication wait plus several adapter round trips. In the middle of
        an ISO-TP block or a RAM-loader packet that gap outlives the receiver's tolerance, so the
        bus never recycles on its own - it waits to be asked at a boundary like this one.
        """
        if self._recycle_held:
            return
        recycle = getattr(self.bus, "maybe_recycle_tx", None)
        if callable(recycle):
            recycle()

    @contextlib.contextmanager
    def no_link_recycle(self) -> Iterator[None]:
        """A window where even a short pause breaks the protocol — the RAM-loader entry from `27 11` to the beacon.
        A reopen that falls due inside it waits for the next boundary after it."""
        self._recycle_held += 1
        try:
            yield
        finally:
            self._recycle_held -= 1

    def send_uds(self, uds_payload: bytes) -> None:
        """Send pure UDS service payload `[SID, ...]` using exact SingleFrame / MultiFrame framing."""
        payload = bytes(uds_payload)
        if not payload:
            raise ValueError("Empty UDS payload")
        length = len(payload)
        if length > 4095:
            raise ValueError(tr("can.transport.payload_too_large", length=length))
        self._maybe_recycle_tx()
        if length <= 7:
            self.send_frame(self.UDS_TX_ID, bytes([length]) + payload, pad=0xAA)
            return
        self.send_frame(
            self.UDS_TX_ID,
            bytes([0x10 | (length >> 8), length & 0xFF]) + payload[:6],
        )
        is_paced_raw_bus = (
            getattr(self.bus, "serialPortOrig", None) is not None
            or bool(getattr(self.bus, "_contitool_gs_usb_tuned", False))
            or getattr(self.bus, "gs_usb", None) is not None
        )
        block_size, st_min = self.receive_flow_control()
        if st_min == 0 and is_paced_raw_bus:
            # Give ECU periodic CAN-TP TX confirmation time to arm RX for CF #1 after queuing FC (#456).
            time.sleep(0.00045)
        seq = 1
        offset = 6
        sent = 0
        delay = self._st_min_seconds(st_min)
        while offset < length:
            if delay == 0 and hasattr(self.bus, "send_batch"):
                limit = block_size or ((length - offset + 6) // 7)
                batch: list[Any] = []
                while offset < length and len(batch) < limit:
                    chunk = payload[offset : offset + 7]
                    raw = bytes([0x20 | seq]) + chunk
                    if len(raw) < 8:
                        raw += b"\x00" * (8 - len(raw))
                    msg = can.Message(
                        arbitration_id=self.UDS_TX_ID,
                        data=raw,
                        is_extended_id=bool(self.UDS_TX_ID > 0x7FF),
                    )
                    self._write_trace("tx", self.UDS_TX_ID, msg.dlc, raw)
                    batch.append(msg)
                    seq = (seq + 1) & 0x0F
                    offset += len(chunk)
                    sent += 1
                self.bus.send_batch(batch, timeout=BLOCK_SEND_TIMEOUT)
                self.tx_frames += len(batch)
            else:
                chunk = payload[offset : offset + 7]
                self.send_frame(self.UDS_TX_ID, bytes([0x20 | seq]) + chunk, pad=0x00)
                seq = (seq + 1) & 0x0F
                offset += len(chunk)
                sent += 1
                eff_delay = delay if delay > 0 else (0.00035 if is_paced_raw_bus else 0.0)
                if eff_delay > 0 and offset < length:
                    time.sleep(eff_delay)
            if block_size and sent == block_size and offset < length:
                block_size, st_min = self.receive_flow_control()
                if st_min == 0 and is_paced_raw_bus:
                    time.sleep(0.00045)
                sent = 0  # BS applies to this block only. The sequence number spans the whole PDU.
                delay = self._st_min_seconds(st_min)

    def receive_uds(self, timeout: float = 2.0, *, fc_pad: int | None = None) -> bytes:
        first = self.receive_frame(self.UDS_RX_ID, timeout=timeout)
        raw0 = bytes(first.data)
        length = isotp_response_length(raw0, self.UDS_RX_ID)
        if length <= 7:
            return raw0[1 : 1 + length]
        output = bytearray(raw0[2:])
        pad = self.UDS_FC_PAD if fc_pad is None else fc_pad
        st_min = 0x01 if (length > 64 and getattr(self.bus, "serialPortOrig", None) is not None) else 0x00
        self.send_frame(self.UDS_TX_ID, bytes([0x30, 0x00, st_min]), pad=pad)
        expected_seq = 1
        while len(output) < length:
            try:
                msg = self.receive_frame(self.UDS_RX_ID, timeout=timeout)
            except TimeoutError as exc:
                raise IsoTpConsecutiveFrameError(
                    f"ISO-TP ConsecutiveFrame timeout after {len(output)}/{length} bytes on 0x{self.UDS_RX_ID:03X} "
                    f"(expected CF seq 0x{expected_seq:X})"
                ) from exc
            cf = bytes(msg.data)
            validate_consecutive_frame(cf, length - len(output), self.UDS_RX_ID)
            seq = cf[0] & 0x0F
            if seq != expected_seq:
                raise IsoTpConsecutiveFrameError(
                    f"Dropped ISO-TP ConsecutiveFrame on 0x{self.UDS_RX_ID:03X}: "
                    f"expected seq 0x{expected_seq:X}, got 0x{seq:X} ({len(output)}/{length} bytes)"
                )
            expected_seq = (expected_seq + 1) & 0x0F
            output.extend(cf[1:])
        return bytes(output[:length])

    @contextlib.contextmanager
    def uds_session(self) -> Iterator[bool]:
        """Use hardware ISO-TP (D-PDU ISO_15765 / J2534 ISO15765) for bulk UDS when the adapter supports it."""
        if self._hw_uds:
            yield True
            return
        bus_ctx = getattr(self.bus, "uds_session", None)
        if not callable(bus_ctx):
            yield False
            return
        with bus_ctx(self.UDS_TX_ID, self.UDS_RX_ID) as active:
            self._hw_uds = bool(active)
            try:
                yield self._hw_uds
            finally:
                self._hw_uds = False

    def _cannot_fallback_to_sw_uds(self) -> bool:
        if getattr(self.bus, "uds_only", False):
            return True
        nonraw = getattr(self.bus, "nonraw", None)
        return bool(nonraw) and self.UDS_TX_ID not in nonraw

    def drop_hw_uds(self) -> bool:
        """Leave the hardware ISO-TP path mid-transfer and finish on the verified software one.

        The adapter only proves it can segment once a real multi-block transfer runs, and by then the application
        is already erased — so a failure there must be recoverable, not fatal. Returns True if it was active."""
        if self._cannot_fallback_to_sw_uds() or not self._hw_uds:
            return False
        self._hw_uds = False
        end = getattr(self.bus, "end_uds_session", None)
        if callable(end):
            end()
        return True

    def request_uds(
        self,
        uds_payload: bytes,
        expected_sid: int | None = None,
        *,
        timeout: float = 2.0,
        allow_pending: bool = True,
        resend: bool = True,
    ) -> bytes:
        """Send pure UDS request `[SID, ...]` and wait for response, handling `7F <SID> 78`.

        `resend=False` is for a request whose silence is a normal outcome (an ECU reset): a failure on the
        hardware path is raised as is instead of sending the request a second time on the software path."""
        req = bytes(uds_payload)
        if not req:
            raise ValueError("Empty UDS payload")
        req_sid = req[0]
        is_uds_only_bus = bool(getattr(self.bus, "uds_only", False))
        no_sw_fallback = self._cannot_fallback_to_sw_uds()
        uds_only = is_uds_only_bus and (self.UDS_TX_ID, self.UDS_RX_ID) == (0x710, 0x77A)
        if self._hw_uds or uds_only:
            # TransferData (0x36) with the same sequence counter is idempotent per ISO 14229: on a single-block
            # ISO-TP glitch (e.g. D-PDU 0x105 / N_Bs timeout, #44) the hardware link is still ONLINE, so retry it
            # before abandoning hardware ISO-TP for the rest of a 2,975-block flash.
            hw_attempts = (1 + HW_TRANSFER_DATA_RETRIES) if (req_sid == 0x36 and resend) else 1
            last_hw_exc: BaseException | None = None
            for hw_try in range(hw_attempts):
                self._write_trace("uds_tx", self.UDS_TX_ID, len(req), req[:16])
                self.tx_frames += 1
                try:
                    resp = self.bus.request_uds(req, timeout=timeout, allow_pending=allow_pending)
                except TRANSPORT_ERRORS as exc:
                    last_hw_exc = exc
                    # A timed-out driver write can still be queued. Neither a hardware
                    # retry nor a second copy over software ISO-TP is safe in that case.
                    if not resend or getattr(exc, "delivery_uncertain", False):
                        raise
                    if getattr(self.bus, "spent", False):
                        break  # the VCI itself is gone: do not retry on a dead link
                    if hw_try + 1 < hw_attempts:
                        self._write_trace("uds_hw_retry", self.UDS_TX_ID, len(req), req[:16])
                        time.sleep(0.2)
                        continue
                else:
                    self._write_trace("uds_rx", self.UDS_RX_ID, len(resp), resp[:16])
                    self.rx_frames += 1
                    return _checked_response(req_sid, resp, expected_sid, req)
            assert last_hw_exc is not None
            exc = last_hw_exc
            # The adapter's ISO-TP failed. Mid-flash the application may already be erased, so this request
            # goes again on the verified software path instead of ending the operation. The ECU refusing
            # (a 7F answer) is not caught here: that is its answer, and no transport would change it.
            self.drop_hw_uds()
            if not no_sw_fallback:
                self._write_trace("uds_hw_fallback", self.UDS_TX_ID, len(req), req[:16])
            if getattr(self.bus, "spent", False):
                # The VCI itself is gone (it reboots, #19-#22): the software path would only fail on the next
                # frame with "this link no longer works", after promising to carry on.
                from contitool.can.dpdu import driver_unstable

                # On a 30+ driver the same flash stops at the same place again: the way out is the 27.2 one.
                again = tr("can.transport.then_connect_through_d_pdu_driver_27") if driver_unstable(getattr(self.bus, "driver_version", "")) else tr("can.transport.then_run_same_flash_again")
                raise can.CanOperationError(tr(
                    "can.transport.lost_vci_mid_transfer_req_exc_adapter",
                    req=req[:3].hex(' ').upper(),
                    exc=exc,
                    again=again,
                )) from exc
            if no_sw_fallback:
                raise exc
            if self.on_hw_fallback is not None:
                self.on_hw_fallback(f"{req[:3].hex(' ').upper()}: {exc}")
        try:
            self.drain_rx(quick=True)  # a late answer to an earlier request must not be read as the answer to this one
            self.send_uds(req)
            deadline = time.monotonic() + timeout
            wait = 2.5
            want_prefix = positive_prefix(req) if (expected_sid is None or expected_sid == ((req_sid + 0x40) & 0xFF)) else b""
            while True:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    raise TimeoutError(f"UDS response timeout ({timeout:.1f}s) for {req[:8].hex()}")
                resp = self.receive_uds(timeout=min(wait, rem))
                # This channel is not silent. A late reply or a pending response must
                # never turn a subsequent timeout into a second copy of this request.
                resend = False
                if len(resp) >= 3 and resp[0] == 0x7F and resp[1] != req_sid:
                    continue  # A late NRC for another service must not affect this request's deadline.
                if (
                    allow_pending
                    and len(resp) >= 3
                    and resp[0] == 0x7F
                    and resp[1] == req_sid
                    and resp[2] == 0x78
                ):
                    # After 78 the ECU has P2* (5000 ms, from `50 xx 00 32 01 F4`) for the next frame; the FBL repeats
                    # 78 every ~2.5 s, so waiting only 2.5 s raced it and broke an erase over a slower adapter.
                    wait = P2_STAR_WAIT
                    continue
                if want_prefix and resp and resp[0] != 0x7F and not resp.startswith(want_prefix):
                    # Ignore a late positive reply (including TesterPresent) within the original deadline.
                    continue
                return _checked_response(req_sid, resp, expected_sid, req)
        except TimeoutError as exc:
            if isinstance(exc, IsoTpConsecutiveFrameError) or getattr(exc, "delivery_uncertain", False):
                raise
            fb = (
                getattr(self.bus, "fallback_from_silent_raw", None)
                if (resend and not self._recycle_held and (self.UDS_TX_ID, self.UDS_RX_ID) == (0x710, 0x77A))
                else None
            )
            if callable(fb) and fb():
                return self.request_uds(
                    req,
                    expected_sid,
                    timeout=timeout,
                    allow_pending=allow_pending,
                    resend=False,
                )
            raise

    def send_loader_payload(
        self,
        payload: bytes,
        *,
        inter_frame_delay: float = 0.003,
        reporter: OperationReporter = NULL_REPORTER,
        progress_label: str = "",
    ) -> int:
        """Synchronize (`84 00 00 00 00`) and stream a framed RAM-loader packet over 0x6F0."""
        packet = build_loader_packet(payload)
        self._maybe_recycle_tx()
        if self.drain_rx(max_frames=16_384):
            self.drain_until_quiet(self.LOADER_RX_ID, quiet_window=0.06, max_wait=2.0)
        sync_rx = b""
        for sync_attempt in range(2):
            self.send_frame(self.LOADER_TX_ID, LOADER_SYNC)
            sync_deadline = time.monotonic() + 2.0
            sync_rx = bytes(self.receive_frame(self.LOADER_RX_ID, timeout=2.0).data)
            while sync_rx != LOADER_SYNC:
                if sync_rx in LOADER_ERR_FRAMES:
                    break  # loader aborted an earlier incomplete packet and returned to idle sync state (#51)
                rem = min(0.15, sync_deadline - time.monotonic())
                if rem <= 0:
                    break
                try:
                    sync_rx = bytes(self.receive_frame(self.LOADER_RX_ID, timeout=rem).data)
                except TimeoutError:
                    break
            if sync_rx == LOADER_SYNC:
                break
            if sync_rx not in LOADER_ERR_FRAMES or sync_attempt == 1:
                break
            self.drain_until_quiet(self.LOADER_RX_ID, quiet_window=0.05, max_wait=0.5)
        if sync_rx != LOADER_SYNC:
            detail = describe_loader_error(sync_rx)
            if detail:
                raise RuntimeError(f"Factory loader sync failed: got {sync_rx.hex()} ({detail})")
            raise RuntimeError(f"Factory loader sync failed: got {sync_rx.hex()}")
        total = len(packet)
        for idx, offset in enumerate(range(0, total, 8)):
            t_frame = time.monotonic()
            self.send_frame(self.LOADER_TX_ID, packet[offset : offset + 8])
            if inter_frame_delay > 0:
                rem = inter_frame_delay - (time.monotonic() - t_frame)
                if rem > 0:
                    time.sleep(rem)
            if total > 1024 and (idx % 64 == 0 or offset + 8 >= total):
                reporter.progress(
                    min(offset + 8, total),
                    total,
                    unit="B",
                    detail=progress_label,
                )
        return total
