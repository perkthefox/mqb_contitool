"""SAE J2534 PassThru (04.04) adapters as a python-can bus: VAS 6154A / VNCI, Tactrix, Mongoose, Scanmatik…

Windows only: J2534 drivers are DLLs registered under HKLM\\SOFTWARE\\PassThruSupport.04.04. The bus uses the raw
CAN protocol (not ISO15765) because the RAM loader on 0x6F0/0x6F1 is not ISO-TP; ISO-TP stays in our transport.
"""

from __future__ import annotations

import collections
from collections.abc import Iterator
import contextlib
import ctypes
import dataclasses
import os
from pathlib import Path
import re
import struct
import sys
import threading
import time
from typing import Any

import can

from contitool.can.transport import positive_prefix
from contitool.i18n import tr
from contitool import session_log as _session_log

PROTOCOL_CAN = 5
PROTOCOL_ISO15765 = 6
CAN_29BIT_ID = 0x100  # connect flag, tx flag and rx status bit
CAN_ID_BOTH = 0x800  # connect flag: receive 11- and 29-bit frames (optional in 04.04)
PASS_FILTER = 1
FLOW_CONTROL_FILTER = 3
TX_MSG_TYPE = 0x01  # rx status: echo of our own frame
START_OF_MESSAGE = 0x02  # ISO15765 rx status: FirstFrame seen; wait for the reassembled PDU
TX_INDICATION = 0x08  # rx status: "your frame went out"
ISO15765_FRAME_PAD = 0x40  # ISO15765 tx/filter flag: pad CAN frames to 8 bytes
IOCTL_CLEAR_RX_BUFFER = 0x08
ERR_TIMEOUT = 0x09
ERR_BUFFER_EMPTY = 0x10
ERR_BUFFER_OVERFLOW = 0x12
# Only explicit pre-transmission rejections allow the caller to use software ISO-TP.
# All other write failures, including vendor-specific codes, leave delivery uncertain.
_WRITE_REJECTIONS = frozenset({
    0x01,  # ERR_NOT_SUPPORTED
    0x02,  # ERR_INVALID_CHANNEL_ID
    0x03,  # ERR_INVALID_PROTOCOL_ID
    0x04,  # ERR_NULL_PARAMETER
    0x06,  # ERR_INVALID_FLAGS
    0x0A,  # ERR_INVALID_MSG
    0x15,  # ERR_MSG_PROTOCOL_ID
    0x17,  # ERR_NO_FLOW_CONTROL
})
_RX_BATCH = 256
_ISO15765_MAX_PAYLOAD = 4095  # SAE J2534-1 §8.3, normal addressing with a four-byte CAN ID
_P2_WAIT = 2.5  # P2server before the first response byte; the FBL repeats `7F xx 78` about this often
_P2_STAR_WAIT = 6.0  # P2*server 5.0 s + 1 s for adapter latency, matching the software ISO-TP path


class J2534BufferOverflowError(can.CanOperationError):
    """PassThruReadMsgs reported ERR_BUFFER_OVERFLOW (0x12): the adapter's RX queue overflowed during a burst.

    The link itself stays usable: clearing/draining the RX buffer and retrying with a smaller burst recovers (#45)."""


class J2534WriteError(can.CanOperationError):
    """The driver may still have queued messages. Replaying the request could send them twice."""

    delivery_uncertain = True


class J2534ResponseTimeout(TimeoutError):
    """The ECU already started a response. Switching transports must not repeat the request."""

    delivery_uncertain = True


class PassThruMsg(ctypes.Structure):
    # `unsigned long` in the J2534 header is 32-bit on Windows, also in 64-bit drivers
    _fields_ = [
        ("ProtocolID", ctypes.c_uint32),
        ("RxStatus", ctypes.c_uint32),
        ("TxFlags", ctypes.c_uint32),
        ("Timestamp", ctypes.c_uint32),
        ("DataSize", ctypes.c_uint32),
        ("ExtraDataIndex", ctypes.c_uint32),
        ("Data", ctypes.c_ubyte * 4128),
    ]


@dataclasses.dataclass(frozen=True)
class J2534Device:
    name: str
    vendor: str
    dll: str
    bits: int | None  # 32 / 64 from the DLL header, None if unreadable
    missing: bool = False

    @property
    def usable(self) -> bool:
        return not self.missing and self.bits in (None, _PY_BITS)


_PY_BITS = struct.calcsize("P") * 8
_SYSTEM32_RE = re.compile(r"([\\/])system32([\\/])", re.IGNORECASE)
_PYINSTALLER_FROZEN_HINT = "Most likely this dynlib/dll was not found when the application was frozen."


def _resolve_wow64_dll_path(path: str, *, wow64_32: bool = False) -> str:
    """Resolve 32-bit `System32\\*.dll` J2534 registry paths redirected to `SysWOW64` on 64-bit Windows (#458)."""
    expanded = os.path.expandvars(path.strip().strip('"')) if path else ""
    if not expanded:
        return path
    if _SYSTEM32_RE.search(expanded):
        syswow = _SYSTEM32_RE.sub(r"\1SysWOW64\2", expanded, count=1)
        if (wow64_32 or not os.path.isfile(expanded)) and os.path.isfile(syswow):
            return syswow
    return expanded


def dll_bits(path: str) -> int | None:
    """32 or 64 from the PE header; None if the file is not a readable Windows DLL."""
    try:
        with open(path, "rb") as f:
            head = f.read(4096)
        pe = struct.unpack_from("<I", head, 0x3C)[0]
        if head[pe : pe + 4] != b"PE\0\0":
            return None
        machine = struct.unpack_from("<H", head, pe + 4)[0]
    except (OSError, struct.error):
        return None
    return {0x014C: 32, 0x8664: 64, 0xAA64: 64}.get(machine)


def discover_j2534() -> list[J2534Device]:
    """Installed J2534 drivers that support CAN, from both registry views (32- and 64-bit)."""
    if sys.platform != "win32":
        return []
    import winreg

    found: dict[str, J2534Device] = {}
    for view in (winreg.KEY_WOW64_64KEY, winreg.KEY_WOW64_32KEY):
        is_wow64_32 = view == winreg.KEY_WOW64_32KEY
        try:
            root = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\PassThruSupport.04.04", 0, winreg.KEY_READ | view)
        except OSError:
            continue
        with root:
            for i in range(256):
                try:
                    sub = winreg.EnumKey(root, i)
                except OSError:
                    break
                with winreg.OpenKey(root, sub) as key:
                    vals: dict[str, Any] = {}
                    for name in ("Name", "Vendor", "FunctionLibrary", "CAN"):
                        try:
                            vals[name] = winreg.QueryValueEx(key, name)[0]
                        except OSError:
                            pass
                raw_dll = str(vals.get("FunctionLibrary") or "").strip()
                if not raw_dll or vals.get("CAN") == 0:
                    continue
                dll = _resolve_wow64_dll_path(raw_dll, wow64_32=is_wow64_32)
                dedup_key = dll.lower()
                if dedup_key in found or raw_dll.lower() in found:
                    continue
                exists = os.path.isfile(dll)
                bits = dll_bits(dll) if exists else None
                found[dedup_key] = J2534Device(
                    str(vals.get("Name") or sub),
                    str(vals.get("Vendor") or ""),
                    dll,
                    bits,
                    missing=not exists,
                )
    return list(found.values())


def resolve_device(port: str) -> str:
    """DLL path for `port`: a .dll path, a device name (or part of it), or empty for the only usable device."""
    if port.lower().endswith(".dll"):
        return _resolve_wow64_dll_path(port)
    devices = [d for d in discover_j2534() if not port or port.lower() in d.name.lower()]
    devices.sort(key=lambda d: d.name.lower() != port.lower())  # an exact name wins over a partial one
    usable = [d for d in devices if d.usable]
    if usable:
        return usable[0].dll
    if devices:
        raise RuntimeError(_device_unusable_message(devices[0]))
    raise RuntimeError(
        tr("can.j2534.no_j2534_adapter_found_install_passthru_driver")
    )


def _bitness_message(dev: J2534Device) -> str:
    return tr(
        "can.j2534.dev_name_driver_bits_bit_contitool_py",
        dev_name=dev.name,
        bits=dev.bits,
        py_bits=_PY_BITS,
    )


def _device_unusable_message(dev: J2534Device) -> str:
    if dev.missing or dev.bits is None:
        return tr("can.j2534.driver_dll_not_found", dev_name=dev.name, dll=dev.dll)
    return _bitness_message(dev)


def _load_j2534_win_dll(path: str) -> Any:
    """Load a J2534 PassThru DLL with actionable diagnostics on WOW64 / missing-DLL / PyInstaller errors (#458)."""
    resolved = _resolve_wow64_dll_path(path)
    bits = dll_bits(resolved)
    if bits not in (None, _PY_BITS):
        raise RuntimeError(_bitness_message(J2534Device(Path(resolved).name or resolved, "", resolved, bits)))
    try:
        return ctypes.WinDLL(resolved)  # type: ignore[attr-defined]  # J2534 functions are __stdcall
    except Exception as exc:  # PyInstallerImportError inherits from Exception, not OSError
        winerr = getattr(exc, "winerror", None)
        msg = str(exc).replace(_PYINSTALLER_FROZEN_HINT, "").strip()
        if winerr == 193 or "not a valid Win32 application" in msg:
            other_bits = 32 if _PY_BITS == 64 else 64
            raise RuntimeError(
                _bitness_message(J2534Device(Path(resolved).name or resolved, "", resolved, other_bits))
            ) from exc
        if not os.path.isfile(resolved):
            raise RuntimeError(
                tr("can.j2534.driver_dll_not_found", dev_name=Path(resolved).name or resolved, dll=resolved)
            ) from exc
        raise RuntimeError(
            tr("can.j2534.driver_dll_load_failed", dll=resolved, detail=msg or type(exc).__name__)
        ) from exc


class J2534Bus(can.BusABC):
    """Raw CAN over a J2534 PassThru device. `channel` is the driver DLL path (or a device name, see resolve_device)."""

    _contitool_native_trace = True

    def __init__(self, channel: str = "", bitrate: int = 500_000, *, dll: Any = None, **kwargs: Any) -> None:
        path = channel if dll is not None else resolve_device(channel or "")
        if dll is None:
            path = _resolve_wow64_dll_path(path)
            dll = _load_j2534_win_dll(path)
        self._dll = dll
        self._bitrate = bitrate
        self._io_lock = threading.RLock()
        self._rx_buf = (PassThruMsg * _RX_BATCH)()
        self._pending: collections.deque[can.Message] = collections.deque()
        self._dev = ctypes.c_uint32()
        self._chan = ctypes.c_uint32()
        self._uds_chan = 0
        self._uds_tx_id = 0x710
        self._uds_rx_id = 0x77A
        self._call("PassThruOpen", None, ctypes.byref(self._dev))
        try:
            self._connect_raw_can()
        except Exception:
            with contextlib.suppress(Exception):
                self._dll.PassThruClose(self._dev.value)
            raise
        self.channel_info = f"J2534 {path}"
        self._trace_tag = f"j2534:{Path(path).name or str(path) or 'default'}"
        super().__init__(channel=path, **kwargs)
        _session_log.record_bus_event("bus_open", bus=self._trace_tag, extra={"bitrate": bitrate, "path": str(path)})

    def _connect_raw_can(self) -> None:
        # Both ID widths if the device can (the gateway's 0x17F00010 is 29-bit); our work needs only 11-bit
        try:
            self._call("PassThruConnect", self._dev.value, PROTOCOL_CAN, CAN_ID_BOTH, self._bitrate, ctypes.byref(self._chan))
        except can.CanError as exc:
            if exc.error_code in (ERR_TIMEOUT, ERR_BUFFER_EMPTY):
                raise
            self._call("PassThruConnect", self._dev.value, PROTOCOL_CAN, 0, self._bitrate, ctypes.byref(self._chan))
        try:
            for flags in (0, CAN_29BIT_ID):  # J2534 drops every frame until a pass filter is set
                mask, pattern = PassThruMsg(PROTOCOL_CAN, 0, flags, 0, 4), PassThruMsg(PROTOCOL_CAN, 0, flags, 0, 4)
                try:
                    self._call("PassThruStartMsgFilter", self._chan.value, PASS_FILTER, ctypes.byref(mask),
                               ctypes.byref(pattern), None, ctypes.byref(ctypes.c_uint32()))
                except can.CanError as exc:
                    if not flags or exc.error_code in (ERR_TIMEOUT, ERR_BUFFER_EMPTY):
                        raise
        except BaseException:
            if self._chan.value:
                try:
                    self._dll.PassThruDisconnect(self._chan.value)
                except Exception:
                    pass
                self._chan.value = 0
            raise

    def _call(self, fn: str, *args: Any) -> int:
        with self._io_lock:
            rc = getattr(self._dll, fn)(*args)
            if rc and not (fn == "PassThruReadMsgs" and rc in (ERR_TIMEOUT, ERR_BUFFER_EMPTY)):
                text = ctypes.create_string_buffer(80)
                try:
                    self._dll.PassThruGetLastError(text)
                except Exception:
                    pass
                detail = text.value.decode("latin-1", "replace").strip()
                msg = f"{fn}: J2534 error 0x{rc:02X}" + (f" ({detail})" if detail else "")
                if fn == "PassThruWriteMsgs" and rc not in _WRITE_REJECTIONS:
                    # SAE J2534-1 §7.2.6.2: pNumMsgs excludes messages still queued when the write times out.
                    raise J2534WriteError(tr("can.j2534.write_uncertain", detail=msg), error_code=rc)
                if fn == "PassThruReadMsgs" and rc == ERR_BUFFER_OVERFLOW:
                    raise J2534BufferOverflowError(msg, error_code=rc)
                raise can.CanOperationError(msg, error_code=rc)
            return rc

    def clear_rx_buffer(self) -> None:
        """Flush the active PassThru channel's RX queue (`CLEAR_RX_BUFFER` ioctl) and local pending frames."""
        with self._io_lock:
            self._pending.clear()
            chan = self._uds_chan or self._chan.value
            if not chan:
                return
            try:
                self._dll.PassThruIoctl(chan, IOCTL_CLEAR_RX_BUFFER, None, None)
            except Exception:  # noqa: BLE001 - best-effort cleanup; drain_rx follows
                pass

    def _read_count(self, channel: int, count: int, timeout_ms: int) -> int:
        """Return the number of fresh entries in the shared receive buffer (SAE J2534-1 §7.2.5)."""
        n = ctypes.c_uint32(count)
        rc = self._call("PassThruReadMsgs", channel, ctypes.byref(self._rx_buf), ctypes.byref(n), timeout_ms)
        # A timeout may deliver a partial batch, never a full one. An unchanged input count
        # on an empty read would otherwise replay old frames from _rx_buf.
        if rc == ERR_BUFFER_EMPTY or (rc == ERR_TIMEOUT and n.value == count):
            return 0
        if n.value > count:
            raise can.CanOperationError(tr(
                "can.j2534.invalid_message_count", operation="PassThruReadMsgs", actual=n.value, requested=count,
            ))
        return n.value

    def _read(self, timeout_ms: int, count: int) -> None:
        with self._io_lock:
            received = self._read_count(self._chan.value, count, timeout_ms)
            now = time.time()
            for m in self._rx_buf[:received]:
                if m.RxStatus & (TX_MSG_TYPE | TX_INDICATION) or m.DataSize < 4:
                    continue
                raw = bytes(m.Data[: m.DataSize])
                self._pending.append(
                    can.Message(
                        timestamp=now,
                        arbitration_id=int.from_bytes(raw[:4], "big"),
                        is_extended_id=bool(m.RxStatus & CAN_29BIT_ID),
                        data=raw[4:],
                    )
                )

    def _recv_internal(self, timeout: float | None) -> tuple[can.Message | None, bool]:
        with self._io_lock:
            if not self._pending:
                self._read(0, _RX_BATCH)  # whatever is buffered, without waiting
            if self._pending or timeout == 0:
                msg = self._pending.popleft() if self._pending else None
                if msg is not None:
                    _session_log.record_can_frame(
                        "rx",
                        getattr(self, "_trace_tag", "j2534"),
                        int(msg.arbitration_id),
                        bool(msg.is_extended_id),
                        bytes(msg.data),
                    )
                return msg, False
        # Slice waits to <=50 ms so a background keepalive TX never stalls on `_io_lock` inside vendor DLLs.
        deadline = (time.monotonic() + 1.0) if timeout is None else (time.monotonic() + max(0.001, timeout))
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                return None, False
            slice_ms = max(1, int(min(rem, 0.05) * 1000))
            with self._io_lock:
                if not self._pending:
                    self._read(slice_ms, 1)
                if self._pending:
                    msg = self._pending.popleft()
                    _session_log.record_can_frame(
                        "rx",
                        getattr(self, "_trace_tag", "j2534"),
                        int(msg.arbitration_id),
                        bool(msg.is_extended_id),
                        bytes(msg.data),
                    )
                    return msg, False
                if slice_ms >= int(rem * 1000) and timeout is not None:
                    return None, False

    def _write_count(self, channel: int, messages: Any, count: int, timeout_ms: int) -> int:
        n = ctypes.c_uint32(count)
        self._call("PassThruWriteMsgs", channel, ctypes.byref(messages), ctypes.byref(n), timeout_ms)
        if n.value > count:
            raise J2534WriteError(tr(
                "can.j2534.invalid_message_count", operation="PassThruWriteMsgs", actual=n.value, requested=count,
            ))
        if not n.value:
            if self._uds_chan:
                raise J2534WriteError(tr("can.j2534.j2534_uds_request_not_sent"))
            raise J2534WriteError(tr("can.j2534.j2534_frame_not_sent"))
        return n.value

    def send(self, msg: can.Message, timeout: float | None = None) -> None:
        bus_tag = getattr(self, "_trace_tag", "j2534")
        _session_log.record_can_frame(
            "tx",
            bus_tag,
            int(msg.arbitration_id),
            bool(msg.is_extended_id),
            bytes(msg.data),
        )
        out = PassThruMsg(PROTOCOL_CAN, 0, CAN_29BIT_ID if msg.is_extended_id else 0, 0, 4 + msg.dlc)
        out.Data[: 4 + msg.dlc] = list(msg.arbitration_id.to_bytes(4, "big") + bytes(msg.data))
        try:
            self._write_count(self._chan.value, out, 1, 100 if timeout is None else int(timeout * 1000))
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
        """Write a whole block of ConsecutiveFrames in one PassThruWriteMsgs call instead of one USB/TCP call each."""
        if not msgs:
            return
        if len(msgs) == 1:
            self.send(msgs[0], timeout=timeout)
            return
        timeout_ms = 500 if timeout is None else max(100, int(timeout * 1000))
        idx = 0
        total = len(msgs)
        bus_tag = getattr(self, "_trace_tag", "j2534")
        while idx < total:
            rem = total - idx
            arr = (PassThruMsg * rem)()
            for i, msg in enumerate(msgs[idx:]):
                raw = msg.arbitration_id.to_bytes(4, "big") + bytes(msg.data)
                arr[i].ProtocolID = PROTOCOL_CAN
                arr[i].TxFlags = CAN_29BIT_ID if msg.is_extended_id else 0
                arr[i].DataSize = len(raw)
                arr[i].Data[: len(raw)] = list(raw)
            try:
                written = self._write_count(self._chan.value, arr, rem, timeout_ms)
            except BaseException as exc:
                _session_log.record_bus_event(
                    "tx_err",
                    bus=bus_tag,
                    extra={"batch_len": rem, "error": f"{type(exc).__name__}: {exc}"},
                )
                raise
            for msg in msgs[idx : idx + written]:
                _session_log.record_can_frame(
                    "tx",
                    bus_tag,
                    int(msg.arbitration_id),
                    bool(msg.is_extended_id),
                    bytes(msg.data),
                )
            idx += written

    @contextlib.contextmanager
    def uds_session(self, tx_id: int = 0x710, rx_id: int = 0x77A) -> Iterator[bool]:
        """Temporarily switch the PassThru device to hardware PROTOCOL_ISO15765 for bulk UDS flashing."""
        if self._uds_chan:
            if (self._uds_tx_id, self._uds_rx_id) == (tx_id, rx_id):
                yield True
            else:
                self.uds_refusal = (
                    f"ISO15765 channel already active for 0x{self._uds_tx_id:03X}/0x{self._uds_rx_id:03X}"
                )
                _session_log.record_bus_event(
                    "uds_session_open",
                    bus=getattr(self, "_trace_tag", "j2534"),
                    extra={"tx_id": f"0x{tx_id:03X}", "rx_id": f"0x{rx_id:03X}", "active": False, "refusal": self.uds_refusal},
                )
                yield False
            return
        if self._chan.value:
            self._dll.PassThruDisconnect(self._chan.value)
            self._chan.value = 0
        self._pending.clear()
        chan = ctypes.c_uint32()
        opened = False
        try:
            self._call("PassThruConnect", self._dev.value, PROTOCOL_ISO15765, 0, self._bitrate, ctypes.byref(chan))
            mask = PassThruMsg(PROTOCOL_ISO15765, 0, ISO15765_FRAME_PAD, 0, 4)
            pattern = PassThruMsg(PROTOCOL_ISO15765, 0, ISO15765_FRAME_PAD, 0, 4)
            flow = PassThruMsg(PROTOCOL_ISO15765, 0, ISO15765_FRAME_PAD, 0, 4)
            mask.Data[:4] = [0xFF, 0xFF, 0xFF, 0xFF]
            pattern.Data[:4] = list(rx_id.to_bytes(4, "big"))
            flow.Data[:4] = list(tx_id.to_bytes(4, "big"))
            self._call("PassThruStartMsgFilter", chan.value, FLOW_CONTROL_FILTER, ctypes.byref(mask),
                       ctypes.byref(pattern), ctypes.byref(flow), ctypes.byref(ctypes.c_uint32()))
            self._uds_chan, self._uds_tx_id, self._uds_rx_id = chan.value, tx_id, rx_id
            probe = self.request_uds(b"\x3e\x00", timeout=1.5, allow_pending=True)
            opened = bool(probe and (probe[0] == 0x7E or (len(probe) >= 3 and probe[:2] == b"\x7f\x3e")))
            self.uds_refusal = "" if opened else f"3E 00 answered {(probe or b'').hex(' ')}"
        except Exception as exc:  # noqa: BLE001 - any driver refusal or mock assertion falls back to raw CAN + send_batch
            self.uds_refusal = f"{type(exc).__name__}: {exc}"
            opened = False
        except BaseException:
            bad = self._uds_chan or chan.value
            self._uds_chan = 0
            if bad:
                try:
                    self._dll.PassThruDisconnect(bad)
                except Exception:  # noqa: BLE001
                    pass
            try:
                self._connect_raw_can()
            except Exception:  # noqa: BLE001
                self._chan.value = 0
            raise
        if not opened:
            bad = self._uds_chan or chan.value
            self._uds_chan = 0
            if bad:
                try:
                    self._dll.PassThruDisconnect(bad)
                except Exception:  # noqa: BLE001
                    pass
            # Not sticky: a busy or rebooting ECU fails the probe too, and remembering that would condemn every
            # later flash in this process to the slow frame-by-frame path.
            self._connect_raw_can()
            _session_log.record_bus_event(
                "uds_session_open",
                bus=getattr(self, "_trace_tag", "j2534"),
                extra={"tx_id": f"0x{tx_id:03X}", "rx_id": f"0x{rx_id:03X}", "active": False, "refusal": self.uds_refusal},
            )
            yield False
            return
        _session_log.record_bus_event(
            "uds_session_open",
            bus=getattr(self, "_trace_tag", "j2534"),
            extra={"tx_id": f"0x{tx_id:03X}", "rx_id": f"0x{rx_id:03X}", "active": True},
        )
        try:
            yield True
        finally:
            _session_log.record_bus_event(
                "uds_session_close",
                bus=getattr(self, "_trace_tag", "j2534"),
                extra={"tx_id": f"0x{tx_id:03X}", "rx_id": f"0x{rx_id:03X}"},
            )
            self.end_uds_session()

    def end_uds_session(self) -> None:
        """Leave the hardware ISO15765 channel and bring raw CAN back. Idempotent."""
        chan_id, self._uds_chan = self._uds_chan, 0
        if not chan_id:
            return
        try:
            self._dll.PassThruDisconnect(chan_id)
        except Exception:  # noqa: BLE001 - whatever sent us here is the error worth reporting
            pass
        self._pending.clear()
        try:
            self._connect_raw_can()
        except Exception:  # noqa: BLE001 - this runs while an error unwinds; that error is the one to report
            self._chan.value = 0  # no raw channel: the next send fails on its own, with its own message

    def request_uds(self, req: bytes, *, timeout: float = 2.0, allow_pending: bool = True) -> bytes:
        """Send one full UDS PDU (up to 4,095 B) over J2534 PROTOCOL_ISO15765 and return the reassembled response."""
        if not self._uds_chan:
            raise can.CanOperationError("J2534 ISO15765 channel is not active")
        payload = bytes(req)
        if not payload:
            raise ValueError("Empty UDS payload")
        if len(payload) > _ISO15765_MAX_PAYLOAD:
            raise ValueError(tr("can.j2534.uds_payload_too_large", size=len(payload)))
        bus_tag = getattr(self, "_trace_tag", "j2534")
        req_sid, want = payload[0], positive_prefix(payload)
        self._drain_uds_rx()  # a late answer to an earlier request must not be read as the answer to this one
        raw_tx = self._uds_tx_id.to_bytes(4, "big") + payload
        out = PassThruMsg(PROTOCOL_ISO15765, 0, ISO15765_FRAME_PAD, 0, len(raw_tx))
        out.Data[: len(raw_tx)] = list(raw_tx)
        _session_log.record_can_uds("uds_tx", bus_tag, self._uds_tx_id, payload, extended=self._uds_tx_id > 0x7FF)
        try:
            self._write_count(self._uds_chan, out, 1, max(2000, int(timeout * 1000)))
        except BaseException as exc:
            _session_log.record_can_uds_error(
                bus_tag, self._uds_tx_id, f"{type(exc).__name__}: {exc}", extended=self._uds_tx_id > 0x7FF
            )
            raise

        # P2 bounds the wait for the first byte; after a `7F xx 78` the ECU gets P2* for the next one. Without
        # this a dead ECU held the caller for the whole operation timeout — 120 s for an erase.
        deadline = time.monotonic() + timeout
        slice_end = min(deadline, time.monotonic() + _P2_WAIT)
        assembling = False
        pending = False
        while True:
            now = time.monotonic()
            wait_end = deadline if assembling else slice_end
            if now >= wait_end:
                if assembling:
                    exc_to = J2534ResponseTimeout(tr(
                        "can.j2534.assembly_timeout", timeout=f"{timeout:.3f}", rx_id=f"0x{self._uds_rx_id:03X}",
                    ))
                    _session_log.record_can_uds_error(bus_tag, self._uds_tx_id, f"{type(exc_to).__name__}: {exc_to}")
                    raise exc_to
                if pending:
                    exc_to = J2534ResponseTimeout(tr("can.j2534.pending_timeout", rx_id=f"0x{self._uds_rx_id:03X}"))
                    exc_to.was_pending = True  # type: ignore[attr-defined]
                    _session_log.record_can_uds_error(bus_tag, self._uds_tx_id, f"{type(exc_to).__name__}: {exc_to}")
                    raise exc_to
                exc_to = TimeoutError(f"UDS response timeout ({timeout:.1f}s) for {payload[:8].hex()}")
                _session_log.record_can_uds_error(bus_tag, self._uds_tx_id, f"{type(exc_to).__name__}: {exc_to}")
                raise exc_to
            # Ask for 1 message so PassThruReadMsgs returns immediately when a response arrives instead of
            # waiting out the full 250 ms slice trying to fill a 256-message batch.
            try:
                received = self._read_count(self._uds_chan, 1, max(1, int(min(wait_end - now, 0.25) * 1000)))
            except can.CanError as exc:
                if assembling or pending:
                    # Preserve the driver status and do not replay a request already being answered.
                    exc.delivery_uncertain = True
                _session_log.record_can_uds_error(bus_tag, self._uds_tx_id, f"{type(exc).__name__}: {exc}")
                raise
            for m in self._rx_buf[:received]:
                if m.RxStatus & (TX_MSG_TYPE | TX_INDICATION) or m.DataSize < 4:
                    continue
                if int.from_bytes(bytes(m.Data[:4]), "big") != self._uds_rx_id:
                    continue
                if m.RxStatus & START_OF_MESSAGE:
                    # The expected FirstFrame meets P2. The driver now needs time to assemble
                    # the complete PDU, still within the original request deadline.
                    if m.DataSize == 4:
                        assembling = True
                    continue
                if m.DataSize > 4 + _ISO15765_MAX_PAYLOAD:
                    err = RuntimeError(tr("can.j2534.uds_payload_too_large", size=m.DataSize - 4))
                    _session_log.record_can_uds_error(
                        bus_tag, self._uds_tx_id, f"{type(err).__name__}: {err}", extended=self._uds_tx_id > 0x7FF
                    )
                    raise err
                resp = bytes(m.Data[4 : m.DataSize])
                if not resp:
                    continue
                assembling = False
                if len(resp) >= 2 and resp[0] == 0x7F and resp[1] != req_sid:
                    continue  # a refusal of some earlier request
                if resp[0] != 0x7F and not resp.startswith(want):
                    continue  # an answer to some earlier request (a 76 of the previous block, say)
                if allow_pending and len(resp) >= 3 and resp[0] == 0x7F and resp[2] == 0x78:
                    pending = True
                    _session_log.record_can_uds(
                        "uds_pending", bus_tag, self._uds_rx_id, resp, extended=self._uds_rx_id > 0x7FF
                    )
                    slice_end = min(deadline, time.monotonic() + _P2_STAR_WAIT)
                    continue
                _session_log.record_can_uds("uds_rx", bus_tag, self._uds_rx_id, resp, extended=self._uds_rx_id > 0x7FF)
                return resp

    def _drain_uds_rx(self) -> None:
        """Throw away anything already queued on the ISO15765 channel before sending a new request."""
        for _ in range(16):
            try:
                received = self._read_count(self._uds_chan, _RX_BATCH, 0)
            except J2534BufferOverflowError:
                self.clear_rx_buffer()
                continue
            if not received:
                return

    def shutdown(self) -> None:
        if self._is_shutdown:
            return
        _session_log.record_bus_event("bus_close", bus=getattr(self, "_trace_tag", "j2534"))
        super().shutdown()
        with self._io_lock:
            try:
                if self._uds_chan:
                    self._dll.PassThruDisconnect(self._uds_chan)
                    self._uds_chan = 0
                if self._chan.value:
                    self._dll.PassThruDisconnect(self._chan.value)
                    self._chan.value = 0
            finally:
                self._dll.PassThruClose(self._dev.value)
