"""Always-on per-launch session logger: program journal (`session.log`), raw CAN traces (`can_trace.jsonl`),
and session metadata (`meta.json`) stored under `contitool_runs/_logs/<timestamp>_<mode>_pid<pid>/`.

Design invariants:
- Never block or stall CAN TX/RX threads: raw CAN frames and hardware ISO-TP UDS exchanges are enqueued as
  lightweight tuples into a bounded deque and formatted/flushed asynchronously by a daemon writer thread.
- Honor `suspend_rx_trace()` hot paths (high-rate 200k-frame flash streams and sub-ms ELV RAM polling):
  when suspended, `record_can_frame` returns on a single lock-free integer check with zero allocations.
- Never alter `type(bus)` or `__dict__` contracts of `DPduBus`, `J2534Bus`, `CanHackerBus`, or `python-can`
  buses: native ContiTool bus classes call hooks directly (`_contitool_native_trace = True`), while external
  `python-can` buses bind tracing closures in-place and can be cleanly detached on non-owned links.
- Zero overhead when no session is active (e.g. unit tests that do not launch GUI/CLI): a single global
  `None` check returns immediately.
- Local session logs on disk stay full-fidelity for owner diagnostics (just like `contitool_runs/<unit>/`),
  while `contitool.report.build_report_zip()` flushes, excludes raw `can_trace*.jsonl` unless dumps are
  explicitly attached, and masks identifiers/secrets in `session.log` and `meta.json`.
"""

from __future__ import annotations

import atexit
import collections
from collections.abc import Iterator
import contextlib
import ctypes
import json
import os
from pathlib import Path
import platform
import re
import shutil
import sys
import threading
import time
import traceback as tb_mod
from typing import TYPE_CHECKING, Any

from contitool import __version__
from contitool.i18n import get_lang
from contitool.storage import runs_root

if TYPE_CHECKING:
    from contitool.progress import LogEntry

LOGS_DIR_NAME = "_logs"
SESSION_LOG_FILENAME = "session.log"
CAN_TRACE_FILENAME = "can_trace.jsonl"
META_FILENAME = "meta.json"

# Bounded disk and memory budgets so always-on tracing never exhausts RAM or fills a disk.
CAN_QUEUE_MAX = 65_536
CAN_ROTATE_BYTES = 32 * 1024 * 1024  # 32 MB per segment
CAN_MAX_SEGMENTS = 4  # up to 128 MB of raw CAN trace per session (active + 3 rotated)
SESSION_LOG_MAX_BYTES = 32 * 1024 * 1024
ROTATE_RETRY_BACKOFF_SEC = 30.0
MAX_RETAINED_SESSIONS = 50
MAX_RETAINED_TOTAL_BYTES = 512 * 1024 * 1024  # 512 MB across all archived sessions

_CLI_SECRET_FLAGS = frozenset({
    "-k",
    "--key",
    "--kc",
    "--current-kc",
    "--cs",
    "--ecu-cs",
    "--tcu-cs",
    "--dash-cs",
    "--elv-cs",
    "--ocu-cs",
    "--msg2-cs",
    "--k5",
    "--slot-a",
    "--current-k5",
    "--virgin-k5",
    "--seed10",
    "--sl7-key",
    "--fd11-key",
    "--ika",
    "--current-ika",
    "--new-ika",
    "--gfa",
    "--new-gfa",
    "--s0",
    "--s1",
    "--sync",
    "--dealer-sync",
    "--k-ffb",
    "--idcode",
    "--vcrn",
    "--vin",
})
_CLI_SET_FLAG = "--set"
_CLI_LONG_SECRET_FLAGS = tuple(sorted(f for f in _CLI_SECRET_FLAGS if f.startswith("--")))
_PURE_SECRET_HEX_RE = re.compile(r"^(?:0x)?(?:[0-9a-fA-F]{20}|[0-9a-fA-F]{32}|[0-9a-fA-F]{64})$")
_SPACED_SECRET_HEX_RE = re.compile(r"^(?:[0-9a-fA-F]{2}[ :\-]){9,31}[0-9a-fA-F]{2}$")
_VIN_TOKEN_RE = re.compile(r"^[A-HJ-NPR-Z0-9]{11}[A-HJ-NPR-Z0-9]{6}$", re.IGNORECASE)
_HEX_CHARS = frozenset("0123456789abcdefABCDEF")

_LEVEL_TAG = {
    "step": "STEP",
    "info": "INFO",
    "success": "OK  ",
    "warning": "WARN",
    "error": "ERR ",
    "can": "CAN ",
}

_STATE_LOCK = threading.RLock()
_ACTIVE: SessionLog | None = None
_ATEXIT_REGISTERED = False
_PREV_THREAD_EXCEPTHOOK: Any = None
_THREAD_HOOK_INSTALLED = False

_SUSPEND_LOCK = threading.Lock()
_CAN_TRACE_SUSPENDED = 0


def logs_root(base_root: Path | None = None) -> Path:
    """Return `contitool_runs/_logs` (creating it lazily when a session starts)."""
    root = base_root if base_root is not None else runs_root()
    return root / LOGS_DIR_NAME


def _fmt_wall(ts: float) -> str:
    ms = int(ts * 1000) % 1000
    return f"{time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(ts))}.{ms:03d}"


def _fmt_iso(ts: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(ts))


def _sanitize_token(text: str) -> str:
    cleaned = "".join(ch if (ch.isalnum() or ch in "-_") else "_" for ch in (text or "").strip())
    return cleaned.strip("_-")[:32] or "app"


def _is_secret_flag(flag_lc: str) -> bool:
    if flag_lc in _CLI_SECRET_FLAGS:
        return True
    if flag_lc.startswith("--") and len(flag_lc) >= 5:
        matches = [f for f in _CLI_LONG_SECRET_FLAGS if f.startswith(flag_lc)]
        if matches:
            return True
    return False


def _looks_like_secret_value(val: str) -> bool:
    s = val.strip()
    if not s or "/" in s or "\\" in s:
        return False
    if _PURE_SECRET_HEX_RE.match(s) or _SPACED_SECRET_HEX_RE.match(s):
        return True
    return False


def _mask_vin_token(val: str) -> str | None:
    if not _VIN_TOKEN_RE.match(val):
        return None
    if not (any(c.isalpha() for c in val) and any(c.isdigit() for c in val)):
        return None
    if not val[-4:].isdigit() or all(c in _HEX_CHARS for c in val):
        return None
    return val[:11] + "******"


def _sanitize_set_value(val: str) -> str:
    if "=" in val:
        bank, _secret = val.split("=", 1)
        return f"{bank}=[REDACTED]"
    return "[REDACTED]"


def sanitize_argv(argv: list[str] | tuple[str, ...] | None) -> list[str]:
    """Keep CLI flags/arguments readable in `meta.json` and `session.log` while redacting keys/VINs."""
    if not argv:
        return []
    out: list[str] = []
    redact_mode: str | None = None  # "full" | "set"
    for raw in argv:
        arg = str(raw)
        if redact_mode is not None:
            out.append(_sanitize_set_value(arg) if redact_mode == "set" else "[REDACTED]")
            redact_mode = None
            continue
        arg_lc = arg.lower()
        # Attached short -k<value> (e.g. -kDEADBEEF...)
        if len(arg) > 2 and arg.startswith("-k") and not arg.startswith("--"):
            out.append("-k[REDACTED]")
            continue
        if "=" in arg:
            flag, val = arg.split("=", 1)
            flag_lc = flag.lower()
            if flag_lc == _CLI_SET_FLAG:
                out.append(f"{flag}={_sanitize_set_value(val)}")
                continue
            if _is_secret_flag(flag_lc):
                out.append(f"{flag}=[REDACTED]")
                continue
            if flag_lc not in ("--sha256", "sha256") and _looks_like_secret_value(val):
                out.append(f"{flag}=[REDACTED]")
                continue
            masked_vin = _mask_vin_token(val)
            if masked_vin is not None:
                out.append(f"{flag}={masked_vin}")
                continue
            out.append(arg)
            continue
        if arg_lc == _CLI_SET_FLAG:
            out.append(arg)
            redact_mode = "set"
            continue
        if _is_secret_flag(arg_lc):
            out.append(arg)
            redact_mode = "full"
            continue
        if _looks_like_secret_value(arg):
            out.append("[REDACTED]")
            continue
        masked_vin = _mask_vin_token(arg)
        if masked_vin is not None:
            out.append(masked_vin)
            continue
        out.append(arg)
    return out


def _replace_with_retry(src: Path, dst: Path, *, retries: int = 3) -> bool:
    """Atomic file replacement resilient to brief Windows antivirus/Explorer file locks."""
    for attempt in range(max(1, retries)):
        try:
            os.replace(src, dst)
            return True
        except PermissionError:
            if attempt + 1 < retries:
                time.sleep(0.015 * (2**attempt))
                continue
            return False
        except OSError:
            return False
    return False


def _pid_is_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if pid == os.getpid():
        return True
    if sys.platform == "win32":
        try:
            process_query_limited = 0x1000
            still_active = 259
            kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
            handle = kernel32.OpenProcess(process_query_limited, False, int(pid))
            if not handle:
                return False
            try:
                code = ctypes.c_ulong(0)
                if kernel32.GetExitCodeProcess(handle, ctypes.byref(code)):
                    return code.value == still_active
                return True
            finally:
                kernel32.CloseHandle(handle)
        except Exception:  # noqa: BLE001
            return True  # conservatively keep if OS check fails
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return True


def _dir_latest_mtime(path: Path) -> float:
    latest = 0.0
    try:
        latest = path.stat().st_mtime
        for p in path.iterdir():
            try:
                mt = p.stat().st_mtime
                if mt > latest:
                    latest = mt
            except OSError:
                continue
    except OSError:
        pass
    return latest


def _session_is_active_elsewhere(cand: Path, now: float) -> bool:
    """Avoid deleting a live session folder owned by a concurrent ContiTool process."""
    meta_file = cand / META_FILENAME
    try:
        if meta_file.is_file() and meta_file.stat().st_size <= 64 * 1024:
            meta = json.loads(meta_file.read_text(encoding="utf-8", errors="replace"))
            if isinstance(meta, dict) and meta.get("exit_reason") == "running":
                pid = int(meta.get("pid") or 0)
                if pid > 0 and _pid_is_alive(pid):
                    return True
            return False
    except (OSError, ValueError, TypeError):
        # Could be mid-creation by another process; protect very fresh folders.
        return (now - _dir_latest_mtime(cand)) < 60.0
    return False


def _dir_size(path: Path) -> int:
    total = 0
    try:
        for p in path.rglob("*"):
            try:
                if p.is_file() and not p.is_symlink():
                    total += p.stat().st_size
            except OSError:
                continue
    except OSError:
        return 0
    return total


def prune_old_sessions(
    root: Path,
    *,
    keep_dir: Path | None = None,
    max_sessions: int = MAX_RETAINED_SESSIONS,
    max_total_bytes: int = MAX_RETAINED_TOTAL_BYTES,
) -> int:
    """Delete oldest completed session folders beyond `max_sessions` or `max_total_bytes`."""
    if not root.is_dir():
        return 0
    now = time.time()
    keep_resolved = keep_dir.resolve() if keep_dir is not None else None
    dirs: list[tuple[float, Path]] = []
    try:
        for entry in root.iterdir():
            try:
                if not entry.is_dir() or entry.is_symlink():
                    continue
                if keep_resolved is not None and entry.resolve() == keep_resolved:
                    continue
                dirs.append((_dir_latest_mtime(entry), entry))
            except OSError:
                continue
    except OSError:
        return 0

    dirs.sort(key=lambda item: item[0], reverse=True)  # newest first
    removed = 0
    kept_bytes = _dir_size(keep_dir) if (keep_dir is not None and keep_dir.is_dir()) else 0
    kept_count = 1 if keep_dir is not None else 0
    for _mtime, cand in dirs:
        size = _dir_size(cand)
        if _session_is_active_elsewhere(cand, now):
            kept_bytes += size
            kept_count += 1
            continue
        if kept_count >= max_sessions or (kept_bytes + size > max_total_bytes and kept_count > 0):
            with contextlib.suppress(OSError):
                shutil.rmtree(cand)
                removed += 1
                continue
        kept_bytes += size
        kept_count += 1
    return removed


class SessionLog:
    """One active ContiTool execution session with synchronous `session.log` and async `can_trace.jsonl`."""

    def __init__(
        self,
        session_dir: Path,
        *,
        mode: str = "gui",
        command: str = "",
        argv: list[str] | tuple[str, ...] | None = None,
    ) -> None:
        self.session_dir = session_dir
        self.session_dir.mkdir(parents=True, exist_ok=True)
        self.log_path = self.session_dir / SESSION_LOG_FILENAME
        self.can_trace_path = self.session_dir / CAN_TRACE_FILENAME
        self.meta_path = self.session_dir / META_FILENAME

        self.mode = mode
        self.command = command
        self.argv = sanitize_argv(argv)
        self.started_ts = time.time()
        self.started_mono = time.monotonic()
        self._closed = False
        self._close_lock = threading.Lock()
        self._exit_reason = "running"
        self._explicit_exit_reason: str | None = None

        self._log_lock = threading.Lock()
        self._meta_lock = threading.Lock()
        self._log_bytes = 0
        self._log_rotate_backoff_until = 0.0
        self._log_fh = self.log_path.open("a", encoding="utf-8", errors="replace", buffering=1)

        self._can_lock = threading.Lock()
        self._can_q: collections.deque[tuple[Any, ...]] = collections.deque()
        self._can_wake = threading.Event()
        self._can_flushed = threading.Event()
        self._can_flushed.set()
        self._can_stop = threading.Event()
        self._can_fh: Any = None
        self._can_bytes = 0
        self._can_rotate_backoff_until = 0.0
        self._can_dropped_pending = 0

        self._stats_lock = threading.Lock()
        self._stats: dict[str, int] = {
            "operations": 0,
            "failed_operations": 0,
            "errors": 0,
            "can_tx": 0,
            "can_rx": 0,
            "uds_tx": 0,
            "uds_rx": 0,
            "can_dropped": 0,
        }
        self._adapter_info: dict[str, str] = {}

        self._writer = threading.Thread(
            target=self._can_writer_loop,
            name="contitool-can-trace",
            daemon=True,
        )
        self._writer.start()

        self._write_meta()
        argv_txt = " ".join(self.argv) if self.argv else "-"
        self.write_line(
            "INFO",
            f"=== ContiTool {__version__} session started | mode={self.mode}"
            f"{f' cmd={self.command}' if self.command else ''} | pid={os.getpid()} | lang={get_lang()} | "
            f"os={platform.platform()} | python={sys.version.split()[0]} | argv={argv_txt} ===",
            ts=self.started_ts,
        )
        self.record_bus_event(
            "session_start",
            extra={
                "version": __version__,
                "mode": self.mode,
                "command": self.command,
                "pid": os.getpid(),
                "os": platform.platform(),
            },
        )

    def set_exit_reason(self, reason: str) -> None:
        if reason:
            self._explicit_exit_reason = str(reason)

    def _write_meta(self, *, finished_ts: float | None = None) -> None:
        with self._stats_lock:
            stats = dict(self._stats)
            adapter = dict(self._adapter_info)
        meta: dict[str, Any] = {
            "schema": "contitool.session_log.v1",
            "session_id": self.session_dir.name,
            "mode": self.mode,
            "command": self.command,
            "argv": self.argv,
            "version": __version__,
            "pid": os.getpid(),
            "os": platform.platform(),
            "python": sys.version.split()[0],
            "lang": get_lang(),
            "started_at": _fmt_iso(self.started_ts),
            "started_ts": round(self.started_ts, 6),
            "exit_reason": self._exit_reason,
            "adapter": adapter,
            "stats": stats,
            "files": {
                "log": SESSION_LOG_FILENAME,
                "can_trace": CAN_TRACE_FILENAME,
            },
        }
        if finished_ts is not None:
            meta["finished_at"] = _fmt_iso(finished_ts)
            meta["finished_ts"] = round(finished_ts, 6)
            meta["duration_sec"] = round(max(0.0, finished_ts - self.started_ts), 3)
        tmp = self.session_dir / f".{META_FILENAME}.{os.getpid()}.{threading.get_ident()}.tmp"
        with self._meta_lock:
            try:
                tmp.write_text(json.dumps(meta, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
                if not _replace_with_retry(tmp, self.meta_path):
                    with contextlib.suppress(OSError):
                        tmp.unlink(missing_ok=True)
            except OSError:
                with contextlib.suppress(OSError):
                    tmp.unlink(missing_ok=True)

    # ────────────────────────── program text log ──────────────────────────
    def _format_log_text(self, tag: str, message: str, ts: float) -> tuple[str, int]:
        stamp = _fmt_wall(ts)
        lines = str(message).splitlines() or [""]
        tag_pad = f"{tag:<4}"[:4]
        text = "".join(f"{stamp} [{tag_pad}] {line}\n" for line in lines)
        return text, len(text.encode("utf-8", errors="replace"))

    def write_line(self, tag: str, message: str, *, ts: float | None = None) -> None:
        if self._closed:
            return
        text, encoded_len = self._format_log_text(tag, message, time.time() if ts is None else ts)
        with self._log_lock:
            if self._closed or self._log_fh is None:
                return
            try:
                if (
                    self._log_bytes + encoded_len > SESSION_LOG_MAX_BYTES
                    and time.monotonic() >= self._log_rotate_backoff_until
                ):
                    self._rotate_session_log_locked()
                    if self._log_fh is None:
                        return
                self._log_fh.write(text)
                self._log_bytes += encoded_len
            except OSError:
                pass

    def _rotate_session_log_locked(self) -> None:
        if self._log_fh is not None:
            with contextlib.suppress(OSError):
                self._log_fh.flush()
                self._log_fh.close()
            self._log_fh = None
        rotated = self.session_dir / "session.1.log"
        moved = False
        if self.log_path.exists():
            moved = _replace_with_retry(self.log_path, rotated)
            if not moved:
                self._log_rotate_backoff_until = time.monotonic() + ROTATE_RETRY_BACKOFF_SEC
        try:
            self._log_fh = self.log_path.open("a", encoding="utf-8", errors="replace", buffering=1)
            if moved:
                self._log_bytes = 0
            else:
                try:
                    self._log_bytes = self.log_path.stat().st_size
                except OSError:
                    self._log_bytes = 0
        except OSError:
            self._log_fh = None

    def record_log(self, entry: LogEntry) -> None:
        tag = _LEVEL_TAG.get(entry.level, "INFO")
        if entry.level == "error":
            with self._stats_lock:
                self._stats["errors"] += 1
        self.write_line(tag, entry.message, ts=entry.timestamp)

    def record_adapter(self, *, interface: str = "", port: str = "", title: str = "", out_dir: str = "") -> None:
        with self._stats_lock:
            self._adapter_info = {
                "interface": interface,
                "port": port,
                "title": title,
                "out_dir": out_dir,
            }
        self.write_line(
            "INFO",
            f"Adapter: interface={interface or '-'} port={port or '-'} title={title or '-'} out_dir={out_dir or '-'}",
        )
        self._write_meta()

    def record_event(self, category: str, message: str) -> None:
        cat = (category or "INFO")[:4].upper()
        if cat.startswith("ERR"):
            with self._stats_lock:
                self._stats["errors"] += 1
        self.write_line(cat, message)

    def record_operation_start(self, title: str) -> None:
        with self._stats_lock:
            self._stats["operations"] += 1
        self.write_line("OP  ", f"── START: {title}")
        self.record_bus_event("op_start", extra={"title": title})

    def record_operation_end(
        self,
        title: str,
        *,
        status: str,
        summary: str = "",
        elapsed_sec: float | None = None,
        traceback_text: str = "",
    ) -> None:
        if status == "error":
            with self._stats_lock:
                self._stats["failed_operations"] += 1
        dur = f" ({elapsed_sec:.2f}s)" if elapsed_sec is not None else ""
        tail = f" | {summary}" if summary and summary != title else ""
        self.write_line("OP  ", f"── END [{status.upper()}]: {title}{dur}{tail}")
        if traceback_text:
            self.write_line("TB  ", traceback_text.rstrip())
        self.record_bus_event(
            "op_end",
            extra={
                "title": title,
                "status": status,
                **({"summary": summary} if summary else {}),
                **({"elapsed_sec": round(elapsed_sec, 3)} if elapsed_sec is not None else {}),
            },
        )
        self._write_meta()

    def record_exception(self, context: str, exc_type: Any, exc: BaseException, tb: Any) -> None:
        with self._stats_lock:
            self._stats["errors"] += 1
        try:
            exc_name = getattr(exc_type, "__name__", str(exc_type))
            exc_msg = str(exc)
        except Exception:  # noqa: BLE001
            exc_name, exc_msg = "Exception", "<unprintable exception>"
        try:
            formatted = "".join(tb_mod.format_exception(exc_type, exc, tb)).rstrip()
        except Exception:  # noqa: BLE001
            formatted = ""
        self.write_line("ERR ", f"Unhandled exception ({context}): {exc_name}: {exc_msg}")
        if formatted:
            self.write_line("TB  ", formatted)
        self._write_meta()

    # ────────────────────────── async CAN trace ──────────────────────────
    def _enqueue_can(self, item: tuple[Any, ...], *, stat_key: str | None = None) -> bool:
        if self._closed:
            return False
        with self._can_lock:
            if self._closed:
                return False
            if len(self._can_q) >= CAN_QUEUE_MAX:
                self._can_dropped_pending += 1
                with self._stats_lock:
                    self._stats["can_dropped"] += 1
                return False
            self._can_q.append(item)
            self._can_flushed.clear()
        if stat_key is not None:
            with self._stats_lock:
                self._stats[stat_key] += 1
        if not self._can_wake.is_set():
            self._can_wake.set()
        return True

    def record_can_frame(
        self,
        direction: str,
        bus: str,
        arb_id: int,
        extended: bool,
        data: bytes,
        *,
        flags: bytes | None = None,
    ) -> None:
        if self._closed:
            return
        stat_key = "can_tx" if direction == "tx" else ("can_rx" if direction == "rx" else None)
        self._enqueue_can(
            ("frame", time.time(), time.monotonic() - self.started_mono, direction, bus, int(arb_id), bool(extended), bytes(data), flags),
            stat_key=stat_key,
        )

    def record_can_uds(
        self,
        direction: str,
        bus: str,
        arb_id: int,
        payload: bytes,
        *,
        extended: bool = False,
    ) -> None:
        if self._closed:
            return
        is_ext = bool(extended) or int(arb_id) > 0x7FF
        stat_key = "uds_tx" if direction == "uds_tx" else ("uds_rx" if direction == "uds_rx" else None)
        self._enqueue_can(
            ("uds", time.time(), time.monotonic() - self.started_mono, direction, bus, int(arb_id), is_ext, bytes(payload)),
            stat_key=stat_key,
        )

    def record_can_uds_error(self, bus: str, arb_id: int, error: str, *, extended: bool = False) -> None:
        if self._closed:
            return
        is_ext = bool(extended) or int(arb_id) > 0x7FF
        self._enqueue_can(("uds_err", time.time(), time.monotonic() - self.started_mono, bus, int(arb_id), is_ext, str(error)))

    def record_bus_event(self, event: str, *, bus: str = "", extra: dict[str, Any] | None = None) -> None:
        if self._closed:
            return
        self._enqueue_can(("meta", time.time(), time.monotonic() - self.started_mono, event, bus, dict(extra or {})))

    def _open_can_file(self) -> Any:
        if self._can_fh is None:
            self._can_fh = self.can_trace_path.open("a", encoding="utf-8", errors="replace", buffering=65536)
            try:
                self._can_bytes = self.can_trace_path.stat().st_size
            except OSError:
                self._can_bytes = 0
        return self._can_fh

    def _rotate_can_file(self) -> None:
        if time.monotonic() < self._can_rotate_backoff_until:
            return
        if self._can_fh is not None:
            with contextlib.suppress(OSError):
                self._can_fh.flush()
                self._can_fh.close()
            self._can_fh = None
        if not self.can_trace_path.exists():
            self._can_bytes = 0
            return
        # Move the active file out of the way FIRST: if locked on Windows, leave history intact and back off.
        staging = self.session_dir / f".{CAN_TRACE_FILENAME}.rotating"
        if not _replace_with_retry(self.can_trace_path, staging):
            self._can_rotate_backoff_until = time.monotonic() + ROTATE_RETRY_BACKOFF_SEC
            return
        for idx in range(CAN_MAX_SEGMENTS - 1, 1, -1):
            src = self.session_dir / f"can_trace.{idx - 1}.jsonl"
            dst = self.session_dir / f"can_trace.{idx}.jsonl"
            if src.exists():
                _replace_with_retry(src, dst)
        dst1 = self.session_dir / "can_trace.1.jsonl"
        if not _replace_with_retry(staging, dst1):
            # Best-effort restore so no trace data is orphaned in staging
            _replace_with_retry(staging, self.can_trace_path)
            self._can_rotate_backoff_until = time.monotonic() + ROTATE_RETRY_BACKOFF_SEC
            return
        self._can_bytes = 0

    @staticmethod
    def _format_can_item(item: tuple[Any, ...]) -> str:
        kind = item[0]
        if kind == "frame":
            _k, ts, dt, direction, bus, arb_id, ext, data, flags = item
            id_str = f"0x{arb_id:08X}" if ext else f"0x{arb_id:03X}"
            rec: dict[str, Any] = {
                "t": round(ts, 6),
                "dt": round(dt, 6),
                "dir": direction,
                "bus": bus,
                "id": id_str,
                "ext": ext,
                "dlc": len(data),
                "data": data.hex(),
            }
            if flags:
                rec["flags"] = flags.hex()
            return json.dumps(rec, separators=(",", ":")) + "\n"
        if kind == "uds":
            _k, ts, dt, direction, bus, arb_id, ext, payload = item
            id_str = f"0x{arb_id:08X}" if ext else f"0x{arb_id:03X}"
            return (
                json.dumps(
                    {
                        "t": round(ts, 6),
                        "dt": round(dt, 6),
                        "dir": direction,
                        "bus": bus,
                        "id": id_str,
                        "ext": ext,
                        "len": len(payload),
                        "data": payload.hex(),
                    },
                    separators=(",", ":"),
                )
                + "\n"
            )
        if kind == "uds_err":
            _k, ts, dt, bus, arb_id, ext, err = item
            id_str = f"0x{arb_id:08X}" if ext else f"0x{arb_id:03X}"
            return (
                json.dumps(
                    {
                        "t": round(ts, 6),
                        "dt": round(dt, 6),
                        "dir": "uds_err",
                        "bus": bus,
                        "id": id_str,
                        "ext": ext,
                        "error": err,
                    },
                    separators=(",", ":"),
                )
                + "\n"
            )
        if kind == "dropped":
            _k, ts, dt, count = item
            return (
                json.dumps(
                    {"t": round(ts, 6), "dt": round(dt, 6), "dir": "meta", "event": "can_dropped", "count": count},
                    separators=(",", ":"),
                )
                + "\n"
            )
        _k, ts, dt, event, bus, extra = item
        rec = {"t": round(ts, 6), "dt": round(dt, 6), "dir": "meta", "event": event}
        if bus:
            rec["bus"] = bus
        if extra:
            rec.update(extra)
        return json.dumps(rec, ensure_ascii=False, separators=(",", ":"), default=str) + "\n"

    def _safe_format_item(self, item: tuple[Any, ...]) -> str:
        try:
            return self._format_can_item(item)
        except Exception as exc:  # noqa: BLE001
            return (
                json.dumps(
                    {
                        "t": round(time.time(), 6),
                        "dt": round(time.monotonic() - self.started_mono, 6),
                        "dir": "meta",
                        "event": "format_error",
                        "error": f"{type(exc).__name__}: {exc}",
                    },
                    separators=(",", ":"),
                )
                + "\n"
            )

    def _drain_can_batch(self) -> int:
        batch: list[tuple[Any, ...]] = []
        dropped = 0
        with self._can_lock:
            if self._can_dropped_pending:
                dropped = self._can_dropped_pending
                self._can_dropped_pending = 0
            while self._can_q and len(batch) < 1024:
                batch.append(self._can_q.popleft())
            if not self._can_q:
                self._can_wake.clear()
        if dropped:
            batch.append(("dropped", time.time(), time.monotonic() - self.started_mono, dropped))
        if not batch:
            return 0
        formatted = [self._safe_format_item(it) for it in batch]
        lines = "".join(formatted)
        nbytes = len(lines.encode("utf-8", errors="replace"))
        try:
            if self._can_bytes + nbytes <= CAN_ROTATE_BYTES or time.monotonic() < self._can_rotate_backoff_until:
                fh = self._open_can_file()
                fh.write(lines)
                fh.flush()
                self._can_bytes += nbytes
            else:
                buf: list[str] = []
                buf_bytes = 0
                for line in formatted:
                    line_bytes = len(line.encode("utf-8", errors="replace"))
                    if (
                        (self._can_bytes + buf_bytes) > 0
                        and self._can_bytes + buf_bytes + line_bytes > CAN_ROTATE_BYTES
                        and time.monotonic() >= self._can_rotate_backoff_until
                    ):
                        if buf:
                            fh = self._open_can_file()
                            fh.write("".join(buf))
                            fh.flush()
                            self._can_bytes += buf_bytes
                            buf.clear()
                            buf_bytes = 0
                        self._rotate_can_file()
                    buf.append(line)
                    buf_bytes += line_bytes
                if buf:
                    fh = self._open_can_file()
                    fh.write("".join(buf))
                    fh.flush()
                    self._can_bytes += buf_bytes
        except OSError:
            pass
        return len(batch)

    def _can_writer_loop(self) -> None:
        try:
            while True:
                self._can_wake.wait(timeout=0.1)
                while self._drain_can_batch():
                    pass
                with self._can_lock:
                    empty = not self._can_q and not self._can_dropped_pending
                    if empty:
                        self._can_flushed.set()
                    should_stop = self._can_stop.is_set() and empty
                if should_stop:
                    break
        finally:
            if self._can_fh is not None:
                with contextlib.suppress(OSError):
                    self._can_fh.flush()
                    self._can_fh.close()
                self._can_fh = None
            self._can_flushed.set()

    def flush(self, timeout: float = 2.0) -> None:
        with self._log_lock:
            if self._log_fh is not None:
                with contextlib.suppress(OSError):
                    self._log_fh.flush()
        self._can_wake.set()
        if self._writer.is_alive():
            self._can_flushed.wait(timeout=timeout)
        if not self._closed:
            self._write_meta()

    def close(self, *, exit_reason: str = "normal") -> None:
        with self._close_lock:
            if self._closed:
                return
            finished_ts = time.time()
            final_reason = (
                self._explicit_exit_reason
                if (exit_reason == "normal" and self._explicit_exit_reason)
                else exit_reason
            )
            self._exit_reason = final_reason
            banner, _ = self._format_log_text(
                "INFO",
                f"=== ContiTool session finished | reason={final_reason} | duration={max(0.0, finished_ts - self.started_ts):.2f}s ===",
                finished_ts,
            )
            # Seal session.log atomically so nothing can append after the closing banner.
            with self._log_lock:
                if self._log_fh is not None:
                    with contextlib.suppress(OSError):
                        self._log_fh.write(banner)
                        self._log_fh.flush()
                        self._log_fh.close()
                    self._log_fh = None
            # Seal CAN queue atomically with session_end as the final item.
            with self._can_lock:
                self._can_q.append(
                    (
                        "meta",
                        finished_ts,
                        time.monotonic() - self.started_mono,
                        "session_end",
                        "",
                        {"reason": final_reason, "duration_sec": round(max(0.0, finished_ts - self.started_ts), 3)},
                    )
                )
                self._can_flushed.clear()
                self._closed = True
                self._can_stop.set()
            self._can_wake.set()
            if self._writer.is_alive():
                self._writer.join(timeout=3.0)
            self._write_meta(finished_ts=finished_ts)


# ────────────────────────── process-wide lifecycle ──────────────────────────
def _thread_excepthook(args: threading.ExceptHookArgs) -> None:
    sess = _ACTIVE
    if sess is not None and args.exc_value is not None and issubclass(args.exc_type, Exception):
        tname = getattr(args.thread, "name", "thread")
        sess.record_exception(f"thread:{tname}", args.exc_type, args.exc_value, args.exc_traceback)
    if callable(_PREV_THREAD_EXCEPTHOOK):
        _PREV_THREAD_EXCEPTHOOK(args)


def _atexit_close() -> None:
    stop_session(exit_reason="atexit")


def start_session(
    *,
    mode: str = "gui",
    command: str = "",
    argv: list[str] | tuple[str, ...] | None = None,
    base_root: Path | None = None,
) -> SessionLog | None:
    """Start (or replace) the active process-wide session logger. Never raises on disk errors."""
    global _ACTIVE, _ATEXIT_REGISTERED, _PREV_THREAD_EXCEPTHOOK, _THREAD_HOOK_INSTALLED
    root = logs_root(base_root)
    old_sess: SessionLog | None = None
    with _STATE_LOCK:
        old_sess = _ACTIVE
        _ACTIVE = None
        tag = _sanitize_token(f"{mode}_{command}" if command else mode)
        stamp = time.strftime("%Y-%m-%d_%H-%M-%S")
        cand = root / f"{stamp}_{tag}_pid{os.getpid()}"
        suffix = 2
        while cand.exists():
            cand = root / f"{stamp}_{tag}_pid{os.getpid()}_{suffix}"
            suffix += 1
        try:
            sess = SessionLog(cand, mode=mode, command=command, argv=argv)
        except OSError:
            sess = None
        _ACTIVE = sess
        if sess is not None:
            if not _ATEXIT_REGISTERED:
                atexit.register(_atexit_close)
                _ATEXIT_REGISTERED = True
            if not _THREAD_HOOK_INSTALLED:
                _PREV_THREAD_EXCEPTHOOK = getattr(threading, "excepthook", None)
                threading.excepthook = _thread_excepthook
                _THREAD_HOOK_INSTALLED = True
    if old_sess is not None:
        old_sess.close(exit_reason="replaced")
    if sess is not None:
        with contextlib.suppress(OSError):
            prune_old_sessions(root, keep_dir=sess.session_dir)
    return sess


def stop_session(*, exit_reason: str = "normal") -> None:
    global _ACTIVE
    with _STATE_LOCK:
        sess = _ACTIVE
        _ACTIVE = None
    if sess is not None:
        sess.close(exit_reason=exit_reason)


def active_session() -> SessionLog | None:
    return _ACTIVE


def active_session_dir() -> Path | None:
    sess = _ACTIVE
    return sess.session_dir if sess is not None else None


def flush_active_session(timeout: float = 2.0) -> None:
    sess = _ACTIVE
    if sess is not None:
        sess.flush(timeout=timeout)


@contextlib.contextmanager
def session_scope(
    *,
    mode: str = "cli",
    command: str = "",
    argv: list[str] | tuple[str, ...] | None = None,
    base_root: Path | None = None,
) -> Iterator[SessionLog | None]:
    """Re-entrant session scope: nested scopes preserve and restore any outer active session."""
    global _ACTIVE, _ATEXIT_REGISTERED, _PREV_THREAD_EXCEPTHOOK, _THREAD_HOOK_INSTALLED
    root = logs_root(base_root)
    with _STATE_LOCK:
        prev = _ACTIVE
        tag = _sanitize_token(f"{mode}_{command}" if command else mode)
        stamp = time.strftime("%Y-%m-%d_%H-%M-%S")
        cand = root / f"{stamp}_{tag}_pid{os.getpid()}"
        suffix = 2
        while cand.exists():
            cand = root / f"{stamp}_{tag}_pid{os.getpid()}_{suffix}"
            suffix += 1
        try:
            sess: SessionLog | None = SessionLog(cand, mode=mode, command=command, argv=argv)
        except OSError:
            sess = None
        if sess is not None:
            _ACTIVE = sess
            if not _ATEXIT_REGISTERED:
                atexit.register(_atexit_close)
                _ATEXIT_REGISTERED = True
            if not _THREAD_HOOK_INSTALLED:
                _PREV_THREAD_EXCEPTHOOK = getattr(threading, "excepthook", None)
                threading.excepthook = _thread_excepthook
                _THREAD_HOOK_INSTALLED = True
    if sess is not None:
        with contextlib.suppress(OSError):
            prune_old_sessions(root, keep_dir=sess.session_dir)

    reason = "normal"
    try:
        yield sess
    except SystemExit as exc:
        code = exc.code
        reason = "normal" if code in (None, 0) else f"exit:{code}"
        raise
    except KeyboardInterrupt:
        reason = "interrupted"
        raise
    except BaseException as exc:
        reason = f"error:{type(exc).__name__}"
        raise
    finally:
        if sess is not None:
            with _STATE_LOCK:
                if _ACTIVE is sess:
                    _ACTIVE = prev
            sess.close(exit_reason=reason)


# ────────────────────────── hot-path trace suspend ──────────────────────────
def push_can_trace_suspend(*, reason: str = "", bus: str = "") -> None:
    """Pause raw frame recording during bulk flash streams or sub-ms timing loops."""
    global _CAN_TRACE_SUSPENDED
    with _SUSPEND_LOCK:
        _CAN_TRACE_SUSPENDED += 1
        first = _CAN_TRACE_SUSPENDED == 1
    if first:
        record_bus_event("trace_suspended", bus=bus, extra={"reason": reason} if reason else None)


def pop_can_trace_suspend(*, bus: str = "", summary: dict[str, Any] | None = None) -> None:
    global _CAN_TRACE_SUSPENDED
    with _SUSPEND_LOCK:
        if _CAN_TRACE_SUSPENDED > 0:
            _CAN_TRACE_SUSPENDED -= 1
        resumed = _CAN_TRACE_SUSPENDED == 0
    if resumed:
        record_bus_event("trace_resumed", bus=bus, extra=summary)


@contextlib.contextmanager
def suspend_can_trace(*, reason: str = "", bus: str = "") -> Iterator[None]:
    push_can_trace_suspend(reason=reason, bus=bus)
    try:
        yield
    finally:
        pop_can_trace_suspend(bus=bus)


# ────────────────────────── lightweight global hooks ──────────────────────────
def record_log(entry: LogEntry) -> None:
    sess = _ACTIVE
    if sess is not None:
        sess.record_log(entry)


def record_adapter(*, interface: str = "", port: str = "", title: str = "", out_dir: str = "") -> None:
    sess = _ACTIVE
    if sess is not None:
        sess.record_adapter(interface=interface, port=port, title=title, out_dir=out_dir)


def record_event(category: str, message: str) -> None:
    sess = _ACTIVE
    if sess is not None:
        sess.record_event(category, message)


def record_operation_start(title: str) -> None:
    sess = _ACTIVE
    if sess is not None:
        sess.record_operation_start(title)


def record_operation_end(
    title: str,
    *,
    status: str,
    summary: str = "",
    elapsed_sec: float | None = None,
    traceback_text: str = "",
) -> None:
    sess = _ACTIVE
    if sess is not None:
        sess.record_operation_end(
            title,
            status=status,
            summary=summary,
            elapsed_sec=elapsed_sec,
            traceback_text=traceback_text,
        )


def record_exception(context: str, exc_type: Any, exc: BaseException, tb: Any) -> None:
    sess = _ACTIVE
    if sess is not None:
        sess.record_exception(context, exc_type, exc, tb)


def record_can_frame(
    direction: str,
    bus: str,
    arb_id: int,
    extended: bool,
    data: bytes,
    *,
    flags: bytes | None = None,
) -> None:
    if _CAN_TRACE_SUSPENDED:
        return
    sess = _ACTIVE
    if sess is not None:
        sess.record_can_frame(direction, bus, arb_id, extended, data, flags=flags)


def record_can_uds(
    direction: str,
    bus: str,
    arb_id: int,
    payload: bytes,
    *,
    extended: bool = False,
) -> None:
    sess = _ACTIVE
    if sess is not None:
        sess.record_can_uds(direction, bus, arb_id, payload, extended=extended)


def record_can_uds_error(bus: str, arb_id: int, error: str, *, extended: bool = False) -> None:
    sess = _ACTIVE
    if sess is not None:
        sess.record_can_uds_error(bus, arb_id, error, extended=extended)


def record_bus_event(event: str, *, bus: str = "", extra: dict[str, Any] | None = None) -> None:
    sess = _ACTIVE
    if sess is not None:
        sess.record_bus_event(event, bus=bus, extra=extra)


def attach_bus_trace(
    bus: Any,
    bus_tag: str,
    *,
    extra: dict[str, Any] | None = None,
    emit_open: bool = True,
) -> Any:
    """Bind lightweight raw CAN TX/RX tracing onto a `python-can` bus instance without changing `type(bus)`."""
    if (
        bus is None
        or getattr(bus, "_contitool_native_trace", False)
        or getattr(bus, "_contitool_session_traced", False)
    ):
        return bus
    orig_send = getattr(bus, "send", None)
    orig_recv = getattr(bus, "recv", None)
    orig_send_batch = getattr(bus, "send_batch", None)
    orig_shutdown = getattr(bus, "shutdown", None)
    if not callable(orig_send) or not callable(orig_recv):
        return bus

    in_batch = threading.local()
    closed_logged = False

    def _traced_send(msg: Any, *args: Any, **kwargs: Any) -> Any:
        if not getattr(in_batch, "active", False) and _ACTIVE is not None and not _CAN_TRACE_SUSPENDED:
            record_can_frame(
                "tx",
                bus_tag,
                int(msg.arbitration_id),
                bool(getattr(msg, "is_extended_id", False)),
                bytes(msg.data),
            )
        try:
            return orig_send(msg, *args, **kwargs)
        except BaseException as exc:
            if not getattr(in_batch, "active", False) and _ACTIVE is not None:
                record_bus_event(
                    "tx_err",
                    bus=bus_tag,
                    extra={
                        "id": f"0x{int(msg.arbitration_id):08X}" if getattr(msg, "is_extended_id", False) else f"0x{int(msg.arbitration_id):03X}",
                        "error": f"{type(exc).__name__}: {exc}",
                    },
                )
            raise

    def _traced_recv(*args: Any, **kwargs: Any) -> Any:
        msg = orig_recv(*args, **kwargs)
        if msg is not None and _ACTIVE is not None and not _CAN_TRACE_SUSPENDED:
            record_can_frame(
                "rx",
                bus_tag,
                int(msg.arbitration_id),
                bool(getattr(msg, "is_extended_id", False)),
                bytes(msg.data),
            )
        return msg

    saved: dict[str, tuple[bool, Any]] = {}
    for attr in ("send", "recv", "send_batch", "shutdown", "_trace_tag"):
        in_dict = attr in getattr(bus, "__dict__", {})
        saved[attr] = (in_dict, bus.__dict__.get(attr) if in_dict else None)

    try:
        bus.send = _traced_send
        bus.recv = _traced_recv
        bus._trace_tag = bus_tag
        if callable(orig_send_batch):

            def _traced_send_batch(msgs: Any, *args: Any, **kwargs: Any) -> Any:
                batch_list = msgs if isinstance(msgs, (list, tuple)) else list(msgs)
                if _ACTIVE is not None and not _CAN_TRACE_SUSPENDED:
                    for msg in batch_list:
                        record_can_frame(
                            "tx",
                            bus_tag,
                            int(msg.arbitration_id),
                            bool(getattr(msg, "is_extended_id", False)),
                            bytes(msg.data),
                        )
                in_batch.active = True
                try:
                    return orig_send_batch(batch_list, *args, **kwargs)
                except BaseException as exc:
                    if _ACTIVE is not None:
                        record_bus_event(
                            "tx_err",
                            bus=bus_tag,
                            extra={"batch_len": len(batch_list), "error": f"{type(exc).__name__}: {exc}"},
                        )
                    raise
                finally:
                    in_batch.active = False

            bus.send_batch = _traced_send_batch
        if callable(orig_shutdown):

            def _traced_shutdown(*args: Any, **kwargs: Any) -> Any:
                nonlocal closed_logged
                try:
                    return orig_shutdown(*args, **kwargs)
                finally:
                    if not closed_logged:
                        closed_logged = True
                        record_bus_event("bus_close", bus=bus_tag)

            bus.shutdown = _traced_shutdown
        bus._contitool_session_traced = True
        bus._contitool_orig_trace_methods = saved
    except (AttributeError, TypeError):
        return bus
    if emit_open:
        record_bus_event("bus_open", bus=bus_tag, extra=extra)
    return bus


def detach_bus_trace(bus: Any) -> None:
    """Restore original bus methods previously wrapped by `attach_bus_trace` (used on non-owned links)."""
    if bus is None or not getattr(bus, "_contitool_session_traced", False):
        return
    saved = getattr(bus, "_contitool_orig_trace_methods", None)
    if isinstance(saved, dict):
        for attr, (was_in_dict, orig_val) in saved.items():
            try:
                if was_in_dict:
                    setattr(bus, attr, orig_val)
                elif attr in getattr(bus, "__dict__", {}):
                    delattr(bus, attr)
            except (AttributeError, TypeError):
                pass
    for meta_attr in ("_contitool_session_traced", "_contitool_orig_trace_methods"):
        with contextlib.suppress(AttributeError, TypeError):
            if meta_attr in getattr(bus, "__dict__", {}):
                delattr(bus, meta_attr)
