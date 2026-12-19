"""Tests for always-on per-session logging (`session.log`, `can_trace.jsonl`, `meta.json`)."""

from __future__ import annotations

import collections
import contextlib
import json
import os
from pathlib import Path
import queue
import threading
import time
import zipfile

import can
import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from contitool import report, session_log
from contitool.can.canhacker import CanHackerBus
from contitool.can.dpdu import DPduBus
from contitool.can.fpke import FpkeCanLink
from contitool.can.j2534 import J2534Bus
from contitool.can.transport import J533CanLink
from contitool.cli.main import main as cli_main
from contitool.i18n import set_lang, tr
from contitool.progress import OperationReporter
from contitool.storage import runs_root


def _read_jsonl(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def test_session_scope_lifecycle_reporter_and_meta(tmp_path: Path) -> None:
    with session_log.session_scope(
        mode="cli",
        command="inspect",
        argv=[
            "inspect",
            "--kc", "0123456789ABCDEF0123456789ABCDEF",
            "--k5=AABBCCDD00112233445566778899EEFF",
            "--dash-cs", "11223344556677889900AABBCCDDEEFF",
            "--fd11-key=FFEEDDCCBBAA00998877665544332211",
            "--set", "05=DEADBEEF00112233445566778899AABB",
            "-k", "CAFEBABE00112233445566778899AABB",
            "-k0102030405060708090A0B0C0D0E0F10",
            "--vin", "WVWZZZAUZNW000001",
            "--current-ik", "102030405060708090A0B0C0D0E0F001",
            "--json",
        ],
        base_root=tmp_path,
    ) as sess:
        assert sess is not None
        assert session_log.active_session() is sess
        assert session_log.active_session_dir() == sess.session_dir

        session_log.record_adapter(interface="slcan", port="COM7", title="CANable", out_dir=str(tmp_path))
        session_log.record_operation_start("Reading ECU memory")
        rep = OperationReporter()
        rep.step(1, 2, "Identify")
        rep.info("Connected to 3Q0907530AA")
        rep.warning("Retry #1")
        rep.error("Timeout waiting for 0x77A")
        session_log.record_operation_end(
            "Reading ECU memory",
            status="error",
            summary="Timeout",
            elapsed_sec=1.25,
            traceback_text="Traceback (most recent call last):\nTimeoutError: timeout",
        )
        sess_dir = sess.session_dir

    assert session_log.active_session() is None
    assert (sess_dir / "session.log").is_file()
    assert (sess_dir / "can_trace.jsonl").is_file()
    assert (sess_dir / "meta.json").is_file()

    log_txt = (sess_dir / "session.log").read_text(encoding="utf-8")
    assert "ContiTool" in log_txt and "session started" in log_txt
    assert "── START: Reading ECU memory" in log_txt
    assert "Connected to 3Q0907530AA" in log_txt
    assert "── END [ERROR]: Reading ECU memory (1.25s) | Timeout" in log_txt
    assert "TimeoutError: timeout" in log_txt
    assert "session finished | reason=normal" in log_txt
    for leaked in (
        "0123456789ABCDEF0123456789ABCDEF",
        "AABBCCDD00112233445566778899EEFF",
        "11223344556677889900AABBCCDDEEFF",
        "FFEEDDCCBBAA00998877665544332211",
        "DEADBEEF00112233445566778899AABB",
        "CAFEBABE00112233445566778899AABB",
        "0102030405060708090A0B0C0D0E0F10",
        "102030405060708090A0B0C0D0E0F001",
        "WVWZZZAUZNW000001",
    ):
        assert leaked not in log_txt

    meta = json.loads((sess_dir / "meta.json").read_text(encoding="utf-8"))
    assert meta["schema"] == "contitool.session_log.v1"
    assert meta["mode"] == "cli"
    assert meta["command"] == "inspect"
    assert meta["exit_reason"] == "normal"
    assert meta["finished_ts"] >= meta["started_ts"]
    assert meta["adapter"]["interface"] == "slcan"
    assert meta["stats"]["operations"] == 1
    assert meta["stats"]["failed_operations"] == 1
    assert meta["stats"]["errors"] == 1  # single count (no double-count with failed_operations)
    assert meta["argv"] == [
        "inspect",
        "--kc", "[REDACTED]",
        "--k5=[REDACTED]",
        "--dash-cs", "[REDACTED]",
        "--fd11-key=[REDACTED]",
        "--set", "05=[REDACTED]",
        "-k", "[REDACTED]",
        "-k[REDACTED]",
        "--vin", "[REDACTED]",
        "--current-ik", "[REDACTED]",
        "--json",
    ]

    events = _read_jsonl(sess_dir / "can_trace.jsonl")
    kinds = [row.get("event") for row in events if row.get("dir") == "meta"]
    assert "session_start" in kinds
    assert "op_start" in kinds
    assert "op_end" in kinds
    assert "session_end" in kinds


def test_attach_detach_bus_trace_preserves_type_dict_and_handles_batch_and_errors(tmp_path: Path) -> None:
    ch = f"session-trace-{os.getpid()}-{time.monotonic_ns()}"
    with session_log.session_scope(mode="cli", command="can", base_root=tmp_path) as sess:
        assert sess is not None
        bus_a = can.Bus(interface="virtual", channel=ch)
        bus_b = can.Bus(interface="virtual", channel=ch)
        try:
            orig_type = type(bus_a)
            bus_a.echo_trace = True  # contract checked by transport.py
            sent_batch: list[can.Message] = []
            bus_a.send_batch = lambda msgs, timeout=None: sent_batch.extend(msgs)  # type: ignore[method-assign]

            traced_a = session_log.attach_bus_trace(bus_a, "virtual:a", extra={"bitrate": 500000})
            assert traced_a is bus_a
            assert type(traced_a) is orig_type
            assert "echo_trace" in traced_a.__dict__
            assert getattr(traced_a, "_trace_tag", "") == "virtual:a"

            # Re-attaching is idempotent
            assert session_log.attach_bus_trace(bus_a, "virtual:a") is bus_a

            bus_a.send(can.Message(arbitration_id=0x710, data=bytes.fromhex("02 10 03 55 55 55 55 55"), is_extended_id=False))
            got = bus_b.recv(timeout=1.0)
            assert got is not None and got.arbitration_id == 0x710

            # Extended 29-bit reply back to bus_a
            bus_b.send(can.Message(arbitration_id=0x17FC007B, data=bytes.fromhex("06 50 03 00 32 01 F4"), is_extended_id=True))
            rx = bus_a.recv(timeout=1.0)
            assert rx is not None and rx.arbitration_id == 0x17FC007B

            # send_batch accepting a single-use generator
            gen = (can.Message(arbitration_id=0x6F0, data=bytes([i]), is_extended_id=False) for i in (1, 2))
            bus_a.send_batch(gen)
            assert len(sent_batch) == 2

            # Detaching restores original methods cleanly on non-owned buses
            session_log.detach_bus_trace(bus_a)
            assert not getattr(bus_a, "_contitool_session_traced", False)
            assert "_trace_tag" not in bus_a.__dict__
        finally:
            bus_a.shutdown()
            bus_b.shutdown()
        sess_dir = sess.session_dir

    rows = _read_jsonl(sess_dir / "can_trace.jsonl")
    tx_rows = [r for r in rows if r.get("dir") == "tx"]
    rx_rows = [r for r in rows if r.get("dir") == "rx"]
    assert any(r["id"] == "0x710" and r["data"] == "0210035555555555" for r in tx_rows)
    assert any(r["id"] == "0x6F0" and r["data"] == "01" for r in tx_rows)
    assert any(r["id"] == "0x6F0" and r["data"] == "02" for r in tx_rows)
    assert any(r["id"] == "0x17FC007B" and r.get("ext") is True and r["data"] == "065003003201f4" for r in rx_rows)


def test_dpdu_j2534_canhacker_fpke_hw_uds_and_suspend_rx_trace(tmp_path: Path) -> None:
    """Verify native bus wrappers, bounded per-op can.jsonl vs full session can_trace.jsonl, and suspend_rx_trace."""
    long_uds_resp = bytes([0x62, 0xF1, 0x90]) + bytes(range(0x30, 0x48))  # 27 bytes (> 16B per-op cap)

    with session_log.session_scope(mode="cli", command="fpke", base_root=tmp_path) as sess:
        assert sess is not None

        # 1) DPduBus: hardware ISO-TP request_uds + FpkeCanLink per-op can.jsonl without polluting .can.log
        class _FakeDPduBus(DPduBus):
            def __init__(self) -> None:
                self._trace_tag = "dpdu:fake"
                self._uds_link = 1
                self._uds_ids = (0x714, 0x77E)
                self.spent = False
                self._can_log = None
                self.tx_frames = 0
                self.rx_frames = 0
                self.uds_only = True
                self.uds_refusal = ""
                self._exchanges = 0
                self._tx_echo_logged = 0

            def _drain_uds_leftovers(self, hcll: int) -> None:
                pass

            def _exchange_uds(self, hcll: int, payload: bytes, response: object, timeout: float, allow_pending: bool) -> bytes:
                self._exchanges += 1
                session_log.record_can_uds("uds_pending", self._trace_tag, self._uds_ids[1], bytes([0x7F, payload[0], 0x78]))
                return long_uds_resp

            @contextlib.contextmanager
            def uds_session(self, tx_id: int, rx_id: int, *, extended: bool = False):
                self._uds_ids = (tx_id, rx_id)
                session_log.record_bus_event(
                    "uds_session_open",
                    bus=self._trace_tag,
                    extra={"tx_id": f"0x{tx_id:03X}", "rx_id": f"0x{rx_id:03X}", "ext": extended, "active": True},
                )
                try:
                    yield True
                finally:
                    session_log.record_bus_event("uds_session_close", bus=self._trace_tag)

            def _recv_internal(self, timeout: float | None = None) -> tuple[can.Message | None, bool]:
                return None, False

            def close_uds_session(self) -> None:
                pass

            def shutdown(self) -> None:
                pass

        dpdu_bus = _FakeDPduBus()
        assert getattr(dpdu_bus, "_contitool_native_trace", False) is True
        op_can_jsonl = tmp_path / "fpke_op" / "can.jsonl"
        link = FpkeCanLink("", interface="dpdu", bus=dpdu_bus, log_path=op_can_jsonl, via_gateway=True)
        got = link.request_uds(bytes([0x22, 0xF1, 0x90]), timeout=1.0)
        assert got == long_uds_resp
        assert link.tx_frames == 1 and link.rx_frames == 1
        # Verify hw-UDS did NOT pollute raw frame _history (used by .can.log)
        assert not any(d in ("uds_tx", "uds_rx") for _, d, _, _, _ in link._history)

        # Verify suspend_rx_trace() suppresses hot-path raw frames in session can_trace.jsonl
        with link.suspend_rx_trace():
            session_log.record_can_frame("rx", "dpdu:fake", 0x6F1, False, b"\xAA" * 8)
        link.write_stream_summary(0x00001000, 1024, 1024, 128)
        link.close()

        # Per-op can.jsonl gets bounded uds_tx/uds_rx (16B cap for public safety, non-empty!)
        op_rows = _read_jsonl(op_can_jsonl)
        assert any(r["direction"] == "uds_tx" and r["data"] == "22f190" for r in op_rows)
        assert any(r["direction"] == "uds_rx" and r["dlc"] == len(long_uds_resp) and r["data"] == long_uds_resp[:16].hex() for r in op_rows)

        # 2) J533CanLink hw-UDS keeps bounded 16B per-op can.jsonl while full PDU goes to session can_trace.jsonl
        j533_can_jsonl = tmp_path / "j533_op" / "can.jsonl"
        j533_link = J533CanLink("", interface="dpdu", bus=dpdu_bus, log_path=j533_can_jsonl)
        j533_got = j533_link.request_uds(bytes([0x22, 0xF1, 0x90]), timeout=1.0)
        assert j533_got == long_uds_resp
        j533_link.close()
        j533_rows = _read_jsonl(j533_can_jsonl)
        assert any(r["direction"] == "uds_rx" and r["data"] == long_uds_resp[:16].hex() for r in j533_rows)

        # 3) J2534Bus _recv_internal (bare __new__ instance) + non-JSON extra resilience
        j2534_bus = J2534Bus.__new__(J2534Bus)
        j2534_bus._io_lock = threading.RLock()
        j2534_bus._pending = collections.deque(
            [can.Message(arbitration_id=0x77E, data=bytes.fromhex("03 62 F1 90"), is_extended_id=False)]
        )
        msg_j, _ = j2534_bus._recv_internal(timeout=0.05)
        assert msg_j is not None and msg_j.arbitration_id == 0x77E
        # Non-JSON-serializable extra (Path object) must never kill the writer thread
        session_log.record_bus_event("path_test", bus="j2534", extra={"path": tmp_path / "driver.dll"})

        # 4) CanHackerBus raw send + _recv_internal (bare __new__ instance)
        ch_bus = CanHackerBus.__new__(CanHackerBus)
        ch_bus.ser = type(
            "_FakeSer",
            (),
            {"write_timeout": None, "write": lambda self, b: len(b), "flush": lambda self: None},
        )()
        ch_bus.channel_no = 1
        ch_bus._seq = 0
        ch_bus._lock = threading.Lock()
        ch_bus._wlock = threading.Lock()
        ch_bus._stop = threading.Event()
        ch_bus._pending = {}
        ch_bus._io_failure = None
        ch_bus.dropped = 0
        ch_bus._rx_queue = queue.Queue()
        ch_bus._rx_queue.put(can.Message(arbitration_id=0x77A, data=bytes.fromhex("02 50 03"), is_extended_id=False))
        ch_bus.send(can.Message(arbitration_id=0x710, data=bytes.fromhex("02 10 03"), is_extended_id=False))
        msg_ch, _ = ch_bus._recv_internal(timeout=0.05)
        assert msg_ch is not None and msg_ch.arbitration_id == 0x77A

        sess_dir = sess.session_dir

    trace_rows = _read_jsonl(sess_dir / "can_trace.jsonl")
    # Session can_trace.jsonl keeps FULL 27-byte UDS payload locally
    assert any(r.get("dir") == "uds_tx" and r.get("bus") == "dpdu:fake" and r.get("data") == "22f190" for r in trace_rows)
    assert any(r.get("dir") == "uds_pending" and r.get("data") == "7f2278" for r in trace_rows)
    assert any(r.get("dir") == "uds_rx" and r.get("data") == long_uds_resp.hex() for r in trace_rows)
    assert any(r.get("dir") == "rx" and r.get("bus") == "j2534" and r.get("id") == "0x77E" for r in trace_rows)
    assert any(r.get("dir") == "tx" and r.get("bus") == "canhacker" and r.get("id") == "0x710" for r in trace_rows)
    assert any(r.get("dir") == "rx" and r.get("bus") == "canhacker" and r.get("id") == "0x77A" for r in trace_rows)
    assert any(r.get("event") == "path_test" and "driver.dll" in str(r.get("path", "")) for r in trace_rows)
    assert any(r.get("event") == "trace_suspended" for r in trace_rows)
    assert any(r.get("event") == "trace_resumed" for r in trace_rows)
    assert any(r.get("event") == "rx_stream_summary" and r.get("frames") == 128 for r in trace_rows)
    # Suspended 0x6F1 frame must have been skipped
    assert not any(r.get("dir") == "rx" and r.get("id") == "0x6F1" and r.get("data") == "aaaaaaaaaaaaaaaa" for r in trace_rows)


def test_rotation_windows_lock_resilience_write_line_safety_and_live_process_pruning(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(session_log, "CAN_ROTATE_BYTES", 512)
    monkeypatch.setattr(session_log, "CAN_MAX_SEGMENTS", 3)
    monkeypatch.setattr(session_log, "SESSION_LOG_MAX_BYTES", 256)

    with session_log.session_scope(mode="cli", command="rot", base_root=tmp_path) as sess:
        assert sess is not None
        for i in range(40):
            session_log.record_can_frame("tx", "slcan", 0x710, False, bytes([i & 0xFF] * 8))
        for i in range(15):
            sess.write_line("INFO", f"line {i:02d} " + "x" * 30)
        sess.flush()

        # Simulate Windows PermissionError during rotation: must back off instead of wiping rotated history
        existing_rot1 = (sess.session_dir / "can_trace.1.jsonl").read_bytes()
        monkeypatch.setattr(session_log, "_replace_with_retry", lambda _s, _d, retries=3: False)
        sess._can_bytes = session_log.CAN_ROTATE_BYTES + 100
        sess._rotate_can_file()
        assert (sess.session_dir / "can_trace.1.jsonl").read_bytes() == existing_rot1
        assert sess._can_rotate_backoff_until > time.monotonic()

        # Simulate reopen failure in _rotate_session_log_locked: write_line must NOT raise AttributeError
        sess._log_fh = None
        sess.write_line("INFO", "must not crash when handle is None")
        sess_dir = sess.session_dir

    assert (sess_dir / "can_trace.jsonl").is_file()
    assert (sess_dir / "can_trace.1.jsonl").is_file()
    assert not (sess_dir / "can_trace.3.jsonl").exists()
    assert (sess_dir / "session.1.log").is_file()


def test_single_batch_burst_rotates_on_line_boundaries(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Even if all queued frames arrive in a single batch while `_can_bytes == 0`, rotation must trigger cleanly."""
    monkeypatch.setattr(session_log, "CAN_ROTATE_BYTES", 512)
    monkeypatch.setattr(session_log, "CAN_MAX_SEGMENTS", 3)

    with session_log.session_scope(mode="cli", command="burst", base_root=tmp_path) as sess:
        assert sess is not None
        # Enqueue an entire burst atomically while holding `_can_lock` so the writer drains it in one batch.
        with sess._can_lock:
            for i in range(40):
                sess._can_q.append(
                    ("frame", time.time(), 0.001 * i, "tx", "slcan", 0x710, False, bytes([i & 0xFF] * 8), None)
                )
            sess._can_flushed.clear()
        sess.flush()
        assert (sess.session_dir / "can_trace.jsonl").is_file()
        assert (sess.session_dir / "can_trace.1.jsonl").is_file()
        assert (sess.session_dir / "can_trace.2.jsonl").is_file()
        assert not (sess.session_dir / "can_trace.3.jsonl").exists()
        assert (sess.session_dir / "can_trace.jsonl").stat().st_size <= 512
        assert (sess.session_dir / "can_trace.1.jsonl").stat().st_size <= 512


def test_live_process_pruning_preserves_active_session_dir(tmp_path: Path) -> None:
    with session_log.session_scope(mode="cli", command="prune", base_root=tmp_path) as sess:
        assert sess is not None
        sess_dir = sess.session_dir

    # Create 5 completed old sessions + 1 active session belonging to our live PID
    logs_dir = session_log.logs_root(tmp_path)
    base_t = time.time() - 1000
    for idx in range(5):
        d = logs_dir / f"2026-01-01_00-00-0{idx}_cli_pid99999{idx}"
        d.mkdir(parents=True)
        (d / "meta.json").write_text(json.dumps({"exit_reason": "normal", "pid": 999990 + idx}), encoding="utf-8")
        f = d / "session.log"
        f.write_text("x" * 200, encoding="utf-8")
        os.utime(d, (base_t + idx * 10, base_t + idx * 10))
        os.utime(f, (base_t + idx * 10, base_t + idx * 10))

    live_other = logs_dir / "2025-12-31_00-00-00_gui_pidlive"
    live_other.mkdir(parents=True)
    (live_other / "meta.json").write_text(json.dumps({"exit_reason": "running", "pid": os.getpid()}), encoding="utf-8")
    os.utime(live_other, (base_t - 500, base_t - 500))

    removed = session_log.prune_old_sessions(logs_dir, keep_dir=sess_dir, max_sessions=3, max_total_bytes=10 * 1024 * 1024)
    assert removed >= 3
    assert sess_dir.is_dir()
    assert live_other.is_dir()  # live concurrent process session must NEVER be deleted


def test_reentrant_session_scope_preserves_outer_session(tmp_path: Path) -> None:
    with session_log.session_scope(mode="gui", base_root=tmp_path) as outer:
        assert outer is not None
        with session_log.session_scope(mode="cli", command="nested", base_root=tmp_path) as inner:
            assert inner is not None and inner is not outer
            assert session_log.active_session() is inner
        assert session_log.active_session() is outer
        outer.write_line("INFO", "still alive after nested scope")
        outer_dir = outer.session_dir
    assert session_log.active_session() is None
    assert "still alive after nested scope" in (outer_dir / "session.log").read_text(encoding="utf-8")


def test_report_zip_excludes_raw_can_trace_without_dumps_and_includes_with_dumps(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    set_lang("en")
    vin = "WVWZZZAUZNW000001"
    secret = "DEADBEEF00112233445566778899AABB"
    seed10 = "A1B2C3D4E5F60718293A"
    frame_hex = "0210035555555555"
    hex_vin_pdu = (bytes.fromhex("62F190") + vin.encode("ascii")).hex()

    started = time.time() - 1
    with session_log.session_scope(mode="gui", argv=["--kc", secret, "--set", f"05={secret}"], base_root=tmp_path) as sess:
        assert sess is not None
        rep = OperationReporter()
        rep.info(f"F190 VIN: {vin} CS={secret} Seed10={seed10}")
        session_log.record_can_frame("tx", "slcan", 0x710, False, bytes.fromhex(frame_hex))
        session_log.record_can_uds("uds_rx", "dpdu", 0x77A, bytes.fromhex(hex_vin_pdu))

        failure = report.Failure("Read", "Timeout", "Traceback", started=started)
        # 1) Default public report (dumps=None): session.log + meta.json included & masked; raw can_trace*.jsonl EXCLUDED!
        plain_zip = report.build_report_zip(
            tmp_path / "plain.zip",
            failure,
            report.environment("slcan", "COM1", "CANable"),
            f"VIN {vin}\n",
            tmp_path,
            driver_dirs=[],
            dumps=None,
        )
        # 2) Report WITH dumps explicitly attached: raw can_trace.jsonl IS included!
        full_zip = report.build_report_zip(
            tmp_path / "full.zip",
            failure,
            report.environment("slcan", "COM1", "CANable"),
            f"VIN {vin}\n",
            tmp_path,
            driver_dirs=[],
            dumps={},
        )
        # 3) Custom out_dir different from session_dir still pulls active session's session.log + meta.json
        other_out = tmp_path / "custom_out"
        other_out.mkdir()
        other_zip = report.build_report_zip(
            tmp_path / "other.zip",
            failure,
            report.environment("slcan", "COM1", "CANable"),
            "log\n",
            other_out,
            driver_dirs=[],
            dumps=None,
        )
        sess_name = sess.session_dir.name

    log_arc = f"sessions/_logs/{sess_name}/session.log"
    can_arc = f"sessions/_logs/{sess_name}/can_trace.jsonl"
    meta_arc = f"sessions/_logs/{sess_name}/meta.json"

    with zipfile.ZipFile(plain_zip) as z:
        names = set(z.namelist())
        assert {log_arc, meta_arc} <= names
        assert can_arc not in names
        assert not any("can_trace" in n for n in names)
        for entry in names:
            raw = z.read(entry)
            assert secret.encode() not in raw
            assert seed10.encode() not in raw
            assert vin.encode() not in raw
            assert hex_vin_pdu.encode() not in raw
        log_body = z.read(log_arc).decode("utf-8")
        assert "WVWZZZAUZNW******" in log_body and "[REDACTED]" in log_body
        meta_body = json.loads(z.read(meta_arc).decode("utf-8"))
        assert meta_body["argv"] == ["--kc", "[REDACTED]", "--set", "05=[REDACTED]"]
        assert meta_body["stats"]["can_tx"] == 1

    with zipfile.ZipFile(full_zip) as z:
        names = set(z.namelist())
        assert {log_arc, can_arc, meta_arc} <= names
        assert frame_hex in z.read(can_arc).decode("utf-8")

    with zipfile.ZipFile(other_zip) as z:
        assert {log_arc, meta_arc} <= set(z.namelist())
        assert can_arc not in set(z.namelist())

    # Oversized session.log is tailed cleanly (first partial line dropped so split secrets cannot leak)
    monkeypatch.setattr(report, "DRIVER_LOG_TAIL", 128)
    big_dir = tmp_path / "_logs" / "big_session"
    big_dir.mkdir(parents=True)
    (big_dir / "session.log").write_text(("old line\n" * 500) + f"FINAL VIN={vin} IKA={secret}\n", encoding="utf-8")
    dest2 = report.build_report_zip(
        tmp_path / "report2.zip",
        report.Failure("Read", "err", started=time.time() - 5),
        {"OS": "Test"},
        "log\n",
        tmp_path,
        driver_dirs=[],
    )
    with zipfile.ZipFile(dest2) as z:
        body = z.read("sessions/_logs/big_session/session.log").decode("utf-8")
        assert "FINAL" in body and vin not in body and secret not in body and "[REDACTED]" in body


def test_cli_success_and_error_logging_and_gui_wires_notes_and_menu(capsys: pytest.CaptureFixture[str]) -> None:
    rc = cli_main(["banks"])
    assert rc == 0
    capsys.readouterr()

    logs_dir = session_log.logs_root(runs_root())
    sessions = sorted(p for p in logs_dir.iterdir() if p.is_dir() and "cli_banks" in p.name)
    assert len(sessions) >= 1
    latest = sessions[-1]
    assert (latest / "session.log").is_file()
    assert (latest / "meta.json").is_file()
    assert "Command 'banks' exited with code 0" in (latest / "session.log").read_text(encoding="utf-8")

    # CLI handled RuntimeError/OSError records error exit_reason, error count, and traceback in session.log
    rc_err = cli_main(["inspect", "--dflash", str(runs_root() / "does_not_exist_999.bin")])
    assert rc_err == 1
    capsys.readouterr()
    err_sessions = sorted(p for p in logs_dir.iterdir() if p.is_dir() and "cli_inspect" in p.name)
    assert len(err_sessions) >= 1
    err_dir = err_sessions[-1]
    err_meta = json.loads((err_dir / "meta.json").read_text(encoding="utf-8"))
    assert err_meta["exit_reason"] != "normal"
    assert err_meta["stats"]["errors"] >= 1
    assert "Traceback" in (err_dir / "session.log").read_text(encoding="utf-8")

    # GUI MainWindow: act_open_logs localized in all languages + ExecutionPanel.note logged to active session
    from contitool.gui.app import create_window

    with session_log.session_scope(mode="gui") as sess:
        assert sess is not None
        _app, win = create_window()
        try:
            for lang in ("en", "ru", "tr", "zh"):
                set_lang(lang)
                assert win.act_open_logs.text() == tr("ui.main_window.open_logs_folder")
                assert win.act_open_logs.text() != "ui.main_window.open_logs_folder"
            win.console.note("Standalone diagnostic note")
        finally:
            win.close()
        sess_dir = sess.session_dir

    log_txt = (sess_dir / "session.log").read_text(encoding="utf-8")
    assert "Standalone diagnostic note" in log_txt
    assert "Adapter:" in log_txt
