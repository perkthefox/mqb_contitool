"""QThread worker and OperationRunner coordinator for non-blocking, real-time GUI execution."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
import threading
import time
import traceback
from typing import Any

from PySide6.QtCore import QObject, QThread, Qt, Signal, Slot

from contitool import session_log
from contitool.can.diagnostics import can_failure_summary
from contitool.i18n import tr
from contitool.progress import (
    LogEntry,
    OperationCancelledError,
    OperationReporter,
    ProgressSnapshot,
    StepSnapshot,
)
from contitool.report import Failure


class OperationWorker(QThread):
    """Background worker executing `task(reporter)` and streaming events via Qt Signals."""

    step_emitted = Signal(object)       # StepSnapshot
    progress_emitted = Signal(object)   # ProgressSnapshot
    log_emitted = Signal(object)        # LogEntry
    succeeded = Signal(object)          # Any task return value
    cancelled = Signal(str)
    failed = Signal(str, str)           # (user_message, full_traceback)

    def __init__(
        self,
        title: str,
        task_fn: Callable[[OperationReporter], Any],
        parent: QObject | None = None,
    ) -> None:
        super().__init__(parent)
        self.title = title
        self._task_fn = task_fn
        self._cancel_event = threading.Event()
        self._last_progress: ProgressSnapshot | None = None
        self._progress_sent_at = 0.0
        self.reporter = OperationReporter(
            on_step=self._on_step,
            on_progress=self._on_progress,
            on_log=lambda e: self.log_emitted.emit(e),
            cancel_event=self._cancel_event,
        )

    def _on_step(self, step: StepSnapshot) -> None:
        self._last_progress = None
        self.step_emitted.emit(step)

    def _on_progress(self, progress: ProgressSnapshot) -> None:
        # A long read may report every few bytes. Keep exact progress for a failure,
        # but avoid queuing hundreds of thousands of paint updates on the GUI thread.
        previous = self._last_progress
        self._last_progress = progress
        if (
            previous is None
            or progress.current in (0, progress.total)
            or progress.current < previous.current
            or progress.total != previous.total
            or progress.unit != previous.unit
            or progress.elapsed_sec - self._progress_sent_at >= 0.05
        ):
            self._progress_sent_at = progress.elapsed_sec
            self.progress_emitted.emit(progress)

    def request_cancel(self) -> None:
        self._cancel_event.set()

    def run(self) -> None:
        try:
            self.reporter.info(
                tr("ui.worker.starting_operation_title", title=self.title)
            )
            result = self._task_fn(self.reporter)
            self.succeeded.emit(result)
        except OperationCancelledError as exc:
            self.reporter.warning(str(exc))
            self.cancelled.emit(str(exc))
        except BaseException as exc:  # SystemExit from a library too: escaping run() it would end the program
            # Keep compact diagnostics in the last log lines used by the GitHub form even without a ZIP.
            summary = can_failure_summary(exc)
            p = self._last_progress
            if p is not None:
                unit = " B" if p.unit in ("B", "bytes", "Б") else ""
                progress = f"{p.current}/{p.total}{unit} ({p.percent:.2f}%, t={p.elapsed_sec:.2f} s)"
                summary = f"{summary} | {progress}" if summary else progress
            if summary:
                self.reporter.warning(summary)
            tb = traceback.format_exc()
            self.reporter.error(str(exc))
            self.failed.emit(str(exc), tb)


class OperationRunner(QObject):
    """Single-flight operation manager connecting every GUI page to the live ExecutionPanel."""

    busy_changed = Signal(bool)
    operation_started = Signal(str)
    step_changed = Signal(object)
    progress_changed = Signal(object)
    log_added = Signal(object)
    operation_finished = Signal(bool, str, object)  # (ok, summary_text, open_target_path_or_None)

    def __init__(self, parent: QObject | None = None) -> None:
        super().__init__(parent)
        self._worker: OperationWorker | None = None
        self._active_title: str = ""
        self._on_success: Callable[[Any], None] | None = None
        self._resolve_path: Callable[[Any], Path | None] | None = None
        self.was_cancelled = False  # how the last operation ended, for operation_finished(False, ...) listeners
        self.started_at = 0.0  # wall clock of the last operation start
        self.last_failure: Failure | None = None  # what the problem report is about

    @property
    def is_busy(self) -> bool:
        return self._worker is not None  # from run_task() until its result is handled, thread started or not

    def cancel_current(self) -> None:
        if self._worker is not None and self._worker.isRunning():
            self._worker.request_cancel()

    def run_task(
        self,
        title: str,
        task_fn: Callable[[OperationReporter], Any],
        *,
        on_success: Callable[[Any], None] | None = None,
        resolve_path: Callable[[Any], Path | None] | None = None,
    ) -> bool:
        if self.is_busy:
            return False

        worker = OperationWorker(title, task_fn, self)
        self._worker = worker
        self._active_title = title
        self._on_success = on_success
        self._resolve_path = resolve_path
        self.started_at = time.time()
        session_log.record_operation_start(title)
        self.busy_changed.emit(True)
        self.operation_started.emit(title)

        worker.step_emitted.connect(self.step_changed.emit, Qt.ConnectionType.QueuedConnection)
        worker.progress_emitted.connect(self.progress_changed.emit, Qt.ConnectionType.QueuedConnection)
        worker.log_emitted.connect(self.log_added.emit, Qt.ConnectionType.QueuedConnection)
        worker.succeeded.connect(self._on_worker_ok, Qt.ConnectionType.QueuedConnection)
        worker.cancelled.connect(self._on_worker_cancel, Qt.ConnectionType.QueuedConnection)
        worker.failed.connect(self._on_worker_fail, Qt.ConnectionType.QueuedConnection)
        worker.start()
        return True

    @Slot(object)
    def _on_worker_ok(self, res: Any) -> None:
        title = self._active_title
        on_success = self._on_success
        resolve_path = self._resolve_path
        target_path: Path | None = None
        if resolve_path is not None:
            try:
                target_path = resolve_path(res)
            except Exception:
                target_path = None
        elif isinstance(res, dict) and res.get("session_dir"):
            target_path = Path(str(res["session_dir"]))
        elif isinstance(res, Path):
            target_path = res

        self._cleanup_worker()
        self.was_cancelled = False
        session_log.record_operation_end(
            title,
            status="ok",
            summary=title,
            elapsed_sec=max(0.0, time.time() - self.started_at),
        )
        self.operation_finished.emit(True, title, target_path)
        if on_success is not None:
            on_success(res)

    @Slot(str)
    def _on_worker_cancel(self, msg: str) -> None:
        title = self._active_title
        self._cleanup_worker()
        self.was_cancelled = True
        session_log.record_operation_end(
            title,
            status="cancelled",
            summary=msg,
            elapsed_sec=max(0.0, time.time() - self.started_at),
        )
        self.operation_finished.emit(False, msg, None)

    @Slot(str, str)
    def _on_worker_fail(self, msg: str, tb: str) -> None:
        title = self._active_title
        self.last_failure = Failure(title, msg, tb, self.started_at)
        self._cleanup_worker()
        self.was_cancelled = False
        session_log.record_operation_end(
            title,
            status="error",
            summary=msg,
            elapsed_sec=max(0.0, time.time() - self.started_at),
            traceback_text=tb,
        )
        self.operation_finished.emit(False, msg, None)

    def _cleanup_worker(self) -> None:
        self._on_success = None
        self._resolve_path = None
        if self._worker is not None:
            self._worker.wait(2000)
            self._worker.deleteLater()
            self._worker = None
        self.busy_changed.emit(False)
