"""Reproduce the no-attachment path to the GitHub problem form."""

from queue import Queue
from urllib.parse import parse_qs, urlsplit

import pytest

from contitool.can.fpke import FpkeCanLink, _managed_fpke_link
from contitool.can.transport import J533CanLink
from contitool.gui.worker import OperationWorker
from contitool.report import URL_LIMIT, Failure, issue_url


@pytest.mark.parametrize("link_type", [J533CanLink, FpkeCanLink])
def test_failure_without_archive_keeps_counters_and_latest_progress_only(link_type):
    class Bus:
        def __init__(self):
            self.dropped = 2
            self.bus_errors = 3
            self.rx_queue_drops = 4
            self._tx_in_flight = {1, 2}
            self._pending = [b"private-payload"]
            self.last_bus_error = "private-driver-text"
            self.serial = "private-serial"

    def task(reporter):
        reporter.step(1, 2, "Read")
        with link_type("private-port", bus=Bus()) as link:
            link.tx_frames, link.rx_frames = 10, 300
            with link.suspend_rx_trace():
                for i in range(1, 1000):
                    reporter.progress(i, 1000, unit="B", detail="private-detail")
                raise TimeoutError("CAN timeout")

    worker = OperationWorker("Read", task)
    messages, failures, rendered = [], [], []
    worker.log_emitted.connect(lambda entry: messages.append(entry.message))
    worker.failed.connect(lambda msg, tb: failures.append(Failure("Read", msg, tb)))
    worker.progress_emitted.connect(rendered.append)
    worker.run()
    failure, = failures
    assert failure.message == "CAN timeout"
    assert "CAN | tx=10 rx=300" in failure.traceback
    assert len(rendered) < 100
    url = issue_url(failure, {"Adapter": "Test"}, "\n".join(messages))
    fields = parse_qs(urlsplit(url).query)
    assert fields["error"] == ["CAN timeout"]
    log = fields["log"][0]
    assert "CAN | tx=10 rx=300" in log
    assert "dropped=2" in log and "bus_errors=3" in log
    assert "rx_queue_drops=4" in log and "tx_in_flight=2" in log
    assert "999/1000 B" in log
    assert "private" not in url


def test_progress_preserves_stage_boundaries_and_no_stale_failure_progress(monkeypatch):
    now = [0.0]
    monkeypatch.setattr("contitool.progress.time.monotonic", lambda: now[0])

    def task(reporter):
        for i in range(101):
            now[0] = i / 1000
            reporter.progress(i, 100)
        reporter.step(2, 3, "Second")
        reporter.progress(1, 100)
        reporter.step(3, 3, "Third")
        raise RuntimeError("Stopped before progress")

    worker = OperationWorker("Check", task)
    rendered, messages = [], []
    worker.progress_emitted.connect(lambda p: rendered.append(p.current))
    worker.log_emitted.connect(lambda entry: messages.append(entry.message))
    worker.run()
    assert rendered == [0, 50, 100, 1]
    assert not any("1/100" in message for message in messages)
    assert messages[-1] == "Stopped before progress"


def test_wrapped_failure_keeps_one_safe_summary_in_a_long_issue_url(monkeypatch):
    class Bus:
        def __init__(self):
            self._pending = Queue()
            self.dropped = 9

    link = FpkeCanLink("test", bus=Bus())
    monkeypatch.setattr("contitool.can.fpke.open_or_reuse_fpke_link", lambda *a, **k: link)

    def task(reporter):
        reporter.progress(8, 24, unit="B", detail="private-data")
        try:
            with _managed_fpke_link("test", keep_open=True):
                raise TimeoutError("private-driver-detail")
        except TimeoutError:
            wrapped = RuntimeError("Ошибка обмена " * 120)
            wrapped.add_note("CAN | private-note")
            raise wrapped from None

    worker = OperationWorker("Read", task)
    messages, failures = [], []
    worker.log_emitted.connect(lambda entry: messages.append(entry.message))
    worker.failed.connect(lambda msg, tb: failures.append(Failure("Read", msg, tb)))
    try:
        worker.run()
        assert not link.is_closed
    finally:
        link.close()
    assert sum("dropped=9" in msg for msg in messages) == 1
    url = issue_url(failures[0], {}, "\n".join(messages))
    assert len(url) <= URL_LIMIT
    fields = parse_qs(urlsplit(url).query)
    assert "private" not in str(fields)
    assert "dropped=9" in fields["log"][0] and "8/24 B" in fields["log"][0]
