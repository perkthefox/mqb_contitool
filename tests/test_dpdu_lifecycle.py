"""Failures at the D-PDU driver boundary, with no adapter or loaded DLL."""

from __future__ import annotations

import ctypes as C
import threading
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace

import can
import pytest
from test_dpdu import FakePduApi, UdsCapablePduApi

from contitool.can import dpdu
from contitool.can.dpdu import DPduBus, ErrorData, EventItem
from contitool.can.transport import J533CanLink
from contitool.i18n import get_lang, set_lang


@pytest.fixture(autouse=True)
def isolated_driver(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    previous = get_lang()
    dpdu.close_session()
    monkeypatch.setattr(dpdu, "CLOSE_WAIT", 0.02)
    set_lang("en")
    try:
        yield
    finally:
        dpdu.close_session()
        set_lang(previous)


@pytest.fixture
def link() -> Iterator[tuple[DPduBus, FakePduApi]]:
    driver = FakePduApi()
    bus = DPduBus(dll=driver)
    try:
        yield bus, driver
    finally:
        bus.shutdown()


def _queue(driver: FakePduApi, handle: int, kind: int, operation: int, data: C.Structure | C.c_uint32) -> None:
    event = EventItem(kind, operation, None, 0, C.cast(C.pointer(data), C.c_void_p))
    with driver._lock:
        driver.keep.extend((data, event))
        driver.events[handle].append(event)


@pytest.mark.parametrize("error", [dpdu.ERR_EVT_LOST_COMM_TO_VCI, dpdu.ERR_EVT_VCI_HARDWARE_FAULT])
def test_monitor_reports_driver_failure_instead_of_waiting_for_a_frame(link, error: int) -> None:
    bus, driver = link
    _queue(driver, bus.h_rx, dpdu.IT_ERROR, bus._mon_cop, ErrorData(error, 0))
    with pytest.raises(can.CanOperationError) as failure:
        bus.recv(0.3)
    assert failure.value.error_code == error
    assert bus.spent
    # Reading the first exception must not turn a dead receiver into a normal timeout.
    with pytest.raises(can.CanOperationError):
        bus.recv(0)


def test_an_unrelated_status_and_an_idle_monitor_timeout_preserve_the_link(link) -> None:
    bus, driver = link
    _queue(driver, bus.h_rx, dpdu.IT_STATUS, bus._mon_cop + 1, C.c_uint32(dpdu.COPST_DONE[0]))
    _queue(driver, bus.h_rx, dpdu.IT_ERROR, bus._mon_cop, ErrorData(dpdu.ERR_EVT_RX_TIMEOUT, 0))
    driver.extra_rx.append((0x123, b"\x01", bytes(4)))
    assert bytes(bus.recv(0.3).data) == b"\x01"
    assert not bus.spent


@pytest.mark.parametrize("status", dpdu.COPST_DONE)
def test_unexpected_end_of_the_continuous_monitor_is_a_link_error(link, status: int) -> None:
    bus, driver = link
    _queue(driver, bus.h_rx, dpdu.IT_STATUS, bus._mon_cop, C.c_uint32(status))
    with pytest.raises(can.CanOperationError):
        bus.recv(0.3)
    assert bus.spent


class ZeroMonitorApi(FakePduApi):
    """VW D-PDU 27.2 assigns handle zero to the first monitor (#353, #361)."""

    def _start_cop(self, hmod, hcll, cop, size, data, ctrl, tag, hcop):
        rc = super()._start_cop(hmod, hcll, cop, size, data, ctrl, tag, hcop)
        if hcll == self.monitor:
            hcop._obj.value = 0
        return rc


def test_zero_monitor_keeps_native_buffers_and_is_cancelled_before_disconnect() -> None:
    driver = ZeroMonitorApi()
    with DPduBus(dll=driver) as bus:
        monitor = bus.h_rx
        assert (monitor, 0) in bus._cop_keep
        driver.extra_rx.append((0x123, b"\x01", bytes(4)))
        assert bytes(bus.recv(0.3).data) == b"\x01"
    assert driver.calls.index(("cancel", monitor, 0)) < driver.calls.index(("disconnect", monitor))
    assert not bus._cop_keep


def test_zero_monitor_cancellation_without_offline_also_ends_the_link() -> None:
    driver = ZeroMonitorApi()
    with DPduBus(dll=driver) as bus:
        _queue(driver, bus.h_rx, dpdu.IT_STATUS, 0, C.c_uint32(dpdu.COPST_DONE[1]))
        with pytest.raises(can.CanOperationError, match="stopped receiving"):
            bus.recv(0.3)
        assert bus.spent


def test_zero_uds_operation_waits_for_its_own_result(monkeypatch: pytest.MonkeyPatch) -> None:
    driver = UdsCapablePduApi()
    with DPduBus(dll=driver) as bus, bus.uds_session() as active:
        assert active
        driver.next_cop = 0
        assert bus._uds_control(bus._uds_link, dpdu.COPT_STARTCOMM, 0.1)
        driver.next_cop = 0
        driver.silent_uds = True
        poll = driver._get_event
        delivered = False

        def delayed(hmod, hcll, out):
            nonlocal delivered
            if hcll == bus._uds_link and driver.next_cop == 1 and not delivered:
                delivered = True
                driver._queue_uds_result(hcll, 0, b"\x7e\x00")
                driver._queue_uds_done(hcll, 0)
                # Another operation finishes in the same batch. A wildcard
                # match on hCoP=0 would replace the response we just received.
                driver._queue_uds_result(hcll, 7, b"\x7e\x01")
                driver._queue_uds_done(hcll, 7)
                return dpdu.ERR_EVENT_QUEUE_EMPTY
            return poll(hmod, hcll, out)

        monkeypatch.setattr(driver, "_get_event", delayed)
        assert bus.request_uds(b"\x3e\x00", timeout=0.1) == b"\x7e\x00"


def test_cancelled_uds_operation_is_not_success_even_if_a_result_was_queued(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    driver = UdsCapablePduApi()
    with DPduBus(dll=driver) as bus, bus.uds_session() as active:
        assert active
        with monkeypatch.context() as patch:
            patch.setattr(driver, "_queue_uds_done",
                          lambda h, cop: driver._queue_status(h, cop, dpdu.COPST_DONE[1]))
            with pytest.raises(can.CanOperationError, match="cancelled"):
                bus.request_uds(b"\x3e\x00", timeout=0.1)


@pytest.mark.parametrize("error", [dpdu.ERR_EVT_LOST_COMM_TO_VCI, dpdu.ERR_EVT_VCI_HARDWARE_FAULT])
def test_uds_rejects_a_queued_adapter_fault_before_sending_another_request(error: int) -> None:
    driver = UdsCapablePduApi()
    with DPduBus(dll=driver) as bus, bus.uds_session() as active:
        assert active
        before = driver.uds_sendrecv_count
        _queue(driver, bus._uds_link, dpdu.IT_ERROR, 99, ErrorData(error, 0))
        with pytest.raises(can.CanOperationError) as failure:
            bus.request_uds(b"\x3e\x00", timeout=0.1)
        assert failure.value.error_code == error
        assert bus.spent and driver.uds_sendrecv_count == before


def test_uds_timeout_cancels_zero_operation_and_waits_for_confirmation(monkeypatch: pytest.MonkeyPatch) -> None:
    driver = UdsCapablePduApi()
    with DPduBus(dll=driver) as bus, bus.uds_session() as active:
        assert active
        driver.next_cop = 0
        driver.silent_uds = True
        poll = driver._get_event
        cancel = ("cancel", bus._uds_link, 0)
        delayed = False

        def delayed_confirmation(hmod, hcll, out):
            nonlocal delayed
            if not delayed and cancel in driver.calls:
                delayed = True
                return dpdu.ERR_EVENT_QUEUE_EMPTY
            return poll(hmod, hcll, out)

        monkeypatch.setattr(driver, "_get_event", delayed_confirmation)
        with pytest.raises(TimeoutError) as timeout:
            bus.request_uds(b"\x3e\x00", timeout=0.003)
        assert not getattr(timeout.value, "delivery_uncertain", False)
        assert delayed and not driver.events[bus._uds_link] and not bus.spent
        driver.silent_uds = False
        assert bus.request_uds(b"\x3e\x00") == b"\x7e\x00"


@pytest.mark.parametrize("cancel_result", [0, dpdu.ERR_FCT_FAILED])
def test_unconfirmed_uds_cancellation_keeps_native_buffers_until_link_destruction(
    monkeypatch: pytest.MonkeyPatch, cancel_result: int,
) -> None:
    driver = UdsCapablePduApi()
    with DPduBus(dll=driver) as bus:
        with bus.uds_session() as active, monkeypatch.context() as patch:
            assert active
            driver.silent_uds = True
            patch.setattr(driver, "PDUCancelComPrimitive", lambda *_args: cancel_result)
            operation = bus._uds_link, driver.next_cop
            with pytest.raises(TimeoutError):
                bus.request_uds(b"\x3e\x00", timeout=0.003)
            assert bus.spent and operation in bus._cop_keep
            with pytest.raises(can.CanOperationError):
                bus.request_uds(b"\x3e\x00")
            assert driver.next_cop == operation[1] + 1
        assert operation not in bus._cop_keep and not bus.spent


@pytest.mark.parametrize("event", [
    "pending", "pending_error", "block_pending_error", "result", "cancel_failed", "late_result", "result_after_error",
])
def test_started_uds_response_or_unconfirmed_cancellation_never_replays_on_software_isotp(
    event: str, monkeypatch: pytest.MonkeyPatch,
) -> None:
    driver = UdsCapablePduApi()
    with DPduBus(dll=driver) as bus, J533CanLink("", bus=bus) as link, link.uds_session() as active:
        assert active
        driver.silent_uds = True
        start = driver._start_cop
        request = b"\x36\x01" if event == "block_pending_error" else b"\x3e\x00"

        def scripted(hmod, handle, cop, size, data, ctrl, tag, operation):
            rc = start(hmod, handle, cop, size, data, ctrl, tag, operation)
            if handle != bus._uds_link or cop != dpdu.COPT_SENDRECV:
                return rc
            current = operation._obj.value
            if not ctrl._obj.NumSendCycles:
                if event in ("pending_error", "block_pending_error"):
                    _queue(driver, handle, dpdu.IT_ERROR, current, ErrorData(0x105, 0))
                    driver._queue_uds_done(handle, current)
            elif event in ("pending", "pending_error", "block_pending_error"):
                driver._queue_uds_result(handle, current, bytes([0x7F, request[0], 0x78]))
                driver._queue_uds_done(handle, current)
            elif event == "result":
                driver._queue_uds_result(handle, current, b"\x7e\x00")  # no FINISHED
            elif event == "result_after_error":
                _queue(driver, handle, dpdu.IT_ERROR, current, ErrorData(0x105, 0))
                driver._queue_uds_result(handle, current, b"\x7e\x00")
                driver._queue_uds_done(handle, current)
            return rc

        monkeypatch.setattr(driver, "_start_cop", scripted)
        if event == "cancel_failed":
            monkeypatch.setattr(driver, "PDUCancelComPrimitive", lambda *_args: dpdu.ERR_FCT_FAILED)
        elif event == "late_result":
            cancel = driver.PDUCancelComPrimitive

            def response_during_cancel(hmod, handle, operation):
                if handle in driver.uds_links:
                    driver._queue_uds_result(handle, operation, b"\x7e\x00")
                return cancel(hmod, handle, operation)

            monkeypatch.setattr(driver, "PDUCancelComPrimitive", response_during_cancel)
        monkeypatch.setattr(link, "send_uds", lambda *_args: pytest.fail("duplicate software ISO-TP send"))
        with pytest.raises((can.CanOperationError, TimeoutError)) as failure:
            link.request_uds(request, timeout=0.01)
        assert failure.value.delivery_uncertain and link.tx_frames == 1 and link._hw_uds


def test_idle_overflow_is_discarded_on_claim_but_active_overflow_stops_the_transfer(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(dpdu, "RX_QUEUE_MAX", 2)
    driver = FakePduApi()
    # Drain with the reader paused, as if the consumer never ran during this batch.
    with DPduBus(dll=driver) as bus, bus._rx_lock:
        for value in (1, 2, 3):
            driver._result(b"\x00\x00\x01\x23" + bytes([value]), bytes(4))
        bus._drain(bus.h_rx)
        assert bus.rx_queue_drops == 1 and not bus.spent
        bus.claim()
        assert not bus._pending and bus.rx_queue_drops == 0
        for value in (4, 5, 6):
            driver._result(b"\x00\x00\x01\x23" + bytes([value]), bytes(4))
        with pytest.raises(can.CanOperationError, match="overflow"):
            bus._drain(bus.h_rx)
        assert bus.rx_queue_drops == 1 and bus.spent
        with pytest.raises(can.CanOperationError):
            bus.recv(0)


def test_fixed_id_result_over_eight_bytes_cannot_be_truncated_to_a_valid_frame() -> None:
    driver = FakePduApi()
    driver.rawmode_ok = False
    with DPduBus(dll=driver) as bus:
        driver._result(bytes(9), bytes(4), link=bus.nonraw[0x710])
        with pytest.raises(dpdu.FrameError, match="more than one CAN frame"):
            bus.recv(0.3)
        assert bus.rx_frame_errors == 1 and not bus.spent
        driver._result(b"\x01", bytes(4), link=bus.nonraw[0x710])
        assert bytes(bus.recv(0.3).data) == b"\x01"


def test_idle_receive_timeout_from_fixed_id_monitor_is_not_a_failed_send() -> None:
    driver = FakePduApi()
    driver.rawmode_ok = False
    with DPduBus(dll=driver) as bus:
        link = bus.nonraw[0x710]
        _queue(driver, link, dpdu.IT_ERROR, 99, ErrorData(dpdu.ERR_EVT_RX_TIMEOUT, 0))
        driver._result(b"\x01", bytes(4), link=link)
        assert bytes(bus.recv(0.3).data) == b"\x01"
        assert not bus.spent


def test_a_whole_batch_before_a_single_callback_keeps_frame_order_and_discards_echoes() -> None:
    from test_dpdu import CallbackPduApi

    driver = CallbackPduApi()
    with DPduBus(dll=driver) as bus:
        bus.claim()
        with bus._rx_lock:
            for index in range(512):
                raw = b"\x00\x00\x01\x23" + index.to_bytes(2, "big")
                FakePduApi._result(driver, raw, b"\x00\x00\x00\x01")
                FakePduApi._result(driver, raw, bytes(4))
            driver.notify(bus.h_rx)
        assert [int.from_bytes(bus.recv(0.3).data, "big") for _ in range(512)] == list(range(512))
        assert bus.recv(0) is None
        assert bus.rx_queue_drops == bus.rx_frame_errors == 0


def test_receiving_after_the_last_raw_send_surfaces_a_driver_error_without_another_send(link) -> None:
    bus, driver = link
    driver.fail_next_send = True
    bus.send(can.Message(arbitration_id=0x123, data=b"\x01", is_extended_id=False))
    count = driver.next_cop
    with pytest.raises(can.CanOperationError, match="could not send"):
        bus.recv(0.1)
    assert bus.spent and driver.next_cop == count


@pytest.mark.parametrize("shutdown", [True, False], ids=["shutdown", "recycle"])
def test_a_receive_call_checking_the_tx_queue_keeps_the_native_link_alive(
    link, monkeypatch: pytest.MonkeyPatch, shutdown: bool,
) -> None:
    bus, driver = link
    active = threading.Event()
    resume = threading.Event()
    query = driver.PDUGetEventItem

    def blocked(hmod, handle, out):
        if handle == bus.h_tx and not active.is_set():
            active.set()
            assert resume.wait(2.0)
        return query(hmod, handle, out)

    bus.send(can.Message(arbitration_id=0x123, data=b"\x01", is_extended_id=False))
    monkeypatch.setattr(driver, "PDUGetEventItem", blocked)
    monkeypatch.setattr(dpdu, "RX_JOIN_TIMEOUT", 0.05)
    original = bus.h_tx
    with ThreadPoolExecutor(max_workers=1) as pool:
        reading = pool.submit(bus.recv, 1)
        try:
            assert active.wait(1.0)
            if shutdown:
                bus.shutdown()
            else:
                bus.maybe_recycle_tx(threshold=1)
            assert not driver.destructed
            assert not any(c[0] == "disconnect" for c in driver.calls)
        finally:
            resume.set()
        if shutdown:
            with pytest.raises(can.CanOperationError):
                reading.result(timeout=1.0)
        else:
            driver._result(b"\x00\x00\x01\x23\x01", bytes(4))
            assert bytes(reading.result(timeout=1.0).data) == b"\x01"
            bus.maybe_recycle_tx(threshold=1)
            assert bus.h_tx != original
    bus.shutdown()
    assert driver.destructed


def test_raw_send_uses_the_link_current_after_a_concurrent_recycle(link, monkeypatch: pytest.MonkeyPatch) -> None:
    bus, driver = link
    lock, owner = bus._tx_lock, threading.current_thread()
    waiting, resume = threading.Event(), threading.Event()

    def acquire(*args, **kwargs):
        if threading.current_thread() is not owner:
            waiting.set()
            assert resume.wait(2.0)
        return lock.acquire(*args, **kwargs)

    frame = can.Message(arbitration_id=0x123, data=b"\x01", is_extended_id=False)
    with ThreadPoolExecutor(max_workers=1) as pool, monkeypatch.context() as patch:
        patch.setattr(bus, "_tx_lock", SimpleNamespace(acquire=acquire, release=lock.release))
        sending = pool.submit(bus.send, frame)
        try:
            assert waiting.wait(1.0)
            old = bus.h_tx
            bus.maybe_recycle_tx(threshold=0)
            assert old != bus.h_tx
        finally:
            resume.set()
        sending.result(timeout=1)
    assert driver.tx_open[bus.h_tx] and not driver.tx_open[old]


def test_polling_a_silent_raw_send_is_bounded_and_nonblocking_polls_do_not_enter_the_driver(
    link, monkeypatch: pytest.MonkeyPatch,
) -> None:
    bus, driver = link
    query = driver._get_event
    polls = []
    now = dpdu.time.monotonic()

    def wait(duration):
        nonlocal now
        now += duration
        return False

    def held(hmod, handle, out):
        if handle == bus.h_tx:
            polls.append(handle)
            return dpdu.ERR_EVENT_QUEUE_EMPTY
        return query(hmod, handle, out)

    with monkeypatch.context() as patch:
        clock = SimpleNamespace(monotonic=lambda: now, time=dpdu.time.time, sleep=dpdu.time.sleep)
        patch.setattr(dpdu, "time", clock)
        patch.setattr(bus._rx_ready, "wait", wait)
        bus.send(can.Message(arbitration_id=0x123, data=b"\x01", is_extended_id=False))
        patch.setattr(driver, "_get_event", held)
        for _ in range(100):
            assert bus.recv(0) is None
        assert not polls
        # BusABC.recv has its own wall clock. Exercise the driver's 1 ms
        # deadline directly so exactly 30 ms elapse on every platform.
        for _ in range(30):
            assert bus._recv_internal(0.001) == (None, False)
        assert len(polls) == 1
    assert not bus.spent


def test_native_empty_queue_code_is_not_success_for_other_api_calls(link, monkeypatch: pytest.MonkeyPatch) -> None:
    bus, driver = link
    monkeypatch.setattr(driver, "PDUConnect", lambda *_args: dpdu.ERR_EVENT_QUEUE_EMPTY)
    with pytest.raises(can.CanOperationError) as failure:
        bus._call("PDUConnect", bus.hmod, bus.h_tx)
    assert failure.value.error_code == dpdu.ERR_EVENT_QUEUE_EMPTY


def test_cancellation_by_driver_is_never_an_acknowledgement_for_a_pending_send(link) -> None:
    bus, driver = link
    frame = can.Message(arbitration_id=0x123, data=b"\x01", is_extended_id=False)
    bus.send(frame)
    with driver._lock:
        operation = driver.tx_open[bus.h_tx].pop()
        _queue(driver, bus.h_tx, dpdu.IT_STATUS, operation, C.c_uint32(dpdu.COPST_DONE[1]))
        before = driver.next_cop
    with pytest.raises(can.CanOperationError):
        bus.send(frame)
    assert driver.next_cop == before
    assert bus.spent


def test_shutdown_ends_waiting_receives_and_blocks_further_sends(link) -> None:
    bus, driver = link
    bus.shutdown()
    calls = len(driver.calls)
    with pytest.raises(can.CanOperationError):
        bus.recv(0)
    with pytest.raises(can.CanOperationError):
        bus.send(can.Message(arbitration_id=0x123, data=b"\x01", is_extended_id=False))
    assert len(driver.calls) == calls


def test_a_second_channel_cannot_displace_a_borrowed_bus(monkeypatch: pytest.MonkeyPatch) -> None:
    drivers = []

    def make(channel: str, bitrate: int) -> DPduBus:
        driver = FakePduApi()
        drivers.append(driver)
        return DPduBus(channel, bitrate, dll=driver)

    monkeypatch.setattr(dpdu, "DPduBus", make)
    first = dpdu.open_session("A")
    second = None
    try:
        with pytest.raises(can.CanError, match="busy"):
            second = dpdu.open_session("B")
        assert len(drivers) == 1
        assert first.claimed and not first.spent and not drivers[0].destructed
    finally:
        if second is not None:
            dpdu.release_session(second)
        dpdu.release_session(first)
        dpdu.close_session()
        first.shutdown()


def test_simultaneous_open_constructs_only_one_driver(monkeypatch: pytest.MonkeyPatch) -> None:
    starting = threading.Event()
    proceed = threading.Event()
    drivers = []

    def make(channel: str, bitrate: int) -> DPduBus:
        driver = FakePduApi()
        drivers.append(driver)
        if len(drivers) == 1:
            starting.set()
            assert proceed.wait(3.0)
        return DPduBus(channel, bitrate, dll=driver)

    def try_open() -> DPduBus | None:
        try:
            return dpdu.open_session("A")
        except can.CanOperationError as exc:
            assert "busy" in str(exc)
            return None

    monkeypatch.setattr(dpdu, "DPduBus", make)
    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(try_open)
        assert starting.wait(1.0)
        second = pool.submit(try_open)
        try:
            second_result = second.result(timeout=1.0)
        finally:
            proceed.set()
        sessions = [s for s in (first.result(timeout=2.0), second_result) if s is not None]
        try:
            assert len(drivers) == len(sessions) == 1
        finally:
            for session in sessions:
                dpdu.release_session(session)
            dpdu.close_session()
            for session in sessions:
                session.shutdown()


def test_late_release_finishes_a_timed_out_close_before_driver_reuse(monkeypatch: pytest.MonkeyPatch) -> None:
    driver = FakePduApi()
    monkeypatch.setattr(dpdu, "DPduBus", lambda channel, bitrate: DPduBus(channel, bitrate, dll=driver))
    bus = dpdu.open_session("A")
    dpdu.close_session()
    try:
        assert bus.spent and not driver.destructed
        with pytest.raises(can.CanError, match="busy"):
            dpdu.open_session("A")
    finally:
        dpdu.release_session(bus)
    assert driver.destructed


def test_a_receiver_stuck_in_the_dll_keeps_its_handles_until_it_returns(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(dpdu, "RX_JOIN_TIMEOUT", 0.02, raising=False)
    driver = FakePduApi()
    entered = threading.Event()
    proceed = threading.Event()
    read_event = driver.PDUGetEventItem
    bus = DPduBus(dll=driver)

    def paused(module, link, out):
        if link == driver.monitor and not proceed.is_set():
            entered.set()
            proceed.wait(4)
        return read_event(module, link, out)

    monkeypatch.setattr(driver, "PDUGetEventItem", paused)
    assert entered.wait(1.0)
    thread = bus._rx_thread
    try:
        bus.shutdown()
        assert thread is not None and thread.is_alive()
        assert not driver.destructed
        assert not any(call[0] == "disconnect" for call in driver.calls)
        with pytest.raises(can.CanError, match="busy"):
            DPduBus(dll=driver)
    finally:
        proceed.set()
        if thread:
            thread.join(timeout=2)
        bus.shutdown()
    assert driver.destructed
    assert bus._rx_thread is None


def test_malformed_module_list_is_freed_and_never_treated_as_an_adapter(monkeypatch: pytest.MonkeyPatch) -> None:
    driver = FakePduApi()
    broken = dpdu.ModuleItem(0x1600, 1, None)
    freed = []

    def invalid_list(result):
        result._obj.contents = broken
        return 0

    monkeypatch.setattr(driver, "PDUGetModuleIds", invalid_list)
    monkeypatch.setattr(driver, "PDUDestroyItem", lambda ptr: freed.append(C.addressof(ptr.contents)) or 0)
    with pytest.raises(can.CanInitializationError, match="adapter list"):
        DPduBus(dll=driver)
    assert freed == [C.addressof(broken)]
    assert not driver.connected and driver.destructed


def test_closing_while_opening_does_not_wait_on_a_driver_or_publish_a_late_bus(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    entered = threading.Event()
    proceed = threading.Event()
    driver = FakePduApi()

    def make(channel: str, bitrate: int) -> DPduBus:
        entered.set()
        assert proceed.wait(3.0)
        return DPduBus(channel, bitrate, dll=driver)

    monkeypatch.setattr(dpdu, "DPduBus", make)
    with ThreadPoolExecutor(max_workers=2) as pool:
        opening = pool.submit(dpdu.open_session, "A")
        assert entered.wait(1.0)
        closing = pool.submit(dpdu.close_session)
        try:
            closing.result(timeout=1.0)
        finally:
            proceed.set()
        with pytest.raises(can.CanOperationError):
            opening.result(timeout=2.0)
    assert driver.destructed
    assert dpdu._session is None


def test_a_failed_open_does_not_report_the_previous_adapter(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(dpdu, "last_module", "Previous adapter")

    def fail(_channel: str, _bitrate: int) -> DPduBus:
        raise can.CanInitializationError("Mock driver unavailable")

    monkeypatch.setattr(dpdu, "DPduBus", fail)
    with pytest.raises(can.CanInitializationError):
        dpdu.open_session("B")
    assert dpdu.last_module == ""


def test_a_normal_release_during_close_wakes_the_closer_and_disconnects_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    driver = FakePduApi()
    monkeypatch.setattr(dpdu, "CLOSE_WAIT", 1.0)
    monkeypatch.setattr(dpdu, "DPduBus", lambda channel, bitrate: DPduBus(channel, bitrate, dll=driver))
    bus = dpdu.open_session("A")
    entered = threading.Event()

    def close() -> None:
        entered.set()
        dpdu.close_session()

    with ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(close)
        assert entered.wait(1.0)
        dpdu.release_session(bus)
        future.result(timeout=2.0)
    assert driver.destructed
    assert sum(1 for call in driver.calls if call[0] == "module_disconnect") == 1


def test_equal_primitive_ids_on_separate_links_do_not_release_the_monitor(link) -> None:
    bus, driver = link
    # The monitor started first. A driver can reuse that numeric ID on TX.
    monitor_buffers = tuple(bus._cop_keep.values())
    assert monitor_buffers
    driver.next_cop = bus._mon_cop
    bus.send(can.Message(arbitration_id=0x123, data=b"\x01", is_extended_id=False))
    bus._drain(bus.h_tx)
    assert not bus._tx_in_flight
    assert all(any(value is kept for value in bus._cop_keep.values()) for kept in monitor_buffers)


def test_fixed_id_reader_cannot_consume_a_completion_before_send_registers_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    driver = FakePduApi()
    driver.rawmode_ok = False
    bus = DPduBus(dll=driver)
    driver.nonraw_silent = True  # only the driver's TX completion matters
    original_start = bus._start

    def competing_receiver(handle: int) -> None:
        if bus._rx_lock.acquire(timeout=0.05):
            try:
                bus._drain(handle)
            finally:
                bus._rx_lock.release()

    try:
        # Force the exact interleaving between PDUStartComPrimitive returning
        # and send() recording ownership. The competing reader must wait.
        with ThreadPoolExecutor(max_workers=1) as pool, monkeypatch.context() as patch:

            def interleaved(handle, *args, **kwargs):
                result = original_start(handle, *args, **kwargs)
                pool.submit(competing_receiver, handle).result(timeout=1.0)
                return result

            patch.setattr(bus, "_start", interleaved)
            bus.send(can.Message(arbitration_id=0x710, data=b"\x00", is_extended_id=False))
        with bus._rx_lock:
            bus._drain(bus.nonraw[0x710])
            assert not bus._tx_in_flight
    finally:
        bus.shutdown()


def test_nonblocking_send_does_not_poison_a_healthy_busy_fixed_id_link() -> None:
    driver = FakePduApi()
    driver.rawmode_ok = False
    bus = DPduBus(dll=driver)
    driver.nonraw_silent = True
    frame = can.Message(arbitration_id=0x710, data=b"\x00", is_extended_id=False)
    try:
        before = driver.next_cop
        with ThreadPoolExecutor(max_workers=1) as pool, bus._rx_lock:
            waiting = pool.submit(bus.send, frame, timeout=0)
            with pytest.raises(can.CanOperationError):
                waiting.result(timeout=1.0)
            assert not bus.spent and driver.next_cop == before
        bus.send(frame, timeout=0.5)
        assert driver.next_cop == before + 1
    finally:
        bus.shutdown()


def test_timeout_cleanup_does_not_race_the_fixed_id_receiver(monkeypatch: pytest.MonkeyPatch) -> None:
    driver = FakePduApi()
    driver.rawmode_ok = False
    bus = DPduBus(dll=driver)
    driver.nonraw_silent = True
    frame = can.Message(arbitration_id=0x710, data=b"\x00", is_extended_id=False)
    competing_polls = []
    cancel = driver.PDUCancelComPrimitive

    def receiver_could_poll() -> bool:
        if not bus._rx_lock.acquire(timeout=0.05):
            return False
        bus._rx_lock.release()
        return True

    try:
        with ThreadPoolExecutor(max_workers=1) as pool, monkeypatch.context() as patch:
            def observe_cancel(*args):
                competing_polls.append(pool.submit(receiver_could_poll).result(timeout=1))
                return cancel(*args)

            patch.setattr(driver, "PDUCancelComPrimitive", observe_cancel)
            patch.setattr(driver, "_get_event", lambda *_args: dpdu.ERR_EVENT_QUEUE_EMPTY)
            bus.send(frame)
            with pytest.raises(can.CanOperationError):
                bus.send(frame, timeout=0.03)
            assert bus.spent
            assert competing_polls == [False]
    finally:
        bus.shutdown()


def test_fixed_id_completion_belongs_only_to_its_originating_link() -> None:
    driver = FakePduApi()
    driver.rawmode_ok = False
    bus = DPduBus(dll=driver)
    driver.nonraw_silent = True
    try:
        first, second, *_ = bus.nonraw
        with bus._rx_lock:
            bus.send(can.Message(arbitration_id=second, data=b"\x00", is_extended_id=False))
            pending = set(bus._tx_in_flight)
            assert len(pending) == 1
            bus._drain(bus.nonraw[first])
            assert set(bus._tx_in_flight) == pending
            bus._drain(bus.nonraw[second])
            assert not bus._tx_in_flight
    finally:
        bus.shutdown()
