"""Offline backup consistency when a response or host file is incomplete."""

import json
from collections import Counter, deque
from types import SimpleNamespace

import can
import pytest

from contitool.can import ars4b, elv
from contitool.can.ars4b import Ars4bCanLink, _read_resumable


class DelayedQueue:
    """A synthetic USB FIFO. Only the test controls the clock and the input frames."""

    def __init__(self):
        self.now = 12.0
        self.frames = deque()

    def put(self, at, payload, identifier=0x456):
        self.frames.append((at, can.Message(arbitration_id=identifier, is_extended_id=False, data=payload)))

    def recv(self, timeout):
        if self.frames and self.frames[0][0] <= self.now + timeout:
            at, msg = self.frames.popleft()
            self.now = max(at, self.now)
            return msg
        self.now += timeout
        return None


@pytest.mark.parametrize("size", [32768, 65536])
@pytest.mark.parametrize("delay", [0.5, 1.1, None])
def test_elv_backup_cannot_take_a_late_duplicate_as_the_next_reply(monkeypatch, size, delay):
    # No ECU traffic. All commands are replaced by offsets into the generated test data.
    bus = DelayedQueue()
    clock = SimpleNamespace(monotonic=lambda: bus.now, sleep=lambda dt: setattr(bus, "now", bus.now + dt))
    monkeypatch.setattr("contitool.can.transport.time", clock)
    monkeypatch.setattr(elv, "time", clock)
    monkeypatch.setattr(elv, "ELV_DEV_MEM_TX_ID", 0x455)
    monkeypatch.setattr(elv, "ELV_DEV_MEM_RX_ID", 0x456)
    base = elv.ELV_SPC_DFLASH_BASE_ADDR if size == 65536 else elv.ELV_DFLASH_BASE_ADDR
    monkeypatch.setattr(elv, "elv_build_dev_mem_read_frame", lambda address, length: address - base)
    expected = b"".join(n.to_bytes(8, "little") for n in range(size // 8))
    requests = Counter()
    stalled = 521 * 8

    def enqueue(identifier, offset):
        if identifier != 0x455:
            return
        requests[offset] += 1
        if offset == stalled and delay is None:
            return
        last = bus.frames[-1][0] if bus.frames else bus.now
        due = max(last + 0.001, bus.now + (delay if offset == stalled and requests[offset] == 1 else 0.009))
        bus.put(due, b"BUS-LOAD", 0x201)
        bus.put(due, expected[offset:offset+8])

    with elv.ElvCanLink("sim", bus=bus) as link:
        monkeypatch.setattr(link, "send_raw_frame", enqueue)
        read = link.read_dflash_spc64k if size == 65536 else link.read_dflash_32k
        if delay is None:
            with pytest.raises(TimeoutError):
                read()
            assert max(requests) == stalled
            assert requests[stalled] == 5  # 1 primary window + 4 canary-verified recovery attempts
            # The untagged response can arrive just after the next drain.
            sent = requests.copy()
            bus.put(bus.now + 0.001, expected[stalled:stalled + 8])
            with pytest.raises(can.CanOperationError):
                read()
            assert requests == sent
        else:
            assert read() == expected
            assert not bus.frames
            assert requests == Counter(range(0, size, 8))
            assert requests[stalled] == 1


@pytest.mark.parametrize("size", [32768, 65536])
def test_elv_backup_recovers_dropped_frames_and_resyncs_late_duplicates(monkeypatch, size):
    """Verify byte-exact 32 KiB & 64 KiB recovery across:
    1) dropped frame at offset 0 (before any canary chunk exists),
    2) dropped frame mid-transfer (e.g. 0x00805C48 on USB-CDC SLCAN / CAN Hacker),
    3) adversarial >1.7 s delayed duplicate reply arriving right during a retry (attempting a 1-frame stream shift).
    """
    bus = DelayedQueue()
    clock = SimpleNamespace(monotonic=lambda: bus.now, sleep=lambda dt: setattr(bus, "now", bus.now + dt))
    monkeypatch.setattr("contitool.can.transport.time", clock)
    monkeypatch.setattr(elv, "time", clock)
    monkeypatch.setattr(elv, "ELV_DEV_MEM_TX_ID", 0x455)
    monkeypatch.setattr(elv, "ELV_DEV_MEM_RX_ID", 0x456)
    base = elv.ELV_SPC_DFLASH_BASE_ADDR if size == 65536 else elv.ELV_DFLASH_BASE_ADDR
    monkeypatch.setattr(elv, "elv_build_dev_mem_read_frame", lambda address, length: address - base)
    expected = b"".join(((n * 0x9E3779B97F4A7C15) & ((1 << 64) - 1)).to_bytes(8, "little") for n in range(1, size // 8 + 1))

    requests = Counter()
    drop_zero = 0
    drop_mid = 0x5C48 if size == 65536 else 0x2C48
    late_dup = 0x3100

    def enqueue(identifier, offset):
        if identifier != 0x455:
            return
        requests[offset] += 1
        # 1) First request at offset 0 and first two requests at drop_mid are completely lost on the wire
        if offset == drop_zero and requests[offset] == 1:
            return
        if offset == drop_mid and requests[offset] <= 2:
            return
        # 2) At late_dup, request #1 stalls 1.72 s (> 1.6 s primary window + 0.08 s quiet drain),
        #    so its late reply lands in the FIFO right alongside retry #2's reply!
        if offset == late_dup and requests[offset] == 1:
            bus.put(bus.now + 1.72, expected[offset : offset + 8])
            return
        last = bus.frames[-1][0] if bus.frames else bus.now
        due = max(last + 0.001, bus.now + 0.003)
        bus.put(due, b"BUS-LOAD", 0x201)
        bus.put(due, expected[offset : offset + 8])

    with elv.ElvCanLink("sim", bus=bus) as link:
        monkeypatch.setattr(link, "send_raw_frame", enqueue)
        read = link.read_dflash_spc64k if size == 65536 else link.read_dflash_32k
        actual = read()
        assert actual == expected
        assert not bus.frames
        assert requests[drop_zero] >= 3
        assert requests[drop_mid] >= 4
        assert requests[late_dup] >= 3


@pytest.mark.parametrize("delay", [0.016, 3.06, 3.2, 3.4, 3.6])
def test_untagged_delayed_read_never_splices_replies(monkeypatch, delay):
    """A late response and the next acknowledgement can have exactly the same shape."""
    bus = DelayedQueue()
    monkeypatch.setattr("contitool.can.transport.time", type("Clock", (), {"monotonic": lambda: bus.now}))
    monkeypatch.setattr("contitool.can.ars4b.time", type("Clock", (), {"monotonic": lambda: bus.now}))
    expected = bytes(range(240))
    reads = []
    with Ars4bCanLink("sim", bus=bus) as link:
        link.xcp_rx_id = 0x456

        def acknowledge(*args):
            last = bus.frames[-1][0] if bus.frames else bus.now
            bus.put(max(bus.now, last) + 0.001, b"\xff" + bytes(7))
            link.receive_frame(0x456, timeout=1.2)

        def enqueue(*args, **kwargs):
            reads.append(bus.now)
            at = bus.now + (delay if len(reads) == 1 else 0.001)
            for pos in range(0, len(expected), 7):
                bus.put(at, b"BUS-LOAD", 0x201)
                bus.put(at, b"\xff" + expected[pos:pos + 7].ljust(7, b"\x00"))

        monkeypatch.setattr(link, "_is_fake_bus", lambda: False)
        monkeypatch.setattr(link, "xcp_set_mta", acknowledge)
        monkeypatch.setattr(link, "send_frame", enqueue)
        if delay < 3.5:
            actual = link.xcp_upload(0, 240)
            assert actual == expected
            assert not bus.frames
        else:
            with pytest.raises(TimeoutError, match="0/240"):
                link.xcp_upload(0, 240)
            with pytest.raises(can.CanOperationError):
                link.xcp_upload(0, 240)
        assert len(reads) == 1


def test_short_middle_frame_cannot_be_filled_from_padding(monkeypatch):
    with Ars4bCanLink("sim", bus=DelayedQueue()) as link:
        # 6 instead of 7 bytes in the first frame. The padded tail could conceal the missing byte.
        replies = iter([can.Message(data=b"\xff123456"), can.Message(data=b"\xff89abcd\x00")])
        monkeypatch.setattr(link, "xcp_set_mta", lambda *_: None)
        monkeypatch.setattr(link, "send_frame", lambda *_, **kw: None)
        monkeypatch.setattr(link, "receive_frame", lambda *_, **kw: next(replies))
        with pytest.raises(can.CanOperationError, match="6/7"):
            link.xcp_upload(0, 13)


@pytest.mark.parametrize("reply", [b"\xff" * 12, b"\xfe", b"\xfe" * 12])
def test_invalid_classic_ack_is_not_support_detection(monkeypatch, reply):
    with Ars4bCanLink("sim", bus=DelayedQueue()) as link:
        monkeypatch.setattr(link, "send_frame", lambda *_, **kw: None)
        monkeypatch.setattr(link, "receive_frame", lambda *_, **kw: can.Message(data=reply))
        with pytest.raises(can.CanOperationError, match="DLC"):
            link.xcp_set_mta(0)


@pytest.mark.parametrize("exception", [TimeoutError, can.CanOperationError, RuntimeError])
def test_read_probe_does_not_change_session_on_local_failure(monkeypatch, exception):
    def failed(*args):
        raise exception("probe interrupted")

    link = SimpleNamespace(session=lambda *_: None, xcp_upload=failed)
    monkeypatch.setattr(ars4b, "_is_radar_in_vfbl", lambda _: False)
    monkeypatch.setattr(ars4b, "_connect_app_xcp", lambda _: None)
    monkeypatch.setattr(ars4b, "_can_use_vfbl_xcp", lambda _: True)
    monkeypatch.setattr(ars4b, "_enter_vfbl_xcp_session", lambda *a, **k: pytest.fail("unexpected mode change"))
    with pytest.raises(exception, match="probe interrupted"):
        ars4b._open_flash_read_xcp(link, probe_block_upload_addr=0)


def test_short_read_does_not_advance_file_or_checkpoint(tmp_path):
    class Reader:
        def read_memory(self, start, size, **kwargs):
            return bytes(range(start, start + size - int(start == 16)))

    data = tmp_path / "read.bin"
    state = tmp_path / "state.json"
    with pytest.raises(RuntimeError, match="15/16"):
        _read_resumable(Reader(), 0, 48, data, state, block=16)
    assert data.read_bytes() == bytes(range(16))
    assert json.loads(state.read_bytes())["off"] == 16


def test_interrupted_checkpoint_replace_keeps_last_confirmed_block(tmp_path, monkeypatch):
    class Reader:
        def read_memory(self, start, size, **kwargs):
            return bytes(range(start, start + size))

    data = tmp_path / "read.bin"
    state = tmp_path / "state.json"
    state.write_text(json.dumps({"address": 0, "length": 48, "off": 16}))
    data.write_bytes(bytes(range(16)))

    def interrupted(*args):
        raise OSError("disk unavailable")

    with monkeypatch.context() as m:
        m.setattr("os.replace", interrupted)
        with pytest.raises(OSError, match="disk unavailable"):
            _read_resumable(Reader(), 0, 48, data, state, block=16)
    assert json.loads(state.read_bytes())["off"] == 16
    result = _read_resumable(Reader(), 0, 48, data, state, block=16)
    assert result["resumed_from"] == 16
    assert data.read_bytes() == bytes(range(48))
    assert set(tmp_path.iterdir()) == {data, state}


def test_streaming_driver_failure_is_not_reported_as_a_short_reply(monkeypatch):
    class Bus:
        spent = True

    def lost(*args, **kwargs):
        raise can.CanOperationError("adapter disconnected")

    with Ars4bCanLink("test", bus=Bus()) as link:
        monkeypatch.setattr(link, "xcp_set_mta", lambda *_: None)
        monkeypatch.setattr(link, "send_frame", lambda *_, **kw: None)
        monkeypatch.setattr(link, "receive_frame", lost)
        with pytest.raises(can.CanOperationError, match="adapter disconnected"):
            link.xcp_upload(0, 16)


def test_partial_stream_timeout_retains_byte_count_and_cause(monkeypatch):
    class Bus:
        spent = False

    def replies():
        yield can.Message(data=b"\xff1234567")
        raise TimeoutError("no response")

    with Ars4bCanLink("test", bus=Bus()) as link:
        pending = iter(())

        def reset(*args):
            nonlocal pending
            pending = replies()

        monkeypatch.setattr(link, "xcp_set_mta", reset)
        monkeypatch.setattr(link, "send_frame", lambda *_, **kw: None)
        monkeypatch.setattr(link, "receive_frame", lambda *_, **kw: next(pending))
        with pytest.raises(TimeoutError, match="7/16") as failure:
            link.xcp_upload(0, 16)
    assert isinstance(failure.value.__cause__, TimeoutError)


@pytest.mark.parametrize("spent", [False, True])
def test_interrupted_first_block_does_not_restart_over_a_failed_adapter(monkeypatch, spent):
    class Bus:
        pass

    bus = Bus()
    bus.spent = spent

    def interrupted(*args):
        error = TimeoutError("disconnected")
        error.delivery_uncertain = not spent
        raise error

    with Ars4bCanLink("test", bus=bus) as link:
        monkeypatch.setattr(link, "xcp_upload", interrupted)
        monkeypatch.setattr(link, "xcp_short_upload", lambda *_: pytest.fail("unexpected retry"))
        with pytest.raises(TimeoutError, match="disconnected"):
            link.read_memory(0, 48)
