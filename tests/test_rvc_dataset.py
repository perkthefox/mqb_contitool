"""6C rear view camera: dataset file, checks, and reading and writing on a simulated camera."""

from __future__ import annotations

import struct
import zlib
from pathlib import Path

import pytest
from test_rvc import PROJECT, CameraBus, _factory, fast  # noqa: F401 - fast is a fixture

from contitool.can import rvc as live
from contitool.core import rvc
from contitool.core import rvc_dataset as ds
from contitool.core.rvc import RvcRefused
from contitool.progress import OperationReporter


def _image(project: bytes = PROJECT, part: bytes = b"5Q0980556B  ") -> bytes:
    img = bytearray(b"\xff" * ds.RVC_DATASET_SIZE)
    img[5:17] = part
    struct.pack_into("<I", img, 0x14, 0x63098C3C)
    factory = bytearray(_factory())
    struct.pack_into("<4f", factory, 0x5C, 850.0, 30.0, 0.0, 0.0)
    struct.pack_into("<H", factory, 0x1E0, rvc.rvc_crc16(factory[:0x1E0]))
    img[0x400 : 0x400 + len(factory)] = factory
    img[0x5000:0x9000] = bytes(i * i % 253 for i in range(0x4000))
    img[0x400 + 0x2FFF0 : 0x400 + 0x2FFFC] = project
    for start, end in ((0x2FFF0, 0x2FFFC), (0, 0xFFF0), (0x10000, 0x1FFF0), (0x20000, 0x2FFFE)):
        struct.pack_into("<H", img, 0x400 + end, rvc.rvc_crc16(img[0x400 + start : 0x400 + end]))
    struct.pack_into("<I", img, 0x3F0, zlib.crc32(img[:0x3F0]) ^ 0xFFFFFFFF)
    return bytes(img)


OLD = ds.RvcDataset(_image(), "V03935257YE", "0001")
NEW = ds.RvcDataset(_image(b"TEST1_00002B"), "V03935300AA", "0002")


class DatasetBus(CameraBus):
    """Adds the camera's dataset states: every request out of order is refused, as in its firmware."""

    def __init__(self, **kwargs) -> None:
        super().__init__(**kwargs)
        self.flash[rvc.RVC_FLASH] = bytearray(OLD.image[0x400:])
        self.data_flash = bytearray(OLD.image[:0x400])
        self.ident = {0xF1A0: OLD.number.encode(), 0xF1A1: OLD.version.encode(), 0xF1A4: b"EQUIPMENT_12"}
        self.step, self.unlocked, self.prints = "idle", False, set()
        self.received, self.counter, self.got, self.lose_block = b"", 1, set(), 0
        self.long, self.long_size, self.cleared = b"", 0, 0

    def send(self, msg, timeout=None) -> None:
        data = bytes(msg.data)
        if self.awake and msg.arbitration_id == live.RVC_UDS_TX_ID and data[0] >> 4 == 1:
            self.long, self.long_size = data[2:], (data[0] & 15) << 8 | data[1]
            self.rx.append((live.RVC_UDS_RX_ID, b"\x30\x00\x00".ljust(8, b"\xaa")))
        elif self.awake and msg.arbitration_id == live.RVC_UDS_TX_ID and data[0] >> 4 == 2:
            self.long += data[1:]
            if len(self.long) >= self.long_size:
                self._answer(self._uds(self.long[: self.long_size]))
        else:
            super().send(msg, timeout)

    def _uds(self, q: bytes) -> bytes:
        did = int.from_bytes(q[1:3], "big")
        if q[0] == 0x10:
            self.step, self.unlocked = "idle", False
        if q[0] == 0x14:
            self.cleared += 1
        if q[0] == 0x22 and did in self.ident:
            return b"\x62" + q[1:3] + self.ident[did]
        if self.session != 0x40 or q[0] == 0x10:
            return super()._uds(q)
        refused = bytes((0x7F, q[0], 0x24))
        if q == b"\x27\x03":
            return b"\x67\x03\xff\xff\xff\x00"
        if q[:2] == b"\x27\x04":
            assert int.from_bytes(q[2:], "big") == (0xFFFFFF00 + 801129) & 0xFFFFFFFF
            self.unlocked = True
            return b"\x67\x04"
        if q[0] == 0x2E and did in (0xF198, 0xF199):
            assert len(q) == {0xF198: 9, 0xF199: 6}[did]
            self.prints.add(did)
            return b"\x6e" + q[1:3]
        if q == bytes.fromhex("31010300030100"):
            if not self.unlocked or len(self.prints) != 2:
                return refused
            self.flash[rvc.RVC_FLASH][:] = b"\xff" * 0x30000
            self.data_flash[:] = b"\xff" * 0x400
            self.step = "erased"
            return b"\x71\x01\x03\x00"
        if q == b"\x31\x03\x03\x00" and self.step == "erased":
            self.step = "ready"
            return b"\x71\x03\x03\x00\x02\xff\xff"
        if q[0] == 0x34 and self.step == "ready":
            assert q[1:] == bytes.fromhex("10440000000100030400")
            self.step, self.received, self.counter = "data", b"", 1
            return b"\x74\x20\x04\x02"
        if q[0] == 0x36 and self.step == "data":
            assert q[1] == self.counter and len(q) <= 0x402
            self.counter = (self.counter + 1) & 0xFF
            self.lose_block -= 1
            if self.lose_block == 0:
                return b"\x7f\x36\x72"
            self.received += q[2:]
            return bytes((0x76, q[1]))
        if q == b"\x37" and self.step == "data":
            image = ds.rvc_unpack(self.received)
            assert len(image) == ds.RVC_DATASET_SIZE
            self.data_flash[:], self.flash[rvc.RVC_FLASH][:] = image[:0x400], image[0x400:]
            self.step = "sent"
            return b"\x77"
        if q == bytes.fromhex("310102EF030100") and self.step == "sent":
            self.step = "check"
            return b"\x71\x01\x02\xef"
        if q == b"\x31\x03\x02\xef" and self.step == "check":
            self.step = "named"
            return b"\x71\x03\x02\xef\x02\xff\xff"
        if q[0] == 0x2E and did in self.ident and self.step == "named":
            assert len(q) - 3 == len(self.ident[did])
            self.ident[did] = q[3:]
            self.got.add(did)
            return b"\x6e" + q[1:3]
        return refused


@pytest.fixture
def write_on(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(live.RVC_DATASET_WRITE_ENV, "1")


def test_file_round_trip() -> None:
    again = ds.rvc_parse_dataset_file(ds.rvc_dataset_file(OLD))
    assert (again.image, again.number, again.version) == (OLD.image, OLD.number, OLD.version)
    info = ds.rvc_dataset_info(again)
    assert info["height_mm"] == 850 and info["project"] == PROJECT.decode() and not info["problems"]


@pytest.mark.parametrize(
    ("old", "new"),
    [
        (b'ADDRESS="0x006C"', b'ADDRESS="0x0019"'),
        (b'ADDRESS="0x006C"', b'ADDRESS="oops"'),
        (b'START_ADDRESS="0x1"', b'START_ADDRESS="0x2"'),
        (b'ZDC_NAME="V03935257YE"', b'ZDC_NAME=""'),
        (b",0x", b",0xZZ,0x"),
        (b"</MESSAGE>", b""),
    ],
)
def test_wrong_files_are_refused(old: bytes, new: bytes) -> None:
    data = ds.rvc_dataset_file(OLD)
    assert old in data
    with pytest.raises(ValueError):
        ds.rvc_parse_dataset_file(data.replace(old, new, 1))


@pytest.mark.parametrize("offset", [0x10, 0x3F0, 0x410, 0x6000, 0x11000, 0x25000, 0x400 + 0x2FFF2])
def test_a_changed_byte_is_found(offset: int) -> None:
    img = bytearray(OLD.image)
    img[offset] ^= 1
    assert ds.rvc_dataset_problems(bytes(img))
    with pytest.raises(ValueError):
        ds.rvc_parse_dataset_file(ds.rvc_dataset_file(ds.RvcDataset(bytes(img), OLD.number, OLD.version)))


def test_a_dataset_for_another_camera_is_found() -> None:
    assert not ds.rvc_dataset_problems(OLD.image, "5Q0980556")
    assert ds.rvc_dataset_problems(_image(part=b"7P6980556   "), "5Q0980556B")


def test_reading_saves_an_odis_file_and_changes_nothing(tmp_path: Path) -> None:
    bus = DatasetBus()
    before = {k: bytes(v) for k, v in bus.flash.items()}
    lines: list[str] = []
    got = live.can_rvc_read_dataset("", tmp_path, bus=bus, reporter=OperationReporter(on_log=lambda e: lines.append(e.message)))
    assert [n for n in range(10, 100, 10) if any(f"{n}%" in line for line in lines)] == list(range(10, 100, 10))
    assert got.image == OLD.image and (got.number, got.version) == (OLD.number, OLD.version)
    assert ds.rvc_parse_dataset_file(next(tmp_path.glob("*.xml")).read_bytes()).image == OLD.image
    assert next(tmp_path.glob("*.bin")).read_bytes() == OLD.image
    assert before == {k: bytes(v) for k, v in bus.flash.items()} and bus.restarts == 1


def test_writing_is_off_by_default(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(live.RVC_DATASET_WRITE_ENV, raising=False)
    bus = DatasetBus()
    with pytest.raises(RvcRefused):
        live.can_rvc_write_dataset("", tmp_path, NEW, bus=bus)
    assert not bus.wakes and not bus.prints


def test_writing_saves_the_old_dataset_and_reads_the_new_one_back(tmp_path: Path, write_on: None) -> None:
    bus = DatasetBus()
    banks = [bus.bank(i) for i in (0, 1)]
    report = live.can_rvc_write_dataset("", tmp_path, NEW, bus=bus)
    assert bytes(bus.data_flash) + bytes(bus.flash[rvc.RVC_FLASH]) == NEW.image
    assert bus.ident == {0xF1A0: b"V03935300AA", 0xF1A1: b"0002", 0xF1A4: b"EQUIPMENT_12"} and len(bus.got) == 3
    assert next(tmp_path.glob("*.bin")).read_bytes() == OLD.image and (tmp_path / "camera_bank0.bin").exists()
    assert [bus.bank(i) for i in (0, 1)] == banks and report["dataset"]["number"] == NEW.number


def test_a_dataset_for_another_camera_is_not_written(tmp_path: Path, write_on: None) -> None:
    bus = DatasetBus()
    with pytest.raises(RvcRefused):
        live.can_rvc_write_dataset("", tmp_path, ds.RvcDataset(_image(part=b"7P6980556   "), "V03935243CK", "0001"), bus=bus)
    assert not bus.prints and bytes(bus.flash[rvc.RVC_FLASH]) == OLD.image[0x400:]


def test_a_broken_upload_is_reported_and_can_be_repeated(tmp_path: Path, write_on: None) -> None:
    bus = DatasetBus()
    bus.lose_block = 3
    with pytest.raises(Exception, match="36"):
        live.can_rvc_write_dataset("", tmp_path / "a", NEW, bus=bus)
    assert ds.rvc_parse_dataset_file(next((tmp_path / "a").glob("*.xml")).read_bytes()).image == OLD.image
    live.can_rvc_write_dataset("", tmp_path / "b", NEW, bus=bus)
    assert bytes(bus.flash[rvc.RVC_FLASH]) == NEW.image[0x400:]


def test_plain_clearing_leaves_the_calibration_status_alone() -> None:
    bus = CameraBus()
    status, eeprom = bytes(bus.ram[0xDFF:0xE04]), bytes(bus.eeprom)
    report = live.can_rvc_clear_faults("", bus=bus)
    assert not report["status"]["calibrated"] and report["status"]["b2010_stored"], "B2010 comes back"
    assert bytes(bus.ram[0xDFF:0xE04]) == status and bytes(bus.eeprom) == eeprom and not bus.restarts
