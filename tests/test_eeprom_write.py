"""Writing the external ST M95640 EEPROM of J533: the RAM applet and the owner / content checks, and the CLI."""

from __future__ import annotations

import json
import struct
import time
from pathlib import Path
from typing import Any

import can
import pytest

from contitool.can import build_m95640_writer_payload, can_write_eeprom
from contitool.can.payloads import MAX_LOADER_PACKET_SIZE, build_loader_packet
from contitool.can.workflows import FAZIT_OFFSET, FAZIT_SIZE
from contitool.cli.main import main as cli_main
from contitool.core import EEPROM_SIZE, crc16_ccitt_false
from contitool.i18n import set_lang
from test_can_full_write import SimulatedJ533CanBus, SimulatedRh850FaciMcu
from test_eeprom_opbt import make_synthetic_eeprom

CODING_AT = 0x03D0  # NvM 0x0D, 30 bytes behind a 6-byte header; spans two 32-byte pages


def _with_fazit(cflash: bytes, text: bytes = b"TST-DEF01.01.2600000001") -> bytes:
    out = bytearray(cflash)
    out[FAZIT_OFFSET : FAZIT_OFFSET + FAZIT_SIZE] = text.ljust(FAZIT_SIZE)
    return bytes(out)


def _new_coding(eeprom: bytes, first: int = 0x07) -> bytes:
    out = bytearray(eeprom)
    pay = bytearray(out[CODING_AT + 6 : CODING_AT + 36])
    pay[0], pay[29] = first, 0x55
    out[CODING_AT + 6 : CODING_AT + 36] = pay
    struct.pack_into("<H", out, CODING_AT + 4, crc16_ccitt_false(bytes(pay)))
    return bytes(out)


@pytest.fixture
def ecu(synth_cflash: bytes, synth_uflash: bytes, synth_dflash: bytes, monkeypatch: pytest.MonkeyPatch) -> Any:
    set_lang("en")
    monkeypatch.setattr(time, "sleep", lambda *_a, **_k: None)
    mcu = SimulatedRh850FaciMcu(_with_fazit(synth_cflash), synth_uflash, synth_dflash)
    mcu.eeprom[:] = make_synthetic_eeprom()
    mcu.eeprom_rdsr = 0x00  # as on every real 3Q0 907 530 read so far
    mcu.eeprom_writable = True
    bus = SimulatedJ533CanBus(mcu)
    monkeypatch.setattr(can.interface, "Bus", lambda **_k: bus)
    return mcu


@pytest.fixture
def dump(ecu: Any, tmp_path: Path) -> Path:
    folder = tmp_path / "dump"
    folder.mkdir()
    (folder / "Cflash.bin").write_bytes(bytes(ecu.cflash))
    (folder / "Dflash.bin").write_bytes(bytes(ecu.dflash))
    (folder / "Eeprom.bin").write_bytes(_new_coding(bytes(ecu.eeprom)))
    return folder / "Eeprom.bin"


def test_writer_payload_limits() -> None:
    whole = [(off, bytes(32)) for off in range(0, EEPROM_SIZE, 32)]
    assert len(build_loader_packet(build_m95640_writer_payload(whole))) <= MAX_LOADER_PACKET_SIZE
    for bad in ([], whole + whole[:1], [(16, bytes(32))], [(EEPROM_SIZE, bytes(32))], [(0, bytes(31))]):
        with pytest.raises(ValueError):
            build_m95640_writer_payload(bad)


def test_writer_applet_programs_whole_chip_and_restores_registers(ecu: Any) -> None:
    image = bytes((i * 7 + (i >> 8)) & 0xFF for i in range(EEPROM_SIZE))
    ecu.eeprom_busy_polls = 40
    before = dict(ecu.port10_regs)
    res = ecu.execute_loader_payload(
        build_m95640_writer_payload([(off, image[off : off + 32]) for off in range(0, EEPROM_SIZE, 32)])
    )
    assert (res["marker"], res["last_offset"]) == (1, 256)
    assert bytes(ecu.eeprom) == image
    assert ecu.port10_regs == before


@pytest.mark.parametrize(
    ("setup", "status", "sent"),
    [
        ({"eeprom_ignore_wren": True}, 3, 0),
        ({"eeprom_rdsr": 0x04}, 4, 0),
        ({"eeprom_rdsr": 0xFF}, 4, 0),
        ({"eeprom_busy_polls": 10**9}, 2, 1),
    ],
)
def test_writer_applet_stops_on_chip_faults(ecu: Any, setup: dict[str, Any], status: int, sent: int) -> None:
    for name, value in setup.items():
        setattr(ecu, name, value)
    before = bytes(ecu.eeprom)
    pages = [(0x0400, b"\x11" * 32), (0x0420, b"\x22" * 32)]
    # The fault loop is long in instructions, not in time
    payload = build_m95640_writer_payload(pages)
    if status == 2:
        payload = payload.replace(struct.pack("<HI", 0x0620 | 26, 20_000), struct.pack("<HI", 0x0620 | 26, 50))
    res = ecu.execute_loader_payload(payload)
    assert (res["marker"], res["last_offset"]) == (status, sent)
    if not sent:
        assert bytes(ecu.eeprom) == before


def test_write_programs_only_changed_pages_and_verifies(ecu: Any, dump: Path, tmp_path: Path) -> None:
    before = bytes(ecu.eeprom)
    res = can_write_eeprom("mock0", dump, session_dir=tmp_path / "s1")
    assert res["complete"] and res["write_performed"] and res["port10_restored"]
    assert ecu.eeprom_page_writes == [0x03C0, 0x03E0]
    assert bytes(ecu.eeprom) == dump.read_bytes()
    assert (tmp_path / "s1" / "backup" / "Eeprom_before.bin").read_bytes() == before
    assert "return_to_app" in res

    # The same file again: nothing to do
    res = can_write_eeprom("mock0", dump, session_dir=tmp_path / "s2")
    assert res["complete"] and res["already_matching"] and not res["eeprom_write_sent"]
    assert len(ecu.eeprom_page_writes) == 2


def test_refuses_file_that_must_not_go_in(ecu: Any, dump: Path, tmp_path: Path) -> None:
    good = dump.read_bytes()
    cf = (dump.parent / "Cflash.bin").read_bytes()

    def refused(match: str) -> None:
        with pytest.raises((ValueError, RuntimeError), match=match):
            can_write_eeprom("mock0", dump, session_dir=tmp_path / "s")
        assert ecu.eeprom_page_writes == []

    dump.write_bytes(good[:-1])
    refused("8.192")
    dump.write_bytes(b"\xff" * EEPROM_SIZE)
    refused("not a J533")

    broken = bytearray(good)
    broken[CODING_AT + 10] ^= 0x01
    dump.write_bytes(broken)
    refused("CRC-16: 0x03D0")

    other_sw = bytearray(good)
    other_sw[0x1C:0x20] = b"5502"
    dump.write_bytes(other_sw)
    refused("5502")

    dump.write_bytes(good)
    (dump.parent / "Cflash.bin").write_bytes(_with_fazit(cf, b"TST-DEF01.01.2600000002"))
    refused("FAZIT")
    (dump.parent / "Cflash.bin").unlink()
    (dump.parent / "Dflash.bin").unlink()
    refused("Cflash.bin or Dflash.bin")

    (dump.parent / "Cflash.bin").write_bytes(cf)
    ecu.eeprom_rdsr = 0x8C
    refused("write-protected")


def test_failed_write_keeps_backup_and_a_second_run_finishes_it(
    ecu: Any, dump: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    before = bytes(ecu.eeprom)
    program, calls = ecu._program_m95640_page, []

    def bad_second_page() -> None:
        calls.append(1)
        if len(calls) == 2:
            ecu._eeprom_latch[2] ^= 0xFF
        program()

    monkeypatch.setattr(ecu, "_program_m95640_page", bad_second_page)
    with pytest.raises(RuntimeError, match="0x03E2"):
        can_write_eeprom("mock0", dump, session_dir=tmp_path / "s1")
    assert (tmp_path / "s1" / "backup" / "Eeprom_before.bin").read_bytes() == before
    saved = json.loads((tmp_path / "s1" / "eeprom_write_result.json").read_text(encoding="utf-8"))
    assert not saved["complete"] and "return_to_app" not in saved

    res = can_write_eeprom("mock0", dump, session_dir=tmp_path / "s2")
    assert res["complete"] and res["page_offsets"] == ["0x03E0"]
    assert bytes(ecu.eeprom) == dump.read_bytes()


def test_cli_write_eeprom(ecu: Any, dump: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    args = ["--lang", "en", "can", "write-eeprom", "--port", "mock0", "-i", str(dump), "-o", str(tmp_path / "out")]
    assert cli_main(args) != 0  # needs --yes
    assert ecu.eeprom_page_writes == []
    assert cli_main([*args, "--yes"]) == 0
    assert bytes(ecu.eeprom) == dump.read_bytes()
    assert "2 pages" in capsys.readouterr().out
