"""Writing the external ST M95640 EEPROM of J533: the RAM applet on the simulated gateway."""

from __future__ import annotations

import struct
from typing import Any

import pytest

from contitool.can import build_m95640_writer_payload
from contitool.can.payloads import MAX_LOADER_PACKET_SIZE, build_loader_packet
from contitool.core import EEPROM_SIZE
from test_can_full_write import SimulatedRh850FaciMcu
from test_eeprom_opbt import make_synthetic_eeprom


@pytest.fixture
def ecu(synth_cflash: bytes, synth_uflash: bytes, synth_dflash: bytes) -> SimulatedRh850FaciMcu:
    mcu = SimulatedRh850FaciMcu(synth_cflash, synth_uflash, synth_dflash)
    mcu.eeprom[:] = make_synthetic_eeprom()
    mcu.eeprom_rdsr = 0x00  # as on every real 3Q0 907 530 read so far
    mcu.eeprom_writable = True
    return mcu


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
