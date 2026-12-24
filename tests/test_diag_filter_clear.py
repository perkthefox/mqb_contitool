"""Turning the gateway diagnostic filter off in the EEPROM: record search, the one-session write and the button."""

from __future__ import annotations

import struct
from pathlib import Path
from typing import Any

import pytest

from contitool.can import can_clear_diag_filter
from contitool.core import EEPROM_SIZE, clear_diag_filter_records, crc16_ccitt_false
from contitool.gui.app import create_window
from contitool.i18n import set_lang
from test_eeprom_opbt import make_synthetic_eeprom
from test_eeprom_write import ecu  # noqa: F401 - fixture

AT = 0x1324
FILTER = bytes.fromhex("0300 01 00 B4 01 0F000000 39300000 1E 020000")  # made up: 180 / 30 km limits, 12345 km
SLOT = struct.pack("<I", 12345) + bytes([26, 1, 2, 3, 4, 5, 1])
EMPTY = bytes([0, 0, 0, 0, 0, 1, 1, 0, 0, 0, 0]) * 5


def _put(ee: bytearray, at: int, pay: bytes) -> None:
    ee[at : at + 6 + len(pay)] = struct.pack("<HHH", at - 0x20, len(pay), crc16_ccitt_false(pay)) + pay


def _with_filter(at: int = AT, flt: bytes = FILTER, hist: bytes = SLOT * 5) -> bytes:
    ee = bytearray(make_synthetic_eeprom())
    _put(ee, at, flt)
    _put(ee, at + 24, hist)
    return bytes(ee)


@pytest.mark.parametrize("at", [AT, 0x14F8])
def test_only_the_two_records_change_and_limits_stay(at: int) -> None:
    raw = _with_filter(at)
    out = clear_diag_filter_records(raw)
    assert out[:at] == raw[:at] and out[at + 85 :] == raw[at + 85 :]
    flt, hist = out[at + 6 : at + 24], out[at + 30 : at + 85]
    assert flt == bytes.fromhex("00000000 B4 00 00000000 00000000 1E 000000") and hist == EMPTY
    assert struct.unpack_from("<H", out, at + 4)[0] == crc16_ccitt_false(flt)
    assert struct.unpack_from("<H", out, at + 28)[0] == crc16_ccitt_false(hist)
    assert clear_diag_filter_records(out) == out


def test_refuses_an_eeprom_without_exactly_one_valid_pair() -> None:
    broken = bytearray(_with_filter())
    broken[AT + 10] ^= 1
    twice = bytearray(_with_filter())
    _put(twice, 0x14F8, FILTER)
    _put(twice, 0x14F8 + 24, SLOT * 5)
    for bad in (
        make_synthetic_eeprom(), bytes(broken), bytes(twice), b"\xff" * EEPROM_SIZE,
        _with_filter(flt=b"\x06" + FILTER[1:]), _with_filter(hist=b"\x00" * 55), _with_filter()[:-1],
    ):
        with pytest.raises(ValueError):
            clear_diag_filter_records(bad)


def test_reads_saves_writes_and_verifies(ecu: Any, tmp_path: Path) -> None:  # noqa: F811
    before = _with_filter()
    ecu.eeprom[:] = before
    res = can_clear_diag_filter("mock0", session_dir=tmp_path / "a")
    assert res["complete"] and res["write_performed"] and "return_to_app" in res
    assert (tmp_path / "a" / "backup" / "Eeprom_before.bin").read_bytes() == before
    assert bytes(ecu.eeprom) == clear_diag_filter_records(before)
    assert set(ecu.eeprom_page_writes) <= {0x1320, 0x1340, 0x1360}

    done = len(ecu.eeprom_page_writes)
    res = can_clear_diag_filter("mock0", session_dir=tmp_path / "b")
    assert res["complete"] and res["already_matching"] and len(ecu.eeprom_page_writes) == done


def test_unknown_layout_writes_nothing(ecu: Any, tmp_path: Path) -> None:  # noqa: F811
    before = bytes(ecu.eeprom)
    with pytest.raises(ValueError):
        can_clear_diag_filter("mock0", session_dir=tmp_path / "a")
    assert bytes(ecu.eeprom) == before and not ecu.eeprom_page_writes


def test_button_asks_first(monkeypatch: pytest.MonkeyPatch) -> None:
    from PySide6.QtWidgets import QMessageBox

    from contitool.gui.screens import ecu as screen_module

    set_lang("en")
    app, win = create_window()
    screen, started = win.ecu_screen, []
    monkeypatch.setattr(screen_module, "ensure_ready", lambda *_a: True)
    monkeypatch.setattr(screen, "_session", lambda kind: Path(kind))
    monkeypatch.setattr(screen.runner, "run_task", lambda title, *_a, **_k: started.append(title))
    for answer, count in ((QMessageBox.StandardButton.No, 0), (QMessageBox.StandardButton.Yes, 1)):
        monkeypatch.setattr(QMessageBox, "question", lambda *_a, _r=answer, **_k: _r)
        screen._clear_diag_filter()
        assert len(started) == count
    win.close()
    app.processEvents()
