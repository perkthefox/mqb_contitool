"""Application CRC-16/MODBUS calculation for Continental J533 CodeFlash / FD_0DATA."""

from __future__ import annotations

import struct

from contitool.core.constants import APP_BASE, CFLASH_SIZE
from contitool.i18n import tr


def _make_crc16_reflected_table() -> tuple[int, ...]:
    tbl: list[int] = []
    for i in range(256):
        c = i
        for _ in range(8):
            c = ((c >> 1) ^ 0xA001) if (c & 1) else (c >> 1)
        tbl.append(c & 0xFFFF)
    return tuple(tbl)


_CRC16_TABLE = _make_crc16_reflected_table()


def crc16_reflected(data: bytes | bytearray | memoryview, crc: int) -> int:
    """Reflected CRC-16, poly=0xA001, xorout=0 (with init 0xFFFF: CRC-16/MODBUS)."""
    tbl = _CRC16_TABLE
    c = crc & 0xFFFF
    for b in data:
        c = (c >> 8) ^ tbl[(c ^ b) & 0xFF]
    return c


def app_crc(app: bytes | bytearray) -> tuple[int, int]:
    """Return (stored_crc, calculated_crc) using the Application block header @ 0x0000C200."""
    stored, count = struct.unpack_from("<HH", app, 0x1C)
    crc = (app[0x13] << 8) | app[0x14]
    if not 1 <= count <= 8:
        raise ValueError(
            tr("core.checksums.unexpected_crc_range_count_count_block_header", count=count)
        )
    mv = memoryview(app)
    for i in range(count):
        start, end = struct.unpack_from("<II", app, 0x20 + 8 * i)
        if not (APP_BASE + 0x40 <= start <= end < CFLASH_SIZE):
            raise ValueError(
                tr("core.checksums.crc_range_i_0x_start_0x_end", i=i, start=f'{start:06X}', end=f'{end:06X}')
            )
        crc = crc16_reflected(mv[start - APP_BASE : end - APP_BASE + 1], crc)
    return stored, crc
