"""Static derivation of FPK_E Level-8 addresses from a CodeFlash image."""

from __future__ import annotations

from pathlib import Path
import struct

import pytest

from contitool.core.fpke_image import (
    derive_block_buffer,
    derive_fpke_unlock_layout,
    derive_level_address,
    scan_absolute_refs,
)

ROOT = Path(__file__).resolve().parents[1]
BENCH_CFLASH = sorted((ROOT / "contitool_runs").glob("83A920700E_*/dumps/*_fpke_read/Cflash.bin"))


def movhi(imm16: int, reg: int) -> bytes:
    return struct.pack("<HH", 0x0640 | (reg << 11), imm16 & 0xFFFF)


def mov_imm32(imm32: int, reg: int) -> bytes:
    return struct.pack("<HI", 0x0620 | reg, imm32 & 0xFFFFFFFF)


def movea(imm16: int, src: int, dst: int) -> bytes:
    return struct.pack("<HH", 0x0600 | src | (dst << 11), imm16 & 0xFFFF)


def ld_bu(disp: int, base: int, dst: int) -> bytes:
    return struct.pack("<HH", 0x0780 | ((disp & 1) << 5) | base | (dst << 11), (disp & 0xFFFE) | 1)


def ld_w(disp: int, base: int, dst: int) -> bytes:
    return struct.pack("<HH", 0x0720 | base | (dst << 11), (disp & 0xFFFE) | 1)


def mov_reg(src: int, dst: int) -> bytes:
    return struct.pack("<H", 0x0000 | src | (dst << 11))


def add_r27_r6() -> bytes:
    return struct.pack("<H", 0x01C0 | 27 | (6 << 11))


def ref_to(addr: int, reg: int) -> bytes:
    """One absolute byte read of `addr` through `mov imm32`."""
    return mov_imm32(addr, reg) + ld_bu(0, reg, 31)


def image(*blocks: bytes) -> bytes:
    blob = b"\x00\x00" * 16 + b"".join(blocks)
    return blob + b"\x00\x00" * 16


def state_block(level: int, *, level_refs: int = 12, hot_refs: int = 45, hot_offset: int = 0x24,
                tight: tuple[int, ...] = (-3, -2, -1, 1),
                state: tuple[int, ...] = (-0x15, -0x13, -0x12, -0x11, -0x0E)) -> bytes:
    blocks = [ref_to(level, 6 + (i % 20)) for i in range(level_refs)]
    blocks += [ref_to(level + off, 6) for off in tight]
    blocks += [ref_to(level + off, 7) for off in state]
    blocks += [ref_to(level + hot_offset, 8 + (i % 20)) for i in range(hot_refs)]
    return b"".join(blocks)


def test_scan_absolute_refs_decodes_every_base_form() -> None:
    blob = image(
        movhi(0xFEDF, 6) + ld_bu(0x3113, 6, 7),
        mov_imm32(0xFEDF1234, 9) + ld_w(4, 9, 10),
        movhi(0xFEDF, 11) + movea(-0x1000, 11, 12) + ld_bu(0x2000, 12, 13),
        movhi(0xFEE0, 14) + ld_bu(-0x100, 14, 15),
        movhi(0x0018, 16) + ld_bu(0x2CD4, 16, 17),
    )
    found = {(r.addr, r.kind) for r in scan_absolute_refs(blob)}
    assert (0xFEDF3113, "ld.bu") in found
    assert (0xFEDF1238, "ld.w") in found
    assert (0xFEDF1000, "ld.bu") in found
    assert (0xFEDEF000, "movea") in found
    assert (0xFEDFFF00, "ld.bu") in found
    assert not any(addr < 0xFEDE0000 or addr >= 0xFEE10000 for addr, _ in found)


def test_scan_absolute_refs_stops_when_the_base_register_is_overwritten() -> None:
    blob = image(movhi(0xFEDF, 6) + mov_reg(7, 6) + ld_bu(0x3113, 6, 7))
    assert not [r for r in scan_absolute_refs(blob) if r.addr == 0xFEDF3113]


def test_derive_level_address_finds_the_access_level_byte() -> None:
    level = 0xFEDF3113
    blob = image(state_block(level))
    candidates = derive_level_address(blob)
    assert [c.address for c in candidates] == [level]
    best = candidates[0]
    assert best.references == 12
    assert best.tight_offsets == (-3, -2, -1, 1)
    assert best.state_offsets == (-0x15, -0x13, -0x12, -0x11, -0x0E)
    assert (best.hot_address, best.hot_references) == (level + 0x24, 45)


@pytest.mark.parametrize(
    ("kwargs"),
    [
        {"hot_refs": 10},
        {"tight": (-3, -2, -1)},
        {"state": (-0x15, -0x13, -0x12)},
        {"level_refs": 4},
        {"hot_offset": 0x40},
    ],
)
def test_derive_level_address_needs_the_whole_signature(kwargs: dict[str, object]) -> None:
    blob = image(state_block(0xFEDF3113, **kwargs))  # type: ignore[arg-type]
    assert derive_level_address(blob) == []


def test_derive_block_buffer_finds_the_stream_receiver() -> None:
    blob = image(
        mov_imm32(0xFEDE1234, 27) + b"\x00\x00" * 3,
        mov_imm32(0x00180000, 27) + add_r27_r6(),
        mov_imm32(0xFEDE9999, 10) + add_r27_r6(),
        mov_imm32(0xFEDE7820, 27) + add_r27_r6(),
    )
    hit = derive_block_buffer(blob)
    assert hit is not None
    assert hit.address == 0xFEDE7820


def test_derive_fpke_unlock_layout_combines_both() -> None:
    level = 0xFEDF44D3
    blob = image(state_block(level), mov_imm32(0xFEDEB078, 27) + add_r27_r6())
    layout = derive_fpke_unlock_layout(blob)
    assert layout.level_address == level
    assert layout.block_buffer is not None and layout.block_buffer.address == 0xFEDEB078


@pytest.mark.skipif(not BENCH_CFLASH, reason="no bench CodeFlash dump of an FPK_E cluster in contitool_runs")
def test_derivation_matches_the_bench_profile_of_the_dumped_cluster() -> None:
    from contitool.can.fpke import FPKE_PROFILES

    prof = FPKE_PROFILES["83a"]
    layout = derive_fpke_unlock_layout(BENCH_CFLASH[0].read_bytes())
    assert layout.block_buffer is not None
    assert layout.block_buffer.address == int(prof["block_buffer"])
    assert layout.level_address == int(prof["level_address"])
