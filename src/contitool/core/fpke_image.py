"""Static derivation of FPK_E Level-8 unlock addresses from a CodeFlash image.

The keyless Level-8 stream (see `contitool.can.fpke`) needs three per-build numbers that
live in the cluster's RAM layout: where the 8 KB block stream lands (`block_buffer`), where
the ISO-TP channel pointer sits inside that window, and the address of the access-level byte
(`level_address`). They are linker symbols of the application, so they move with every
firmware build. This module recovers the first and the last of them from a plain CodeFlash
image (a 2 MB dump or the application section of an ODIS `.frf` container) without any
hardware, by decoding the RH850 instructions that reference those RAM addresses.

Method:

* `scan_absolute_refs` finds every absolute RAM access of the form
  `movhi hi16, r0, rX` / `mov imm32, rX` followed by `ld.*/st.* disp16[rX]`
  (optionally through `movea`/`addi`). It is a pattern search, so it does not depend on
  knowing the exact instruction boundaries in between.
* `derive_block_buffer` picks the one address that the block-stream receiver loads into
  `r27` and immediately adds to its destination register.
* `derive_level_address` picks the access-level byte by the shape of the diagnostic state
  block around it: the byte itself is read by many handlers, it is framed by the four
  neighbouring bytes that every build references, it sits right behind the Dcm state bytes,
  and a heavily referenced byte follows it within 0x10..0x30.

The 8 KB stream template itself cannot be derived from flash: it is a snapshot of runtime
CAN driver state. A derived layout therefore still needs a template from a build with the
same window layout, or a RAM snapshot.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
import struct
from typing import Final

#: Local RAM window that holds the FPK_E application .bss/.data (all known builds).
RAM_LO: Final[int] = 0xFEDE0000
RAM_HI: Final[int] = 0xFEE10000

# RH850 / V850E3v5 encodings. The first halfword of a 32-bit instruction is
# [reg2:5][opcode:6][reg1:5]; the second halfword is the immediate / displacement.
_HW_MOVHI: Final[int] = 0x0640  # movhi imm16, reg1, reg2  (used with reg1 == r0)
_HW_MOV_IMM32: Final[int] = 0x0620  # mov imm32, reg2  (register in bits 4..0, 6 bytes)
_HW_MOV_IMM32_MASK: Final[int] = 0xFFE0
_OP_ADDI: Final[int] = 0x30  # addi imm16, reg1, reg2
_OP_MOVEA: Final[int] = 0x31  # movea imm16, reg1, reg2
_OP_LD_W: Final[int] = 0x39
_OP_ST_W: Final[int] = 0x3B  # st.w / st.h
_OP_LD_BU: Final[int] = 0x3C
_OP_LD_BU_ODD: Final[int] = 0x3D  # ld.bu with an odd displacement (bit 0 of disp in bit 5)
_OP_LD_HU: Final[int] = 0x3F
# 16-bit instructions that write reg2 and therefore end a tracked base register.
_CLOBBER_OPS: Final[frozenset[int]] = frozenset({0x00, 0x08, 0x0A, 0x0C, 0x0E, 0x10, 0x12, 0x32, 0x34, 0x36})
_LOOKAHEAD_HALFWORDS: Final[int] = 24

# Block-stream receiver: `mov imm32 <buffer>, r27` then `add r27, r6` (destination register).
_HW_MOV_IMM32_R27: Final[int] = _HW_MOV_IMM32 | 27
_HW_ADD_R27_R6: Final[int] = 0x01C0 | 27 | (6 << 11)

# Access-level byte signature (offsets relative to the byte).
_TIGHT_OFFSETS: Final[tuple[int, ...]] = (-3, -2, -1, 1)
_STATE_OFFSETS: Final[tuple[int, ...]] = (-0x15, -0x13, -0x12, -0x11, -0x0E)
_HOT_RANGE: Final[tuple[int, int]] = (0x10, 0x30)
_MIN_LEVEL_REFS: Final[int] = 8
_MIN_HOT_REFS: Final[int] = 40
_MIN_STATE_HITS: Final[int] = 4


@dataclass(frozen=True)
class AbsoluteRef:
    """One absolute access: `addr` in RAM, reached by the instruction at `code_addr`."""

    addr: int
    code_addr: int
    kind: str
    reg: int
    width: int


@dataclass(frozen=True)
class LevelAddressCandidate:
    """An access-level byte candidate with the evidence that selected it."""

    address: int
    references: int
    tight_offsets: tuple[int, ...]
    state_offsets: tuple[int, ...]
    hot_address: int | None
    hot_references: int

    @property
    def state_hits(self) -> int:
        return len(self.state_offsets)


@dataclass(frozen=True)
class BlockBufferHit:
    """The block-stream destination buffer and the instruction that loads it."""

    address: int
    code_addr: int


@dataclass(frozen=True)
class FpkeUnlockLayout:
    """What can be derived from a CodeFlash image."""

    level_candidates: tuple[LevelAddressCandidate, ...]
    block_buffer: BlockBufferHit | None

    @property
    def level_address(self) -> int | None:
        return self.level_candidates[0].address if self.level_candidates else None


def _sext16(value: int) -> int:
    return value - 0x10000 if value & 0x8000 else value


def _hw(image: bytes, pos: int) -> int:
    return image[pos] | (image[pos + 1] << 8)


def scan_absolute_refs(image: bytes, *, lo: int = RAM_LO, hi: int = RAM_HI) -> list[AbsoluteRef]:
    """Return every absolute access whose effective address lies in `[lo, hi)`."""
    size = len(image)
    out: list[AbsoluteRef] = []
    for pos in range(0, size - 6, 2):
        hw = _hw(image, pos)
        if (hw & 0x7FF) == _HW_MOVHI:
            reg = (hw >> 11) & 0x1F
            if reg == 0 or (hw & 0x1F) != 0:
                continue
            base = _hw(image, pos + 2) << 16
            first = pos + 4
        elif (hw & _HW_MOV_IMM32_MASK) == _HW_MOV_IMM32:
            reg = hw & 0x1F
            if reg == 0:
                continue
            base = struct.unpack_from("<I", image, pos + 2)[0]
            first = pos + 6
        else:
            continue
        cur = reg
        for j in range(first, min(first + 2 * _LOOKAHEAD_HALFWORDS, size - 4), 2):
            h1 = _hw(image, j)
            h2 = _hw(image, j + 2)
            op = (h1 >> 5) & 0x3F
            r2 = (h1 >> 11) & 0x1F
            r1 = h1 & 0x1F
            if op in (_OP_ADDI, _OP_MOVEA):
                if r1 == cur:
                    base = (base + _sext16(h2)) & 0xFFFFFFFF
                    cur = r2
                    if lo <= base < hi:
                        out.append(AbsoluteRef(base, j, "movea", cur, 4))
                continue
            if op in (_OP_LD_W, _OP_ST_W, _OP_LD_BU, _OP_LD_BU_ODD, _OP_LD_HU):
                if r1 != cur:
                    continue
                if op in (_OP_LD_BU, _OP_LD_BU_ODD):
                    # bit 0 of the displacement lives in bit 5 of the first halfword, i.e. in the
                    # lowest bit of the opcode field: ld.bu with an odd displacement reads as 0x3D
                    disp = (h2 & 0xFFFE) | (op & 1)
                    kind, width = "ld.bu", 1
                elif op == _OP_LD_HU:
                    disp, kind, width = h2 & 0xFFFE, "ld.hu", 2
                elif op == _OP_LD_W:
                    disp, kind, width = h2 & 0xFFFE, "ld.w", 4
                else:
                    disp, kind, width = h2 & 0xFFFE, "st.w/h", 4
                addr = (base + _sext16(disp)) & 0xFFFFFFFF
                if lo <= addr < hi:
                    out.append(AbsoluteRef(addr, j, kind, cur, width))
                continue
            if r2 == cur and op in _CLOBBER_OPS:
                break
    return out


def derive_level_address(image: bytes, *, refs: list[AbsoluteRef] | None = None) -> list[LevelAddressCandidate]:
    """Return access-level byte candidates, best first (empty when nothing matches)."""
    if refs is None:
        refs = scan_absolute_refs(image)
    counts = Counter(ref.addr for ref in refs)
    candidates: list[LevelAddressCandidate] = []
    for addr, hits in counts.items():
        if hits < _MIN_LEVEL_REFS:
            continue
        tight = tuple(off for off in _TIGHT_OFFSETS if counts.get(addr + off, 0) > 0)
        if len(tight) != len(_TIGHT_OFFSETS):
            continue
        state = tuple(off for off in _STATE_OFFSETS if counts.get(addr + off, 0) > 0)
        if len(state) < _MIN_STATE_HITS:
            continue
        hot_addr: int | None = None
        hot_refs = 0
        for probe in range(addr + _HOT_RANGE[0], addr + _HOT_RANGE[1] + 1):
            n = counts.get(probe, 0)
            if n >= _MIN_HOT_REFS and n > hot_refs:
                hot_addr, hot_refs = probe, n
        if hot_addr is None:
            continue
        candidates.append(LevelAddressCandidate(addr, hits, tight, state, hot_addr, hot_refs))
    candidates.sort(key=lambda c: (-c.state_hits, -c.references, c.address))
    return candidates


def derive_block_buffer(image: bytes) -> BlockBufferHit | None:
    """Return the block-stream destination buffer, or `None` when the signature is absent."""
    size = len(image)
    for pos in range(0, size - 14, 2):
        if _hw(image, pos) != _HW_MOV_IMM32_R27:
            continue
        addr = struct.unpack_from("<I", image, pos + 2)[0]
        if not (RAM_LO <= addr < RAM_HI):
            continue
        for off in (6, 8, 10, 12):
            if _hw(image, pos + off) == _HW_ADD_R27_R6:
                return BlockBufferHit(addr, pos)
    return None


def derive_fpke_unlock_layout(image: bytes) -> FpkeUnlockLayout:
    """Derive the access-level byte candidates and the block-stream buffer from an image."""
    refs = scan_absolute_refs(image)
    return FpkeUnlockLayout(tuple(derive_level_address(image, refs=refs)), derive_block_buffer(image))
