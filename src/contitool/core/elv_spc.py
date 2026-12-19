"""VAG MQB / MQB-A0 2B ELV on ST SPC560D (Marquardt EV_ELVMarqMQBA0) — Data Flash & NvM core.

Derived via REA from the CodeFlash & Data Flash of Marquardt `EV_ELVMarqMQBA0` units
(`2Q0905861` SW `0020`, `2Q0905861A` SW `0021`, `2Q0905861B` SW `0040`, `3Q0905861B/C`,
PowerPC e200z0h VLE):

* Memory map — flash-driver `BLOCK_CONFIG[4]` at `0x0002968C..0x000296CB` (`CFLASH1` `0xC3F8C000`,
  `FUN_00022BD2`): four 16 KiB Data Flash blocks at `0x00800000`, `0x00804000`, `0x00808000`, and
  `0x0080C000` — 64 KiB in total.
* On-flash container — Freescale/ST SSD `C90FL_EEE` (`0x000054D8..0x00006D94` Boot /
  `0x000132F0..0x0001477A` App, `EEPROM_CONFIG` at `0x000296CC` with `numberOfBlock = 4`,
  `numberOfActiveBlock = 2`):
    - 12-byte block header `{w0, eraseCycles BE32, w2}` at `+0x00`:
        * `ACTIVE` (`w0 = 0x00000000, w2 = 0x0000FFFF`)
        * `ALTERNATIVE` / `COPY_START` (`w0 = 0x0000FFFF, w2 = 0x0000FFFF`)
        * `BLANK` (`w0 = 0xFFFFFFFF, eraseCycles != 0xFFFFFFFF, w2 = 0xFFFFFFFF`)
        * `ERASED` (all `0xFF`)
    - Variable-length 8-byte record headers `{recordStatus BE32, dataID BE16, dataSize BE16}` from
      `+0x0C` with stride `8 + ((dataSize + 3) & ~3)` (`FUN_00005FA2` / `0x00013AE0`), scanned
      across the 2-active-block circular ring `0 -> 1 -> 2 -> 3 -> 0` (`FUN_000054D8` / `0x00013FB0`).
* Marquardt EEH NvM & Crypto (`0x00021A96..0x00023952`, master tables `0x000281A8..0x00028899`):
    - 34 logical blocks (`0..33`) mapped to `dataID = 1..46` (`FUN_00022B8A`).
    - 10-byte LFSR seed `seed10` derived from SPC560D Shadow Flash `0x00200000..0x002003FF`
      (`FUN_0002360E`, `0xFF * 10` on factory-erased Shadow Row), feeding the identical 48-bit
      nonlinear LFSR per-`vaddr` AES-128 key generator (`0x000236DE`) as Renesas V850 `3Q0 905 861`.
    - Payload layout `data_area[0..plain_len] || flags[1] || BE_u32(CRC32(plaintext || flags))[4] || tail3[3]`;
      AES-128-ECB decrypted iff `(flags & 0x06) == 0x02` (`0x00021E66..0x00021EA8`).
    - WFS5 Immo (`VIN`, `K_5 / Slot A`, `PowerClass`, `Config`, `Brand`, `Mode`) lives in triple-copy
      Logical Block 3 (`dataID = 8, 9, 10`, `vaddr = 0x01C9, 0x0201, 0x0239`), exposed under
      `block34` in parsed dictionaries for uniform GUI / CLI / CAN consumption.
"""

from __future__ import annotations

from collections.abc import Mapping
import hashlib
from pathlib import Path
import re
import struct
from typing import Any

from contitool.core.dtc import describe_elv
from contitool.core.dtc_elv import ELV_SPC_DTC_ORDER
from contitool.i18n import localized, tr

# ────────────────────────────── Variant identifiers ──────────────────────────────

ELV_VARIANT_AUTO = "auto"
ELV_VARIANT_V850 = "v850"
ELV_VARIANT_SPC560D = "spc560d"
ELV_VARIANTS: tuple[str, ...] = (ELV_VARIANT_AUTO, ELV_VARIANT_V850, ELV_VARIANT_SPC560D)

# ────────────────────────────── SPC560D memory map ──────────────────────────────

ELV_SPC_DFLASH_BASE_ADDR = 0x0080_0000
ELV_SPC_DFLASH_SIZE = 65_536
ELV_SPC_DFLASH_BLOCK_SIZE = 0x4000
ELV_SPC_DFLASH_BLOCK_COUNT = 4
ELV_SPC_DFLASH_BLOCK_BASES: tuple[int, ...] = tuple(
    ELV_SPC_DFLASH_BASE_ADDR + i * ELV_SPC_DFLASH_BLOCK_SIZE for i in range(ELV_SPC_DFLASH_BLOCK_COUNT)
)
ELV_SPC_DFLASH_END_ADDR = ELV_SPC_DFLASH_BASE_ADDR + ELV_SPC_DFLASH_SIZE

ELV_SPC_PFLASH_SIZE = 262_144
ELV_SPC_SHADOW_FLASH_BASE_ADDR = 0x0020_0000
ELV_SPC_SHADOW_FLASH_BLOCK_SIZE = 16_384
ELV_SPC_SHADOW_FLASH_SEED_SIZE = 1_024
ELV_SPC_SHADOW_FLASH_SEED_MODULO = 0x3E1
ELV_SPC_SRAM_BASE_ADDR = 0x4000_0000
ELV_SPC_SRAM_SIZE = 16_384

# Freescale/ST SSD C90FL_EEE Data Flash container constants (0x000054D8..0x00006D94 / 0x000132F0..0x0001477A)
ELV_SPC_EEE_BLOCK_HEADER_SIZE = 12
ELV_SPC_EEE_RECORD_STRIDE = 0x58  # Legacy constant kept for backwards compatibility; records are variable-length
ELV_SPC_EEE_RECORD_HEADER_SIZE = 8
ELV_SPC_EEE_RECORD_MAX_DATA_SIZE = 0x100
ELV_SPC_EEE_MAX_DATA_ID = 0x2E  # 46 active EEH records (1..46)
ELV_SPC_EEE_RECORD_VALID = 0xFF00_0000
ELV_SPC_EEE_RECORD_PROG_COMPLETE = 0xFF00_FF00
ELV_SPC_EEE_RECORD_INCOMPLETE = 0xFFFF_0000
ELV_SPC_EEE_RECORD_DELETED = 0x0000_0000
ELV_SPC_EEE_RECORD_TRANS_VALID = 0xFF00_FFFF
ELV_SPC_EEE_RECORD_TRANS_DELETED = 0x0000_FFFF
ELV_SPC_EEE_RECORD_BLANK = 0xFFFF_FFFF

# Erased SPC560D CFLASH0 Shadow Row (0x00200000..0x002003FF) yields 0xFF ^ 0xFF ^ 0xFF = 0xFF * 10
ELV_SPC_DEFAULT_SEED10 = b"\xff" * 10

ELV_SPC_DFLASH_FILENAMES: tuple[str, ...] = (
    "elv_dflash_spc64k.bin",
    "elv_dflash_spc64k_backup.bin",
    "elv_dflash_spc64k.raw",
)
ELV_SPC_REPORT_FILENAMES: tuple[str, ...] = (
    "elv_spc_report.json",
    "elv_spc_backup_report.json",
)

# 0x00000000 holds the PowerPC reset word 0x005A0000 followed by the reset entry 0x000000F4;
# every IVOR slot (0x10..0xF0, step 0x10) is an e_b to that same reset entry.
ELV_SPC_PFLASH_RESET_WORD = bytes.fromhex("005A0000000000F4")

# ────────────────────────────── Identification ──────────────────────────────
ELV_SPC_ASAM_ODX = "EV_ELVMarqMQBA0"
ELV_SPC_SYSTEM_NAME = ELV_SPC_ASAM_ODX
ELV_SPC_PART_NUMBERS: tuple[str, ...] = ("3Q0905861B", "3Q0905861C", "2Q0905861B", "2Q0905861C")
ELV_V850_ASAM_ODX = "EV_ELVMarquMQBB"
ELV_V850_SYSTEM_NAME = ELV_V850_ASAM_ODX
ELV_V850_PART_NUMBERS: tuple[str, ...] = ("3Q0905861", "3Q0905861A")
ELV_V850_SW_VERSIONS: tuple[str, ...] = ("0032",)
_SPC_SUFFIXED_PN_RE = re.compile(r"^[23]Q0905861(?:[B-Z]|[A-Z]{2})$")
_SPC_FILE_PN_RE = re.compile(r"^[23]Q0905861[B-H]$")


def _is_spc_part_number(pn: str) -> bool:
    """Return True for ST SPC560D ELV part numbers (`3Q0905861[B-Z]` / `2Q0905861[B-Z]` and 2-letter suffixes)."""
    return pn in ELV_SPC_PART_NUMBERS or bool(_SPC_SUFFIXED_PN_RE.fullmatch(pn))

# ────────────────────────────── Master 34-Block (46 data_id) EEH NvM Table ──────────────────────────────
# Extracted from 0x000281A8..0x00028899 (identical across SW 0020, SW 0021, and SW 0040):
# (data_id, block_id, copy_idx, vaddr, flash_size, default_flags, ram_offset, ram_size)
ELV_SPC_NVM_RECORDS: tuple[tuple[int, int, int, int, int, int, int, int], ...] = (
    (1, 0, 0, 0x0001, 0x68, 0x0B, 0x0000, 0x5D),
    (2, 0, 1, 0x0069, 0x68, 0x0B, 0x0000, 0x5D),
    (3, 0, 2, 0x00D1, 0x68, 0x0B, 0x0000, 0x5D),
    (4, 1, 0, 0x0139, 0x48, 0x03, 0x005D, 0x36),
    (5, 2, 0, 0x0181, 0x18, 0x0B, 0x0093, 0x10),
    (6, 2, 1, 0x0199, 0x18, 0x0B, 0x0093, 0x10),
    (7, 2, 2, 0x01B1, 0x18, 0x0B, 0x0093, 0x10),
    (8, 3, 0, 0x01C9, 0x38, 0x0B, 0x00A3, 0x30),
    (9, 3, 1, 0x0201, 0x38, 0x0B, 0x00A3, 0x30),
    (10, 3, 2, 0x0239, 0x38, 0x0B, 0x00A3, 0x30),
    (11, 4, 0, 0x0271, 0x18, 0x0B, 0x00D3, 0x10),
    (12, 4, 1, 0x0289, 0x18, 0x0B, 0x00D3, 0x10),
    (13, 4, 2, 0x02A1, 0x18, 0x0B, 0x00D3, 0x10),
    (14, 5, 0, 0x02B9, 0x18, 0x03, 0x00E3, 0x10),
    (15, 6, 0, 0x02D1, 0x18, 0x03, 0x00F3, 0x0A),
    (16, 7, 0, 0x02E9, 0x38, 0x0B, 0x00FD, 0x26),
    (17, 7, 1, 0x0321, 0x38, 0x0B, 0x00FD, 0x26),
    (18, 7, 2, 0x0359, 0x38, 0x0B, 0x00FD, 0x26),
    (19, 8, 0, 0x0391, 0x48, 0x0B, 0x0123, 0x36),
    (20, 8, 1, 0x03D9, 0x48, 0x0B, 0x0123, 0x36),
    (21, 8, 2, 0x0421, 0x48, 0x0B, 0x0123, 0x36),
    (22, 9, 0, 0x0469, 0x28, 0x03, 0x0159, 0x1C),
    (23, 10, 0, 0x0491, 0x28, 0x03, 0x0175, 0x1C),
    (24, 11, 0, 0x04B9, 0x28, 0x03, 0x0191, 0x1C),
    (25, 12, 0, 0x04E1, 0x28, 0x03, 0x01AD, 0x1C),
    (26, 13, 0, 0x0509, 0x28, 0x03, 0x01C9, 0x1C),
    (27, 14, 0, 0x0531, 0x28, 0x03, 0x01E5, 0x1C),
    (28, 15, 0, 0x0559, 0x28, 0x03, 0x0201, 0x1C),
    (29, 16, 0, 0x0581, 0x28, 0x03, 0x021D, 0x1C),
    (30, 17, 0, 0x05A9, 0x28, 0x03, 0x0239, 0x1C),
    (31, 18, 0, 0x05D1, 0x28, 0x03, 0x0255, 0x1C),
    (32, 19, 0, 0x05F9, 0x28, 0x03, 0x0271, 0x1C),
    (33, 20, 0, 0x0621, 0x28, 0x03, 0x028D, 0x1C),
    (34, 21, 0, 0x0649, 0x28, 0x03, 0x02A9, 0x1C),
    (35, 22, 0, 0x0671, 0x28, 0x03, 0x02C5, 0x1C),
    (36, 23, 0, 0x0699, 0x28, 0x03, 0x02E1, 0x1C),
    (37, 24, 0, 0x06C1, 0x28, 0x03, 0x02FD, 0x1C),
    (38, 25, 0, 0x06E9, 0x28, 0x03, 0x0319, 0x1C),
    (39, 26, 0, 0x0711, 0x28, 0x03, 0x0335, 0x1C),
    (40, 27, 0, 0x0739, 0x28, 0x03, 0x0351, 0x1C),
    (41, 28, 0, 0x0761, 0x28, 0x03, 0x036D, 0x1C),
    (42, 29, 0, 0x0789, 0x28, 0x03, 0x0389, 0x14),
    (43, 30, 0, 0x07B1, 0x18, 0x03, 0x039D, 0x0D),
    (44, 31, 0, 0x07C9, 0x18, 0x03, 0x03AA, 0x06),
    (45, 32, 0, 0x07E1, 0x18, 0x03, 0x03B0, 0x0B),
    (46, 33, 0, 0x07F9, 0x48, 0x03, 0x03BB, 0x40),
)

_SPC_NVM_BY_DATA_ID: dict[int, tuple[int, int, int, int, int, int, int]] = {
    did: (blk_id, copy_idx, va, fsize, dfl, roff, rsize)
    for did, blk_id, copy_idx, va, fsize, dfl, roff, rsize in ELV_SPC_NVM_RECORDS
}

ELV_SPC_BLK0_IDENT_DIDS: tuple[int, int, int] = (1, 2, 3)
ELV_SPC_BLK1_SW_DID = 4
ELV_SPC_BLK2_COUNTERS_DIDS: tuple[int, int, int] = (5, 6, 7)
ELV_SPC_BLK3_IMMO_DIDS: tuple[int, int, int] = (8, 9, 10)
ELV_SPC_BLK4_PARTNER_DIDS: tuple[int, int, int] = (11, 12, 13)
ELV_SPC_BLK7_SERIAL_DIDS: tuple[int, int, int] = (16, 17, 18)
ELV_SPC_BLK8_CODING_DIDS: tuple[int, int, int] = (19, 20, 21)
ELV_SPC_BLK9_28_DTC_DIDS: tuple[int, ...] = tuple(range(22, 42))
ELV_SPC_BLK29_DEM_DID = 42
ELV_SPC_BLK30_DIAG_DID = 43
ELV_SPC_BLK31_BOLT_DID = 44
ELV_SPC_BLK32_RESET_DID = 45
ELV_SPC_BLK33_SAFETY_DID = 46

# Verified from 2Q0/3Q0 SPC560D ROM table 0x00028018..0x000281A7 (SW 0020 / 0021 / 0040):
# Stage-5 permanent actuator lockout threshold for each of the 25 ASIL-D monitors (fault_id 0..24).
ELV_SPC_BLK33_MONITOR_COUNT = 25
ELV_SPC_BLK33_SENTINEL = 0x0C
ELV_SPC_BLK33_SENTINEL_COMP = 0xF3
ELV_SPC_BLK33_THRESHOLDS: tuple[int, ...] = (
    5, 1, 3, 3, 5, 1, 3, 1, 1, 3, 3, 5, 1, 20, 5, 5, 3, 3, 3, 3, 15, 15, 3, 7, 5,
)
ELV_SPC_CLEAN_DTC_SLOT_32B = b"\xff" * 32
ELV_SPC_CLEAN_BLK29_DEM_32B = (b"\xff" * 8) + (b"\x00" * 8) + b"\x3d\xa5" + (b"\xff" * 14)
ELV_SPC_CLEAN_BLK33_SAFETY_64B = (
    (b"\x00" * 29)
    + bytes([ELV_SPC_BLK33_SENTINEL])
    + (b"\xff" * 29)
    + bytes([ELV_SPC_BLK33_SENTINEL_COMP])
    + b"\x00\x00\x00\x00"
)

ELV_SPC_TRIPLE_COPY_GROUPS: tuple[tuple[str, tuple[int, int, int]], ...] = (
    ("block00_identity", ELV_SPC_BLK0_IDENT_DIDS),
    ("block02_counters", ELV_SPC_BLK2_COUNTERS_DIDS),
    ("block34_immo", ELV_SPC_BLK3_IMMO_DIDS),
    ("block04_partner", ELV_SPC_BLK4_PARTNER_DIDS),
    ("block07_serial", ELV_SPC_BLK7_SERIAL_DIDS),
    ("block08_coding", ELV_SPC_BLK8_CODING_DIDS),
)

_ID_KEYS = (
    "system_name",
    "F197",
    "asam_odx",
    "F19E",
    "part_number",
    "F187",
    "hw_part_number",
    "F191",
    "sw_version",
    "F189",
    "asam_version",
    "F1A2",
)

_SW_PART_KEYS = ("part_number", "F187")
_HW_PART_KEYS = ("hw_part_number", "F191")
_PART_KEYS = ("part_number", "F187", "hw_part_number", "F191")
_SW_KEYS = ("sw_version", "F189")
_ASAM_KEYS = ("asam_odx", "F19E")
_SYS_KEYS = ("system_name", "F197")
_META_KEYS = ("system_name", "F197", "asam_odx", "F19E", "asam_version", "F1A2")

_ASCII_RUN = re.compile(rb"[\x20-\x7E]{6,}")


def _clean_ascii(raw: bytes) -> str:
    return "".join(chr(b) for b in raw if 0x20 <= b < 0x7F).strip()


def _norm(val: Any) -> str:
    """Upper-case an identification string and strip spaces, dots and dashes."""
    return "".join(str(val or "").split()).replace(".", "").replace("-", "").upper()


def _collect(ident_or_passport: dict[str, Any] | list[dict[str, str]] | None) -> dict[str, str]:
    """Flatten a UDS identification list or an ELV passport into {key: normalized value}."""
    out: dict[str, str] = {}
    if isinstance(ident_or_passport, list):
        for it in ident_or_passport:
            if not isinstance(it, dict):
                continue
            did = str(it.get("did", "")).strip().upper()
            if did:
                out[did] = _norm(it.get("value", ""))
    elif isinstance(ident_or_passport, dict):
        for key, val in ident_or_passport.items():
            if key in _ID_KEYS and val not in (None, ""):
                out[str(key)] = _norm(val)
    return out


def elv_spc_detect_variant(
    ident_or_passport: dict[str, Any] | list[dict[str, str]] | None = None,
) -> dict[str, Any]:
    """Classify a 2B ELV as Renesas V850, ST SPC560D or unknown — without touching memory.

    Never guesses:
      * an ambiguous unit (e.g. a bare `2Q0905861` without `F19E`, or a standalone `SW 0032`
        without a V850 part number / ASAM identifier) is reported as unknown;
      * contradictory signals across SPC560D and V850 are also reported as unknown.
    """
    flat = _collect(ident_or_passport)
    asam_meta = " ".join(flat.get(k, "") for k in _ASAM_KEYS).strip()
    sys_meta = " ".join(flat.get(k, "") for k in _SYS_KEYS).strip()
    meta = " ".join(flat.get(k, "") for k in _META_KEYS).strip()
    sw_parts = [flat.get(k, "") for k in _SW_PART_KEYS if flat.get(k)]
    hw_parts = [flat.get(k, "") for k in _HW_PART_KEYS if flat.get(k)]
    parts = [flat.get(k, "") for k in _PART_KEYS if flat.get(k)]
    sws = [flat.get(k, "") for k in _SW_KEYS if flat.get(k)]

    spc_evidence: list[str] = []
    if _norm(ELV_SPC_ASAM_ODX) in asam_meta:
        spc_evidence.append(f"ASAM/ODX {ELV_SPC_ASAM_ODX}")
    elif _norm(ELV_SPC_ASAM_ODX) in sys_meta or _norm(ELV_SPC_ASAM_ODX) in meta:
        spc_evidence.append(f"ASAM/ODX {ELV_SPC_ASAM_ODX}")
    for pn in parts:
        if _is_spc_part_number(pn) and f"part number {pn}" not in spc_evidence:
            spc_evidence.append(f"part number {pn}")

    v850_evidence: list[str] = []
    if _norm(ELV_V850_ASAM_ODX) in asam_meta:
        v850_evidence.append(f"ASAM/ODX {ELV_V850_ASAM_ODX}")
    elif _norm(ELV_V850_ASAM_ODX) in sys_meta or _norm(ELV_V850_ASAM_ODX) in meta:
        v850_evidence.append(f"ASAM/ODX {ELV_V850_ASAM_ODX}")
    for pn in sw_parts:
        if pn in ELV_V850_PART_NUMBERS and f"part number {pn}" not in v850_evidence:
            v850_evidence.append(f"part number {pn}")
    for pn in hw_parts:
        # Bare `3Q0905861` in F191 (HW part number) is a shared base hardware identifier that can appear
        # alongside suffixed `3Q0905861B/C/D...` SW part numbers or `EV_ELVMarqMQBA0`: do not let it cause
        # a false V850 conflict when SPC560D is already confirmed by ASAM/ODX or an SPC SW part number.
        if pn == "3Q0905861" and spc_evidence:
            continue
        if pn in ELV_V850_PART_NUMBERS and f"part number {pn}" not in v850_evidence:
            v850_evidence.append(f"part number {pn}")
    if v850_evidence:
        for sw in sws:
            if sw in ELV_V850_SW_VERSIONS and f"SW {sw}" not in v850_evidence:
                v850_evidence.append(f"SW {sw}")

    if spc_evidence and v850_evidence:
        return {
            "variant": None,
            "confirmed": False,
            "evidence": [],
            "conflict": spc_evidence + v850_evidence,
            "part_numbers": parts,
            "sw_versions": sws,
        }

    if spc_evidence:
        return {
            "variant": ELV_VARIANT_SPC560D,
            "confirmed": True,
            "evidence": spc_evidence,
            "part_numbers": parts,
            "sw_versions": sws,
        }

    if v850_evidence:
        return {
            "variant": ELV_VARIANT_V850,
            "confirmed": True,
            "evidence": v850_evidence,
            "part_numbers": parts,
            "sw_versions": sws,
        }

    return {
        "variant": None,
        "confirmed": False,
        "evidence": [],
        "part_numbers": parts,
        "sw_versions": sws,
    }


def elv_spc_require_variant(
    ident_or_passport: dict[str, Any] | list[dict[str, str]] | None,
    *,
    expected: str = ELV_VARIANT_SPC560D,
    explicit: str | None = None,
) -> dict[str, Any]:
    """Return the variant verdict, raising unless the unit is confirmed as expected."""
    detected = elv_spc_detect_variant(ident_or_passport)
    if detected["variant"] == expected:
        return {**detected, "explicit": False}

    if explicit:
        if explicit != expected:
            raise ValueError(
                tr(
                    "core.elv_spc.requested_variant_explicit_but_memory_readout_only",
                    explicit=f"{explicit!r}",
                    expected=f"{expected!r}",
                )
            )
        return {
            "variant": expected,
            "confirmed": False,
            "evidence": [],
            "part_numbers": detected["part_numbers"],
            "sw_versions": detected["sw_versions"],
            "explicit": True,
        }

    known = detected["variant"] or tr("core.elv_spc.undetermined")
    raise RuntimeError(
        tr("core.elv_spc.elv_variant_not_confirmed_as_expected_detected", expected=expected, known=known)
    )


def elv_spc_refuse_foreign_variant(
    ident_or_passport: dict[str, Any] | list[dict[str, str]] | None,
    *,
    action_ru: str,
    action_en: str,
) -> None:
    """Abort a V850-only workflow when the connected unit is SPC560D or an unconfirmed 2Q0905861* / conflicting ELV."""
    detected = elv_spc_detect_variant(ident_or_passport)
    if detected["variant"] == ELV_VARIANT_SPC560D:
        evidence = ", ".join(detected["evidence"]) or tr("core.elv_spc.identifier")
        raise RuntimeError(
            tr(
                "core.elv_spc.marquardt_elv_spc_system_name_elv_st",
                elv_spc_system_name=ELV_SPC_SYSTEM_NAME,
                evidence=evidence,
                action=localized(action_ru, action_en),
                elv_spc_dflash_base_addr=f"{ELV_SPC_DFLASH_BASE_ADDR:08X}",
            )
        )
    if detected["variant"] is None:
        conflict = detected.get("conflict") or []
        mqb_a0_pns = [
            pn
            for pn in detected["part_numbers"]
            if pn.startswith("2Q0905861")
            or (pn.startswith("3Q0905861") and pn not in ELV_V850_PART_NUMBERS)
        ]
        if conflict or mqb_a0_pns:
            if conflict:
                detail = tr("core.elv_spc.conflicting_identifiers_items", items=", ".join(conflict))
            else:
                pns_s = ", ".join(dict.fromkeys(mqb_a0_pns))
                detail = tr("core.elv_spc.part_number_pns_s_without_asam_odx", pns_s=pns_s)
            raise RuntimeError(
                tr(
                    "core.elv_spc.elv_variant_not_confirmed_as_renesas_v850",
                    detail=detail,
                    action=localized(action_ru, action_en),
                    elv_spc_dflash_base_addr=f"{ELV_SPC_DFLASH_BASE_ADDR:08X}",
                )
            )


# ────────────────────────────── C90FL_EEE Container & EEH Crypto ──────────────────────────────


def elv_is_spc_pflash_bytes(raw: bytes | bytearray | memoryview) -> bool:
    """Structural detector for a 256 KiB Marquardt EV_ELVMarqMQBA0 (SPC560D) CodeFlash dump."""
    buf = bytes(raw)
    if len(buf) != ELV_SPC_PFLASH_SIZE:
        return False
    if ELV_SPC_SYSTEM_NAME.encode("ascii") in buf:
        return True
    if buf[: len(ELV_SPC_PFLASH_RESET_WORD)] == ELV_SPC_PFLASH_RESET_WORD:
        # PowerPC reset word + reset entry; reject Renesas V850 images that share the size.
        return not (
            b"3Q0905861" in buf[0x10000:0x12000] or b"5Q0905861" in buf[0x10000:0x12000]
        )
    return False


def elv_spc_extract_seed10(shadow_or_cflash: bytes | bytearray | memoryview) -> bytes:
    """Derive the 10-byte Marquardt EEH LFSR seed (`seed10`) for ST SPC560D (`FUN_0002360E`).

    On SPC560D, `FUN_0002360E` reads the `CFLASH0` Shadow Row (`0x00200000..0x002003FF`, 1 KiB of the
    16 KiB `0x00200000..0x00203FFF` Shadow Flash block) rather than `0x0003FC00`. Accepts:
      * a 1 KiB (`1024` B) dump of Shadow Flash `0x00200000..0x002003FF`,
      * a 16 KiB (`16384` B) full SPC560D Shadow Flash (`SFLASH`) dump `0x00200000..0x00203FFF`,
      * a 272 KiB (`278528` B) combined 256 KiB CodeFlash + 16 KiB Shadow Flash dump,
      * or a 256 KiB (`262144` B) SPC560D CodeFlash dump (returns `ELV_SPC_DEFAULT_SEED10 = 0xFF * 10`,
        because the 256 KiB main flash array does not contain `0x00200000` and factory-erased Shadow Flash is `0xFF`).
    """
    buf = bytes(shadow_or_cflash)
    sector: bytes | None = None
    if len(buf) == ELV_SPC_SHADOW_FLASH_SEED_SIZE:
        sector = buf
    elif len(buf) == ELV_SPC_SHADOW_FLASH_BLOCK_SIZE:
        sector = buf[:ELV_SPC_SHADOW_FLASH_SEED_SIZE]
    elif len(buf) == ELV_SPC_PFLASH_SIZE + ELV_SPC_SHADOW_FLASH_BLOCK_SIZE:
        sector = buf[ELV_SPC_PFLASH_SIZE : ELV_SPC_PFLASH_SIZE + ELV_SPC_SHADOW_FLASH_SEED_SIZE]
    elif len(buf) == ELV_SPC_PFLASH_SIZE and elv_is_spc_pflash_bytes(buf):
        return ELV_SPC_DEFAULT_SEED10

    if sector is not None:
        u = ((sector[1] << 8) | sector[0]) % ELV_SPC_SHADOW_FLASH_SEED_MODULO
        return bytes(
            (
                sector[u + 0] ^ sector[u + 1] ^ sector[u + 2],
                sector[u + 4] ^ sector[u + 6] ^ sector[u + 9],
                sector[u + 5] ^ sector[u + 7] ^ sector[u + 8],
                sector[u + 11] ^ sector[u + 12] ^ sector[u + 14],
                sector[u + 10] ^ sector[u + 13] ^ sector[u + 15],
                sector[u + 16] ^ sector[u + 17] ^ sector[u + 19],
                sector[u + 18] ^ sector[u + 20] ^ sector[u + 23],
                sector[u + 20] ^ sector[u + 21] ^ sector[u + 25],
                sector[u + 24] ^ sector[u + 27] ^ sector[u + 30],
                sector[u + 26] ^ sector[u + 29] ^ sector[u + 31],
            )
        )
    raise ValueError(
        tr(
            "core.elv.unsupported_elv_pflash_size_buf_count_bytes",
            buf_count=len(buf),
            elv_pflash_size=ELV_SPC_PFLASH_SIZE,
            elv_pflash_seed_size=ELV_SPC_SHADOW_FLASH_SEED_SIZE,
        )
    )


def elv_spc_eee_record_stride(data_size: int) -> int:
    """Exact variable-length `C90FL_EEE` record stride matching `FUN_00005FA2` / `0x00013AE0`."""
    if data_size <= 0:
        return ELV_SPC_EEE_RECORD_HEADER_SIZE
    if (data_size & 3) == 0:
        return ELV_SPC_EEE_RECORD_HEADER_SIZE + data_size
    return (data_size & ~3) + 12


def _parse_spc_eee_block(blk: bytes, block_index: int = 0) -> dict[str, Any]:
    """Parse one 16 KiB variable-length `C90FL_EEE` block (`FUN_0000658C` + `FUN_00005FA2`)."""
    if len(blk) != ELV_SPC_DFLASH_BLOCK_SIZE:
        return {
            "index": block_index,
            "valid_eee": False,
            "eee_status": "raw",
            "erase_cycles": None,
            "blank_offset": ELV_SPC_DFLASH_BLOCK_SIZE,
            "free_bytes": 0,
            "records": [],
        }
    if all(b == 0xFF for b in blk):
        return {
            "index": block_index,
            "valid_eee": True,
            "eee_status": "erased",
            "erase_cycles": None,
            "blank_offset": ELV_SPC_EEE_BLOCK_HEADER_SIZE,
            "free_bytes": ELV_SPC_DFLASH_BLOCK_SIZE - ELV_SPC_EEE_BLOCK_HEADER_SIZE,
            "records": [],
        }

    w0, erase_cycles, w2 = struct.unpack_from(">III", blk, 0)
    if erase_cycles == 0xFFFF_FFFF:
        return {
            "index": block_index,
            "valid_eee": False,
            "eee_status": "raw",
            "erase_cycles": None,
            "blank_offset": ELV_SPC_DFLASH_BLOCK_SIZE,
            "free_bytes": 0,
            "records": [],
        }

    # Formatted BLANK block: {0xFFFFFFFF, erase_cycles, 0xFFFFFFFF} followed by erased 0xFF body
    if w0 == 0xFFFF_FFFF and w2 == 0xFFFF_FFFF:
        body = blk[ELV_SPC_EEE_BLOCK_HEADER_SIZE:]
        if body == b"\xff" * len(body):
            return {
                "index": block_index,
                "valid_eee": True,
                "eee_status": "blank",
                "erase_cycles": erase_cycles,
                "blank_offset": ELV_SPC_EEE_BLOCK_HEADER_SIZE,
                "free_bytes": ELV_SPC_DFLASH_BLOCK_SIZE - ELV_SPC_EEE_BLOCK_HEADER_SIZE,
                "records": [],
            }
        return {
            "index": block_index,
            "valid_eee": False,
            "eee_status": "raw",
            "erase_cycles": None,
            "blank_offset": ELV_SPC_DFLASH_BLOCK_SIZE,
            "free_bytes": 0,
            "records": [],
        }

    if w0 == 0x0000_0000 and w2 == 0x0000_FFFF:
        eee_status = "active"
    elif w0 == 0x0000_FFFF and w2 == 0x0000_FFFF:
        eee_status = "alternative"
    else:
        return {
            "index": block_index,
            "valid_eee": False,
            "eee_status": "raw",
            "erase_cycles": None,
            "blank_offset": ELV_SPC_DFLASH_BLOCK_SIZE,
            "free_bytes": 0,
            "records": [],
        }

    records: list[dict[str, Any]] = []
    committed_records = 0
    interrupted_slots = 0
    base_off = block_index * ELV_SPC_DFLASH_BLOCK_SIZE
    pos = ELV_SPC_EEE_BLOCK_HEADER_SIZE
    blank_offset = ELV_SPC_DFLASH_BLOCK_SIZE
    slot_idx = 0

    while pos <= ELV_SPC_DFLASH_BLOCK_SIZE - ELV_SPC_EEE_RECORD_HEADER_SIZE:
        rec_status, raw_id, raw_size = struct.unpack_from(">IHH", blk, pos)
        if rec_status == ELV_SPC_EEE_RECORD_BLANK and raw_id == 0xFFFF and raw_size == 0xFFFF:
            rem = blk[pos:]
            if rem != b"\xff" * len(rem):
                return {
                    "index": block_index,
                    "valid_eee": False,
                    "eee_status": "raw",
                    "erase_cycles": None,
                    "blank_offset": ELV_SPC_DFLASH_BLOCK_SIZE,
                    "free_bytes": 0,
                    "records": [],
                }
            blank_offset = pos
            break

        if rec_status == ELV_SPC_EEE_RECORD_BLANK and raw_id != 0xFFFF:
            # Interrupted 8-byte header write (`FUN_00005FA2` skips 8 bytes)
            if committed_records >= 1 and interrupted_slots == 0:
                interrupted_slots += 1
                pos += ELV_SPC_EEE_RECORD_HEADER_SIZE
                slot_idx += 1
                continue
            return {
                "index": block_index,
                "valid_eee": False,
                "eee_status": "raw",
                "erase_cycles": None,
                "blank_offset": ELV_SPC_DFLASH_BLOCK_SIZE,
                "free_bytes": 0,
                "records": [],
            }

        data_id = raw_id & 0x7FFF
        data_size = raw_size
        known_status = rec_status in (
            ELV_SPC_EEE_RECORD_VALID,
            ELV_SPC_EEE_RECORD_DELETED,
            ELV_SPC_EEE_RECORD_PROG_COMPLETE,
            ELV_SPC_EEE_RECORD_INCOMPLETE,
            ELV_SPC_EEE_RECORD_TRANS_VALID,
            ELV_SPC_EEE_RECORD_TRANS_DELETED,
        )
        stride = elv_spc_eee_record_stride(data_size) if 1 <= data_size <= ELV_SPC_EEE_RECORD_MAX_DATA_SIZE else 0
        if not (
            known_status
            and 1 <= data_id <= 0x00FF
            and 1 <= data_size <= ELV_SPC_EEE_RECORD_MAX_DATA_SIZE
            and pos + ELV_SPC_EEE_RECORD_HEADER_SIZE + data_size <= ELV_SPC_DFLASH_BLOCK_SIZE
            and pos + stride <= ELV_SPC_DFLASH_BLOCK_SIZE
        ):
            if committed_records >= 1 and interrupted_slots == 0:
                # Single brownout-interrupted frontier slot followed by erased 0xFF space
                probe_end = min(ELV_SPC_DFLASH_BLOCK_SIZE, pos + (stride if stride > 0 else 88))
                rem_after = blk[probe_end:]
                if rem_after == b"\xff" * len(rem_after):
                    blank_offset = probe_end
                    break
            return {
                "index": block_index,
                "valid_eee": False,
                "eee_status": "raw",
                "erase_cycles": None,
                "blank_offset": ELV_SPC_DFLASH_BLOCK_SIZE,
                "free_bytes": 0,
                "records": [],
            }

        pad_slice = blk[pos + ELV_SPC_EEE_RECORD_HEADER_SIZE + data_size : pos + stride]
        if pad_slice and pad_slice != b"\xff" * len(pad_slice):
            return {
                "index": block_index,
                "valid_eee": False,
                "eee_status": "raw",
                "erase_cycles": None,
                "blank_offset": ELV_SPC_DFLASH_BLOCK_SIZE,
                "free_bytes": 0,
                "records": [],
            }

        if rec_status == ELV_SPC_EEE_RECORD_VALID:
            st_name = "valid"
            committed_records += 1
        elif rec_status == ELV_SPC_EEE_RECORD_DELETED:
            st_name = "deleted"
            committed_records += 1
        else:
            st_name = "incomplete"

        payload = blk[pos + ELV_SPC_EEE_RECORD_HEADER_SIZE : pos + ELV_SPC_EEE_RECORD_HEADER_SIZE + data_size]
        records.append(
            {
                "block": block_index,
                "slot": slot_idx,
                "block_offset": pos,
                "file_offset": base_off + pos,
                "offset_hex": f"0x{base_off + pos:05X}",
                "status": st_name,
                "status_hex": f"0x{rec_status:08X}",
                "data_id": data_id,
                "data_id_hex": f"0x{data_id:04X}",
                "size": data_size,
                "stride": stride,
                "payload": payload,
                "data_hex": payload.hex().upper(),
            }
        )
        pos += stride
        slot_idx += 1
    else:
        tail = blk[pos:]
        if tail and tail != b"\xff" * len(tail):
            return {
                "index": block_index,
                "valid_eee": False,
                "eee_status": "raw",
                "erase_cycles": None,
                "blank_offset": ELV_SPC_DFLASH_BLOCK_SIZE,
                "free_bytes": 0,
                "records": [],
            }
        blank_offset = pos

    return {
        "index": block_index,
        "valid_eee": True,
        "eee_status": eee_status,
        "erase_cycles": erase_cycles,
        "blank_offset": blank_offset,
        "free_bytes": ELV_SPC_DFLASH_BLOCK_SIZE - blank_offset,
        "records": records,
    }


def _is_c90fl_eee_blocks(parsed_blocks: list[dict[str, Any]]) -> bool:
    """Return True when the 4 blocks form a valid `C90FL_EEE` ring (allowing at most 1 brownout-corrupted block)."""
    if len(parsed_blocks) != ELV_SPC_DFLASH_BLOCK_COUNT:
        return False
    valid_blocks = [b for b in parsed_blocks if b["valid_eee"]]
    if len(valid_blocks) < ELV_SPC_DFLASH_BLOCK_COUNT - 1:
        return False
    pop_blocks = [b for b in valid_blocks if b["eee_status"] in ("active", "alternative")]
    if not pop_blocks:
        return False
    valid_record_count = sum(1 for b in pop_blocks for r in b["records"] if r["status"] == "valid")
    if len(valid_blocks) == ELV_SPC_DFLASH_BLOCK_COUNT:
        total_records = sum(len(b["records"]) for b in pop_blocks)
        init_blocks = [b for b in valid_blocks if b["eee_status"] != "erased"]
        return total_records >= 1 or (len(pop_blocks) >= 1 and len(init_blocks) >= 2)
    return len(valid_blocks) >= 3 and valid_record_count >= 1


def _resolve_spc_eee_ring(parsed_blocks: list[dict[str, Any]]) -> dict[str, Any]:
    """Determine `active_block_index`, `scan_order`, and latest active records matching `FUN_000054D8` / `0x00013FB0`."""
    active_indices = [b["index"] for b in parsed_blocks if b["valid_eee"] and b["eee_status"] == "active"]
    alt_indices = [b["index"] for b in parsed_blocks if b["valid_eee"] and b["eee_status"] == "alternative"]

    scan_order: list[int] = []
    active_block_index: int | None = None
    if len(active_indices) == 1:
        first_act = active_indices[0]
        if alt_indices:
            active_block_index = alt_indices[-1]
            scan_order = [first_act, active_block_index]
        else:
            active_block_index = first_act
            scan_order = [first_act]
    elif len(active_indices) >= 2:
        u17, l58 = active_indices[-2], active_indices[-1]
        if l58 == (u17 + 1) % ELV_SPC_DFLASH_BLOCK_COUNT:
            older = u17
            active_block_index = l58
        else:
            older = l58
            active_block_index = u17
        scan_order = [older, active_block_index]
    elif alt_indices:
        active_block_index = alt_indices[-1]
        scan_order = [active_block_index]

    active_records: dict[int, dict[str, Any]] = {}
    all_valid_instances: list[dict[str, Any]] = []
    for b_idx in scan_order:
        for rec in parsed_blocks[b_idx]["records"]:
            did = rec["data_id"]
            if rec["status"] == "valid" and 1 <= did <= ELV_SPC_EEE_MAX_DATA_ID:
                active_records[did] = rec
                all_valid_instances.append(rec)
            elif rec["status"] == "deleted" and 1 <= did <= ELV_SPC_EEE_MAX_DATA_ID:
                active_records.pop(did, None)

    return {
        "active_block_index": active_block_index,
        "scan_order": scan_order,
        "active_records": active_records,
        "all_valid_instances": all_valid_instances,
    }


def elv_spc_decrypt_eeh_payload(
    vaddr: int,
    raw_payload: bytes,
    *,
    seed10: bytes = ELV_SPC_DEFAULT_SEED10,
) -> tuple[bytes, int, int, int, bool]:
    """Decode and verify one SPC560D EEH record payload (`0x00021E66..0x00021EA8`).

    AES-128-ECB decryption runs iff `(flags & 0x06) == 0x02` (bit `0x02` set and bit `0x04` clear),
    followed by Big-Endian IEEE 802.3 CRC-32 verification over `(plaintext || flags)` iff `(flags & 0x01) != 0`.
    """
    from contitool.core.elv import elv_aes128_ecb_decrypt, elv_crc32, elv_derive_eeprom_key

    vlen = len(raw_payload)
    if vlen < 24 or (vlen - 8) % 16 != 0:
        raise ValueError(f"Invalid SPC560D EEH payload length {vlen} for vaddr 0x{vaddr:04X}")
    plain_len = vlen - 8
    meta = raw_payload[plain_len:]
    flags = meta[0]
    stored_crc = struct.unpack_from(">I", meta, 1)[0]
    enc_data = raw_payload[:plain_len]
    if (flags & 0x06) == 0x02:
        key = elv_derive_eeprom_key(vaddr, seed10=seed10)
        dec_data = elv_aes128_ecb_decrypt(key, enc_data)
    else:
        dec_data = enc_data
    calc_crc = elv_crc32(dec_data + bytes([flags]))
    crc_ok = (stored_crc == calc_crc) if (flags & 0x01) else True
    return dec_data, flags, stored_crc, calc_crc, crc_ok


def elv_spc_build_eeh_payload(
    vaddr: int,
    plaintext: bytes,
    flags: int,
    tail3: bytes = b"\xff\xff\xff",
    *,
    seed10: bytes = ELV_SPC_DEFAULT_SEED10,
) -> bytes:
    """Encode and CRC-32-sign one SPC560D EEH record payload (`0x00021E66..0x00021EA8`).

    Exact inverse of `elv_spc_decrypt_eeh_payload`: AES-128-ECB encryption runs iff `(flags & 0x06) == 0x02`
    (preserving `flags = 0x07` / `0x0F` unencrypted CRC-32 records byte-for-byte as stored by firmware).
    """
    from contitool.core.elv import elv_aes128_ecb_encrypt, elv_crc32, elv_derive_eeprom_key

    if len(plaintext) < 16 or len(plaintext) % 16 != 0:
        raise ValueError(f"SPC560D EEH plaintext must be a multiple of 16 bytes, got {len(plaintext)}")
    if len(tail3) != 3:
        raise ValueError(f"SPC560D EEH tail3 must be 3 bytes, got {len(tail3)}")
    fl = flags & 0xFF
    crc = elv_crc32(plaintext + bytes([fl])) if (fl & 0x01) else 0xFFFF_FFFF
    if (fl & 0x06) == 0x02:
        key = elv_derive_eeprom_key(vaddr, seed10=seed10)
        data_area = elv_aes128_ecb_encrypt(key, plaintext)
    else:
        data_area = bytes(plaintext)
    return data_area + bytes([fl]) + struct.pack(">I", crc) + bytes(tail3)


def _spc_decrypt_crc_ok(vaddr: int, payload: bytes, seed10: bytes) -> bool:
    try:
        return elv_spc_decrypt_eeh_payload(vaddr, payload, seed10=seed10)[4]
    except ValueError:
        return False


def _resolve_spc_seed10(
    active_records: dict[int, dict[str, Any]],
    explicit_seed10: bytes | None,
) -> tuple[bytes, bool]:
    """Resolve the 10-byte SPC560D Shadow Flash LFSR seed (`seed10`), defaulting to `0xFF * 10`."""
    from contitool.core.elv import ELV_EEH_DEFAULT_SEED10

    if explicit_seed10 is not None:
        seed_bytes = bytes(explicit_seed10)
        if len(seed_bytes) != 10:
            raise ValueError(f"seed10 must be 10 bytes, got {len(seed_bytes)}")
        return seed_bytes, seed_bytes != ELV_SPC_DEFAULT_SEED10

    enc_items: list[tuple[int, bytes]] = []
    for did, rec in sorted(active_records.items()):
        info = _SPC_NVM_BY_DATA_ID.get(did)
        if info is None:
            continue
        _blk_id, _copy_idx, va, fsize, _dfl, _roff, _rsize = info
        pl = rec["payload"]
        if len(pl) == fsize and (pl[fsize - 8] & 0x06) == 0x02:
            enc_items.append((va, pl))

    if not enc_items:
        return ELV_SPC_DEFAULT_SEED10, False

    def_ok = sum(1 for va, pl in enc_items if _spc_decrypt_crc_ok(va, pl, ELV_SPC_DEFAULT_SEED10))
    if def_ok == len(enc_items):
        return ELV_SPC_DEFAULT_SEED10, False

    best_seed = ELV_SPC_DEFAULT_SEED10
    best_ok = def_ok

    priority_seeds = (
        ELV_EEH_DEFAULT_SEED10,  # 0x17 * 10
        b"\x00" * 10,
        b"\x55" * 10,
        b"\xaa" * 10,
    )
    for cand in priority_seeds:
        score = sum(1 for va, pl in enc_items if _spc_decrypt_crc_ok(va, pl, cand))
        if score > best_ok:
            best_ok = score
            best_seed = cand
        if best_ok == len(enc_items) or (best_ok > def_ok and best_ok >= 2 and best_ok * 2 > len(enc_items)):
            return best_seed, True

    tried = {0xFF, 0x17, 0x00, 0x55, 0xAA}
    probe_va, probe_pl = enc_items[0]
    for b in range(256):
        if b in tried:
            continue
        cand = bytes([b] * 10)
        if not _spc_decrypt_crc_ok(probe_va, probe_pl, cand):
            continue
        score = sum(1 for va, pl in enc_items if _spc_decrypt_crc_ok(va, pl, cand))
        if score > best_ok:
            best_ok = score
            best_seed = cand
        if best_ok == len(enc_items) or (best_ok > def_ok and best_ok >= 2 and best_ok * 2 > len(enc_items)):
            return best_seed, True

    return best_seed, (best_seed != ELV_SPC_DEFAULT_SEED10)


def _select_valid_spc_triple_copy(
    dids: tuple[int, ...],
    active_records: dict[int, dict[str, Any]],
    seed10: bytes,
) -> bytes | None:
    """Select decrypted payload from an SPC560D block (or triple-copy group) using CRC-32 2-of-3 majority voting."""
    valid_copies: list[bytes] = []
    for did in dids:
        rec = active_records.get(did)
        info = _SPC_NVM_BY_DATA_ID.get(did)
        if rec is None or info is None:
            continue
        _blk_id, _copy_idx, va, fsize, _dfl, _roff, _rsize = info
        if len(rec["payload"]) != fsize:
            continue
        try:
            dec, _fl, _scrc, _ccrc, ok = elv_spc_decrypt_eeh_payload(va, rec["payload"], seed10=seed10)
        except ValueError:
            continue
        if ok:
            valid_copies.append(dec)
    if not valid_copies:
        return None
    for cand in valid_copies:
        if valid_copies.count(cand) >= 2:
            return cand
    return valid_copies[0]


def elv_spc_decode_block33(
    dec33: bytes | bytearray | memoryview,
    *,
    crc_ok: bool = True,
) -> dict[str, Any]:
    """Decode SPC560D `Block 33` (`dataID = 46`, 64 B ASIL-D safety counter + bitwise complement latch table).

    Matches `0x00021642` (boot complement & `0x0C/0xF3` anti-tamper check), `0x000216B2` (6-stage escalation),
    `0x000217FE..0x00021828` (flash-to-RAM unpack), and `0x00021926` (`mflr` caller LR capture at `[60:64]`).
    """
    buf = bytes(dec33)
    present = len(buf) == 64
    if not present:
        return {
            "present": False,
            "crc_ok": False,
            "integrity_ok": False,
            "b2000_latched": False,
            "sentinel_hex": "",
            "sentinel_complement_hex": "",
            "last_caller_lr": None,
            "last_caller_lr_hex": "",
            "latched_monitor_ids": [],
            "nonzero_monitor_ids": [],
            "monitors": [],
        }

    sentinel = buf[29]
    sentinel_comp = buf[59]
    pairs_ok = all(((buf[30 + i] | 0x80) ^ 0xFF) == (buf[i] & 0x7F) for i in range(30))
    integrity_ok = bool(crc_ok and (sentinel & 0x7F) == ELV_SPC_BLK33_SENTINEL and pairs_ok)
    caller_lr = struct.unpack_from(">I", buf, 60)[0]

    monitors: list[dict[str, Any]] = []
    for fid in range(ELV_SPC_BLK33_MONITOR_COUNT):
        raw_b = buf[fid]
        cnt = raw_b & 0x7F
        active_last = bool(raw_b & 0x80)
        thr = ELV_SPC_BLK33_THRESHOLDS[fid]
        if cnt > 0 or active_last:
            monitors.append(
                {
                    "fault_id": fid,
                    "raw_byte": raw_b,
                    "raw_hex": f"0x{raw_b:02X}",
                    "count": cnt,
                    "threshold": thr,
                    "latched": cnt >= thr,
                    "active_last_cycle": active_last,
                }
            )

    latched_ids = [int(m["fault_id"]) for m in monitors if m["latched"]]
    nonzero_ids = [int(m["fault_id"]) for m in monitors]
    return {
        "present": True,
        "crc_ok": bool(crc_ok),
        "integrity_ok": integrity_ok,
        "b2000_latched": bool(not integrity_ok or latched_ids),
        "sentinel_hex": f"0x{sentinel:02X}",
        "sentinel_complement_hex": f"0x{sentinel_comp:02X}",
        "last_caller_lr": caller_lr,
        "last_caller_lr_hex": f"0x{caller_lr:08X}" if caller_lr else "",
        "latched_monitor_ids": latched_ids,
        "nonzero_monitor_ids": nonzero_ids,
        "monitors": monitors,
    }


def _has_nvm_eeh_records(active_records: dict[int, dict[str, Any]]) -> bool:
    """Return True if at least one active `C90FL_EEE` record matches the SPC560D EEH NvM table size."""
    for did, rec in active_records.items():
        info = _SPC_NVM_BY_DATA_ID.get(did)
        if info is not None and len(rec["payload"]) == info[3]:
            return True
    return False


_SPC_FILE_LABEL = re.compile(
    rb"(?<![A-Za-z0-9])([235]Q0905861[A-Z]?) (H[0-9]{2})"
    + re.escape(ELV_SPC_ASAM_ODX.encode("ascii"))
    + rb"(?![A-Za-z0-9])"
)


def _spc_file_identity(buf: bytes) -> dict[str, str] | None:
    """Public labels for offline display only. Do not infer SW or a live ECU variant."""
    if len(buf) != ELV_SPC_DFLASH_SIZE:
        return None
    labels = _SPC_FILE_LABEL.findall(buf)
    if len(labels) < 2 or len(set(labels)) != 1:
        return None
    pn, hw = (field.decode("ascii") for field in labels[0])
    if pn not in ELV_SPC_PART_NUMBERS and not _SPC_FILE_PN_RE.fullmatch(pn):
        return None
    return {"part_number": pn, "hw_version": hw, "asam_odx": ELV_SPC_ASAM_ODX}


def elv_is_spc_dflash_bytes(
    raw: bytes | bytearray | memoryview,
    *,
    filename: str = "",
) -> bool:
    """Structural detector for a 64 KiB ST SPC560D ELV Data Flash dump.

    Rejects unrelated 64 KiB dumps (`19 J533`, `17 FPK_E`, `13 ACC MRR`, Renesas V850 `EEELib`,
    or arbitrary zero/FF buffers) unless the file explicitly carries a canonical ContiTool
    `elv_dflash_spc64k*` filename and is not another known ECU's Data Flash.
    """
    buf = bytes(raw)
    if len(buf) != ELV_SPC_DFLASH_SIZE:
        return False

    from contitool.core.elv import elv_is_dflash_bytes
    from contitool.core.fpke import is_fpke_dflash
    from contitool.core.mrr import MRR_DFLASH_SIZE, mrr_parse_dflash_fee

    if elv_is_dflash_bytes(buf) or is_fpke_dflash(buf):
        return False
    if len(buf) == MRR_DFLASH_SIZE:
        try:
            fee = mrr_parse_dflash_fee(buf)
            if fee.get("encryption_scheme", "unknown") != "unknown" or fee.get("shadow_secret_present"):
                return False
        except (ValueError, KeyError):
            pass

    parsed_eee = [
        _parse_spc_eee_block(
            buf[idx * ELV_SPC_DFLASH_BLOCK_SIZE : (idx + 1) * ELV_SPC_DFLASH_BLOCK_SIZE],
            idx,
        )
        for idx in range(ELV_SPC_DFLASH_BLOCK_COUNT)
    ]
    if _is_c90fl_eee_blocks(parsed_eee) or _spc_file_identity(buf) is not None:
        return True

    if filename and Path(filename).name.lower() in ELV_SPC_DFLASH_FILENAMES:
        return True
    return False


def elv_spc_parse_dflash(
    raw: bytes | bytearray | memoryview,
    *,
    seed10: bytes | str | None = None,
    known_plaintext: Mapping[int, bytes] | None = None,
) -> dict[str, Any]:
    """Decode and verify all 46 `C90FL_EEE` + Marquardt EEH NvM records of a 64 KiB SPC560D Data Flash dump.

    `known_plaintext` optionally supplies offline-verified record plaintexts by `data_id` (for example
    captured from the unfiltered EEH staging buffers in RAM during the post-`11 02` boot window when the
    Shadow Flash `seed10` is unknown). Such a payload replaces AES-128-ECB decryption and is still verified
    against the record's own CRC-32 trailer, so an injected payload that does not match is reported as
    `crc_ok=False` exactly like a wrong `seed10`.
    """
    from contitool.core.elv import (
        _norm_hex_bytes,
        elv_bolt_state_label,
        elv_crc32,
        elv_idac_state_label,
        elv_mode_label,
    )

    buf = bytes(raw)
    if len(buf) != ELV_SPC_DFLASH_SIZE:
        raise ValueError(
            tr(
                "core.elv_spc.unsupported_spc560d_data_flash_size_buf_count",
                buf_count=len(buf),
                elv_spc_dflash_size=ELV_SPC_DFLASH_SIZE,
            )
        )

    parsed_blocks = [
        _parse_spc_eee_block(
            buf[idx * ELV_SPC_DFLASH_BLOCK_SIZE : (idx + 1) * ELV_SPC_DFLASH_BLOCK_SIZE],
            idx,
        )
        for idx in range(ELV_SPC_DFLASH_BLOCK_COUNT)
    ]
    if not _is_c90fl_eee_blocks(parsed_blocks):
        raise ValueError("No valid ST SPC560D C90FL_EEE container found in 64 KiB Data Flash dump")

    ring = _resolve_spc_eee_ring(parsed_blocks)
    active = ring["active_records"]
    if not _has_nvm_eeh_records(active):
        raise ValueError("No decodable Marquardt EEH NvM records found in SPC560D C90FL_EEE container")

    explicit_seed: bytes | None = None
    if seed10 is not None:
        explicit_seed = _norm_hex_bytes(seed10, 10, "seed10")
    eff_seed10, seed10_detected = _resolve_spc_seed10(active, explicit_seed)

    records_out: list[dict[str, Any]] = []
    decrypted_by_did: dict[int, bytes] = {}
    crc_ok_by_did: dict[int, bool] = {}
    ram_verified_by_did: dict[int, bytes] = {}
    ram_captured_blocks_set: set[int] = set()
    crc_valid_count = 0

    for did, blk_id, copy_idx, va, fsize, _dfl, _roff, _rsize in ELV_SPC_NVM_RECORDS:
        rec = active.get(did)
        if rec is None or len(rec["payload"]) != fsize:
            records_out.append(
                {
                    "id": did,
                    "data_id": did,
                    "data_id_hex": f"0x{did:04X}",
                    "block_id": blk_id,
                    "copy_index": copy_idx,
                    "vaddr": va,
                    "vaddr_hex": f"0x{va:04X}",
                    "vlen": fsize,
                    "present": False,
                    "crc_ok": False,
                }
            )
            continue
        dec, flags, scrc, ccrc, ok = elv_spc_decrypt_eeh_payload(va, rec["payload"], seed10=eff_seed10)
        ram_injected = False
        ram_ok = False
        if not ok and known_plaintext is not None:
            inj = known_plaintext.get(did)
            if inj is not None and len(inj) == len(dec):
                inj_b = bytes(inj)
                ram_ccrc = elv_crc32(inj_b + bytes([flags]))
                ram_ok = (scrc == ram_ccrc) if (flags & 0x01) else True
                if ram_ok:
                    dec = inj_b
                    ccrc = ram_ccrc
                    ram_injected = True
                    ram_verified_by_did[did] = inj_b
                    ram_captured_blocks_set.add(blk_id)
        if ok:
            crc_valid_count += 1
        decrypted_by_did[did] = dec
        crc_ok_by_did[did] = ok
        flag_names: list[str] = []
        if flags & 0x01:
            flag_names.append("CRC")
        if (flags & 0x06) == 0x02:
            flag_names.append("AES")
        if flags & 0x08:
            flag_names.append("TRIPLE")
        file_off = int(rec["file_offset"])
        records_out.append(
            {
                "id": did,
                "data_id": did,
                "data_id_hex": f"0x{did:04X}",
                "block_id": blk_id,
                "copy_index": copy_idx,
                "eee_block": rec["block"],
                "vaddr": va,
                "vaddr_hex": f"0x{va:04X}",
                "vlen": fsize,
                "compact_offset": file_off,
                "compact_offset_hex": f"0x{file_off:05X}",
                "raw64k_offset_hex": f"0x{file_off:05X}",
                "present": True,
                "flags": flags,
                "flags_hex": f"0x{flags:02X}",
                "flags_label": "+".join(flag_names) if flag_names else "RAW",
                "stored_crc": scrc,
                "calc_crc": ccrc,
                "crc_hex": f"0x{scrc:08X}",
                "crc_ok": ok,
                "ram_captured": ram_injected,
                "ram_crc_ok": ram_ok,
                "data_hex": dec.hex().upper(),
            }
        )

    triple_checks: dict[str, bool] = {}
    for gname, dids in ELV_SPC_TRIPLE_COPY_GROUPS:
        copies = [decrypted_by_did.get(d) for d in dids]
        triple_checks[gname] = (
            all(c is not None and crc_ok_by_did.get(d, False) for d, c in zip(dids, copies))
            and copies[0] == copies[1] == copies[2]
        )

    def _best_block_with_source(dids: tuple[int, ...]) -> tuple[bytes, bool, bool]:
        voted = _select_valid_spc_triple_copy(dids, active, eff_seed10)
        if voted is not None:
            return voted, True, False
        for did in dids:
            if did in ram_verified_by_did:
                return ram_verified_by_did[did], False, True
        return b"", False, False

    dec0, dec0_crc_ok, _dec0_ram = _best_block_with_source(ELV_SPC_BLK0_IDENT_DIDS)
    dec1, _dec1_crc_ok, _dec1_ram = _best_block_with_source((ELV_SPC_BLK1_SW_DID,))
    dec2, dec2_crc_ok, dec2_ram = _best_block_with_source(ELV_SPC_BLK2_COUNTERS_DIDS)
    dec3, dec3_crc_ok, dec3_ram = _best_block_with_source(ELV_SPC_BLK3_IMMO_DIDS)
    dec4, dec4_crc_ok, dec4_ram = _best_block_with_source(ELV_SPC_BLK4_PARTNER_DIDS)
    dec7, _dec7_crc_ok, _dec7_ram = _best_block_with_source(ELV_SPC_BLK7_SERIAL_DIDS)
    dec8, _dec8_crc_ok, _dec8_ram = _best_block_with_source(ELV_SPC_BLK8_CODING_DIDS)
    dec31, dec31_crc_ok, _dec31_ram = _best_block_with_source((ELV_SPC_BLK31_BOLT_DID,))
    dec32, dec32_crc_ok, _dec32_ram = _best_block_with_source((ELV_SPC_BLK32_RESET_DID,))
    dec33, _dec33_crc_ok, _dec33_ram = _best_block_with_source((ELV_SPC_BLK33_SAFETY_DID,))
    block33_info = elv_spc_decode_block33(
        dec33,
        crc_ok=bool(crc_ok_by_did.get(ELV_SPC_BLK33_SAFETY_DID, False)),
    )

    part_number = _clean_ascii(dec0[0:11]) if len(dec0) >= 11 else ""
    hw_part_number = _clean_ascii(dec0[25:36]) if len(dec0) >= 36 else ""
    hw_version = _clean_ascii(dec0[36:39]) if len(dec0) >= 39 else ""
    asam_odx = _clean_ascii(dec0[39:55].split(b"\x00", 1)[0]) if len(dec0) >= 55 else ""
    asam_version = _clean_ascii(dec0[55:61]) if len(dec0) >= 61 else ""
    fazit = _clean_ascii(dec0[66:89]) if len(dec0) >= 89 else ""

    # SPC560D Block 1 (54 B RAM): reprog_flag @ [0], app_valid @ [3] (0xD1 => valid),
    # DID F1AB @ [42:54] ([42:46] Boot SW, [46:50] App SW = F189, [50:54] RL78 SW).
    sw_version = ""
    reprog_flag_byte: int | None = None
    app_valid_byte: int | None = None
    if len(dec1) >= 50:
        reprog_flag_byte = dec1[0]
        app_valid_byte = dec1[3]
        cand_app = dec1[46:50]
        if cand_app.isdigit() and cand_app != b"0000":
            sw_version = cand_app.decode("ascii")
        elif len(dec1) >= 54:
            for sl in (dec1[42:46], dec1[50:54]):
                if sl.isdigit() and sl != b"0000":
                    sw_version = sl.decode("ascii")
                    break

    # SPC560D Block 7 (38 B RAM): DID F18C (14 B serial) @ [16:30], DID 1101 (16 B) @ [14:30]
    serial = _clean_ascii(dec7[16:30]) if len(dec7) >= 30 else ""

    # SPC560D Block 8 (54 B RAM): coding @ [0:8], date @ [8:11], wsc @ [11:17], dataset_pn (F1A0) @ [27:38]
    coding_hex = dec8[0:8].hex().upper() if len(dec8) >= 8 else ""
    coding_date = dec8[8:11].hex().upper() if len(dec8) >= 11 else ""
    wsc_hex = dec8[11:17].hex().upper() if len(dec8) >= 17 else ""
    dataset_pn = _clean_ascii(dec8[27:38]) if len(dec8) >= 38 else ""

    # SPC560D Block 3 (48 B RAM, dataID 8/9/10): WFS5 Immo (exposed under `block34` for V850 schema parity)
    vin_raw = dec3[0:17] if len(dec3) >= 17 else b""
    vin = _clean_ascii(vin_raw) if vin_raw else ""
    slot_a_bytes = dec3[17:33] if len(dec3) >= 33 else b""
    power_class = dec3[33] if len(dec3) >= 34 else None
    cfg_byte = dec3[34] if len(dec3) >= 35 else None
    brand_byte = dec3[35] if len(dec3) >= 36 else None
    mode = dec3[36] if len(dec3) >= 37 else None

    # SPC560D Block 4 (16 B RAM, dataID 11/12/13): Partner / Cluster Pairing
    idp_bytes = dec4[1:3] if len(dec4) >= 3 else b""
    idac_bytes = dec4[3:5] if len(dec4) >= 5 else b""
    idac_state = dec4[5] if len(dec4) >= 6 else None
    last_r_bytes = dec4[6:10] if len(dec4) >= 10 else b""

    # SPC560D Block 2 (16 B RAM, dataID 5/6/7): Lockout timers, error counters, virgin opens
    lockout_timers_hex = dec2[0:3].hex().upper() if len(dec2) >= 3 else ""
    error_counters_hex = dec2[3:6].hex().upper() if len(dec2) >= 6 else ""
    virgin_opens_left = struct.unpack_from(">H", dec2, 6)[0] if len(dec2) >= 8 else None

    # SPC560D Block 31 (dataID 44) & Block 32 (dataID 45)
    bolt_state = dec31[1] if len(dec31) >= 2 else None
    lock_cycles = struct.unpack_from(">H", dec31, 4)[0] if len(dec31) >= 6 else None
    reset_counter = dec32[0] if len(dec32) >= 1 else None
    dem_fault_mask_hex = dec32[1:9].hex().upper() if len(dec32) >= 9 else ""

    # Stored DEM DTC slots (Logical Blocks 9..28 -> dataID 22..41, indexed via 61-entry ELV_SPC_DTC_ORDER)
    stored_dtcs: list[dict[str, Any]] = []
    for slot_i in range(20):
        did = 22 + slot_i
        if not crc_ok_by_did.get(did, False):
            continue
        dec_slot = decrypted_by_did.get(did)
        if not dec_slot or len(dec_slot) < 4:
            continue
        if dec_slot[0] == 0xFF and dec_slot[1] == 0xFF:
            continue
        dtc_idx = dec_slot[0]
        status_byte = dec_slot[2]
        va = _SPC_NVM_BY_DATA_ID[did][2]
        if dtc_idx < len(ELV_SPC_DTC_ORDER):
            code = ELV_SPC_DTC_ORDER[dtc_idx]
            disp, desc = describe_elv(code)
        else:
            code = dtc_idx
            disp, desc = f"IDX_{dtc_idx:02X}", tr("core.elv.unknown_dtc_index")
        stored_dtcs.append(
            {
                "slot": slot_i,
                "data_id": did,
                "vaddr_hex": f"0x{va:04X}",
                "dtc_index": dtc_idx,
                "code": code,
                "code_hex": f"{code:06X}",
                "display": disp,
                "description": desc,
                "status": status_byte,
                "status_hex": f"0x{status_byte:02X}",
                "raw_hex": dec_slot[:28].hex().upper(),
            }
        )

    enc_records = [r for r in records_out if r.get("present") and ((r.get("flags", 0) & 0x06) == 0x02)]
    enc_valid_count = sum(1 for r in enc_records if r.get("crc_ok"))
    enc_total_count = len(enc_records)

    scan_order: list[int] = ring["scan_order"]
    ec0 = parsed_blocks[scan_order[0]]["erase_cycles"] if len(scan_order) >= 1 else None
    ec1 = parsed_blocks[scan_order[1]]["erase_cycles"] if len(scan_order) >= 2 else None

    return {
        "format": "spc560d_raw64k",
        "variant": ELV_VARIANT_SPC560D,
        "size": len(buf),
        "sha256": hashlib.sha256(buf).hexdigest(),
        "active_pool": ring["active_block_index"],
        "active_blocks": scan_order,
        "pool0_counter": f"0x{ec0:04X}" if ec0 is not None else None,
        "pool1_counter": f"0x{ec1:04X}" if ec1 is not None else None,
        "total_committed_instances": len(ring["all_valid_instances"]),
        "seed10_hex": eff_seed10.hex().upper(),
        "seed10_detected": seed10_detected,
        "crc_valid_count": crc_valid_count,
        "crc_total_count": len(ELV_SPC_NVM_RECORDS),
        "all_crc_ok": crc_valid_count == len(ELV_SPC_NVM_RECORDS),
        "encrypted_crc_valid_count": enc_valid_count,
        "encrypted_crc_total_count": enc_total_count,
        "encrypted_crc_ok": (enc_valid_count == enc_total_count) if enc_total_count > 0 else (crc_valid_count > 0),
        "ram_captured_count": len(ram_verified_by_did),
        "ram_captured_blocks": sorted(ram_captured_blocks_set),
        "ram_captured_plaintext": {
            str(did): pt.hex().upper() for did, pt in sorted(ram_verified_by_did.items())
        },
        "triple_copy_checks": triple_checks,
        "triple_copy_ok": all(triple_checks.values()),
        "identity": {
            "part_number": part_number,
            "sw_version": sw_version,
            "hw_part_number": hw_part_number,
            "hw_version": hw_version,
            "asam_odx": asam_odx,
            "asam_version": asam_version,
            "fazit": fazit,
            "serial": serial,
            "coding_hex": coding_hex,
            "coding_date": coding_date,
            "wsc_hex": wsc_hex,
            "dataset_pn": dataset_pn,
            "reprog_flag": reprog_flag_byte,
            "app_valid_byte": app_valid_byte,
            "block00_crc_ok": dec0_crc_ok,
        },
        "block34": {
            "crc_ok": dec3_crc_ok,
            **({"ram_recovered": True} if dec3_ram else {}),
            "vin": vin,
            "slot_a_hex": slot_a_bytes.hex().upper(),
            "power_class": power_class,
            "power_class_hex": f"0x{power_class:02X}" if power_class is not None else None,
            "config": cfg_byte,
            "config_hex": f"0x{cfg_byte:02X}" if cfg_byte is not None else None,
            "brand": brand_byte,
            "brand_hex": f"0x{brand_byte:02X}" if brand_byte is not None else None,
            "mode": mode,
            "mode_hex": f"0x{mode:02X}" if mode is not None else None,
            "mode_label": elv_mode_label(mode),
        },
        "block04": {
            "crc_ok": dec4_crc_ok,
            **({"ram_recovered": True} if dec4_ram else {}),
            "idp_hex": idp_bytes.hex().upper(),
            "idac_hex": idac_bytes.hex().upper(),
            "idac_state": idac_state,
            "idac_state_hex": f"0x{idac_state:02X}" if idac_state is not None else None,
            "idac_state_label": elv_idac_state_label(idac_state),
            "last_r_hex": last_r_bytes.hex().upper(),
        },
        "block02": {
            "crc_ok": dec2_crc_ok,
            **({"ram_recovered": True} if dec2_ram else {}),
            "lockout_timers_hex": lockout_timers_hex,
            "error_counters_hex": error_counters_hex,
            "virgin_opens_left": virgin_opens_left,
        },
        "block31": {
            "crc_ok": dec31_crc_ok,
            "bolt_state": bolt_state,
            "bolt_state_hex": f"0x{bolt_state:02X}" if bolt_state is not None else None,
            "bolt_state_label": elv_bolt_state_label(bolt_state),
            "lock_cycles": lock_cycles,
        },
        "block32": {
            "crc_ok": dec32_crc_ok,
            "reset_counter": reset_counter,
            "dem_fault_mask_hex": dem_fault_mask_hex,
        },
        "block33": block33_info,
        "stored_dtcs": stored_dtcs,
        "records": records_out,
    }


def elv_spc_try_parse_dflash(
    raw: bytes | bytearray | memoryview,
    *,
    seed10: bytes | str | None = None,
    known_plaintext: Mapping[int, bytes] | None = None,
) -> dict[str, Any] | None:
    """Best-effort NvM parser: returns decoded `_dflash_parsed` dict or `None` if `raw` lacks EEH NvM records."""
    try:
        return elv_spc_parse_dflash(raw, seed10=seed10, known_plaintext=known_plaintext)
    except ValueError:
        return None


def elv_spc_analyze_dflash(
    raw: bytes | bytearray | memoryview,
    *,
    seed10: bytes | str | None = None,
    known_plaintext: Mapping[int, bytes] | None = None,
) -> dict[str, Any]:
    """Describe a 64 KiB SPC560D ELV Data Flash dump block by block and decode EEH NvM records when present."""
    buf = bytes(raw)
    if len(buf) != ELV_SPC_DFLASH_SIZE:
        raise ValueError(
            tr(
                "core.elv_spc.unsupported_spc560d_data_flash_size_buf_count",
                buf_count=len(buf),
                elv_spc_dflash_size=ELV_SPC_DFLASH_SIZE,
            )
        )

    blocks: list[dict[str, Any]] = []
    parsed_eee: list[dict[str, Any]] = []
    for idx in range(ELV_SPC_DFLASH_BLOCK_COUNT):
        off = idx * ELV_SPC_DFLASH_BLOCK_SIZE
        blk = buf[off : off + ELV_SPC_DFLASH_BLOCK_SIZE]
        erased = all(b == 0xFF for b in blk)
        blank = all(b == 0x00 for b in blk)
        used = next((i for i, b in enumerate(blk) if b != 0xFF), None)
        last = next((i for i in range(len(blk) - 1, -1, -1) if blk[i] != 0xFF), None)
        eee_blk = _parse_spc_eee_block(blk, idx)
        parsed_eee.append(eee_blk)
        valid_recs = sum(1 for r in eee_blk["records"] if r["status"] == "valid")
        deleted_recs = sum(1 for r in eee_blk["records"] if r["status"] == "deleted")
        blocks.append(
            {
                "index": idx,
                "base_addr": ELV_SPC_DFLASH_BLOCK_BASES[idx],
                "base_addr_hex": f"0x{ELV_SPC_DFLASH_BLOCK_BASES[idx]:08X}",
                "offset_hex": f"0x{off:05X}",
                "size": ELV_SPC_DFLASH_BLOCK_SIZE,
                "state": "erased" if erased else ("blank" if blank else "used"),
                "eee_status": eee_blk["eee_status"],
                "erase_cycles": eee_blk["erase_cycles"],
                "free_bytes": eee_blk["free_bytes"],
                "valid_records": valid_recs,
                "deleted_records": deleted_recs,
                "non_ff_bytes": sum(1 for b in blk if b != 0xFF),
                "non_zero_bytes": sum(1 for b in blk if b != 0x00),
                "first_used_offset_hex": "" if used is None else f"0x{used:04X}",
                "last_used_offset_hex": "" if last is None else f"0x{last:04X}",
                "sha256": hashlib.sha256(blk).hexdigest(),
            }
        )

    eee_detected = _is_c90fl_eee_blocks(parsed_eee)
    eee_records: list[dict[str, Any]] = []
    if eee_detected:
        for eee_blk in parsed_eee:
            if eee_blk["valid_eee"]:
                for r in eee_blk["records"]:
                    eee_records.append({k: v for k, v in r.items() if k != "payload"})

    strings: list[dict[str, str]] = []
    for m in _ASCII_RUN.finditer(buf):
        text = m.group(0).decode("ascii", "replace")
        if not any(ch.isalnum() for ch in text):
            continue
        strings.append({"offset_hex": f"0x{m.start():05X}", "text": text})
        if len(strings) >= 64:
            break

    nvm_parsed: dict[str, Any] | None = None
    if eee_detected:
        nvm_parsed = elv_spc_try_parse_dflash(buf, seed10=seed10, known_plaintext=known_plaintext)

    out: dict[str, Any] = {
        "format": "spc560d_raw64k",
        "file_identity": _spc_file_identity(buf),
        "size": len(buf),
        "base_addr_hex": f"0x{ELV_SPC_DFLASH_BASE_ADDR:08X}",
        "end_addr_hex": f"0x{ELV_SPC_DFLASH_END_ADDR:08X}",
        "sha256": hashlib.sha256(buf).hexdigest(),
        "all_erased": all(b["state"] == "erased" for b in blocks),
        "all_blank": all(b["state"] == "blank" for b in blocks),
        "used_blocks": [b["index"] for b in blocks if b["state"] == "used"],
        "blocks": blocks,
        "eee_layout_detected": eee_detected,
        "eee_record_count": len(eee_records),
        "eee_records": eee_records,
        "ascii_strings": strings,
        "record_format_decoded": nvm_parsed is not None,
    }
    if nvm_parsed is not None:
        out["active_pool"] = nvm_parsed["active_pool"]
        out["active_blocks"] = nvm_parsed["active_blocks"]
        out["seed10_hex"] = nvm_parsed["seed10_hex"]
        out["seed10_detected"] = nvm_parsed["seed10_detected"]
        out["crc_valid_count"] = nvm_parsed["crc_valid_count"]
        out["crc_total_count"] = nvm_parsed["crc_total_count"]
        out["all_crc_ok"] = nvm_parsed["all_crc_ok"]
        out["encrypted_crc_valid_count"] = nvm_parsed["encrypted_crc_valid_count"]
        out["encrypted_crc_total_count"] = nvm_parsed["encrypted_crc_total_count"]
        out["encrypted_crc_ok"] = nvm_parsed["encrypted_crc_ok"]
        out["triple_copy_checks"] = nvm_parsed["triple_copy_checks"]
        out["triple_copy_ok"] = nvm_parsed["triple_copy_ok"]
        out["identity"] = nvm_parsed["identity"]
        out["block34"] = nvm_parsed["block34"]
        out["block04"] = nvm_parsed["block04"]
        out["block02"] = nvm_parsed["block02"]
        out["block31"] = nvm_parsed["block31"]
        out["block32"] = nvm_parsed["block32"]
        out["block33"] = nvm_parsed["block33"]
        out["stored_dtcs"] = nvm_parsed["stored_dtcs"]
        out["records"] = nvm_parsed["records"]
        out["dflash_parsed"] = nvm_parsed
    else:
        out["note"] = tr("core.elv_spc.data_flash_record_payload_cryptography_elv_variant")
    return out


# ────────────────────────────── Offline 64 KiB C90FL_EEE Rebuilder ──────────────────────────────


def _encode_spc_c90fl_record(data_id: int, payload: bytes) -> bytes:
    dsize = len(payload)
    stride = elv_spc_eee_record_stride(dsize)
    pad_len = stride - ELV_SPC_EEE_RECORD_HEADER_SIZE - dsize
    return struct.pack(">IHH", ELV_SPC_EEE_RECORD_VALID, data_id & 0x7FFF, dsize) + payload + (b"\xff" * pad_len)


def _format_spc_blank_block(erase_cycles: int | None) -> bytes:
    ec = 1 if (erase_cycles is None or erase_cycles == 0xFFFF_FFFF) else (erase_cycles & 0xFFFF_FFFF)
    return struct.pack(">III", 0xFFFF_FFFF, ec, 0xFFFF_FFFF) + (
        b"\xff" * (ELV_SPC_DFLASH_BLOCK_SIZE - ELV_SPC_EEE_BLOCK_HEADER_SIZE)
    )


def _format_spc_active_block(erase_cycles: int | None, encoded_records: bytes) -> bytes:
    if ELV_SPC_EEE_BLOCK_HEADER_SIZE + len(encoded_records) > ELV_SPC_DFLASH_BLOCK_SIZE:
        raise ValueError("Encoded SPC560D C90FL_EEE records exceed 16 KiB block capacity")
    ec = 1 if (erase_cycles is None or erase_cycles == 0xFFFF_FFFF) else (erase_cycles & 0xFFFF_FFFF)
    hdr = struct.pack(">III", 0x0000_0000, ec, 0x0000_FFFF)
    pad = b"\xff" * (ELV_SPC_DFLASH_BLOCK_SIZE - ELV_SPC_EEE_BLOCK_HEADER_SIZE - len(encoded_records))
    return hdr + encoded_records + pad


def elv_spc_update_dflash_records(
    raw: bytes | bytearray | memoryview,
    updates_by_data_id: dict[int, bytes],
    *,
    seed10: bytes | str | None = None,
    compact_clean: bool = False,
    default_flags_override: dict[int, int] | None = None,
) -> bytes:
    """Update EEH NvM records in a 64 KiB ST SPC560D `C90FL_EEE` Data Flash dump (`FSL_WriteEeprom` + `FSL_CopyData`).

    * `compact_clean=False` (default): appends new `VALID` (`0xFF000000`) records at `blank_offset` of
      `activeBlockIndex`; if full, promotes `(activeBlockIndex + 1) % 4` to `ACTIVE` (or performs a
      2-block `FSL_CopyData` ring swap retiring the older `ACTIVE` block to `BLANK`).
    * `compact_clean=True`: compacts 1 latest `VALID` record per active `dataID` into `activeBlockIndex`
      and formats the other 3 blocks as `BLANK`, wiping historical journal copies.
    """
    from contitool.core.elv import _norm_hex_bytes

    buf = bytes(raw)
    if len(buf) != ELV_SPC_DFLASH_SIZE:
        raise ValueError(
            tr(
                "core.elv_spc.unsupported_spc560d_data_flash_size_buf_count",
                buf_count=len(buf),
                elv_spc_dflash_size=ELV_SPC_DFLASH_SIZE,
            )
        )
    if not updates_by_data_id:
        return buf

    parsed_blocks = [
        _parse_spc_eee_block(
            buf[idx * ELV_SPC_DFLASH_BLOCK_SIZE : (idx + 1) * ELV_SPC_DFLASH_BLOCK_SIZE],
            idx,
        )
        for idx in range(ELV_SPC_DFLASH_BLOCK_COUNT)
    ]
    if not _is_c90fl_eee_blocks(parsed_blocks):
        raise ValueError("No valid ST SPC560D C90FL_EEE container found in 64 KiB Data Flash dump")

    ring = _resolve_spc_eee_ring(parsed_blocks)
    act_idx = ring["active_block_index"]
    if act_idx is None:
        raise ValueError("No active C90FL_EEE block found in 64 KiB SPC560D Data Flash dump")
    active = ring["active_records"]

    explicit_seed: bytes | None = None
    if seed10 is not None:
        explicit_seed = _norm_hex_bytes(seed10, 10, "seed10")
    eff_seed10, _ = _resolve_spc_seed10(active, explicit_seed)

    siblings_by_did: dict[int, tuple[int, int, int]] = {}
    for _gname, gdids in ELV_SPC_TRIPLE_COPY_GROUPS:
        for gd in gdids:
            siblings_by_did[gd] = gdids

    def _resolve_flags_tail(did: int, fsize: int, dfl: int) -> tuple[int, bytes]:
        plain_len = fsize - 8
        cand_dids = (did, *(s for s in siblings_by_did.get(did, ()) if s != did))
        for cdid in cand_dids:
            rec = active.get(cdid)
            cinfo = _SPC_NVM_BY_DATA_ID.get(cdid)
            if rec is None or cinfo is None or len(rec["payload"]) != fsize:
                continue
            pl = rec["payload"]
            try:
                _dec, fl, _scrc, _ccrc, ok = elv_spc_decrypt_eeh_payload(cinfo[2], pl, seed10=eff_seed10)
            except ValueError:
                continue
            if ok:
                return fl, pl[plain_len + 5 : fsize]
        old_rec = active.get(did)
        if old_rec is not None and len(old_rec["payload"]) == fsize:
            pl = old_rec["payload"]
            return pl[plain_len], pl[plain_len + 5 : fsize]
        eff_dfl = default_flags_override[did] if (default_flags_override and did in default_flags_override) else dfl
        return eff_dfl, b"\xff\xff\xff"

    new_payloads: dict[int, bytes] = {}
    for did, new_plain_raw in sorted(updates_by_data_id.items()):
        info = _SPC_NVM_BY_DATA_ID.get(did)
        if info is None:
            raise ValueError(f"Unsupported SPC560D NvM data_id {did} (0x{did:04X})")
        _blk_id, _copy_idx, va, fsize, dfl, _roff, _rsize = info
        plain_len = fsize - 8
        new_plain = bytes(new_plain_raw)
        if len(new_plain) != plain_len:
            raise ValueError(
                f"Update length mismatch for SPC560D data_id 0x{did:02X} (vaddr 0x{va:04X}): "
                f"expected {plain_len} bytes, got {len(new_plain)}"
            )
        flags, tail3 = _resolve_flags_tail(did, fsize, dfl)
        new_payloads[did] = elv_spc_build_eeh_payload(va, new_plain, flags, tail3, seed10=eff_seed10)

    out = bytearray(buf)
    if compact_clean:
        merged_payloads: dict[int, bytes] = {did: rec["payload"] for did, rec in active.items()}
        merged_payloads.update(new_payloads)
        blob = b"".join(_encode_spc_c90fl_record(did, merged_payloads[did]) for did in sorted(merged_payloads))
        for i in range(ELV_SPC_DFLASH_BLOCK_COUNT):
            binfo = parsed_blocks[i]
            ec = binfo["erase_cycles"]
            was_pop = binfo["eee_status"] in ("active", "alternative")
            next_ec = (1 if ec is None else ec + 1) if was_pop else ec
            blk_bytes = _format_spc_active_block(next_ec, blob) if i == act_idx else _format_spc_blank_block(next_ec)
            out[i * ELV_SPC_DFLASH_BLOCK_SIZE : (i + 1) * ELV_SPC_DFLASH_BLOCK_SIZE] = blk_bytes
        return bytes(out)

    encoded_updates = b"".join(_encode_spc_c90fl_record(did, pl) for did, pl in sorted(new_payloads.items()))
    act_blk = parsed_blocks[act_idx]
    if act_blk["free_bytes"] >= len(encoded_updates):
        write_off = act_idx * ELV_SPC_DFLASH_BLOCK_SIZE + int(act_blk["blank_offset"])
        out[write_off : write_off + len(encoded_updates)] = encoded_updates
        for did in new_payloads:
            old_rec = active.get(did)
            if old_rec is not None:
                struct.pack_into(">I", out, int(old_rec["file_offset"]), ELV_SPC_EEE_RECORD_DELETED)
        return bytes(out)

    next_idx = (act_idx + 1) % ELV_SPC_DFLASH_BLOCK_COUNT
    next_ec = parsed_blocks[next_idx]["erase_cycles"]
    if len(ring["scan_order"]) < 2:
        out[next_idx * ELV_SPC_DFLASH_BLOCK_SIZE : (next_idx + 1) * ELV_SPC_DFLASH_BLOCK_SIZE] = (
            _format_spc_active_block(next_ec, encoded_updates)
        )
        for did in new_payloads:
            old_rec = active.get(did)
            if old_rec is not None and old_rec["block"] != next_idx:
                struct.pack_into(">I", out, int(old_rec["file_offset"]), ELV_SPC_EEE_RECORD_DELETED)
        return bytes(out)

    older_idx = ring["scan_order"][0]
    carry_dids = [
        did
        for did, rec in sorted(active.items())
        if rec["block"] == older_idx and did not in new_payloads
    ]
    swap_blob = b"".join(_encode_spc_c90fl_record(did, active[did]["payload"]) for did in carry_dids) + encoded_updates
    out[next_idx * ELV_SPC_DFLASH_BLOCK_SIZE : (next_idx + 1) * ELV_SPC_DFLASH_BLOCK_SIZE] = _format_spc_active_block(
        next_ec, swap_blob
    )
    for did in new_payloads:
        old_rec = active.get(did)
        if old_rec is not None and old_rec["block"] not in (older_idx, next_idx):
            struct.pack_into(">I", out, int(old_rec["file_offset"]), ELV_SPC_EEE_RECORD_DELETED)
    older_ec = parsed_blocks[older_idx]["erase_cycles"]
    out[older_idx * ELV_SPC_DFLASH_BLOCK_SIZE : (older_idx + 1) * ELV_SPC_DFLASH_BLOCK_SIZE] = _format_spc_blank_block(
        1 if older_ec is None else older_ec + 1
    )
    return bytes(out)


def elv_spc_virginize_dflash(
    raw: bytes | bytearray | memoryview,
    *,
    virgin_k5: bytes | str | None = None,
    seed10: bytes | str | None = None,
    compact_clean: bool = False,
) -> bytes:
    """Offline Virginizer (`Mode 2 -> Mode 1`) for 64 KiB ST SPC560D (`EV_ELVMarqMQBA0`) Data Flash dumps."""
    from contitool.core.elv import _norm_hex_bytes

    buf = bytes(raw)
    parsed_blocks = [
        _parse_spc_eee_block(
            buf[idx * ELV_SPC_DFLASH_BLOCK_SIZE : (idx + 1) * ELV_SPC_DFLASH_BLOCK_SIZE],
            idx,
        )
        for idx in range(ELV_SPC_DFLASH_BLOCK_COUNT)
    ]
    if not _is_c90fl_eee_blocks(parsed_blocks):
        raise ValueError("No valid ST SPC560D C90FL_EEE container found in 64 KiB Data Flash dump")
    ring = _resolve_spc_eee_ring(parsed_blocks)
    active = ring["active_records"]
    explicit_seed = _norm_hex_bytes(seed10, 10, "seed10") if seed10 is not None else None
    eff_seed10, _ = _resolve_spc_seed10(active, explicit_seed)

    dec2 = _select_valid_spc_triple_copy(ELV_SPC_BLK2_COUNTERS_DIDS, active, eff_seed10)
    dec4 = _select_valid_spc_triple_copy(ELV_SPC_BLK4_PARTNER_DIDS, active, eff_seed10)
    if dec4 is None:
        raise ValueError(tr("core.elv.none_3_copies_block_4_0x0201_0x0219"))
    dec3 = _select_valid_spc_triple_copy(ELV_SPC_BLK3_IMMO_DIDS, active, eff_seed10)
    if dec3 is None:
        raise ValueError(tr("core.elv.none_3_copies_block_34_0x07d1_0x0809"))

    k5 = _norm_hex_bytes(virgin_k5, 16, "virgin_k5") if virgin_k5 is not None else dec3[17:33]
    tail2_8 = dec2[8:16] if (dec2 is not None and len(dec2) == 16) else bytes(8)
    new_dec2 = bytes([0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF]) + tail2_8

    new_dec4 = bytearray(dec4)
    new_dec4[3:5] = b"\x00\x00"
    new_dec4[5] = 0x00
    new_dec4[6:10] = b"\x00\x00\x00\x00"

    tail3_11 = dec3[37:48] if len(dec3) == 48 else (b"\xff" * 11)
    new_dec3 = (b"-" * 17) + k5 + bytes([0x00, 0x80, 0x00, 0x01]) + tail3_11

    updates: dict[int, bytes] = {}
    for did in ELV_SPC_BLK2_COUNTERS_DIDS:
        updates[did] = new_dec2
    for did in ELV_SPC_BLK3_IMMO_DIDS:
        updates[did] = new_dec3
    for did in ELV_SPC_BLK4_PARTNER_DIDS:
        updates[did] = bytes(new_dec4)
    return elv_spc_update_dflash_records(buf, updates, seed10=eff_seed10, compact_clean=compact_clean)


def elv_spc_adapt_dflash(
    raw: bytes | bytearray | memoryview,
    *,
    vin: str | bytes,
    k5: bytes | str,
    power_class: int,
    idac: bytes | str | None = None,
    config_byte: int | None = None,
    brand_byte: int | None = None,
    seed10: bytes | str | None = None,
    compact_clean: bool = False,
) -> bytes:
    """Offline direct vehicle adapter for 64 KiB ST SPC560D (`EV_ELVMarqMQBA0`) Data Flash dumps."""
    from contitool.core.elv import _norm_hex_bytes, _norm_vin17, _validate_u8

    buf = bytes(raw)
    parsed_blocks = [
        _parse_spc_eee_block(
            buf[idx * ELV_SPC_DFLASH_BLOCK_SIZE : (idx + 1) * ELV_SPC_DFLASH_BLOCK_SIZE],
            idx,
        )
        for idx in range(ELV_SPC_DFLASH_BLOCK_COUNT)
    ]
    if not _is_c90fl_eee_blocks(parsed_blocks):
        raise ValueError("No valid ST SPC560D C90FL_EEE container found in 64 KiB Data Flash dump")
    ring = _resolve_spc_eee_ring(parsed_blocks)
    active = ring["active_records"]
    explicit_seed = _norm_hex_bytes(seed10, 10, "seed10") if seed10 is not None else None
    eff_seed10, _ = _resolve_spc_seed10(active, explicit_seed)

    dec2 = _select_valid_spc_triple_copy(ELV_SPC_BLK2_COUNTERS_DIDS, active, eff_seed10)
    dec4 = _select_valid_spc_triple_copy(ELV_SPC_BLK4_PARTNER_DIDS, active, eff_seed10)
    if dec4 is None:
        raise ValueError(tr("core.elv.none_3_copies_block_4_0x0201_0x0219"))
    dec3 = _select_valid_spc_triple_copy(ELV_SPC_BLK3_IMMO_DIDS, active, eff_seed10)
    if dec3 is None:
        raise ValueError(tr("core.elv.none_3_copies_block_34_0x07d1_0x0809_2"))

    vin_bytes = _norm_vin17(vin)
    k5_bytes = _norm_hex_bytes(k5, 16, "k5")
    pc = _validate_u8(power_class, "power_class")
    if config_byte is None:
        raw_cfg = dec3[34]
        cfg = 0x80 if raw_cfg in (0x00, 0xFF) else raw_cfg
    else:
        cfg = _validate_u8(config_byte, "config_byte")
    if brand_byte is None:
        raw_brand = dec3[35]
        brand = 0x01 if raw_brand in (0x00, 0xFF) else raw_brand
    else:
        brand = _validate_u8(brand_byte, "brand_byte")

    tail2_8 = dec2[8:16] if (dec2 is not None and len(dec2) == 16) else bytes(8)
    new_dec2 = bytes([0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF]) + tail2_8

    new_dec4 = bytearray(dec4)
    has_idac = (
        (len(idac) > 0)
        if isinstance(idac, (bytes, bytearray, memoryview))
        else (idac is not None and str(idac).strip() != "")
    )
    if has_idac:
        assert idac is not None
        idac_bytes = _norm_hex_bytes(idac, 2, "idac")
        new_dec4[3:5] = idac_bytes
        new_dec4[5] = 0xAA
    else:
        new_dec4[3:5] = b"\x00\x00"
        new_dec4[5] = 0x00
    new_dec4[6:10] = b"\x00\x00\x00\x00"

    tail3_11 = dec3[37:48] if len(dec3) == 48 else (b"\xff" * 11)
    new_dec3 = vin_bytes + k5_bytes + bytes([pc, cfg, brand, 0x02]) + tail3_11

    updates: dict[int, bytes] = {}
    for did in ELV_SPC_BLK2_COUNTERS_DIDS:
        updates[did] = new_dec2
    for did in ELV_SPC_BLK3_IMMO_DIDS:
        updates[did] = new_dec3
    for did in ELV_SPC_BLK4_PARTNER_DIDS:
        updates[did] = bytes(new_dec4)
    return elv_spc_update_dflash_records(buf, updates, seed10=eff_seed10, compact_clean=compact_clean)


def elv_spc_repair_b2000_dflash(
    raw: bytes | bytearray | memoryview,
    *,
    seed10: bytes | str | None = None,
    compact_clean: bool = False,
) -> bytes:
    """Clear latched `B200000` / `B11F7xx` ASIL-D counters (`Block 33`) and DEM slots (`Blocks 9..29, 32`) in a 64 KiB SPC560D dump.

    Replicates Marquardt's `UDS 10 4F -> 14 FF FF FF` EOL reset (`0x00014D40` + `0x000158C2` + `0x00021A46`) offline:
      * rebuilds `Block 33` (`dataID = 46`) with 29 zeroed counters, `0x0C` sentinel, 29 `0xFF` bitwise complements,
        `0xF3` complement sentinel, and cleared `0x00000000` caller `LR` (passing `0x00021642` boot integrity check);
      * erases all 20 DEM fault slots (`Blocks 9..28`, `dataID = 22..41` -> `0xFF * 32`);
      * resets `Block 29` (`dataID = 42`) DEM status bitmasks (`0xFF * 8`, `0x00 * 8`, `lastFailedDTC = 0x3D`, `0xA5`);
      * clears the 8-byte cumulative DEM fault mask in `Block 32` (`dataID = 45`) while preserving `reset_counter`;
      * leaves `Blocks 0..8, 30, 31` (`Immo K_5`, `VIN`, `FAZIT`, `coding`, `IDp/IDac`, and physical bolt position) untouched.
    """
    from contitool.core.elv import _norm_hex_bytes, elv_is_dflash_bytes

    buf = bytes(raw)
    if elv_is_dflash_bytes(buf) or len(buf) != ELV_SPC_DFLASH_SIZE:
        raise ValueError(tr("core.elv_spc.b2000_offline_repair_requires_64kb_spc560d"))

    parsed_blocks = [
        _parse_spc_eee_block(
            buf[idx * ELV_SPC_DFLASH_BLOCK_SIZE : (idx + 1) * ELV_SPC_DFLASH_BLOCK_SIZE],
            idx,
        )
        for idx in range(ELV_SPC_DFLASH_BLOCK_COUNT)
    ]
    if not _is_c90fl_eee_blocks(parsed_blocks):
        raise ValueError(tr("core.elv_spc.b2000_offline_repair_requires_64kb_spc560d"))

    ring = _resolve_spc_eee_ring(parsed_blocks)
    active = ring["active_records"]
    if not _has_nvm_eeh_records(active) or not any(did in active for did in ELV_SPC_BLK3_IMMO_DIDS):
        raise ValueError(tr("core.elv_spc.b2000_offline_repair_missing_immo_records"))

    explicit_seed = _norm_hex_bytes(seed10, 10, "seed10") if seed10 is not None else None
    eff_seed10, _ = _resolve_spc_seed10(active, explicit_seed)

    dec32 = _select_valid_spc_triple_copy((ELV_SPC_BLK32_RESET_DID,), active, eff_seed10)
    reset_cnt = dec32[0] if (dec32 is not None and len(dec32) >= 1) else 0x00
    tail32_5 = dec32[11:16] if (dec32 is not None and len(dec32) == 16) else (b"\xff" * 5)
    clean_blk32 = bytes([reset_cnt]) + (b"\x00" * 10) + tail32_5

    updates: dict[int, bytes] = {did: ELV_SPC_CLEAN_DTC_SLOT_32B for did in ELV_SPC_BLK9_28_DTC_DIDS}
    updates[ELV_SPC_BLK29_DEM_DID] = ELV_SPC_CLEAN_BLK29_DEM_32B
    updates[ELV_SPC_BLK32_RESET_DID] = clean_blk32
    updates[ELV_SPC_BLK33_SAFETY_DID] = ELV_SPC_CLEAN_BLK33_SAFETY_64B

    for did in updates:
        old_rec = active.get(did)
        info = _SPC_NVM_BY_DATA_ID.get(did)
        if old_rec is not None and info is not None and len(old_rec["payload"]) == info[3]:
            if (old_rec["payload"][info[3] - 8] & 0x06) == 0x02:
                if _select_valid_spc_triple_copy(ELV_SPC_BLK3_IMMO_DIDS, active, eff_seed10) is None:
                    raise ValueError(tr("core.elv.none_3_copies_block_34_0x07d1_0x0809"))

    return elv_spc_update_dflash_records(
        buf,
        updates,
        seed10=eff_seed10,
        compact_clean=compact_clean,
        default_flags_override={did: 0x01 for did in updates},
    )
