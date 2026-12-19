"""FPK_E Partition 2 Dataset analyzer & editor: vehicle family (carline/derivative) and fuel tank calibration.

Firmware-verified against Continental MQB FPK_E AC applications (`1703`/`1711` 8-slot and Audi `83A 6170` 32-slot):
- Vehicle family (carline row): `EEL 0x3B +0x35` (`0..14` on 8-slot, `0..28` on 32-slot; no checksum).
- Body derivative column & active tank slot: Long Coding `EEL 0x30` (44 B, payload at `+0x0B..+0x1E` = 20 B coding):
  - `col = (coding[2] & 0x7F) >> 3` (`coding[2]` is `EEL 0x30 +0x0D`; bit 7 preserved).
  - `tank_slot`: `coding[2] & 0x07` on 8-slot; `(coding[18] & 0x1F) or (coding[2] & 0x07)` on 32-slot.
  - `EEL 0x30` carries `CRC-16/CCITT-FALSE` (big-endian) at `[41:43]` over `rec[2:41]`.
- Allowed tank slot bitmask & coding masks: `EEL 0x3A` (84 B on 8-slot, 90 B on 32-slot):
  - On 8-slot (`len == 84`): `rec[0x2D]` bit `k` permits tank slot `k` in `0xDB720`.
  - Carries `CRC-16/CCITT-FALSE` (big-endian) at `rec[-2:]` over `rec[2:-2]`.
- Car derivative ROM lookup table (`ROM_TABLE[row * cols + col] != 0xFF`):
  - Located in AC `CFlash` directly after UTF-16LE `"CONTINENTAL\\0"` (preceded by the FEE tank-slot table).
- Fuel tank calibration pairs (`(248 B even, 200 B odd)` per slot):
  - 8-slot generation: `EEL (0x0E + 2k, 0x0F + 2k)` for `k = 0..7`.
  - 32-slot generation: `EEL (0x0F + 2k, 0x10 + 2k)` for `k = 0..7` (and `(0xBC + 2*(k-8), 0xBD + 2*(k-8))` for `k = 8..31`).
  - Even payload (`rec[2:248]`, 246 B):
    - 4 sensors (`s = 0..3`, base `s * 40`): 10×u16 LE resistance (`Ω`) + 10×u16 LE volume (`raw = round(L * 10) + 128`).
    - Tail `+0xA0..+0xF5`: auxiliary refuel/damping curves (preserved verbatim on manual edit).
  - Odd payload (`rec[2:198]`, 196 B):
    - `+0x00..+0x27`: 20×u16 LE segmented gauge bar thresholds (`1/8 L`, 8 active pairs `0..15`).
    - `+0x28..+0x3B`: 20×u8 segmented gauge bar hysteresis (`1/8 L`).
    - `+0x3C`: u16 LE nominal/max tank volume (`0.1 L`).
    - `+0x3E`: u16 LE full-tank detection threshold (`0.1 L`).
    - `+0x46..+0x59`: 10×u16 LE gauge display curve X (`0.1 L`).
    - `+0x5A`: u8 DTE/range unusable bottom reserve offset (`0.1 L`).
    - `+0x5B`: u8 low-fuel warning threshold (`0.1 L`).
    - `+0x62..+0x75`: 10×u16 LE gauge display curve Y (`125..1125`, `(Y - 120) / 10` = `%`).

Safety invariant: NEVER touches immobilizer (`0x5F..0x80`), odometer (`0x60`), crystal calibration (`0x05`),
partition accounting (`0x40..0x42`), or Partition 2 SW/compatibility stamp (`0x44`).
"""

from __future__ import annotations

import contextlib
import copy
import re
import struct
from pathlib import Path
from typing import Any

from contitool.core.fpke import (
    FPKE_CFLASH_FBL_AESKEY_OFFSET,
    FPKE_DFLASH_SIZE,
    FPKE_STOCK_FBL_AES_KEY,
    _aes128_decrypt_block,
    _aes128_expand_key,
    eel_append_records,
    eel_read_record_any,
    fpke_crc16_ccitt,
    fpke_eel_layout,
    is_fpke_dflash,
    okumura_lzss_decompress_with_map,
)
from contitool.core.fpke_dataset_presets import (
    ROM_TABLE_8SLOT_COLS,
    ROM_TABLE_8SLOT_HEX,
    ROM_TABLE_8SLOT_ROWS,
    ROM_TABLE_32SLOT_COLS,
    ROM_TABLE_32SLOT_HEX,
    ROM_TABLE_32SLOT_ROWS,
    load_factory_presets_raw,
)
from contitool.i18n import tr

# Hard blocklist: records that dataset/tank/family editing must NEVER write or overwrite.
FPKE_DATASET_FORBIDDEN_EEL_IDS: frozenset[int] = frozenset(
    {0x01, 0x02, 0x03, 0x05, 0x40, 0x41, 0x42, 0x44, *range(0x5F, 0x81)}
)

# Functional vehicle-parameter EEL IDs (beyond tank pairs & 0x3B carline) allowed during preset/donor import.
FPKE_DATASET_EXTRA_EEL_IDS: tuple[int, ...] = (0x20, 0x22, 0x3A, 0x3C, 0x3D)

# Verified factory FPK_E SWDL AES-128-CBC key (.FBL_AESKEY at CFlash 0x2FBE0).
FPKE_FBL_AES_KEY: bytes = FPKE_STOCK_FBL_AES_KEY

FPKE_TANK_EVEN_SIZE = 248
FPKE_TANK_ODD_SIZE = 200
FPKE_TANK_VOLUME_ZERO_OFFSET = 128

FPKE_EEL_30_SIZE = 44
FPKE_EEL_30_CODING_OFF = 0x0B
FPKE_EEL_30_CODING_LEN = 20
FPKE_EEL_30_CRC_OFF = 41

FPKE_EEL_3A_TANK_MASK_OFF = 0x2D
FPKE_EEL_3B_SIZE = 156
FPKE_EEL_3B_CARLINE_OFF = 0x35

_CONTINENTAL_UTF16 = "CONTINENTAL\x00".encode("utf-16-le")
_SWDL_RECORD_STRUCT = struct.Struct(">4sII4sIIIIIIII")
_SWDL_IV_PARTITION = 0xF0
_SWDL_TRAILER = bytes.fromhex("a5a5a5a500000001")
_SWDL_SUB_DATA = 0x09
_SWDL_SUB_END = 0xFF
_SWDL_SUB_MAGIC = 0xF11EF11E

# Verified model names for carline rows and derivative car_ids.
_CARLINE_NAMES: dict[int, str] = {
    0x03: "SEAT Leon (5F0)",
    0x04: "Škoda Superb (3V0 / 3VD)",
    0x06: "Škoda Octavia (5E0)",
    0x07: "Škoda Kodiaq / Karoq (565 / 56G)",
    0x0D: "Audi Q3 (83A)",
}

_DERIVATIVE_NAMES: dict[int, str] = {
    0x28: "Octavia Liftback",
    0x29: "Octavia Combi",
    0x2C: "Superb Liftback",
    0x2D: "Superb Combi",
    0x30: "Kodiaq",
    0x31: "Karoq",
    0x5A: "Octavia Liftback vRS / Sportline",
    0x5B: "Octavia Combi vRS / Sportline",
    0x5C: "Octavia Combi Scout",
    0x5E: "Kodiaq Sportline / vRS",
    0x5F: "Superb Scout",
    0x60: "Karoq Sportline / Scout",
    0x67: "SEAT Leon",
    0x9B: "Audi Q3",
    0x9C: "Audi Q3 Sportback",
}

_PRESET_META: dict[str, dict[str, Any]] = {
    "skoda_octavia_5e0": {
        "title": "Škoda Octavia (5E0920790A · EU)",
        "part_number": "5E0920790A",
        "region": "EU",
        "default_body_col": 0,
        "default_tank_slot": 1,
        "slot_hints": {
            0: "54.0 L (4×4 AWD, 2 sensors)",
            1: "48.5 L (FWD, 1 sensor)",
            2: "47.5 L (FWD alt, 1 sensor)",
        },
    },
    "skoda_superb_eu_3v0": {
        "title": "Škoda Superb (3V0920790A · EU)",
        "part_number": "3V0920790A",
        "region": "EU",
        "default_body_col": 0,
        "default_tank_slot": 1,
        "slot_hints": {
            0: "66.0 L (4×4 AWD, 2 sensors)",
            1: "66.0 L (FWD, 1 sensor)",
            2: "59.5 L (alt, 1 sensor)",
        },
    },
    "skoda_superb_cn_3vd": {
        "title": "Škoda Superb (3VD920790 · CN)",
        "part_number": "3VD920790",
        "region": "CN",
        "default_body_col": 0,
        "default_tank_slot": 1,
        "slot_hints": {
            0: "66.0 L (4×4 AWD, 2 sensors)",
            1: "66.0 L (FWD, 1 sensor)",
            2: "59.5 L (alt, 1 sensor)",
        },
    },
    "skoda_kodiaq_eu_565": {
        "title": "Škoda Kodiaq / Karoq (565920790A · EU)",
        "part_number": "565920790A",
        "region": "EU",
        "default_body_col": 0,
        "default_tank_slot": 0,
        "slot_hints": {
            0: "60.0 L (Kodiaq 4×4, 2 sensors)",
            1: "57.0 L (Kodiaq FWD, 1 sensor)",
            2: "54.0 L (Karoq 4×4, 2 sensors)",
            3: "48.5 L (Karoq FWD, 1 sensor)",
            4: "47.5 L (FWD alt, 1 sensor)",
            5: "58.5 L (AWD alt, 2 sensors)",
        },
    },
    "skoda_kodiaq_cn_56g": {
        "title": "Škoda Kodiaq / Karoq (56G920790 · CN)",
        "part_number": "56G920790",
        "region": "CN",
        "default_body_col": 0,
        "default_tank_slot": 0,
        "slot_hints": {
            0: "60.0 L (Kodiaq 4×4, 2 sensors)",
            1: "57.0 L (Kodiaq FWD, 1 sensor)",
            2: "54.0 L (Karoq 4×4, 2 sensors)",
            3: "48.5 L (Karoq FWD, 1 sensor)",
            4: "47.5 L (FWD alt, 1 sensor)",
            5: "58.5 L (AWD alt, 2 sensors)",
        },
    },
}


def aes128_cbc_decrypt(key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    """Pure-Python AES-128-CBC decryption without padding removal (SWDL Partition 2)."""
    if len(key) != 16 or len(iv) != 16:
        raise ValueError("AES-128-CBC requires a 16-byte key and 16-byte IV")
    if len(ciphertext) % 16 != 0:
        raise ValueError("AES-128-CBC ciphertext length must be a multiple of 16 bytes")
    rks = _aes128_expand_key(key)
    out = bytearray()
    prev = iv
    for off in range(0, len(ciphertext), 16):
        blk = ciphertext[off : off + 16]
        dec = _aes128_decrypt_block(blk, rks)
        out.extend(a ^ b for a, b in zip(dec, prev))
        prev = blk
    return bytes(out)


def _unpack_rom_table(raw: bytes, rows: int, cols: int) -> tuple[tuple[int, ...], ...]:
    if len(raw) != rows * cols:
        raise ValueError(f"ROM table size mismatch: expected {rows * cols} B, got {len(raw)} B")
    return tuple(tuple(raw[r * cols : (r + 1) * cols]) for r in range(rows))


def _fallback_rom_table(generation: str) -> dict[str, Any]:
    if generation == "32slot":
        raw = bytes.fromhex(ROM_TABLE_32SLOT_HEX)
        return {
            "source": "profile_fallback",
            "generation": "32slot",
            "rows": ROM_TABLE_32SLOT_ROWS,
            "cols": ROM_TABLE_32SLOT_COLS,
            "table": _unpack_rom_table(raw, ROM_TABLE_32SLOT_ROWS, ROM_TABLE_32SLOT_COLS),
            "offset": None,
        }
    raw = bytes.fromhex(ROM_TABLE_8SLOT_HEX)
    return {
        "source": "profile_fallback",
        "generation": "8slot",
        "rows": ROM_TABLE_8SLOT_ROWS,
        "cols": ROM_TABLE_8SLOT_COLS,
        "table": _unpack_rom_table(raw, ROM_TABLE_8SLOT_ROWS, ROM_TABLE_8SLOT_COLS),
        "offset": None,
    }


def extract_fpke_rom_derivative_table(cflash: bytes | None) -> dict[str, Any] | None:
    """Dynamically locate the car-derivative ROM table and FEE tank-slot table inside an FPK_E CFlash image."""
    if not cflash or len(cflash) < 0x100000:
        return None
    pat_8_even = struct.pack("<8H", *[((0x0E + 2 * k) << 8) | 2 for k in range(8)])
    pat_8_odd = struct.pack("<8H", *[((0x0F + 2 * k) << 8) | 2 for k in range(8)])
    pat_32_even = struct.pack("<8H", *[((0x0F + 2 * k) << 8) | 2 for k in range(8)])
    pat_32_odd = struct.pack("<8H", *[((0x10 + 2 * k) << 8) | 2 for k in range(8)])

    pos = 0
    while True:
        idx = cflash.find(_CONTINENTAL_UTF16, pos)
        if idx == -1:
            return None
        pos = idx + 2
        table_off = idx + len(_CONTINENTAL_UTF16)
        # Check 8-slot layout: 16B even + 16B odd right before "CONTINENTAL\0"
        if idx >= 32 and cflash[idx - 32 : idx - 16] == pat_8_even and cflash[idx - 16 : idx] == pat_8_odd:
            rows, cols = ROM_TABLE_8SLOT_ROWS, ROM_TABLE_8SLOT_COLS
            if table_off + rows * cols <= len(cflash):
                raw = cflash[table_off : table_off + rows * cols]
                return {
                    "source": "cflash",
                    "generation": "8slot",
                    "rows": rows,
                    "cols": cols,
                    "table": _unpack_rom_table(raw, rows, cols),
                    "offset": table_off,
                }
        # Check 32-slot layout: 64B even + 64B odd right before "CONTINENTAL\0"
        if idx >= 128 and cflash[idx - 128 : idx - 112] == pat_32_even and cflash[idx - 64 : idx - 48] == pat_32_odd:
            rows, cols = ROM_TABLE_32SLOT_ROWS, ROM_TABLE_32SLOT_COLS
            if table_off + rows * cols <= len(cflash):
                raw = cflash[table_off : table_off + rows * cols]
                return {
                    "source": "cflash",
                    "generation": "32slot",
                    "rows": rows,
                    "cols": cols,
                    "table": _unpack_rom_table(raw, rows, cols),
                    "offset": table_off,
                }


def carline_label(row: int) -> str:
    """Human-readable label for a vehicle family / carline row (`EEL 0x3B +0x35`)."""
    known = _CARLINE_NAMES.get(row)
    if known:
        return f"0x{row:02X} ({row}) — {known}"
    return tr("core.fpke_dataset.carline_unknown", hex_val=f"0x{row:02X}", dec_val=row)


def derivative_label(col: int, car_id: int) -> str:
    """Human-readable label for a body derivative column (`coding[2] bits 6..3`) and ROM `car_id`."""
    if car_id == 0xFF:
        return tr("core.fpke_dataset.derivative_invalid", col=col)
    known = _DERIVATIVE_NAMES.get(car_id)
    if known:
        return f"{col} — {known} (0x{car_id:02X})"
    return tr("core.fpke_dataset.derivative_generic", col=col, car_id=f"0x{car_id:02X}")


def valid_columns_for_carline(rom_table: dict[str, Any], row: int) -> list[dict[str, Any]]:
    """Return every valid body derivative column (`car_id != 0xFF`) for a given carline `row`."""
    table = rom_table.get("table") or ()
    if not (0 <= row < len(table)):
        return []
    out: list[dict[str, Any]] = []
    for col, car_id in enumerate(table[row]):
        if car_id != 0xFF:
            out.append({"col": col, "car_id": car_id, "label": derivative_label(col, car_id)})
    return out


def _read_rec_opt(lay: dict[str, Any], dflash: bytes, eid: int) -> bytes | None:
    if eid not in lay["ids"]:
        return None
    try:
        rec, src = eel_read_record_any(lay, dflash, eid)
        if src.get("generation") == "current":
            return rec
        return rec
    except KeyError:
        return None


def _verify_eel_30_crc(rec30: bytes) -> bool:
    if len(rec30) != FPKE_EEL_30_SIZE:
        return False
    expected = fpke_crc16_ccitt(rec30[2:FPKE_EEL_30_CRC_OFF])
    stored = struct.unpack_from(">H", rec30, FPKE_EEL_30_CRC_OFF)[0]
    return expected == stored


def _recompute_eel_30_crc(rec30: bytearray) -> None:
    if len(rec30) != FPKE_EEL_30_SIZE:
        raise ValueError(f"EEL 0x30 must be {FPKE_EEL_30_SIZE} bytes, got {len(rec30)}")
    struct.pack_into("<H", rec30, 0, FPKE_EEL_30_SIZE)
    crc = fpke_crc16_ccitt(bytes(rec30[2:FPKE_EEL_30_CRC_OFF]))
    struct.pack_into(">H", rec30, FPKE_EEL_30_CRC_OFF, crc)


def _verify_eel_3a_crc(rec3a: bytes) -> bool:
    if len(rec3a) not in (84, 90):
        return False
    expected = fpke_crc16_ccitt(rec3a[2:-2])
    stored = struct.unpack_from(">H", rec3a, len(rec3a) - 2)[0]
    return expected == stored


def _recompute_eel_3a_crc(rec3a: bytearray) -> None:
    if len(rec3a) not in (84, 90):
        raise ValueError(f"Unsupported EEL 0x3A length: {len(rec3a)}")
    struct.pack_into("<H", rec3a, 0, len(rec3a))
    crc = fpke_crc16_ccitt(bytes(rec3a[2:-2]))
    struct.pack_into(">H", rec3a, len(rec3a) - 2, crc)


def detect_fpke_dataset_layout(dflash: bytes, cflash: bytes | None = None) -> dict[str, Any]:
    """Strictly verify whether `dflash` has a confirmed FPK_E Partition 2 fuel-tank & vehicle-family layout."""
    reasons: list[str] = []
    if len(dflash) != FPKE_DFLASH_SIZE or not is_fpke_dflash(dflash):
        return {
            "supported": False,
            "tank_supported": False,
            "family_supported": False,
            "generation": None,
            "tank_pairs": (),
            "rom_table": None,
            "eel_30_crc_valid": False,
            "eel_3a_size": None,
            "eel_3a_crc_valid": False,
            "reasons": [tr("core.fpke_dataset.reason_not_fpke_dflash")],
        }

    lay = fpke_eel_layout(cflash, dflash)
    ids = lay["ids"]

    # Detect 8-slot (0x0E..0x1D) vs 32-slot (0x0F..0x1E [+ 0xBC..0xEB]) fuel tank table layout.
    is_8slot = all(
        ids.get(0x0E + 2 * k) == FPKE_TANK_EVEN_SIZE and ids.get(0x0F + 2 * k) == FPKE_TANK_ODD_SIZE
        for k in range(8)
    )
    is_32slot = (not is_8slot) and all(
        ids.get(0x0F + 2 * k) == FPKE_TANK_EVEN_SIZE and ids.get(0x10 + 2 * k) == FPKE_TANK_ODD_SIZE
        for k in range(8)
    )

    generation: str | None = None
    tank_pairs: list[tuple[int, int]] = []
    if is_8slot:
        generation = "8slot"
        tank_pairs = [(0x0E + 2 * k, 0x0F + 2 * k) for k in range(8)]
    elif is_32slot:
        generation = "32slot"
        tank_pairs = [(0x0F + 2 * k, 0x10 + 2 * k) for k in range(8)]
        for extra_k in range(24):
            e_id = 0xBC + 2 * extra_k
            o_id = 0xBD + 2 * extra_k
            if ids.get(e_id) == FPKE_TANK_EVEN_SIZE and ids.get(o_id) == FPKE_TANK_ODD_SIZE:
                tank_pairs.append((e_id, o_id))
            else:
                break

    tank_supported = bool(tank_pairs) and all(
        _read_rec_opt(lay, dflash, e_id) is not None and _read_rec_opt(lay, dflash, o_id) is not None
        for e_id, o_id in tank_pairs[:8]
    )
    if not tank_supported:
        reasons.append(tr("core.fpke_dataset.reason_tank_layout_unverified"))

    # Verify EEL 0x3B (vehicle family) and EEL 0x30 (Long Coding + CRC-16).
    rec3b = _read_rec_opt(lay, dflash, 0x3B)
    rec30 = _read_rec_opt(lay, dflash, 0x30)
    rec3a = _read_rec_opt(lay, dflash, 0x3A)

    eel_3b_ok = rec3b is not None and len(rec3b) == FPKE_EEL_3B_SIZE
    eel_30_ok = rec30 is not None and len(rec30) == FPKE_EEL_30_SIZE
    eel_30_crc_ok = bool(eel_30_ok and rec30 is not None and _verify_eel_30_crc(rec30))
    eel_3a_size = len(rec3a) if rec3a is not None else None
    eel_3a_crc_ok = bool(rec3a is not None and _verify_eel_3a_crc(rec3a))

    if not eel_3b_ok:
        reasons.append(tr("core.fpke_dataset.reason_eel3b_unverified"))
    if not eel_30_ok:
        reasons.append(tr("core.fpke_dataset.reason_eel30_unverified"))
    elif not eel_30_crc_ok:
        reasons.append(tr("core.fpke_dataset.reason_eel30_bad_crc"))

    rom_table = extract_fpke_rom_derivative_table(cflash)
    if rom_table is None and generation is not None:
        rom_table = _fallback_rom_table(generation)
    elif rom_table is not None and generation is not None and rom_table["generation"] != generation:
        # CFlash doesn't match DFlash generation — ignore mismatched CFlash table.
        rom_table = _fallback_rom_table(generation)

    family_supported = bool(eel_3b_ok and eel_30_ok and eel_30_crc_ok and rom_table is not None)
    return {
        "supported": tank_supported or family_supported,
        "tank_supported": tank_supported,
        "family_supported": family_supported,
        "generation": generation,
        "tank_pairs": tuple(tank_pairs),
        "rom_table": rom_table,
        "eel_30_crc_valid": eel_30_crc_ok,
        "eel_3a_size": eel_3a_size,
        "eel_3a_crc_valid": eel_3a_crc_ok,
        "reasons": reasons,
    }


def parse_fpke_tank_slot(
    even_rec: bytes,
    odd_rec: bytes,
    *,
    slot_index: int = 0,
    even_eel_id: int | None = None,
    odd_eel_id: int | None = None,
) -> dict[str, Any]:
    """Decode one verified FPK_E fuel tank calibration pair `(even 248 B, odd 200 B)`."""
    if len(even_rec) != FPKE_TANK_EVEN_SIZE:
        raise ValueError(f"Even tank record must be {FPKE_TANK_EVEN_SIZE} B, got {len(even_rec)} B")
    if len(odd_rec) != FPKE_TANK_ODD_SIZE:
        raise ValueError(f"Odd tank record must be {FPKE_TANK_ODD_SIZE} B, got {len(odd_rec)} B")

    ep = even_rec[2:]  # 246 B payload
    op = odd_rec[2:]  # 198 B (196 B active payload + 2 B tail)

    sensors: list[dict[str, Any]] = []
    for s in range(4):
        base = s * 40
        ohms = list(struct.unpack_from("<10H", ep, base))
        raw_y = list(struct.unpack_from("<10H", ep, base + 20))
        liters = [round((v - FPKE_TANK_VOLUME_ZERO_OFFSET) / 10.0, 1) for v in raw_y]
        active = any(x != 0 for x in ohms) or any(v != FPKE_TANK_VOLUME_ZERO_OFFSET and v != 0 for v in raw_y)
        sensors.append(
            {
                "index": s + 1,
                "active": active,
                "ohms": ohms,
                "liters": liters,
            }
        )

    bar_raw = list(struct.unpack_from("<16H", op, 0x00))
    seg_thresholds_l = [round(bar_raw[2 * i] / 8.0, 3) for i in range(8)]
    hyst_raw = list(op[0x28 : 0x28 + 16])
    seg_hysteresis_l = [round(hyst_raw[2 * i] / 8.0, 3) for i in range(8)]

    max_vol_l = round(struct.unpack_from("<H", op, 0x3C)[0] / 10.0, 1)
    full_thresh_l = round(struct.unpack_from("<H", op, 0x3E)[0] / 10.0, 1)
    disp_x_l = [round(v / 10.0, 1) for v in struct.unpack_from("<10H", op, 0x46)]
    range_dead_l = round(op[0x5A] / 10.0, 1)
    reserve_warn_l = round(op[0x5B] / 10.0, 1)
    disp_y_raw = list(struct.unpack_from("<10H", op, 0x62))
    disp_y_pct = [round((v - 120) / 10.0, 1) for v in disp_y_raw]

    active_sensor_count = sum(1 for s in sensors if s["active"])
    populated = max_vol_l > 0.0 or active_sensor_count > 0

    return {
        "slot": slot_index,
        "even_eel_id": even_eel_id,
        "odd_eel_id": odd_eel_id,
        "populated": populated,
        "active_sensor_count": active_sensor_count,
        "sensors": sensors,
        "max_volume_l": max_vol_l,
        "full_threshold_l": full_thresh_l,
        "range_dead_offset_l": range_dead_l,
        "reserve_warning_l": reserve_warn_l,
        "segment_thresholds_l": seg_thresholds_l,
        "segment_hysteresis_l": seg_hysteresis_l,
        "display_curve_liters": disp_x_l,
        "display_curve_y": disp_y_raw,
        "display_curve_percent": disp_y_pct,
    }


def encode_fpke_tank_slot(
    even_rec: bytes,
    odd_rec: bytes,
    slot_data: dict[str, Any],
) -> tuple[bytes, bytes]:
    """Losslessly serialize edited fuel tank fields back into `(even 248 B, odd 200 B)` records.

    All auxiliary refuel/damping bytes outside the edited fields are preserved verbatim.
    """
    if len(even_rec) != FPKE_TANK_EVEN_SIZE:
        raise ValueError(f"Even tank record must be {FPKE_TANK_EVEN_SIZE} B, got {len(even_rec)} B")
    if len(odd_rec) != FPKE_TANK_ODD_SIZE:
        raise ValueError(f"Odd tank record must be {FPKE_TANK_ODD_SIZE} B, got {len(odd_rec)} B")

    eb = bytearray(even_rec)
    ob = bytearray(odd_rec)
    struct.pack_into("<H", eb, 0, FPKE_TANK_EVEN_SIZE)
    struct.pack_into("<H", ob, 0, FPKE_TANK_ODD_SIZE)

    sensors = slot_data.get("sensors")
    if sensors is not None:
        if len(sensors) != 4:
            raise ValueError(f"Expected 4 sensor entries, got {len(sensors)}")
        for s, sdata in enumerate(sensors):
            ohms = sdata.get("ohms")
            liters = sdata.get("liters")
            if len(ohms) != 10 or len(liters) != 10:
                raise ValueError(f"Sensor {s + 1} must have exactly 10 resistance and 10 volume points")
            base = 2 + s * 40
            for i in range(10):
                ohm_val = int(round(float(ohms[i])))
                if not (0 <= ohm_val <= 65535):
                    raise ValueError(f"Sensor {s + 1} point {i + 1} resistance out of range: {ohm_val}")
                raw_y = int(round(float(liters[i]) * 10.0)) + FPKE_TANK_VOLUME_ZERO_OFFSET
                if not (0 <= raw_y <= 65535):
                    raise ValueError(f"Sensor {s + 1} point {i + 1} volume out of range: {liters[i]} L")
                struct.pack_into("<H", eb, base + 2 * i, ohm_val)
                struct.pack_into("<H", eb, base + 20 + 2 * i, raw_y)

    if "segment_thresholds_l" in slot_data:
        segs = slot_data["segment_thresholds_l"]
        if len(segs) != 8:
            raise ValueError(f"Expected 8 segment thresholds, got {len(segs)}")
        for i, val_l in enumerate(segs):
            raw = int(round(float(val_l) * 8.0))
            if not (0 <= raw <= 65535):
                raise ValueError(f"Segment {i + 1} threshold out of range: {val_l} L")
            struct.pack_into("<HH", ob, 2 + 4 * i, raw, raw)

    if "segment_hysteresis_l" in slot_data:
        hysts = slot_data["segment_hysteresis_l"]
        if len(hysts) != 8:
            raise ValueError(f"Expected 8 segment hysteresis values, got {len(hysts)}")
        for i, val_l in enumerate(hysts):
            raw = int(round(float(val_l) * 8.0))
            if not (0 <= raw <= 255):
                raise ValueError(f"Segment {i + 1} hysteresis out of range: {val_l} L")
            ob[2 + 0x28 + 2 * i] = raw
            ob[2 + 0x28 + 2 * i + 1] = raw

    if "max_volume_l" in slot_data:
        raw_max = int(round(float(slot_data["max_volume_l"]) * 10.0))
        if not (0 <= raw_max <= 65535):
            raise ValueError(f"Max tank volume out of range: {slot_data['max_volume_l']} L")
        struct.pack_into("<H", ob, 2 + 0x3C, raw_max)

    if "full_threshold_l" in slot_data:
        raw_full = int(round(float(slot_data["full_threshold_l"]) * 10.0))
        if not (0 <= raw_full <= 65535):
            raise ValueError(f"Full threshold out of range: {slot_data['full_threshold_l']} L")
        struct.pack_into("<H", ob, 2 + 0x3E, raw_full)

    if "display_curve_liters" in slot_data:
        dx = slot_data["display_curve_liters"]
        if len(dx) != 10:
            raise ValueError(f"Expected 10 display curve X points, got {len(dx)}")
        for i, val_l in enumerate(dx):
            raw = int(round(float(val_l) * 10.0))
            if not (0 <= raw <= 65535):
                raise ValueError(f"Display curve X[{i}] out of range: {val_l} L")
            struct.pack_into("<H", ob, 2 + 0x46 + 2 * i, raw)

    if "range_dead_offset_l" in slot_data:
        raw_dead = int(round(float(slot_data["range_dead_offset_l"]) * 10.0))
        if not (0 <= raw_dead <= 255):
            raise ValueError(f"Range dead offset out of range: {slot_data['range_dead_offset_l']} L")
        ob[2 + 0x5A] = raw_dead

    if "reserve_warning_l" in slot_data:
        raw_res = int(round(float(slot_data["reserve_warning_l"]) * 10.0))
        if not (0 <= raw_res <= 255):
            raise ValueError(f"Reserve warning threshold out of range: {slot_data['reserve_warning_l']} L")
        ob[2 + 0x5B] = raw_res

    if "display_curve_y" in slot_data:
        dy = slot_data["display_curve_y"]
        if len(dy) != 10:
            raise ValueError(f"Expected 10 display curve Y points, got {len(dy)}")
        for i, raw in enumerate(dy):
            iv = int(round(float(raw)))
            if not (0 <= iv <= 65535):
                raise ValueError(f"Display curve Y[{i}] out of range: {iv}")
            struct.pack_into("<H", ob, 2 + 0x62 + 2 * i, iv)
    elif "display_curve_percent" in slot_data:
        dp = slot_data["display_curve_percent"]
        if len(dp) != 10:
            raise ValueError(f"Expected 10 display curve percent points, got {len(dp)}")
        for i, pct in enumerate(dp):
            iv = int(round(float(pct) * 10.0)) + 120
            if not (0 <= iv <= 65535):
                raise ValueError(f"Display curve %[{i}] out of range: {pct}")
            struct.pack_into("<H", ob, 2 + 0x62 + 2 * i, iv)

    return bytes(eb), bytes(ob)


def _match_factory_preset(
    lay: dict[str, Any],
    dflash: bytes,
    carline_row: int | None,
    generation: str | None,
) -> str | None:
    if generation != "8slot" or carline_row is None:
        return None
    raw_presets = load_factory_presets_raw()
    rec0e = _read_rec_opt(lay, dflash, 0x0E)
    rec0f = _read_rec_opt(lay, dflash, 0x0F)
    rec3a = _read_rec_opt(lay, dflash, 0x3A)
    if rec0e is None or rec0f is None:
        return None
    candidates: list[str] = []
    for pid, pdata in raw_presets.items():
        if pdata.get("carline_row") != carline_row:
            continue
        sbs = pdata.get("subblocks") or {}
        ok = True
        for eid_s, rec_cur in (("14", rec0e), ("15", rec0f)):
            for sub_off, hx in sbs.get(eid_s, ()):
                b = bytes.fromhex(hx)
                if rec_cur[sub_off : sub_off + len(b)] != b:
                    ok = False
                    break
            if not ok:
                break
        if ok:
            candidates.append(pid)
    if not candidates:
        return None
    if len(candidates) == 1 or rec3a is None or len(rec3a) <= 0x45:
        return candidates[0]
    # Disambiguate EU vs CN via EEL 0x3A +0x45 (`0x0A` EU vs `0x0B` CN)
    reg_byte = rec3a[0x45]
    for pid in candidates:
        sbs = raw_presets[pid].get("subblocks") or {}
        for sub_off, hx in sbs.get(str(0x3A), ()):
            b = bytes.fromhex(hx)
            if sub_off <= 0x45 < sub_off + len(b) and b[0x45 - sub_off] == reg_byte:
                return pid
    return candidates[0]


def analyze_fpke_dataset(dflash: bytes, cflash: bytes | None = None) -> dict[str, Any]:
    """Analyze vehicle family, Long Coding Byte 2, and all fuel tank calibration slots in an FPK_E DataFlash."""
    layout = detect_fpke_dataset_layout(dflash, cflash)
    if not layout["supported"]:
        return {
            "supported": False,
            "layout": layout,
            "reasons": list(layout["reasons"]),
            "slots": [],
        }

    lay = fpke_eel_layout(cflash, dflash)
    gen = layout["generation"]
    rom_table = layout["rom_table"]
    tank_pairs = layout["tank_pairs"]

    carline_row: int | None = None
    body_col: int | None = None
    car_id: int | None = None
    car_id_valid = False
    coding_hex = ""
    coding_byte2: int | None = None
    active_tank_slot: int | None = None
    allowed_tank_slot_mask: int | None = None

    if layout["family_supported"]:
        rec3b = _read_rec_opt(lay, dflash, 0x3B)
        rec30 = _read_rec_opt(lay, dflash, 0x30)
        assert rec3b is not None and rec30 is not None
        carline_row = int(rec3b[FPKE_EEL_3B_CARLINE_OFF])
        coding = rec30[FPKE_EEL_30_CODING_OFF : FPKE_EEL_30_CODING_OFF + FPKE_EEL_30_CODING_LEN]
        coding_hex = coding.hex().upper()
        coding_byte2 = int(coding[2])
        body_col = (coding_byte2 & 0x7F) >> 3
        if gen == "32slot":
            ext_slot = int(coding[18]) & 0x1F
            active_tank_slot = ext_slot if ext_slot != 0 else (coding_byte2 & 0x07)
        else:
            active_tank_slot = coding_byte2 & 0x07
        if rom_table is not None:
            tbl = rom_table["table"]
            if 0 <= carline_row < len(tbl) and 0 <= body_col < len(tbl[carline_row]):
                car_id = int(tbl[carline_row][body_col])
                car_id_valid = car_id != 0xFF
            else:
                car_id = 0xFF
                car_id_valid = False

    rec3a = _read_rec_opt(lay, dflash, 0x3A)
    if gen == "8slot" and rec3a is not None and len(rec3a) == 84:
        allowed_tank_slot_mask = int(rec3a[FPKE_EEL_3A_TANK_MASK_OFF])

    slots: list[dict[str, Any]] = []
    if layout["tank_supported"]:
        for k, (e_id, o_id) in enumerate(tank_pairs):
            er = _read_rec_opt(lay, dflash, e_id)
            or_ = _read_rec_opt(lay, dflash, o_id)
            if er is None or or_ is None:
                continue
            # Always include primary slots 0..7; include extended slots 8..31 only if populated or active.
            parsed = parse_fpke_tank_slot(er, or_, slot_index=k, even_eel_id=e_id, odd_eel_id=o_id)
            if k < 8 or parsed["populated"] or k == active_tank_slot:
                parsed["is_active"] = k == active_tank_slot
                parsed["is_allowed"] = (
                    bool(allowed_tank_slot_mask & (1 << k))
                    if (allowed_tank_slot_mask is not None and k < 8)
                    else True
                )
                slots.append(parsed)

    matched_preset = _match_factory_preset(lay, dflash, carline_row, gen)

    return {
        "supported": True,
        "layout": layout,
        "reasons": list(layout["reasons"]),
        "generation": gen,
        "carline_row": carline_row,
        "carline_label": carline_label(carline_row) if carline_row is not None else "—",
        "body_col": body_col,
        "body_label": (
            derivative_label(body_col, car_id if car_id is not None else 0xFF)
            if body_col is not None
            else "—"
        ),
        "car_id": car_id,
        "car_id_valid": car_id_valid,
        "coding_hex": coding_hex,
        "coding_byte2": coding_byte2,
        "active_tank_slot": active_tank_slot,
        "allowed_tank_slot_mask": allowed_tank_slot_mask,
        "rom_table": rom_table,
        "valid_columns": (
            valid_columns_for_carline(rom_table, carline_row)
            if (rom_table is not None and carline_row is not None)
            else []
        ),
        "slots": slots,
        "matched_preset_id": matched_preset,
    }


def list_fpke_dataset_presets() -> list[dict[str, Any]]:
    """Return metadata for all built-in factory FPK_E dataset presets."""
    raw = load_factory_presets_raw()
    out: list[dict[str, Any]] = []
    for pid, meta in _PRESET_META.items():
        if pid not in raw:
            continue
        pdata = raw[pid]
        row = int(pdata["carline_row"])
        out.append(
            {
                "id": pid,
                "title": meta["title"],
                "part_number": meta["part_number"],
                "region": meta["region"],
                "generation": pdata.get("generation", "8slot"),
                "carline_row": row,
                "carline_label": carline_label(row),
                "default_body_col": meta["default_body_col"],
                "default_tank_slot": meta["default_tank_slot"],
                "slot_hints": dict(meta.get("slot_hints") or {}),
            }
        )
    return out


def load_fpke_dataset_preset(preset_id: str) -> dict[str, Any]:
    """Load one built-in verified factory dataset preset as a normalized donor bundle."""
    raw = load_factory_presets_raw()
    if preset_id not in raw:
        raise KeyError(tr("core.fpke_dataset.unknown_preset", preset_id=preset_id))
    pdata = raw[preset_id]
    meta = _PRESET_META.get(preset_id, {})
    sbs_raw = pdata.get("subblocks") or {}
    tank_subblocks: dict[int, tuple[list[tuple[int, bytes]], list[tuple[int, bytes]]]] = {}
    for k in range(8):
        e_id = str(0x0E + 2 * k)
        o_id = str(0x0F + 2 * k)
        e_list = [(int(off), bytes.fromhex(hx)) for off, hx in sbs_raw.get(e_id, ())]
        o_list = [(int(off), bytes.fromhex(hx)) for off, hx in sbs_raw.get(o_id, ())]
        if e_list or o_list:
            tank_subblocks[k] = (e_list, o_list)
    extra_subblocks: dict[int, list[tuple[int, bytes]]] = {}
    for eid in FPKE_DATASET_EXTRA_EEL_IDS:
        entries = [(int(off), bytes.fromhex(hx)) for off, hx in sbs_raw.get(str(eid), ())]
        if entries:
            extra_subblocks[eid] = entries
    return {
        "source_kind": "preset",
        "preset_id": preset_id,
        "label": meta.get("title") or pdata.get("part_number") or preset_id,
        "part_number": pdata.get("part_number") or "",
        "generation": pdata.get("generation", "8slot"),
        "carline_row": int(pdata["carline_row"]),
        "default_body_col": meta.get("default_body_col"),
        "default_tank_slot": meta.get("default_tank_slot"),
        "tank_subblocks": tank_subblocks,
        "tank_records": {},
        "extra_subblocks": extra_subblocks,
        "extra_records": {},
    }


def _parse_p2_subblock_stream(stream: bytes) -> list[tuple[int, bytes]]:
    pos = 0
    subblocks: list[tuple[int, bytes]] = []
    while pos + 16 <= len(stream):
        tag, bpart, _chk, rel, smagic, length = struct.unpack_from("<BBHIII", stream, pos)
        if sum(struct.unpack_from("<8H", stream, pos)) & 0xFFFF != 0:
            raise ValueError(tr("core.fpke_dataset.bad_subblock_checksum", pos=f"0x{pos:X}"))
        if bpart != 2:
            raise ValueError(tr("core.fpke_dataset.bad_subblock_partition", part=bpart))
        data = stream[pos + 16 : pos + 16 + length]
        if tag == _SWDL_SUB_END:
            break
        if tag != _SWDL_SUB_DATA or smagic != _SWDL_SUB_MAGIC:
            raise ValueError(tr("core.fpke_dataset.bad_subblock_header", pos=f"0x{pos:X}"))
        subblocks.append((rel, data))
        pos += 16 + length
    if not subblocks:
        raise ValueError(tr("core.fpke_dataset.no_partition2_in_container"))
    return subblocks


def _decrypt_p2_payload(payload: bytes, iv: bytes, *, fmt: int, aes_key: bytes) -> list[tuple[int, bytes]]:
    if fmt == 0x00:
        stream = payload
    else:
        plain = aes128_cbc_decrypt(aes_key, iv, payload)
        if fmt == 0xAA:
            pad = plain[0]
            if pad > 15 or plain[1 : 1 + pad] != bytes(pad):
                raise ValueError(tr("core.fpke_dataset.bad_lzss_prefix"))
            stream, _ = okumura_lzss_decompress_with_map(plain[1 + pad :])
        elif fmt == 0x1A:
            stream = plain
        else:
            raise ValueError(tr("core.fpke_dataset.unsupported_swdl_format", fmt=f"0x{fmt:02X}"))
    return _parse_p2_subblock_stream(stream)


def _parse_swdl_zzzz_partition2(raw: bytes, *, aes_key: bytes = FPKE_FBL_AES_KEY) -> tuple[str, list[tuple[int, bytes]]]:
    """Decrypt and unpack a Continental SWDL `ZZZZ` v3 Partition 2 container (`Data_2.bin`)."""
    if len(raw) < 0x30 or raw[:4] != b"ZZZZ":
        raise ValueError(tr("core.fpke_dataset.invalid_swdl_container"))
    magic, _hdr_len, version, count = struct.unpack_from(">4sIII", raw, 0)
    if magic != b"ZZZZ" or version != 3 or raw[-8:] != _SWDL_TRAILER:
        raise ValueError(tr("core.fpke_dataset.invalid_swdl_container"))
    recs: list[dict[str, Any]] = []
    for i in range(count):
        off = 0x20 + i * (_SWDL_RECORD_STRUCT.size + 0x80)
        if off + _SWDL_RECORD_STRUCT.size > len(raw):
            raise ValueError(tr("core.fpke_dataset.invalid_swdl_container"))
        (
            rmagic,
            index,
            part,
            ver,
            fmt,
            size,
            _comp,
            _zero,
            data_off,
            data_len,
            _crc,
            _sig_len,
        ) = _SWDL_RECORD_STRUCT.unpack_from(raw, off)
        if rmagic != b"ZZZZ":
            raise ValueError(tr("core.fpke_dataset.invalid_swdl_container"))
        if part == (_SWDL_IV_PARTITION << 24):
            part = _SWDL_IV_PARTITION
        recs.append(
            {
                "index": index,
                "partition": part,
                "version": ver.decode("latin-1", errors="replace").strip("\x00 "),
                "format": fmt,
                "size": size,
                "payload": raw[data_off : data_off + data_len],
            }
        )
    iv_rec = next((r for r in recs if r["partition"] == _SWDL_IV_PARTITION and len(r["payload"]) == 16), None)
    p2_rec = next((r for r in recs if r["partition"] == 2), None)
    if iv_rec is None or p2_rec is None:
        raise ValueError(tr("core.fpke_dataset.no_partition2_in_container"))

    subblocks = _decrypt_p2_payload(p2_rec["payload"], iv_rec["payload"], fmt=p2_rec["format"], aes_key=aes_key)
    return p2_rec["version"], subblocks


def _parse_odx_header_for_p2(header_bytes: bytes) -> dict[str, Any]:
    """Locate the FLASHDATA-REF IDs for Partition 2 (`LOGICAL-BLOCK-INDEX` 02) and IV (`F0`) in an ODX header."""
    p2_ref: str | None = None
    iv_refs: list[str] = []
    p2_ver = ""
    p2_fmt = 0xAA

    for m_db in re.finditer(rb"<DATABLOCK\b[^>]*>.*?</DATABLOCK>", header_bytes, re.S):
        blk = m_db.group(0)
        m_ref = re.search(rb'<FLASHDATA-REF[^>]*\bID-REF="([^"]+)"', blk)
        if not m_ref:
            continue
        fd_id = m_ref.group(1).decode("latin-1", errors="replace")
        m_idx = re.search(rb'<SD\s+SI="LOGICAL-BLOCK-INDEX">\s*([^<\s]+)\s*</SD>', blk)
        idx_val = m_idx.group(1).decode("latin-1", errors="replace").upper() if m_idx else ""
        if idx_val == "F0":
            iv_refs.append(fd_id)
        elif idx_val in ("02", "2"):
            p2_ref = fd_id
            m_ver = re.search(
                rb"<OWN-IDENT>.*?<IDENT-VALUE[^>]*>\s*([^<\s]+)\s*</IDENT-VALUE>.*?</OWN-IDENT>", blk, re.S
            )
            if m_ver:
                p2_ver = m_ver.group(1).decode("latin-1", errors="replace")
            m_ecm = re.search(rb"<ENCRYPT-COMPRESS-METHOD[^>]*>\s*([0-9A-Fa-f]{2})\s*</ENCRYPT-COMPRESS-METHOD>", blk)
            if m_ecm:
                p2_fmt = int(m_ecm.group(1), 16)
    return {
        "p2_ref": p2_ref,
        "iv_refs": iv_refs,
        "version": p2_ver,
        "format": p2_fmt,
    }


def _stream_find_odx_flashdata_by_ids(path: Path, wanted_ids: set[str]) -> dict[str, tuple[int | None, bytes]]:
    """Stream-scan an ODX-F file (up to multi-GB) and extract only the requested small FLASHDATA `<DATA>` payloads."""
    if not wanted_ids:
        return {}
    needles = {fid: f'ID="{fid}"'.encode("latin-1") for fid in wanted_ids}
    found: dict[str, tuple[int | None, bytes]] = {}
    max_blk_bytes = 4 * 1024 * 1024
    chunk_size = 2 * 1024 * 1024
    with path.open("rb") as fh:
        buf = b""
        while len(found) < len(wanted_ids):
            chunk = fh.read(chunk_size)
            if not chunk:
                break
            data = buf + chunk
            for fid, needle in list(needles.items()):
                if fid in found:
                    continue
                idx = data.find(needle)
                if idx == -1:
                    continue
                # Ensure this is inside a <FLASHDATA ...> start tag (not a FLASHDATA-REF)
                tag_start = data.rfind(b"<", max(0, idx - 64), idx)
                if tag_start == -1 or not data[tag_start : tag_start + 10].startswith(b"<FLASHDATA"):
                    continue
                rest = data[tag_start:]
                while b"</FLASHDATA>" not in rest and len(rest) < max_blk_bytes:
                    more = fh.read(1024 * 1024)
                    if not more:
                        break
                    rest += more
                end = rest.find(b"</FLASHDATA>")
                if end == -1:
                    continue
                elem = rest[:end]
                m_data = re.search(rb"<DATA[^>]*>([^<]+)</DATA>", elem)
                if not m_data:
                    continue
                m_ecm = re.search(
                    rb"<ENCRYPT-COMPRESS-METHOD[^>]*>\s*([0-9A-Fa-f]{2})\s*</ENCRYPT-COMPRESS-METHOD>", elem
                )
                ecm = int(m_ecm.group(1), 16) if m_ecm else None
                raw_bin = bytes.fromhex(re.sub(rb"\s+", b"", m_data.group(1)).decode("ascii"))
                found[fid] = (ecm, raw_bin)
            buf = data[-512:]
    return found


def _extract_p2_from_odx_path(path: Path, *, aes_key: bytes) -> tuple[str, str, list[tuple[int, bytes]]]:
    """Stream-extract Partition 2 sub-blocks from a standard Continental FPK_E ODX-F file."""
    # Read header portion up to <FLASHDATAS> (typically < 128 KB even in a 700 MB ODX).
    header_chunks: list[bytes] = []
    header_len = 0
    with path.open("rb") as fh:
        while header_len < 2 * 1024 * 1024:
            piece = fh.read(256 * 1024)
            if not piece:
                break
            header_chunks.append(piece)
            header_len += len(piece)
            if b"<FLASHDATAS>" in piece:
                break
    header = b"".join(header_chunks)
    meta = _parse_odx_header_for_p2(header)
    p2_ref = meta["p2_ref"]
    if p2_ref:
        wanted = {p2_ref}
        if meta["iv_refs"]:
            wanted.add(meta["iv_refs"][-1])
            wanted.add(meta["iv_refs"][0])
        blocks = _stream_find_odx_flashdata_by_ids(path, wanted)
        if p2_ref in blocks:
            fd_ecm, p2_raw = blocks[p2_ref]
            if p2_raw[:4] == b"ZZZZ":
                ver, sbs = _parse_swdl_zzzz_partition2(p2_raw, aes_key=aes_key)
                return path.name, ver or meta["version"], sbs
            iv = bytes(range(16))
            for iv_id in reversed(meta["iv_refs"]):
                if iv_id in blocks and len(blocks[iv_id][1]) == 16:
                    iv = blocks[iv_id][1]
                    break
            fmt = fd_ecm if fd_ecm is not None else meta["format"]
            sbs = _decrypt_p2_payload(p2_raw, iv, fmt=fmt, aes_key=aes_key)
            return path.name, meta["version"], sbs
    raise ValueError(tr("core.fpke_dataset.no_partition2_in_odx", filename=path.name))


def _extract_p2_from_odx_bytes(raw: bytes, *, filename: str, aes_key: bytes) -> tuple[str, str, list[tuple[int, bytes]]]:
    """Extract Partition 2 sub-blocks from an in-memory ODX XML buffer."""
    meta = _parse_odx_header_for_p2(raw)
    p2_ref = meta["p2_ref"]
    if p2_ref:
        def _find_mem(fid: str) -> tuple[int | None, bytes] | None:
            pat = re.compile(
                rf'<FLASHDATA\b[^>]*\bID="{re.escape(fid)}"[^>]*>(.*?)</FLASHDATA>'.encode("latin-1"),
                re.S,
            )
            m = pat.search(raw)
            if not m:
                return None
            elem = m.group(1)
            m_data = re.search(rb"<DATA[^>]*>([^<]+)</DATA>", elem)
            if not m_data:
                return None
            m_ecm = re.search(
                rb"<ENCRYPT-COMPRESS-METHOD[^>]*>\s*([0-9A-Fa-f]{2})\s*</ENCRYPT-COMPRESS-METHOD>", elem
            )
            ecm = int(m_ecm.group(1), 16) if m_ecm else None
            return ecm, bytes.fromhex(re.sub(rb"\s+", b"", m_data.group(1)).decode("ascii"))

        p2_hit = _find_mem(p2_ref)
        if p2_hit is not None:
            fd_ecm, p2_raw = p2_hit
            if p2_raw[:4] == b"ZZZZ":
                ver, sbs = _parse_swdl_zzzz_partition2(p2_raw, aes_key=aes_key)
                return filename, ver or meta["version"], sbs
            iv = bytes(range(16))
            for iv_id in reversed(meta["iv_refs"]):
                iv_hit = _find_mem(iv_id)
                if iv_hit is not None and len(iv_hit[1]) == 16:
                    iv = iv_hit[1]
                    break
            fmt = fd_ecm if fd_ecm is not None else meta["format"]
            sbs = _decrypt_p2_payload(p2_raw, iv, fmt=fmt, aes_key=aes_key)
            return filename, meta["version"], sbs
    # Fallback: scan for ZZZZ-wrapped Partition 2 block
    for m in re.finditer(rb"<DATA[^>]*>\s*([0-9A-Fa-f\s]+?)\s*</DATA>", raw):
        hx = re.sub(rb"\s+", b"", m.group(1))
        if hx[:8].upper() == b"5A5A5A5A":
            with contextlib.suppress(ValueError):
                blk = bytes.fromhex(hx.decode("ascii"))
                ver, sbs = _parse_swdl_zzzz_partition2(blk, aes_key=aes_key)
                return filename, ver, sbs
    raise ValueError(tr("core.fpke_dataset.no_partition2_in_odx", filename=filename))


def _donor_from_p2_subblocks(
    subblocks: list[tuple[int, bytes]],
    *,
    source_kind: str,
    label: str,
    version: str = "",
) -> dict[str, Any]:
    by_eid: dict[int, list[tuple[int, bytes]]] = {}
    carline_row: int | None = None
    part_hint = ""
    for rel, data in subblocks:
        eid = rel >> 8
        sub = rel & 0xFF
        if eid == 0x02 and sub <= 3 and len(data) >= 5:
            with contextlib.suppress(Exception):
                s = data.decode("ascii", errors="ignore").strip("\x00\xff ")
                if s:
                    part_hint = s[:16]
        if eid == 0x3B:
            if sub <= FPKE_EEL_3B_CARLINE_OFF < sub + len(data):
                carline_row = int(data[FPKE_EEL_3B_CARLINE_OFF - sub])
            continue
        if eid in FPKE_DATASET_FORBIDDEN_EEL_IDS:
            continue
        by_eid.setdefault(eid, []).append((sub, data))

    # Determine whether Partition 2 uses 8-slot (0x0E..0x1D) or 32-slot (0x0F..0x1E) tank records.
    e0e_max = max((sub + len(d) for sub, d in by_eid.get(0x0E, ())), default=0)
    e0f_max = max((sub + len(d) for sub, d in by_eid.get(0x0F, ())), default=0)
    e10_max = max((sub + len(d) for sub, d in by_eid.get(0x10, ())), default=0)
    if e0e_max == 248 and e0f_max <= 200:
        gen = "8slot"
        base_eid = 0x0E
    elif e0f_max == 248 and e10_max <= 200:
        gen = "32slot"
        base_eid = 0x0F
    else:
        raise ValueError(tr("core.fpke_dataset.unrecognized_p2_tank_layout"))

    tank_subblocks: dict[int, tuple[list[tuple[int, bytes]], list[tuple[int, bytes]]]] = {}
    for k in range(8):
        e_list = by_eid.get(base_eid + 2 * k, [])
        o_list = by_eid.get(base_eid + 2 * k + 1, [])
        if e_list or o_list:
            tank_subblocks[k] = (e_list, o_list)
    if gen == "32slot":
        for extra_k in range(24):
            e_list = by_eid.get(0xBC + 2 * extra_k, [])
            o_list = by_eid.get(0xBD + 2 * extra_k, [])
            if e_list or o_list:
                tank_subblocks[8 + extra_k] = (e_list, o_list)

    extra_subblocks = {eid: by_eid[eid] for eid in FPKE_DATASET_EXTRA_EEL_IDS if eid in by_eid}
    return {
        "source_kind": source_kind,
        "preset_id": None,
        "label": label,
        "part_number": part_hint,
        "version": version,
        "generation": gen,
        "carline_row": carline_row,
        "default_body_col": None,
        "default_tank_slot": None,
        "tank_subblocks": tank_subblocks,
        "tank_records": {},
        "extra_subblocks": extra_subblocks,
        "extra_records": {},
    }


def _donor_from_dflash(raw: bytes, *, label: str, cflash: bytes | None = None) -> dict[str, Any]:
    ds = analyze_fpke_dataset(raw, cflash)
    if not ds["supported"]:
        raise ValueError("; ".join(ds["reasons"]) or tr("core.fpke_dataset.reason_not_fpke_dflash"))
    lay = fpke_eel_layout(cflash, raw)
    tank_records: dict[int, tuple[bytes, bytes]] = {}
    for k, (e_id, o_id) in enumerate(ds["layout"]["tank_pairs"]):
        er = _read_rec_opt(lay, raw, e_id)
        or_ = _read_rec_opt(lay, raw, o_id)
        if er is not None and or_ is not None:
            tank_records[k] = (er, or_)
    extra_records: dict[int, bytes] = {}
    for eid in FPKE_DATASET_EXTRA_EEL_IDS:
        r = _read_rec_opt(lay, raw, eid)
        if r is not None:
            extra_records[eid] = r
    return {
        "source_kind": "dflash",
        "preset_id": ds.get("matched_preset_id"),
        "label": label,
        "part_number": "",
        "generation": ds["generation"],
        "carline_row": ds.get("carline_row"),
        "default_body_col": ds.get("body_col"),
        "default_tank_slot": ds.get("active_tank_slot"),
        "tank_subblocks": {},
        "tank_records": tank_records,
        "extra_subblocks": {},
        "extra_records": extra_records,
    }


def load_fpke_dataset_source(
    source: Path | str | bytes,
    *,
    filename: str = "",
    cflash: bytes | None = None,
) -> dict[str, Any]:
    """Load a donor FPK_E dataset from a 64 KiB `DFlash.bin`, SWDL `Data_2.bin` (`ZZZZ`), or `.odx` file."""
    aes_key = FPKE_FBL_AES_KEY
    if cflash is not None and len(cflash) >= FPKE_CFLASH_FBL_AESKEY_OFFSET + 16:
        cand_key = cflash[FPKE_CFLASH_FBL_AESKEY_OFFSET : FPKE_CFLASH_FBL_AESKEY_OFFSET + 16]
        if any(cand_key) and cand_key != b"\xff" * 16:
            aes_key = bytes(cand_key)

    if isinstance(source, (str, Path)):
        path = Path(source)
        label = filename or path.name
        if not path.is_file():
            raise FileNotFoundError(str(path))
        size = path.stat().st_size
        head = b""
        with path.open("rb") as fh:
            head = fh.read(256)
        if size == FPKE_DFLASH_SIZE and head[:4] != b"ZZZZ" and b"<ODX" not in head and b"<?xml" not in head:
            raw = path.read_bytes()
            if is_fpke_dflash(raw):
                return _donor_from_dflash(raw, label=label, cflash=cflash)
        if head[:4] == b"ZZZZ":
            raw = path.read_bytes()
            ver, sbs = _parse_swdl_zzzz_partition2(raw, aes_key=aes_key)
            return _donor_from_p2_subblocks(sbs, source_kind="data2", label=label, version=ver)
        if path.suffix.lower() in (".odx", ".odx-f", ".xml") or b"<ODX" in head or b"<?xml" in head:
            odx_label, ver, sbs = _extract_p2_from_odx_path(path, aes_key=aes_key)
            return _donor_from_p2_subblocks(sbs, source_kind="odx", label=odx_label, version=ver)
        raise ValueError(tr("core.fpke_dataset.unsupported_donor_file", filename=label))

    raw = bytes(source)
    label = filename or "buffer"
    if len(raw) == FPKE_DFLASH_SIZE and is_fpke_dflash(raw):
        return _donor_from_dflash(raw, label=label, cflash=cflash)
    if raw[:4] == b"ZZZZ":
        ver, sbs = _parse_swdl_zzzz_partition2(raw, aes_key=aes_key)
        return _donor_from_p2_subblocks(sbs, source_kind="data2", label=label, version=ver)
    # Small in-memory ODX XML buffer
    if b"<DATA" in raw:
        odx_label, ver, sbs = _extract_p2_from_odx_bytes(raw, filename=label, aes_key=aes_key)
        return _donor_from_p2_subblocks(sbs, source_kind="odx", label=odx_label, version=ver)
    raise ValueError(tr("core.fpke_dataset.unsupported_donor_file", filename=label))


def _patch_record_subblocks(base_rec: bytes, subblocks: list[tuple[int, bytes]]) -> bytes:
    """Apply Partition 2 sub-block byte slices onto an existing EEL record, preserving header and untouched gaps."""
    buf = bytearray(base_rec)
    size = len(buf)
    for sub_off, data in subblocks:
        if sub_off < 2:
            raise ValueError(f"Sub-block offset {sub_off} touches FEE 2-byte length header")
        if sub_off + len(data) > size:
            raise ValueError(f"Sub-block [{sub_off}:{sub_off + len(data)}] exceeds EEL record size {size}")
        buf[sub_off : sub_off + len(data)] = data
    struct.pack_into("<H", buf, 0, size)
    return bytes(buf)


def apply_fpke_dataset_edits(
    dflash: bytes,
    *,
    cflash: bytes | None = None,
    carline_row: int | None = None,
    body_col: int | None = None,
    active_tank_slot: int | None = None,
    tank_slot_edits: dict[int, dict[str, Any]] | None = None,
    donor: dict[str, Any] | None = None,
    import_family: bool = True,
    import_tanks: bool = True,
    import_extra_params: bool = False,
    auto_fix_coding: bool = True,
) -> tuple[bytes, dict[str, Any]]:
    """Apply verified vehicle family, Long Coding Byte 2, fuel tank calibration, or donor dataset edits.

    Returns `(updated_dflash_bytes, change_report)`.
    Guarantees that `FPKE_DATASET_FORBIDDEN_EEL_IDS` (immo/CP/odometer/`0x44`) are never modified.
    """
    before = analyze_fpke_dataset(dflash, cflash)
    if not before["supported"]:
        raise ValueError("; ".join(before["reasons"]) or tr("core.fpke_dataset.reason_not_fpke_dflash"))

    layout = before["layout"]
    gen = layout["generation"]
    rom_table = layout["rom_table"]
    tank_pairs = layout["tank_pairs"]
    lay = fpke_eel_layout(cflash, dflash)

    # Working record cache: start from current DFlash records and mutate cleanly.
    staged: dict[int, bytes] = {}
    notes: list[str] = []

    def get_rec(eid: int) -> bytes:
        if eid in staged:
            return staged[eid]
        rec = _read_rec_opt(lay, dflash, eid)
        if rec is None:
            raise KeyError(f"EEL 0x{eid:02X} not found in target DataFlash")
        return rec

    def set_rec(eid: int, raw: bytes) -> None:
        if eid in FPKE_DATASET_FORBIDDEN_EEL_IDS:
            raise ValueError(tr("core.fpke_dataset.forbidden_eel_write", eid=f"0x{eid:02X}"))
        staged[eid] = raw

    # 1) Apply donor / factory preset if provided.
    donor_carline: int | None = None
    if donor is not None:
        if import_tanks:
            if not layout["tank_supported"]:
                raise ValueError(tr("core.fpke_dataset.reason_tank_layout_unverified"))
            t_sbs = donor.get("tank_subblocks") or {}
            t_recs = donor.get("tank_records") or {}
            imported_slots: list[int] = []
            for k, (e_id, o_id) in enumerate(tank_pairs):
                if k in t_recs:
                    d_even, d_odd = t_recs[k]
                    if len(d_even) == FPKE_TANK_EVEN_SIZE and len(d_odd) == FPKE_TANK_ODD_SIZE:
                        set_rec(e_id, struct.pack("<H", FPKE_TANK_EVEN_SIZE) + d_even[2:])
                        set_rec(o_id, struct.pack("<H", FPKE_TANK_ODD_SIZE) + d_odd[2:])
                        imported_slots.append(k)
                elif k in t_sbs:
                    e_list, o_list = t_sbs[k]
                    if e_list:
                        set_rec(e_id, _patch_record_subblocks(get_rec(e_id), e_list))
                    if o_list:
                        set_rec(o_id, _patch_record_subblocks(get_rec(o_id), o_list))
                    imported_slots.append(k)
            if imported_slots:
                notes.append(
                    tr(
                        "core.fpke_dataset.note_imported_tanks",
                        count=len(imported_slots),
                        source=donor.get("label") or "donor",
                    )
                )

        if import_family and donor.get("carline_row") is not None:
            donor_carline = int(donor["carline_row"])

        if import_extra_params:
            donor_gen = donor.get("generation")
            if donor_gen and donor_gen != gen:
                raise ValueError(
                    tr(
                        "core.fpke_dataset.extra_params_generation_mismatch",
                        donor_gen=donor_gen,
                        target_gen=gen,
                    )
                )
            e_sbs = donor.get("extra_subblocks") or {}
            e_recs = donor.get("extra_records") or {}
            copied_extra: list[str] = []
            for eid in FPKE_DATASET_EXTRA_EEL_IDS:
                if eid not in lay["ids"]:
                    continue
                target_rec = _read_rec_opt(lay, dflash, eid)
                if target_rec is None:
                    continue
                if eid in e_recs:
                    src_r = e_recs[eid]
                    if len(src_r) != len(target_rec):
                        continue
                    patched = bytearray(src_r)
                    if eid == 0x3A:
                        _recompute_eel_3a_crc(patched)
                    set_rec(eid, bytes(patched))
                    copied_extra.append(f"0x{eid:02X}")
                elif eid in e_sbs:
                    patched = bytearray(_patch_record_subblocks(target_rec, e_sbs[eid]))
                    if eid == 0x3A:
                        _recompute_eel_3a_crc(patched)
                    set_rec(eid, bytes(patched))
                    copied_extra.append(f"0x{eid:02X}")
            if copied_extra:
                notes.append(
                    tr("core.fpke_dataset.note_imported_extra", records=", ".join(copied_extra))
                )

    # 2) Apply manual tank slot edits (overrides donor if both supplied).
    if tank_slot_edits:
        if not layout["tank_supported"]:
            raise ValueError(tr("core.fpke_dataset.reason_tank_layout_unverified"))
        for slot_k, slot_data in sorted(tank_slot_edits.items()):
            if not (0 <= slot_k < len(tank_pairs)):
                raise ValueError(tr("core.fpke_dataset.invalid_tank_slot", slot=slot_k, max_slot=len(tank_pairs) - 1))
            e_id, o_id = tank_pairs[slot_k]
            new_e, new_o = encode_fpke_tank_slot(get_rec(e_id), get_rec(o_id), slot_data)
            set_rec(e_id, new_e)
            set_rec(o_id, new_o)

    # 3) Apply vehicle family (carline row) & Long Coding Byte 2 (body derivative + active tank slot).
    effective_carline = carline_row if carline_row is not None else donor_carline
    want_family_or_coding = (
        effective_carline is not None or body_col is not None or active_tank_slot is not None
    )
    if want_family_or_coding:
        if not layout["family_supported"] or rom_table is None:
            raise ValueError(tr("core.fpke_dataset.reason_family_unsupported"))
        tbl = rom_table["table"]
        max_row = len(tbl) - 1
        max_col = len(tbl[0]) - 1

        final_row = int(effective_carline) if effective_carline is not None else int(before["carline_row"])
        if not (0 <= final_row <= max_row):
            raise ValueError(tr("core.fpke_dataset.invalid_carline_row", row=final_row, max_row=max_row))

        final_col = int(body_col) if body_col is not None else int(before["body_col"])
        if not (0 <= final_col <= max_col):
            raise ValueError(tr("core.fpke_dataset.invalid_body_col", col=final_col, max_col=max_col))

        if tbl[final_row][final_col] == 0xFF:
            if body_col is None and auto_fix_coding:
                valid_cols = [c for c, v in enumerate(tbl[final_row]) if v != 0xFF]
                if not valid_cols:
                    raise ValueError(tr("core.fpke_dataset.no_valid_derivatives_for_row", row=final_row))
                pref = donor.get("default_body_col") if donor else None
                final_col = int(pref) if (pref is not None and int(pref) in valid_cols) else valid_cols[0]
                notes.append(
                    tr(
                        "core.fpke_dataset.note_auto_adjusted_body_col",
                        old_col=before["body_col"],
                        new_col=final_col,
                        car_id=f"0x{tbl[final_row][final_col]:02X}",
                    )
                )
            else:
                raise ValueError(
                    tr(
                        "core.fpke_dataset.invalid_carline_derivative_combo",
                        row=final_row,
                        col=final_col,
                    )
                )

        max_slot = len(tank_pairs) - 1 if tank_pairs else 7
        final_slot = int(active_tank_slot) if active_tank_slot is not None else int(before["active_tank_slot"])
        if not (0 <= final_slot <= max_slot):
            raise ValueError(tr("core.fpke_dataset.invalid_tank_slot", slot=final_slot, max_slot=max_slot))

        # Write EEL 0x3B +0x35 (carline row) if changed.
        rec3b = bytearray(get_rec(0x3B))
        if rec3b[FPKE_EEL_3B_CARLINE_OFF] != final_row:
            rec3b[FPKE_EEL_3B_CARLINE_OFF] = final_row
            struct.pack_into("<H", rec3b, 0, len(rec3b))
            set_rec(0x3B, bytes(rec3b))

        # Write EEL 0x30 Long Coding Byte 2 (and Byte 18 on 32-slot) + recalculate CRC-16.
        rec30 = bytearray(get_rec(0x30))
        b2_off = FPKE_EEL_30_CODING_OFF + 2
        old_b2 = rec30[b2_off]
        bit7 = old_b2 & 0x80
        if gen == "32slot":
            b18_off = FPKE_EEL_30_CODING_OFF + 18
            old_b18 = rec30[b18_off]
            if final_slot < 8:
                new_b2 = bit7 | ((final_col & 0x0F) << 3) | (final_slot & 0x07)
                new_b18 = old_b18 & 0xE0
            else:
                new_b2 = bit7 | ((final_col & 0x0F) << 3) | (old_b2 & 0x07)
                new_b18 = (old_b18 & 0xE0) | (final_slot & 0x1F)
            if new_b2 != old_b2 or new_b18 != old_b18:
                rec30[b2_off] = new_b2
                rec30[b18_off] = new_b18
                _recompute_eel_30_crc(rec30)
                set_rec(0x30, bytes(rec30))
        else:
            new_b2 = bit7 | ((final_col & 0x0F) << 3) | (final_slot & 0x07)
            if new_b2 != old_b2:
                rec30[b2_off] = new_b2
                _recompute_eel_30_crc(rec30)
                set_rec(0x30, bytes(rec30))

        # Ensure EEL 0x3A[0x2D] tank-slot bitmask allows final_slot on 8-slot FPK_E (and recalculate CRC-16).
        if gen == "8slot" and 0x3A in lay["ids"]:
            rec3a_cur = get_rec(0x3A)
            if len(rec3a_cur) == 84:
                cur_mask = rec3a_cur[FPKE_EEL_3A_TANK_MASK_OFF]
                if (cur_mask & (1 << final_slot)) == 0:
                    rec3a_buf = bytearray(rec3a_cur)
                    rec3a_buf[FPKE_EEL_3A_TANK_MASK_OFF] = cur_mask | (1 << final_slot)
                    _recompute_eel_3a_crc(rec3a_buf)
                    set_rec(0x3A, bytes(rec3a_buf))
                    notes.append(
                        tr(
                            "core.fpke_dataset.note_enabled_tank_slot_mask",
                            slot=final_slot,
                            mask=f"0x{rec3a_buf[FPKE_EEL_3A_TANK_MASK_OFF]:02X}",
                        )
                    )

    # Filter out no-op updates & double-check forbidden blocklist before writing.
    updates: dict[int, bytes] = {}
    for eid, new_raw in staged.items():
        if eid in FPKE_DATASET_FORBIDDEN_EEL_IDS:
            raise ValueError(tr("core.fpke_dataset.forbidden_eel_write", eid=f"0x{eid:02X}"))
        cur_raw = _read_rec_opt(lay, dflash, eid)
        if cur_raw != new_raw:
            updates[eid] = new_raw

    if not updates:
        return bytes(dflash), {
            "changed": False,
            "changed_eel_ids": [],
            "notes": notes,
            "before": before,
            "after": before,
        }

    new_dflash = eel_append_records(dflash, updates, cflash, layout=lay)
    after = analyze_fpke_dataset(new_dflash, cflash)
    return new_dflash, {
        "changed": True,
        "changed_eel_ids": sorted(updates.keys()),
        "notes": notes,
        "before": before,
        "after": after,
    }


def format_fpke_dataset_report(info: dict[str, Any]) -> str:
    """Format a compact human-readable text summary of FPK_E dataset / vehicle family / fuel tank tables."""
    if not info.get("supported"):
        reasons = info.get("reasons") or []
        return tr("core.fpke_dataset.report_unsupported", reasons="; ".join(reasons) or "—")

    lines = [
        tr("core.fpke_dataset.report_header", gen=info.get("generation") or "—"),
        f"  {tr('core.fpke_dataset.label_carline')}: {info.get('carline_label', '—')}",
        f"  {tr('core.fpke_dataset.label_body')}: {info.get('body_label', '—')}",
        f"  {tr('core.fpke_dataset.label_active_slot')}: #{info.get('active_tank_slot')} "
        f"(Coding Byte 2 = 0x{info.get('coding_byte2', 0):02X})",
    ]
    if info.get("matched_preset_id"):
        lines.append(f"  {tr('core.fpke_dataset.label_preset')}: {info['matched_preset_id']}")
    lines.append("")
    lines.append(tr("core.fpke_dataset.report_tanks_header"))
    for s in info.get("slots") or []:
        mark = "*" if s.get("is_active") else " "
        if not s.get("populated"):
            lines.append(f"  {mark} Slot {s['slot']} (0x{s['even_eel_id']:02X}/0x{s['odd_eel_id']:02X}): empty")
            continue
        lines.append(
            f"  {mark} Slot {s['slot']} (0x{s['even_eel_id']:02X}/0x{s['odd_eel_id']:02X}): "
            f"max={s['max_volume_l']:.1f} L, full={s['full_threshold_l']:.1f} L, "
            f"reserve={s['reserve_warning_l']:.1f} L, sensors={s['active_sensor_count']}"
        )
    return "\n".join(lines)


def clone_tank_slot_data(slot_data: dict[str, Any]) -> dict[str, Any]:
    """Deep-copy a parsed fuel tank slot dictionary for safe interactive editing."""
    return copy.deepcopy(slot_data)
