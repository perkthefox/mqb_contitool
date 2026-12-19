"""Unit, donor-import, safety, CLI, and headless PySide6 GUI tests for FPK_E Dataset & Fuel Tank Calibration."""

from __future__ import annotations

import json
import os
import struct
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest  # noqa: E402
from PySide6.QtGui import QImage  # noqa: E402
from PySide6.QtWidgets import QApplication, QCheckBox, QComboBox, QPushButton  # noqa: E402

from contitool.cli.main import main as cli_main  # noqa: E402
from contitool.core.fpke import (  # noqa: E402
    EEL_1703_IDS,
    EEL_83A_IDS,
    EEL_MARK,
    FPKE_DFLASH_SIZE,
    aes128_cbc_encrypt,
    eel_append_records,
    eel_cs24,
    eel_read_record_any,
    fpke_crc16_ccitt,
    fpke_eel_layout,
    summarize_fpke_dflash_changes,
)
from contitool.core.fpke_dataset import (  # noqa: E402
    FPKE_DATASET_FORBIDDEN_EEL_IDS,
    FPKE_EEL_30_CODING_OFF,
    FPKE_EEL_30_CRC_OFF,
    FPKE_EEL_30_SIZE,
    FPKE_EEL_3A_TANK_MASK_OFF,
    FPKE_EEL_3B_CARLINE_OFF,
    FPKE_EEL_3B_SIZE,
    FPKE_FBL_AES_KEY,
    FPKE_TANK_EVEN_SIZE,
    FPKE_TANK_ODD_SIZE,
    FPKE_TANK_VOLUME_ZERO_OFFSET,
    aes128_cbc_decrypt,
    analyze_fpke_dataset,
    apply_fpke_dataset_edits,
    detect_fpke_dataset_layout,
    encode_fpke_tank_slot,
    extract_fpke_rom_derivative_table,
    format_fpke_dataset_report,
    list_fpke_dataset_presets,
    load_fpke_dataset_preset,
    load_fpke_dataset_source,
    parse_fpke_tank_slot,
)
from contitool.core.fpke_dataset_presets import (  # noqa: E402
    ROM_TABLE_8SLOT_HEX,
    ROM_TABLE_32SLOT_HEX,
)
from contitool.gui.connection import CanConnection  # noqa: E402
from contitool.gui.dialogs.fpke_dataset import FpkeFuelTankDialog  # noqa: E402
from contitool.gui.screens.fpke import FpkeScreen  # noqa: E402
from contitool.gui.screens.kombi import KombiScreen  # noqa: E402
from contitool.gui.worker import OperationRunner  # noqa: E402
from contitool.i18n import set_lang  # noqa: E402


def _make_tank_pair(
    *,
    max_vol_l: float = 54.0,
    full_l: float = 51.0,
    reserve_l: float = 4.0,
    range_dead_l: float = 3.2,
    two_sensors: bool = False,
) -> tuple[bytes, bytes]:
    even = bytearray(FPKE_TANK_EVEN_SIZE)
    struct.pack_into("<H", even, 0, FPKE_TANK_EVEN_SIZE)
    # Sensor 1: 60..310 ohm -> max_vol..-4.0 L
    for i in range(10):
        ohm = 60 + i * 28
        lit = round(max_vol_l * (1.0 - i / 8.0), 1) if i < 9 else -4.0
        raw_y = int(round(lit * 10.0)) + FPKE_TANK_VOLUME_ZERO_OFFSET
        struct.pack_into("<H", even, 2 + 2 * i, ohm)
        struct.pack_into("<H", even, 2 + 20 + 2 * i, raw_y)
    # Sensors 2..4 default to 0 ohm / 128 (0.0 L)
    for s in range(1, 4):
        for i in range(10):
            if s == 1 and two_sensors:
                struct.pack_into("<H", even, 2 + s * 40 + 2 * i, 45 + i * 25)
                struct.pack_into("<H", even, 2 + s * 40 + 20 + 2 * i, 128 + (9 - i) * 30)
            else:
                struct.pack_into("<H", even, 2 + s * 40 + 20 + 2 * i, FPKE_TANK_VOLUME_ZERO_OFFSET)
    # Put distinctive sentinel bytes in auxiliary damping tail to verify lossless round-trip
    even[2 + 0xB4 : 2 + 0xBC] = bytes([0x9D, 0x36, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66])

    odd = bytearray(FPKE_TANK_ODD_SIZE)
    struct.pack_into("<H", odd, 0, FPKE_TANK_ODD_SIZE)
    for i in range(8):
        raw_bar = int(round((max_vol_l * (i + 1) / 8.0) * 8.0))
        struct.pack_into("<HH", odd, 2 + 4 * i, raw_bar, raw_bar)
        odd[2 + 0x28 + 2 * i] = 24
        odd[2 + 0x28 + 2 * i + 1] = 24
    struct.pack_into("<H", odd, 2 + 0x3C, int(round(max_vol_l * 10.0)))
    struct.pack_into("<H", odd, 2 + 0x3E, int(round(full_l * 10.0)))
    odd[2 + 0x40 : 2 + 0x46] = bytes([9, 40, 161, 95, 95, 20])
    for i, frac in enumerate((0.0, 0.06, 0.17, 0.30, 0.55, 0.80, 1.0, 1.05, 1.05, 1.05)):
        struct.pack_into("<H", odd, 2 + 0x46 + 2 * i, int(round(max_vol_l * frac * 10.0)))
    odd[2 + 0x5A] = int(round(range_dead_l * 10.0))
    odd[2 + 0x5B] = int(round(reserve_l * 10.0))
    odd[2 + 0x5C : 2 + 0x62] = bytes([100, 10, 3, 255, 246, 255])
    for i, y_raw in enumerate((125, 125, 250, 375, 625, 875, 1125, 1125, 1125, 1125)):
        struct.pack_into("<H", odd, 2 + 0x62 + 2 * i, y_raw)
    odd[2 + 0xBE : 2 + 0xC4] = bytes([0x28, 0x28, 0x3C, 0x3C, 0x28, 0x28])
    odd[198:200] = b"\xff\xff"
    return bytes(even), bytes(odd)


def _make_eel_30(*, body_col: int = 4, tank_slot: int = 0, byte18: int = 0, bad_crc: bool = False) -> bytes:
    rec = bytearray(FPKE_EEL_30_SIZE)
    struct.pack_into("<H", rec, 0, FPKE_EEL_30_SIZE)
    rec[2:11] = bytes.fromhex("2107080000862c18f1")
    coding = bytearray(20)
    coding[0] = 0x05
    coding[1] = 0xA4
    coding[2] = ((body_col & 0x0F) << 3) | (tank_slot & 0x07)
    coding[18] = byte18
    rec[FPKE_EEL_30_CODING_OFF : FPKE_EEL_30_CODING_OFF + 20] = coding
    crc = fpke_crc16_ccitt(bytes(rec[2:FPKE_EEL_30_CRC_OFF]))
    if bad_crc:
        crc ^= 0xFFFF
    struct.pack_into(">H", rec, FPKE_EEL_30_CRC_OFF, crc)
    rec[43] = 0xFF
    return bytes(rec)


def _make_eel_3a(*, size: int = 84, tank_mask: int = 0xFF) -> bytes:
    rec = bytearray(b"\x00" * size)
    struct.pack_into("<H", rec, 0, size)
    if size == 84:
        rec[FPKE_EEL_3A_TANK_MASK_OFF] = tank_mask
        rec[0x45] = 0x0A
    crc = fpke_crc16_ccitt(bytes(rec[2:-2]))
    struct.pack_into(">H", rec, size - 2, crc)
    return bytes(rec)


def _make_eel_3b(carline_row: int = 6, *, size: int = FPKE_EEL_3B_SIZE) -> bytes:
    rec = bytearray(b"\xff" * size)
    struct.pack_into("<H", rec, 0, size)
    rec[FPKE_EEL_3B_CARLINE_OFF] = carline_row
    return bytes(rec)


def _build_synthetic_dataset_dflash(
    *,
    generation: str = "8slot",
    carline_row: int = 6,
    body_col: int = 4,
    tank_slot: int = 0,
    byte18: int = 0,
    tank_mask: int = 0x07,
    bad_30_crc: bool = False,
    part_number: bytes | None = None,
    vehicle_platform: bytes | None = None,
    eel3b_size: int | None = None,
    include_slot29_and_31: bool = False,
) -> bytes:
    """Build a valid 64 KiB FPK_E DataFlash with complete EEL pool including dataset + protected immo/0x44 records."""
    df = bytearray(b"\xff" * FPKE_DFLASH_SIZE)
    # Prepare 28 virtual blocks: VB 0 active head, VB 1..27 prepared (clean blank for rollovers)
    for vb in range(28):
        base = vb * 0x800
        if vb == 0:
            struct.pack_into("<5I", df, base, 0xFFFFFFFF, EEL_MARK, EEL_MARK, EEL_MARK, eel_cs24(1))
            struct.pack_into("<I", df, base + 0x14, eel_cs24(0x7FC))
        else:
            struct.pack_into("<5I", df, base, 0xFFFFFFFF, EEL_MARK, 0xFFFFFFFF, 0xFFFFFFFF, eel_cs24(1))

    ids_map = dict(EEL_1703_IDS if generation == "8slot" else EEL_83A_IDS)
    if eel3b_size is not None:
        ids_map[0x3B] = eel3b_size
    if include_slot29_and_31 and generation == "32slot":
        ids_map[0xEB] = 201  # real Audi 83A Slot #31 odd record length
    lay = {"vb": 0x800, "n_vb": 28, "base": 0x0000, "threshold": 8, "ids": ids_map}

    updates: dict[int, bytes] = {}
    # Protected records that must NEVER change
    r44 = bytearray(b"\xff" * ids_map[0x44])
    struct.pack_into("<H", r44, 0, len(r44))
    r44[10:14] = b"1711" if generation == "8slot" else b"6170"
    updates[0x44] = bytes(r44)

    r68 = bytearray(b"\xaa" * ids_map[0x68])
    struct.pack_into("<H", r68, 0, len(r68))
    updates[0x68] = bytes(r68)

    r63 = bytearray(b"\x55" * ids_map[0x63])
    struct.pack_into("<H", r63, 0, len(r63))
    pn_bytes = part_number if part_number is not None else (b"5E0920790A 1711" if generation == "8slot" else b"83A920700E 6170")
    r63[2 : 2 + len(pn_bytes)] = pn_bytes
    updates[0x63] = bytes(r63)

    if vehicle_platform is not None and 0x02 in ids_map:
        r02 = bytearray(b"\xff" * ids_map[0x02])
        struct.pack_into("<H", r02, 0, len(r02))
        r02[2 : 2 + len(vehicle_platform)] = vehicle_platform
        updates[0x02] = bytes(r02)

    # Extra dataset records
    for eid in (0x20, 0x22, 0x3C, 0x3D):
        b = bytearray(b"\x10" * ids_map[eid])
        struct.pack_into("<H", b, 0, len(b))
        updates[eid] = bytes(b)

    updates[0x30] = _make_eel_30(body_col=body_col, tank_slot=tank_slot, byte18=byte18, bad_crc=bad_30_crc)
    updates[0x3A] = _make_eel_3a(size=ids_map[0x3A], tank_mask=tank_mask)
    updates[0x3B] = _make_eel_3b(carline_row=carline_row, size=ids_map[0x3B])

    # 8 primary tank pairs (plus extended pairs on 32-slot when requested)
    base_eid = 0x0E if generation == "8slot" else 0x0F
    if generation == "32slot":
        r0e = bytearray(b"\xff" * ids_map[0x0E])
        struct.pack_into("<H", r0e, 0, len(r0e))
        updates[0x0E] = bytes(r0e)
    for k in range(8):
        if k == 0:
            ev, od = _make_tank_pair(max_vol_l=54.0, full_l=51.0, two_sensors=True)
        elif k == 1:
            ev, od = _make_tank_pair(max_vol_l=48.5, full_l=45.0, two_sensors=False)
        else:
            ev = struct.pack("<H", FPKE_TANK_EVEN_SIZE) + b"\x00" * (FPKE_TANK_EVEN_SIZE - 2)
            od = struct.pack("<H", FPKE_TANK_ODD_SIZE) + b"\x00" * (FPKE_TANK_ODD_SIZE - 2)
        updates[base_eid + 2 * k] = ev
        updates[base_eid + 2 * k + 1] = od
    if include_slot29_and_31 and generation == "32slot":
        for extra_k in range(24):
            e_id = 0xBC + 2 * extra_k
            o_id = 0xBD + 2 * extra_k
            o_len = ids_map[o_id]
            updates[e_id] = struct.pack("<H", FPKE_TANK_EVEN_SIZE) + b"\x00" * (FPKE_TANK_EVEN_SIZE - 2)
            updates[o_id] = struct.pack("<H", o_len) + b"\x00" * (o_len - 2)

    return eel_append_records(bytes(df), updates, layout=lay)


def _build_synthetic_cflash(generation: str = "8slot") -> bytes:
    """Build a minimal 2 MiB synthetic CFlash containing the FEE table + UTF-16LE CONTINENTAL + ROM_TABLE."""
    cf = bytearray(b"\xff" * 0x200000)
    marker = "CONTINENTAL\x00".encode("utf-16-le")
    pos = 0x190000
    tbl_off = pos + len(marker)
    if generation == "8slot":
        pat_e = struct.pack("<8H", *[((0x0E + 2 * k) << 8) | 2 for k in range(8)])
        pat_o = struct.pack("<8H", *[((0x0F + 2 * k) << 8) | 2 for k in range(8)])
        cf[pos - 32 : pos - 16] = pat_e
        cf[pos - 16 : pos] = pat_o
        rt = bytes.fromhex(ROM_TABLE_8SLOT_HEX)
        # Embed real 1703-style RH850 code sequence (`cmp 15, r1; mulhi 14, r1, r1; mov tbl_off, r14`)
        code_off = 0xD0000
        cf[code_off : code_off + 12] = struct.pack("<HHHHI", 0x0A6F, 0x0EE1, 14, 0x062E, tbl_off)
    else:
        even_ids = [0x0F + 2 * k for k in range(8)] + [0xBC + 2 * k for k in range(24)]
        odd_ids = [0x10 + 2 * k for k in range(8)] + [0xBD + 2 * k for k in range(24)]
        cf[pos - 128 : pos - 64] = struct.pack("<32H", *[(e << 8) | 2 for e in even_ids])
        cf[pos - 64 : pos] = struct.pack("<32H", *[(o << 8) | 2 for o in odd_ids])
        rt = bytes.fromhex(ROM_TABLE_32SLOT_HEX)
        # Embed real 83A-style RH850 code sequence (`addi -29, r1, r0; shl 4, r1; mov tbl_off, r13`)
        code_off = 0xD0000
        cf[code_off : code_off + 12] = struct.pack("<HHHHI", 0x0601, 0x10000 - 29, 0x0AC4, 0x062D, tbl_off)
    cf[pos : pos + len(marker)] = marker
    cf[tbl_off : tbl_off + len(rt)] = rt
    return bytes(cf)


def _build_p2_subblock_stream(carline_row: int, max_vol_l: float) -> bytes:
    ev, od = _make_tank_pair(max_vol_l=max_vol_l, full_l=max_vol_l - 2.0, two_sensors=True)
    items = [
        ((0x0E << 8) | 2, ev[2:]),
        ((0x0F << 8) | 2, od[2:198]),
        ((0x3B << 8) | FPKE_EEL_3B_CARLINE_OFF, bytes([carline_row])),
    ]
    out = bytearray()
    for rel, data in items:
        hdr = bytearray(struct.pack("<BBHIII", 0x09, 2, 0, rel, 0xF11EF11E, len(data)))
        chk = (-sum(struct.unpack_from("<8H", hdr, 0))) & 0xFFFF
        struct.pack_into("<H", hdr, 2, chk)
        out.extend(hdr)
        out.extend(data)
    end_hdr = bytearray(struct.pack("<BBHIII", 0xFF, 2, 0, 0, 0, 0))
    struct.pack_into("<H", end_hdr, 2, (-sum(struct.unpack_from("<8H", end_hdr, 0))) & 0xFFFF)
    out.extend(end_hdr)
    # Pad to 16-byte AES block boundary
    rem = len(out) % 16
    if rem:
        out.extend(b"\x00" * (16 - rem))
    return bytes(out)


def _build_synthetic_data2_bin(carline_row: int = 7, max_vol_l: float = 60.0) -> bytes:
    iv = bytes(range(16))
    stream = _build_p2_subblock_stream(carline_row, max_vol_l)
    cipher = aes128_cbc_encrypt(FPKE_FBL_AES_KEY, iv, stream)
    rec_struct = struct.Struct(">4sII4sIIIIIIII")
    hdr_len = 0x20 + 2 * (rec_struct.size + 0x80)
    iv_off = hdr_len
    p2_off = iv_off + 16
    out = bytearray()
    out.extend(struct.pack(">4sIII", b"ZZZZ", hdr_len, 3, 2))
    out.extend(b"\x00" * 16)
    out.extend(rec_struct.pack(b"ZZZZ", 0, 0xF0 << 24, b"1703", 0x00, 16, 16, 0, iv_off, 16, 0, 0x80))
    out.extend(b"\x00" * 0x80)
    out.extend(rec_struct.pack(b"ZZZZ", 1, 2, b"1703", 0x1A, len(stream), len(cipher), 0, p2_off, len(cipher), 0, 0x80))
    out.extend(b"\x00" * 0x80)
    out.extend(iv)
    out.extend(cipher)
    out.extend(bytes.fromhex("a5a5a5a500000001"))
    return bytes(out)


def _build_synthetic_odx(carline_row: int = 4, max_vol_l: float = 66.0) -> bytes:
    iv = bytes(range(16))
    stream = _build_p2_subblock_stream(carline_row, max_vol_l)
    cipher = aes128_cbc_encrypt(FPKE_FBL_AES_KEY, iv, stream)
    xml = f"""<?xml version="1.0" encoding="UTF-8"?>
<ODX MODEL-VERSION="2.0.1">
  <FLASH>
    <ECU-MEMS><ECU-MEM><MEM><DATABLOCKS>
      <DATABLOCK ID="DB_IV">
        <FLASHDATA-REF ID-REF="FD_IV"/>
        <SDGS><SDG><SD SI="LOGICAL-BLOCK-INDEX">F0</SD></SDG></SDGS>
      </DATABLOCK>
      <DATABLOCK ID="DB_P2">
        <FLASHDATA-REF ID-REF="FD_P2"/>
        <SDGS><SDG><SD SI="LOGICAL-BLOCK-INDEX">02</SD></SDG></SDGS>
      </DATABLOCK>
    </DATABLOCKS>
    <FLASHDATAS>
      <FLASHDATA ID="FD_IV"><DATA>{iv.hex().upper()}</DATA></FLASHDATA>
      <FLASHDATA ID="FD_P2">
        <ENCRYPT-COMPRESS-METHOD>1A</ENCRYPT-COMPRESS-METHOD>
        <DATA>{cipher.hex().upper()}</DATA>
      </FLASHDATA>
    </FLASHDATAS>
    </MEM></ECU-MEM></ECU-MEMS>
  </FLASH>
</ODX>
"""
    return xml.encode("utf-8")


# ────────────────────────────── Core & Safety Tests ──────────────────────────────


def test_aes128_cbc_decrypt_roundtrip() -> None:
    iv = bytes(range(16))
    pt = bytes(range(48))
    ct = aes128_cbc_encrypt(FPKE_FBL_AES_KEY, iv, pt)
    assert aes128_cbc_decrypt(FPKE_FBL_AES_KEY, iv, ct) == pt


def test_extract_rom_table_from_synthetic_cflash_both_generations() -> None:
    cf8 = _build_synthetic_cflash("8slot")
    rt8 = extract_fpke_rom_derivative_table(cf8)
    assert rt8 is not None
    assert rt8["source"] == "cflash"
    assert rt8["generation"] == "8slot"
    assert rt8["rows"] == 15 and rt8["cols"] == 14
    assert rt8["table"][6][4] == 0x5C  # Octavia Combi Scout
    assert rt8["table"][4][0] == 0x2C  # Superb Liftback

    cf32 = _build_synthetic_cflash("32slot")
    rt32 = extract_fpke_rom_derivative_table(cf32)
    assert rt32 is not None
    assert rt32["source"] == "cflash"
    assert rt32["generation"] == "32slot"
    assert rt32["rows"] == 29 and rt32["cols"] == 16
    assert rt32["table"][13][0] == 0x9B  # Audi Q3


def test_tank_slot_lossless_roundtrip() -> None:
    ev, od = _make_tank_pair(max_vol_l=54.0, full_l=51.0, reserve_l=4.5, range_dead_l=3.2, two_sensors=True)
    parsed = parse_fpke_tank_slot(ev, od, slot_index=0, even_eel_id=0x0E, odd_eel_id=0x0F)
    assert parsed["max_volume_l"] == 54.0
    assert parsed["full_threshold_l"] == 51.0
    assert parsed["reserve_warning_l"] == 4.5
    assert parsed["range_dead_offset_l"] == 3.2
    assert parsed["active_sensor_count"] == 2
    assert parsed["sensors"][0]["liters"][-1] == -4.0

    # Roundtrip with zero edits must produce byte-for-byte identical records (preserving all damping bytes)
    ev2, od2 = encode_fpke_tank_slot(ev, od, parsed)
    assert ev2 == ev
    assert od2 == od

    # Edit specific values and verify auxiliary tail bytes remain untouched
    edited = dict(parsed)
    edited["max_volume_l"] = 66.0
    edited["full_threshold_l"] = 64.0
    ev3, od3 = encode_fpke_tank_slot(ev, od, edited)
    assert ev3[2 + 0xB4 : 2 + 0xBC] == ev[2 + 0xB4 : 2 + 0xBC]
    assert od3[2 + 0xBE : 2 + 0xC4] == od[2 + 0xBE : 2 + 0xC4]
    re_parsed = parse_fpke_tank_slot(ev3, od3)
    assert re_parsed["max_volume_l"] == 66.0
    assert re_parsed["full_threshold_l"] == 64.0


def test_fail_closed_gating_on_bad_dflash_and_bad_eel30_crc() -> None:
    # Random/blank 64 KiB rejected
    blank_res = detect_fpke_dataset_layout(b"\xff" * FPKE_DFLASH_SIZE)
    assert blank_res["supported"] is False

    # Corrupted EEL 0x30 CRC disables family_supported while allowing tank inspection
    df_bad_crc = _build_synthetic_dataset_dflash(bad_30_crc=True)
    lay_res = detect_fpke_dataset_layout(df_bad_crc)
    assert lay_res["family_supported"] is False
    assert lay_res["eel_30_crc_valid"] is False
    assert lay_res["tank_supported"] is True

    with pytest.raises(ValueError):
        apply_fpke_dataset_edits(df_bad_crc, carline_row=4)


def test_carline_rom_table_validation_and_slot_mask_auto_enable() -> None:
    df = _build_synthetic_dataset_dflash(carline_row=6, body_col=4, tank_slot=0, tank_mask=0x07)
    cf = _build_synthetic_cflash("8slot")

    # Explicit invalid combo (Superb row 4 has only cols 0..1; col 4 -> 0xFF) must raise
    with pytest.raises(ValueError):
        apply_fpke_dataset_edits(df, cflash=cf, carline_row=4, body_col=4, auto_fix_coding=False)

    # Switching to Superb with auto_fix_coding=True automatically selects valid col 0 (0x2C)
    # and activating slot 5 automatically sets bit 5 in EEL 0x3A[0x2D] and updates both CRC-16s!
    df2, rep = apply_fpke_dataset_edits(df, cflash=cf, carline_row=4, active_tank_slot=5, auto_fix_coding=True)
    assert rep["changed"] is True
    assert rep["after"]["carline_row"] == 4
    assert rep["after"]["body_col"] == 0
    assert rep["after"]["car_id"] == 0x2C
    assert rep["after"]["active_tank_slot"] == 5
    assert rep["after"]["allowed_tank_slot_mask"] == (0x07 | (1 << 5))
    assert rep["after"]["layout"]["eel_30_crc_valid"] is True
    assert rep["after"]["layout"]["eel_3a_crc_valid"] is True


def test_preset_conversion_preserves_forbidden_records_and_summarizes() -> None:
    presets = list_fpke_dataset_presets()
    assert len(presets) == 5
    assert {p["id"] for p in presets} >= {
        "skoda_octavia_5e0",
        "skoda_superb_eu_3v0",
        "skoda_superb_cn_3vd",
        "skoda_kodiaq_eu_565",
        "skoda_kodiaq_cn_56g",
    }

    df = _build_synthetic_dataset_dflash(carline_row=4, body_col=0, tank_slot=1, tank_mask=0x07)
    cf = _build_synthetic_cflash("8slot")
    lay = fpke_eel_layout(cf, df)
    r44_before = eel_read_record_any(lay, df, 0x44)[0]
    r63_before = eel_read_record_any(lay, df, 0x63)[0]
    r68_before = eel_read_record_any(lay, df, 0x68)[0]

    # Convert Superb -> Octavia 5E0920790A preset
    p_oct = load_fpke_dataset_preset("skoda_octavia_5e0")
    df_oct, rep = apply_fpke_dataset_edits(
        df,
        cflash=cf,
        donor=p_oct,
        import_family=True,
        import_tanks=True,
        import_extra_params=True,
        body_col=1,
        active_tank_slot=1,
    )
    assert rep["changed"] is True
    assert not (set(rep["changed_eel_ids"]) & FPKE_DATASET_FORBIDDEN_EEL_IDS)
    assert eel_read_record_any(lay, df_oct, 0x44)[0] == r44_before
    assert eel_read_record_any(lay, df_oct, 0x63)[0] == r63_before
    assert eel_read_record_any(lay, df_oct, 0x68)[0] == r68_before

    after = rep["after"]
    assert after["carline_row"] == 6
    assert after["body_col"] == 1
    assert after["car_id"] == 0x29  # Octavia Combi
    assert after["matched_preset_id"] == "skoda_octavia_5e0"
    assert after["slots"][0]["max_volume_l"] == 54.0
    assert after["slots"][1]["max_volume_l"] == 48.5
    assert after["layout"]["eel_30_crc_valid"] is True
    assert after["layout"]["eel_3a_crc_valid"] is True

    # Semantic summary should mention carline, tanks, and dataset params
    set_lang("en")
    chg = summarize_fpke_dflash_changes(df, df_oct, cf)
    assert chg["changed"] is True
    assert chg["is_pure_eel_update"] is True
    joined = "\n".join(chg["lines"])
    assert "0x3B" in joined
    assert "Fuel tank calibration" in joined


def test_donor_import_from_data2_odx_and_cross_generation_dflash(tmp_path: Path) -> None:
    df_target = _build_synthetic_dataset_dflash(generation="8slot", carline_row=6, body_col=0, tank_slot=0)
    cf = _build_synthetic_cflash("8slot")

    # 1) Data_2.bin (ZZZZ v3)
    d2_path = tmp_path / "Data_2.bin"
    d2_path.write_bytes(_build_synthetic_data2_bin(carline_row=7, max_vol_l=60.0))
    donor_d2 = load_fpke_dataset_source(d2_path)
    assert donor_d2["source_kind"] == "data2"
    assert donor_d2["carline_row"] == 7
    df_from_d2, rep_d2 = apply_fpke_dataset_edits(df_target, cflash=cf, donor=donor_d2)
    assert rep_d2["after"]["carline_row"] == 7
    assert rep_d2["after"]["slots"][0]["max_volume_l"] == 60.0

    # 2) ODX-F (streaming file reader)
    odx_path = tmp_path / "FL_3V0920790A_1703.odx"
    odx_path.write_bytes(_build_synthetic_odx(carline_row=4, max_vol_l=66.0))
    donor_odx = load_fpke_dataset_source(odx_path)
    assert donor_odx["source_kind"] == "odx"
    assert donor_odx["carline_row"] == 4
    df_from_odx, rep_odx = apply_fpke_dataset_edits(df_from_d2, cflash=cf, donor=donor_odx)
    assert rep_odx["after"]["carline_row"] == 4
    assert rep_odx["after"]["slots"][0]["max_volume_l"] == 66.0

    # 3) 32-slot Audi 83A target receiving tank curves from 8-slot DFlash donor (tanks OK, extra params blocked!)
    df_83a = _build_synthetic_dataset_dflash(generation="32slot", carline_row=13, body_col=0, tank_slot=1)
    cf_83a = _build_synthetic_cflash("32slot")
    donor_8 = load_fpke_dataset_source(df_from_odx, filename="donor_8slot.bin")
    with pytest.raises(ValueError):
        apply_fpke_dataset_edits(df_83a, cflash=cf_83a, donor=donor_8, import_extra_params=True)
    df_83a_new, rep_83a = apply_fpke_dataset_edits(
        df_83a, cflash=cf_83a, donor=donor_8, import_family=False, import_tanks=True, import_extra_params=False
    )
    assert rep_83a["after"]["carline_row"] == 13
    assert rep_83a["after"]["slots"][0]["max_volume_l"] == 66.0


# ────────────────────────────── CLI Tests ──────────────────────────────


def test_cflash_gate_brand_filtering_32slot_byte18_and_q2_tiguan() -> None:
    # 1) Audi Q3 83A (32-slot, Byte 18 = 0x1D -> empty Slot #29, Byte 2 = 0x0A -> Q3 Sportback + fallback slot 2)
    df_q3 = _build_synthetic_dataset_dflash(
        generation="32slot",
        carline_row=0x0D,
        body_col=1,
        tank_slot=2,
        byte18=0x1D,
        part_number=b"83A920700E 6170",
        vehicle_platform=b"AU326",
        include_slot29_and_31=True,
    )
    cf_q3 = _build_synthetic_cflash("32slot")

    # Without CFlash: family editing is blocked, ROM car_id is None (not fabricated), active slot #29 detected from Byte 18
    info_nocf = analyze_fpke_dataset(df_q3, None)
    assert info_nocf["supported"] is True
    assert info_nocf["has_cflash"] is False
    assert info_nocf["family_edit_supported"] is False
    assert info_nocf["car_id"] is None
    assert info_nocf["car_id_valid"] is None
    assert info_nocf["cluster_brand"] == "audi"
    assert info_nocf["active_tank_slot"] == 29
    assert info_nocf["active_tank_slot_source"] == "byte18"
    assert info_nocf["active_tank_slot_empty"] is True
    assert len(info_nocf["layout"]["tank_pairs"]) == 32  # including Slot #31 (201 B odd record)
    with pytest.raises(ValueError):
        apply_fpke_dataset_edits(df_q3, cflash=None, carline_row=0x02, body_col=0)

    # Switching active tank slot #29 -> #1 WITHOUT CFlash succeeds and clears Byte 18 bits 4..0
    df_q3_slot1, rep_s1 = apply_fpke_dataset_edits(df_q3, cflash=None, active_tank_slot=1)
    assert rep_s1["changed"] is True
    assert rep_s1["after"]["active_tank_slot"] == 1
    assert rep_s1["after"]["active_tank_slot_source"] == "byte2"
    assert rep_s1["after"]["active_tank_slot_empty"] is False
    assert rep_s1["after"]["coding_byte18"] == 0x00
    assert rep_s1["after"]["layout"]["eel_30_crc_valid"] is True

    # With CFlash: ROM table is verified dynamically (29x16), Octavia (row 6) is NOT offered & blocked by brand guard
    info_cf = analyze_fpke_dataset(df_q3, cf_q3)
    assert info_cf["has_cflash"] is True
    assert info_cf["rom_table_verified"] is True
    assert info_cf["rom_table"]["dims_inferred"] is True
    assert info_cf["car_id"] == 0x9C
    assert info_cf["car_id_valid"] is True
    compat_ids = [c["row"] for c in info_cf["compatible_carlines"]]
    assert 0x0D in compat_ids
    assert 0x06 not in compat_ids  # Škoda Octavia must NEVER be offered by default on Audi Q3
    assert list_fpke_dataset_presets(brand="audi", generation="32slot") == []
    with pytest.raises(ValueError):
        apply_fpke_dataset_edits(df_q3, cflash=cf_q3, carline_row=0x06, body_col=0)
    # Explicit expert override allows cross-brand if user consciously insists
    _df_forced, rep_forced = apply_fpke_dataset_edits(
        df_q3, cflash=cf_q3, carline_row=0x06, body_col=0, allow_cross_brand=True
    )
    assert rep_forced["after"]["carline_row"] == 0x06

    # 2) VW Tiguan / Audi Q2 layout (EEL 0x3B = 152 B, carline = 16 > 14): recognized cleanly without false invalid car_id
    df_tig = _build_synthetic_dataset_dflash(
        generation="8slot",
        carline_row=0x10,
        body_col=0,
        tank_slot=1,
        part_number=b"5NA920740C 2500",
        vehicle_platform=b"VW326",
        eel3b_size=152,
    )
    info_tig = analyze_fpke_dataset(df_tig, None)
    assert info_tig["supported"] is True
    assert info_tig["cluster_brand"] == "vw"
    assert info_tig["carline_row"] == 0x10
    assert info_tig["car_id"] is None  # not falsely marked invalid against a 15-row Škoda fallback table!


def test_cli_fpke_dataset_inspect_and_edit(tmp_path: Path, capsys: pytest.CaptureFixture) -> None:
    set_lang("en")
    df_in = tmp_path / "Dflash.bin"
    cf_in = tmp_path / "Cflash.bin"
    df_out = tmp_path / "Dflash_oct.bin"
    df_in.write_bytes(_build_synthetic_dataset_dflash(carline_row=4, body_col=0, tank_slot=1))
    cf_in.write_bytes(_build_synthetic_cflash("8slot"))

    assert cli_main(["fpke", "dataset-inspect", "--dflash", str(df_in), "--cflash", str(cf_in), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["supported"] is True
    assert payload["has_cflash"] is True
    assert payload["carline_row"] == 4
    assert len(payload["presets"]) == 5

    # Family edit without --cflash fails cleanly unless --allow-without-cflash is passed
    assert (
        cli_main(
            [
                "fpke",
                "dataset-edit",
                "--dflash",
                str(df_in),
                "-o",
                str(df_out),
                "--dataset-preset",
                "skoda_octavia_5e0",
                "--body-col",
                "1",
                "--tank-slot",
                "0",
            ]
        )
        == 1
    )
    capsys.readouterr()

    # With --cflash, family + preset + extra params edit succeeds cleanly
    assert (
        cli_main(
            [
                "fpke",
                "dataset-edit",
                "--dflash",
                str(df_in),
                "--cflash",
                str(cf_in),
                "-o",
                str(df_out),
                "--dataset-preset",
                "skoda_octavia_5e0",
                "--body-col",
                "1",
                "--tank-slot",
                "0",
                "--import-extra",
            ]
        )
        == 0
    )
    out_info = analyze_fpke_dataset(df_out.read_bytes(), cf_in.read_bytes())
    assert out_info["carline_row"] == 6
    assert out_info["body_col"] == 1
    assert out_info["active_tank_slot"] == 0
    assert out_info["matched_preset_id"] == "skoda_octavia_5e0"
    assert "FPK_E Dataset" in format_fpke_dataset_report(out_info)


# ────────────────────────────── Headless PySide6 GUI Tests ──────────────────────────────


def _qt_app() -> QApplication:
    app = QApplication.instance()
    if app is None:
        app = QApplication([])
    return app  # type: ignore[return-value]


def test_gui_fpke_dataset_page_and_tank_dialog(tmp_path: Path) -> None:
    _qt_app()
    set_lang("ru")

    df_path = tmp_path / "Dflash.bin"
    cf_path = tmp_path / "Cflash.bin"
    df_bytes = _build_synthetic_dataset_dflash(carline_row=4, body_col=0, tank_slot=1)
    cf_bytes = _build_synthetic_cflash("8slot")
    df_path.write_bytes(df_bytes)
    cf_path.write_bytes(cf_bytes)

    conn = CanConnection()
    runner = OperationRunner()
    screen = FpkeScreen(conn, runner)
    try:
        # 1) Open WITHOUT CFlash first: carline/body combos must be disabled, active tank slot enabled
        screen.open_from_files({"dflash": df_path}, folder=tmp_path)
        assert "dataset" in screen._nav_items
        assert not screen._nav_items["dataset"].isHidden()
        screen.select("dataset")
        screen.refresh()
        page_nocf = screen.page_area.widget()
        assert page_nocf is not None
        cmb_car_nocf = page_nocf.findChild(QComboBox, "FpkeCarlineCombo")
        cmb_slot_nocf = page_nocf.findChild(QComboBox, "FpkeActiveSlotCombo")
        assert cmb_car_nocf is not None and cmb_car_nocf.isEnabled() is False
        assert cmb_slot_nocf is not None and cmb_slot_nocf.isEnabled() is True

        # 2) Open WITH CFlash: carline unlocked (Škoda-filtered only!), Škoda presets apply cleanly
        screen.open_from_files({"dflash": df_path, "cflash": cf_path}, folder=tmp_path)
        screen.select("dataset")
        screen.refresh()
        page = screen.page_area.widget()
        assert page is not None
        cmb_car = page.findChild(QComboBox, "FpkeCarlineCombo")
        assert cmb_car is not None and cmb_car.isEnabled() is True
        assert cmb_car.findData(0x06) != -1  # Škoda Octavia
        assert cmb_car.findData(0x0D) == -1  # Audi Q3 hidden by brand filter!

        combos = page.findChildren(QComboBox)
        preset_cmb = next(c for c in combos if c.findData("skoda_octavia_5e0") != -1)
        preset_cmb.setCurrentIndex(preset_cmb.findData("skoda_octavia_5e0"))
        apply_btn = next(
            b for b in page.findChildren(QPushButton) if "пресет" in b.text().lower() or "preset" in b.text().lower()
        )
        apply_btn.click()

        assert screen.is_dflash_modified is True
        assert screen.document.working_dflash_bytes is not None
        after_info = analyze_fpke_dataset(screen.document.working_dflash_bytes, cf_bytes)
        assert after_info["carline_row"] == 6
        assert after_info["matched_preset_id"] == "skoda_octavia_5e0"

        # 3) Audi Q3 32-slot with CFlash & Byte 18 = 0x1D: hides Škoda presets & Octavia until expert box checked
        q3_dir = tmp_path / "q3"
        q3_dir.mkdir()
        q3_df = q3_dir / "Dflash.bin"
        q3_cf = q3_dir / "Cflash.bin"
        q3_df.write_bytes(
            _build_synthetic_dataset_dflash(
                generation="32slot",
                carline_row=0x0D,
                body_col=1,
                tank_slot=2,
                byte18=0x1D,
                part_number=b"83A920700E 6170",
                vehicle_platform=b"AU326",
                include_slot29_and_31=True,
            )
        )
        q3_cf.write_bytes(_build_synthetic_cflash("32slot"))
        screen.open_from_files({"dflash": q3_df, "cflash": q3_cf}, folder=q3_dir)
        screen.select("dataset")
        screen.refresh()
        page_q3 = screen.page_area.widget()
        assert page_q3 is not None
        q3_car = page_q3.findChild(QComboBox, "FpkeCarlineCombo")
        q3_show_all = page_q3.findChild(QCheckBox, "FpkeShowAllCarlinesCheck")
        assert q3_car is not None and q3_car.findData(0x0D) != -1
        assert q3_car.findData(0x06) == -1  # Octavia hidden on Audi Q3!
        assert not any(c.findData("skoda_octavia_5e0") != -1 for c in page_q3.findChildren(QComboBox))
        assert q3_show_all is not None and q3_show_all.isChecked() is False
        q3_show_all.setChecked(True)
        assert q3_car.findData(0x06) != -1  # Visible only after expert opt-in

        # Exercise FpkeFuelTankDialog + live QPainter plot rendering + proportional rescale
        dlg = FpkeFuelTankDialog(screen, after_info, initial_slot=0)
        dlg.resize(880, 680)
        img = QImage(640, 220, QImage.Format.Format_ARGB32)
        dlg.plot.resize(640, 220)
        dlg.plot.render(img)

        dlg.sp_max_vol.setValue(68.0)
        dlg._rescale_gauge_to_max()
        dlg._sensor_vol_spins[0].setValue(33.5)
        dlg._accept_changes()
        assert 0 in dlg.result_edits
        assert dlg.result_edits[0]["max_volume_l"] == 68.0
        assert dlg.result_edits[0]["sensors"][0]["liters"][0] == 33.5
        dlg.close()
    finally:
        screen.close()

    # Verify V850E2 Kombi hides the FPK_E-only 'dataset' nav item
    kombi = KombiScreen(conn, runner)
    try:
        assert "dataset" in kombi._nav_items
        assert kombi._nav_items["dataset"].isHidden() is True
    finally:
        kombi.close()
