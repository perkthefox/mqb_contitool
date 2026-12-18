"""Continental VAG MQB 17 Kombi VDD (`EV_DashBoardVDDMQBAB`, V850E2/Dx4 `uPD70F3526`) offline & protocol core.

Strictly separated from `FPK_E` (RH850/D1L + R-Car D1 virtual cockpit):
  - Single-MCU NEC/Renesas V850E2/Dx4 (`uPD70F3526`, verified on `5NA 920 740 B`, `SW 0310`).
  - Physical DataFlash: `32 KiB` at `0x02000000..0x02007FFF` (`16 x 2 KiB` physical blocks), blank-check status alias
    at `0x02100000..0x02107FFF`, and `132` EEL records (`0x0001..0x0084`, `9,533` bytes total defined at `0x00015320`)
    with live physical word-offset index table at `0xFEDC7BF0..0xFEDC7D07`.
  - Key firmware-verified layout differences vs RH850 `FPK_E`:
      * `EEL 0x0030` (`43 B`, `NVM 0x1C`): Long Coding (`+0x0B..+0x1E`, 20 B) protected by big-endian CRC-16/CCITT-FALSE
        at `+0x29..+0x2A` (`r30[-2:]` over `r30[2:-2]`), checked periodically by the background CRC-16 task (`0x001F3CF0`).
      * `EEL 0x0045` (`95 B`, `NVM 0x2D`): SW (`+2..+6`), ASAM (`+6..+12`), ODX (`+12..+37`), PN (`+37..+49`), HW PN (`+64..+76`).
      * `EEL 0x0060` (`16 B`, `NVM 0x47`, `eel_off = 4, plen = 12`): bytes `+2..+3` are `0xFF 0xFF` alignment padding,
        `+4..+15` are `3 x uint32 LE` of `km // 2`. Live RAM accumulator is at `0xFEDC8A48` (`meters`), DPOOL `0x260` at
        `0xFEDC1338`, and Retention RAM `0x140` at `0xFF7605DC`.
      * `EEL 0x0063` (`126 B`) / `0x0064` (`146 B`): FD11 identifier (`+0x02`, 15 B + pad + CRC32), SL 0..6 key (`+0x16`),
        SL 7 key (`+0x2A`), slot 3 (`+0x3E`), 32-byte key (`+0x52`), flags (`+0x76`), and `0x0064` slots (`+0x02`, `+0x16`).
      * `EEL 0x006B` (`50 B`, `NVM 0x50`, `0xFEDC7FB0..0xFEDC7FDF`):
          - `+0x02..+0x11` (`0xFEDC7FB0`): CP `/4` master VIN tail (`VIN[3..16]` + 2 B pad)
          - `+0x12..+0x21` (`0xFEDC7FC0`): CP `/1` GFA key (`DID 0x00BD`, 16 B)
          - `+0x22..+0x31` (`0xFEDC7FD0`): CP `/3` IKA key (`DID 0x00BE`, 16 B)
      * `EEL 0x006D` (`18 B`, `NVM 0x52`): CP `/2` status (`+2..+3` error counter, `+4..+7` J533 ref, `+8..+A` VIN prefix, `+B` adapted).
      * `WR_tbl0` (`0x001D8A6C`, checked by `0x001A046E`): uses `levels[3]` (`0x08` for `0x0060`, `0x0061..0x0064`, `0x0030+0x0E`,
        RAM, Retention RAM) when `DAT_ram_fedc8075` (`immo_mode`, `NVM 0x4D` / `EEL 0x0068+0x4B`) is non-zero, and switches to
        `levels[2]` (`0x06`/`0x07 <= SL 7`) when `DAT_ram_fedc8075 == 0x00` (reloaded live via `2E FD 3A 00 4D`).
"""

from __future__ import annotations

import contextlib
import hashlib
from pathlib import Path
import struct
from typing import Any
import zlib

from contitool.core.fpke import (
    CLUSTER_B2000_SLOT_EEL_IDS,
    EEL_83A_IDS,
    EEL_1703_IDS,
    EEL_MARK,
    FPKE_DFLASH_FBL_RSAKEY_OFFSET,
    FPKE_DFLASH_FBL_RSAKEY_SIZE,
    FPKE_DFLASH_SIZE,
    FPKE_IMMO_PARTNERS,
    MQB_IMMO_BIN_SIZE,
    WFS5_PARTNER_CS_SLICES,
    WFS5_PARTNER_MASK_BITS,
    _clean_ascii,
    _crc32_le_ok,
    _eel_record_bytes,
    _inspect_eel_0x60_odometer,
    _parse_exact_hex,
    _partner_mac_map,
    analyze_cluster_speaker_patch,
    apply_cluster_speaker_patch,
    build_fd11_proof,
    compare_fpke_immo_passports,
    eel_append_records,
    eel_cs24,
    eel_parse_pool,
    eel_read_record_any,
    export_mqb_immo_bin,
    extract_mqb_immo_passport,
    find_cluster_dem_b2000_events,
    format_fpke_immo_comparison,
    format_wfs5_sync_summary,
    fpke_calculate_s0_s1_from_cs,
    fpke_compute_dealer_key_sync,
    fpke_crc16_ccitt,
    fpke_derive_k_ffb,
    fpke_derive_partner_cs,
    fpke_describe_sync_modules_mask,
    fpke_enumerate_elv_cs_candidates,
    fpke_recover_elv_cs_from_02f9,
    fpke_s0_s1_from_dealer_key_sync,
    fpke_verify_s0_s1,
    is_fpke_dflash,
    is_mqb_immo_bin,
    parse_fpke_immo_config,
    parse_fpke_transponders,
    parse_mqb_immo_bin,
    vote_fpke_odometer,
)
from contitool.i18n import localized, tr

# ────────────────────────────── CAN IDs & V850E2 Memory Constants ──────────────────────────────

KOMBI_UDS_TX_ID = 0x714
KOMBI_UDS_RX_ID = 0x77E

KOMBI_CFLASH_ADDR = 0x00000000
KOMBI_CFLASH_SIZE = 0x00300000  # 3 MiB V850E2/Dx4 CodeFlash (0x00000000..0x002FFFFF)
KOMBI_DFLASH_BASE_ADDR = 0x02000000
KOMBI_DFLASH_POOL_SIZE = 0x00008000  # 32 KiB physical DataFlash pool (16 x 2 KiB blocks)
KOMBI_DFLASH_BC_ALIAS_ADDR = 0x02100000
KOMBI_DFLASH_SYNTH_SIZE = FPKE_DFLASH_SIZE  # 64 KiB EEL T01 container for offline editing/backup

KOMBI_EEL_VIRTUAL_BASE = 0xEF000000
KOMBI_RAM_STAGING_ADDR = 0xFEDD5508  # 252-byte shared NVM staging buffer (flg_e = 0x24)
KOMBI_RAM_SL7_KEY_ADDR = 0xFEDD5530  # 20 B: 16B FD11 Level 7 key + 4B CRC32 (offset +40 in NVM Block 0x5C)
KOMBI_RAM_EEL_PHYS_TABLE_ADDR = 0xFEDC7BF0  # 132 x u16 physical word offsets in 0x02000000..0x02007FFF
KOMBI_RAM_EEL_STATE_ADDR = 0xFEDC7CF8
KOMBI_RAM_LEVEL_ADDR = 0xFEDC8793

# Verified V850E2 SW 0310 NVM / RAM / Retention RAM addresses (from 5na-740b-clean.elf)
KOMBI_EEL_IMMO_MODE_VADDR = 0xEF00684B  # EEL 0x0068 + 0x4B (writable at SL 7 via WR_tbl0[30])
KOMBI_RAM_IMMO_MODE_ADDR = 0xFEDC8075  # RAM mirror of NVM 0x4D (EEL 0x0068 + 0x4B), checked by FUN_ram_000844ac
KOMBI_RAM_ODO_MIRROR_ADDR = 0xFEDC8000  # RAM mirror of NVM 0x47 (EEL 0x0060 + 0x04..0x0F)
KOMBI_RAM_ODO_METERS_ADDR = 0xFEDC8A48  # DAT_ram_fedc8a44[1], live odometer in meters (LE32)
KOMBI_RAM_ODO_DPOOL_ADDR = 0xFEDC1338  # DPOOL 0x260 meters (LE32), read by 22 2203 and saved to Retention RAM on sleep
KOMBI_RETAIN_ODO_DPOOL_ADDR = 0xFF7605DC  # Retention RAM DPOOL 0x140 meters (LE32), restored on warm reset (11 02 / 11 01)
KOMBI_RAM_S0_ADDR = 0xFEDC83C4  # 32 B: S0 (16 B) || S1 (16 B) packed by 0x00199D90 on SW 0310
KOMBI_RAM_SLOTS_FLAG_ADDR = 0xFEDC83F9  # 1 B: bit 0 = Slot A loaded, bit 1 = Slot B loaded (0x03 = both)
KOMBI_RAM_RECOG_STATE_ADDR = 0xFEDC8361  # 1 B: transponder recognition state
KOMBI_RAM_SLOT_A_ADDR = 0xFEDC82FC  # 16 B: raw decrypted Slot A plaintext (0x0019655A)
KOMBI_RAM_SLOT_B_ADDR = 0xFEDC831C  # 16 B: raw decrypted Slot B plaintext (0x0019655A)
KOMBI_RAM_EEL67_ADDR = 0xFEDC807A  # 37 B: RAM mirror of NVM 0x4C / EEL 0x0067 (key IDs + allowed/learned)
KOMBI_RAM_EEL68_ADDR = 0xFEDC802C  # 76 B: RAM mirror of NVM 0x4D / EEL 0x0068 (VIN, K_c, flags, immo_mode)
KOMBI_RAM_EEL69_ADDR = 0xFEDC7F90  # 32 B: RAM mirror of NVM 0x4E / EEL 0x0069 (S0 || S1)
KOMBI_SECDATA_SCAN_RANGE: tuple[int, int] = (0xFEDC7E88, 0xFEDC87A0)

# Verified V850E2 5F0 920 750 E (SW 0310) / 5F0 920 759 E (SW 0312) RAM addresses (from FL_5F0920759E__0312_S.frf)
KOMBI_0312_RAM_STAGING_ADDR = 0xFEDD6138
KOMBI_0312_RAM_SL7_KEY_ADDR = 0xFEDD6160
KOMBI_0312_RAM_EEL_PHYS_TABLE_ADDR = 0xFEDC84AC
KOMBI_0312_RAM_LEVEL_ADDR = 0xFEDC904F
KOMBI_0312_RAM_IMMO_MODE_ADDR = 0xFEDC8931
KOMBI_0312_RAM_ODO_MIRROR_ADDR = 0xFEDC88BC
KOMBI_0312_RAM_S0_ADDR = 0xFEDC8C80
KOMBI_0312_RAM_SLOTS_FLAG_ADDR = 0xFEDC8CB5
KOMBI_0312_RAM_RECOG_STATE_ADDR = 0xFEDC8C1D
KOMBI_0312_RAM_SLOT_A_ADDR = 0xFEDC8BB8
KOMBI_0312_RAM_SLOT_B_ADDR = 0xFEDC8BD8
KOMBI_0312_RAM_EEL67_ADDR = 0xFEDC8936
KOMBI_0312_RAM_EEL68_ADDR = 0xFEDC88E8
KOMBI_0312_RAM_EEL69_ADDR = 0xFEDC884C
KOMBI_0312_SECDATA_SCAN_RANGE: tuple[int, int] = (0xFEDC8744, 0xFEDC9058)

KOMBI_NVM_BLOCK_CODING = 0x001C  # EEL 0x0030 (43 B)
KOMBI_NVM_BLOCK_ODO_REPAIR = 0x0021  # EEL 0x0035 (4 B)
KOMBI_NVM_BLOCK_ODO = 0x0047  # EEL 0x0060 (16 B)
KOMBI_NVM_BLOCK_IMMO = 0x004D  # EEL 0x0068 (128 B)

KOMBI_SA1_DELTA = 0xB80B  # *(uint16_t *)(0x00253ADE + 15 * 2) = 0xB80B
KOMBI_SA1_LOCKOUT_RESET_DELTA = 0x62EF  # Built-in SA1 lockout clear key (25327): 0x001A0584 (SW 0310) & 0x00180B5C (SW 2220)
KOMBI_REQUIRED_SL = 7

# Built-in Continental ROM fallback FD11 keys & 15-byte ID used by FUN_ram_00180f48 when EEL 0x0065+0x06 != 'Z'
# (factory-virgin state or post-reboot after 2E FD E3 wiped EEL 0x0065[0..4] to 0xFF; verified across V850E2 & FPK_E ROMs)
KOMBI_VIRGIN_ROM_SL6_KEY = bytes.fromhex("b106695ffcf970c572d542a2a195e567")
KOMBI_VIRGIN_ROM_SL7_KEY = bytes.fromhex("b95b9691441d52a7bc9d8aa24789c208")
KOMBI_VIRGIN_ROM_FD11_ID = bytes.fromhex("0300000007013f003110090008d004")

# EEL blocks protected by big-endian CRC-16/CCITT-FALSE at rec[-2:] over rec[2:-2] (table @ 0x001F3CF0)
KOMBI_CRC16_EEL_IDS: frozenset[int] = frozenset({0x0030, 0x0038, 0x003E, 0x0043})

# EEL blocks with eel_off = 4 (bytes +2..+3 are 0xFF 0xFF alignment padding, payload starts at +4)
KOMBI_ALIGN4_EEL_IDS: frozenset[int] = frozenset({0x0060, 0x0061, 0x0062})

# EEL blocks whose WR_tbl0 entry has levels[3] == 0x08 when immo_mode != 0, and levels[2] <= 0x07 when immo_mode == 0
KOMBI_WR_PRIVILEGED_EEL_IDS: frozenset[int] = frozenset(
    {0x0008, 0x002C, 0x0030, 0x003A, 0x003E, 0x0060, 0x0061, 0x0062, 0x0063, 0x0064}
)
KOMBI_2220_WR_PRIVILEGED_EEL_IDS: frozenset[int] = frozenset(
    {
        0x0008,
        0x002C,
        0x0030,
        0x003A,
        0x003E,
        0x0060,
        0x0061,
        0x0062,
        0x0063,
        0x0064,
        0x0065,
        0x0066,
        0x0067,
        0x0068,
        0x0069,
        0x006A,
        0x006B,
        0x006C,
        0x006D,
        0x006E,
        0x006F,
        0x0070,
    }
)
# EEL records touched by 2E FD E3 (FUN_ram_00060798 @ 0x00060798) during temporary immo_mode=0 unlock on SW 2220
KOMBI_2220_FDE3_AFFECTED_EEL_IDS: tuple[int, ...] = (
    0x0063,
    0x0065,
    0x0066,
    0x0067,
    0x0068,
    0x0069,
    0x006A,
    0x006B,
)
KOMBI_2220_RAM_FD11_STATE_ADDR = 0xFEDC9299  # 12 B RAM mirror of EEL 0x0065+0x02..0x0D (saved_level @ +3, 'Z' @ +4, flags @ +5, CRC32 @ +8)

# 132-entry EEL block size table @ 0x00015320 on 5NA 920 740 B (SW 0310, total = 9,533 bytes)
EEL_KOMBI_0310_IDS: dict[int, int] = {
    1: 5, 2: 130, 3: 249, 4: 85, 5: 90, 6: 172, 7: 126, 8: 246, 9: 246, 10: 248,
    11: 242, 12: 202, 13: 113, 14: 248, 15: 186, 16: 248, 17: 186, 18: 248, 19: 186, 20: 248,
    21: 186, 22: 248, 23: 186, 24: 248, 25: 186, 26: 248, 27: 186, 28: 248, 29: 186, 30: 128,
    31: 4, 32: 158, 33: 4, 34: 48, 35: 6, 36: 22, 37: 26, 38: 14, 39: 4, 40: 19,
    41: 3, 42: 8, 43: 14, 44: 29, 45: 23, 46: 33, 47: 23, 48: 43, 49: 62, 50: 14,
    51: 22, 52: 8, 53: 4, 54: 50, 55: 9, 56: 55, 57: 4, 58: 79, 59: 151, 60: 95,
    61: 161, 62: 196, 63: 137, 64: 62, 65: 32, 66: 17, 67: 14, 68: 56, 69: 95, 70: 136,
    71: 12, 72: 12, 73: 12, 74: 12, 75: 12, 76: 12, 77: 12, 78: 12, 79: 12, 80: 12,
    81: 12, 82: 12, 83: 12, 84: 12, 85: 12, 86: 12, 87: 12, 88: 12, 89: 12, 90: 12,
    91: 12, 92: 12, 93: 12, 94: 12, 95: 4, 96: 16, 97: 132, 98: 132, 99: 126, 100: 146,
    101: 14, 102: 22, 103: 39, 104: 128, 105: 34, 106: 121, 107: 50, 108: 18, 109: 18, 110: 4,
    111: 5, 112: 4, 113: 86, 114: 5, 115: 22, 116: 22, 117: 22, 118: 22, 119: 22, 120: 22,
    121: 22, 122: 22, 123: 22, 124: 22, 125: 22, 126: 22, 127: 22, 128: 22, 129: 22, 130: 22,
    131: 50, 132: 45,
}
KOMBI_EEL_LOGICAL_SIZE = sum(EEL_KOMBI_0310_IDS.values())  # 9,533 bytes

# 130-entry EEL block size table @ 0x00015320 on 8V0 920 860 E (SW 2220, total = 8,334 bytes)
EEL_KOMBI_2220_IDS: dict[int, int] = {
    1: 5, 2: 130, 3: 174, 4: 85, 5: 49, 6: 172, 7: 100, 8: 246, 9: 246, 10: 248,
    11: 250, 12: 170, 13: 113, 14: 248, 15: 100, 16: 248, 17: 100, 18: 248, 19: 100, 20: 248,
    21: 100, 22: 248, 23: 100, 24: 248, 25: 100, 26: 248, 27: 100, 28: 248, 29: 100, 30: 74,
    31: 4, 32: 168, 33: 4, 34: 48, 35: 6, 36: 22, 37: 25, 38: 14, 39: 4, 40: 19,
    41: 3, 42: 8, 43: 13, 44: 20, 45: 6, 46: 3, 47: 24, 48: 43, 49: 63, 50: 14,
    51: 22, 52: 8, 53: 4, 54: 50, 55: 9, 56: 52, 57: 4, 58: 65, 59: 124, 60: 93,
    61: 156, 62: 188, 63: 137, 64: 62, 65: 32, 66: 17, 67: 14, 68: 56, 69: 95, 70: 136,
    71: 12, 72: 12, 73: 12, 74: 12, 75: 12, 76: 12, 77: 12, 78: 12, 79: 12, 80: 12,
    81: 12, 82: 12, 83: 12, 84: 12, 85: 12, 86: 12, 87: 12, 88: 12, 89: 12, 90: 12,
    91: 12, 92: 12, 93: 12, 94: 12, 95: 4, 96: 16, 97: 132, 98: 132, 99: 126, 100: 42,
    101: 14, 102: 17, 103: 39, 104: 128, 105: 34, 106: 121, 107: 50, 108: 18, 109: 18, 110: 4,
    111: 5, 112: 4, 113: 87, 114: 6, 115: 23, 116: 23, 117: 23, 118: 23, 119: 23, 120: 23,
    121: 23, 122: 23, 123: 23, 124: 23, 125: 23, 126: 23, 127: 23, 128: 23, 129: 23, 130: 23,
}
KOMBI_EEL_2220_LOGICAL_SIZE = sum(EEL_KOMBI_2220_IDS.values())  # 8,334 bytes
# 130-entry EEL block size table on 5E0 920 861 B (SW 2210, total = 8,321 bytes)
EEL_KOMBI_2210_IDS: dict[int, int] = {
    **EEL_KOMBI_2220_IDS,
    12: 191,
    56: 51,
    60: 92,
    61: 148,
    62: 183,
    67: 11,
    70: 120,
}
KOMBI_EEL_2210_LOGICAL_SIZE = sum(EEL_KOMBI_2210_IDS.values())  # 8,321 bytes

# 180-entry EEL block size table on Audi 8V0 920 856 (SW 2700/2800, RH850/D1M1H R7F701407, 22 FE30 @ 0x00031510, total = 13,856 bytes)
KOMBI_2700_CFLASH_SIZE = 0x00500000  # 5 MiB R7F701407 internal CodeFlash (0x00000000..0x004FFFFF)
KOMBI_2700_DFLASH_BASE_ADDR = 0xFF200000  # 64 KiB RH850 DataFlash (28 x 2 KiB EEL T01 VBs + .FBL_RSAKEY + ICUS)
KOMBI_2700_EEL_DESC_ADDR = 0x00031510  # CodeFlash EEL ID-L table reported by 22 FE30 (180 blocks)
KOMBI_2700_RAM_EEL_PHYS_TABLE_ADDR = 0xFEDA0E70  # .EEL_Data RAM index table reported by 22 FE30 on R7F701407
EEL_KOMBI_2700_IDS: dict[int, int] = {
    1: 88, 2: 132, 3: 252, 4: 116, 5: 92, 6: 172, 7: 128, 8: 248, 9: 248, 10: 248,
    11: 244, 12: 204, 13: 116, 14: 248, 15: 200, 16: 248, 17: 200, 18: 248, 19: 200, 20: 248,
    21: 200, 22: 248, 23: 200, 24: 248, 25: 200, 26: 248, 27: 200, 28: 248, 29: 200, 30: 164,
    31: 4, 32: 160, 33: 4, 34: 48, 35: 8, 36: 24, 37: 28, 38: 16, 39: 4, 40: 20,
    41: 4, 42: 12, 43: 16, 44: 84, 45: 28, 46: 36, 47: 24, 48: 44, 49: 64, 50: 16,
    51: 24, 52: 8, 53: 4, 54: 52, 55: 12, 56: 68, 57: 8, 58: 132, 59: 152, 60: 96,
    61: 124, 62: 196, 63: 140, 64: 64, 65: 32, 66: 20, 67: 16, 68: 56, 69: 96, 70: 136,
    71: 12, 72: 12, 73: 12, 74: 12, 75: 12, 76: 12, 77: 12, 78: 12, 79: 12, 80: 12,
    81: 12, 82: 12, 83: 12, 84: 12, 85: 12, 86: 12, 87: 12, 88: 12, 89: 12, 90: 12,
    91: 12, 92: 12, 93: 12, 94: 12, 95: 4, 96: 16, 97: 132, 98: 132, 99: 128, 100: 148,
    101: 36, 102: 24, 103: 40, 104: 128, 105: 36, 106: 124, 107: 84, 108: 20, 109: 100, 110: 4,
    111: 8, 112: 36, 113: 20, 114: 84, 115: 68, 116: 132, 117: 36, 118: 180, 119: 164, 120: 164,
    121: 164, 122: 164, 123: 164, 124: 164, 125: 164, 126: 164, 127: 84, 128: 44, 129: 44, 130: 44,
    131: 44, 132: 44, 133: 44, 134: 44, 135: 44, 136: 44, 137: 44, 138: 44, 139: 44, 140: 44,
    141: 44, 142: 44, 143: 44, 144: 32, 145: 36, 146: 36, 147: 20, 148: 4, 149: 88, 150: 8,
    151: 24, 152: 24, 153: 24, 154: 24, 155: 24, 156: 24, 157: 24, 158: 24, 159: 24, 160: 24,
    161: 24, 162: 24, 163: 24, 164: 24, 165: 24, 166: 24, 167: 52, 168: 44, 169: 84, 170: 148,
    171: 244, 172: 244, 173: 12, 174: 12, 175: 12, 176: 12, 177: 12, 178: 12, 179: 124, 180: 12,
}
KOMBI_EEL_2700_LOGICAL_SIZE = sum(EEL_KOMBI_2700_IDS.values())  # 13,856 bytes
KOMBI_RH850_WR_PRIVILEGED_EEL_IDS: frozenset[int] = KOMBI_2220_WR_PRIVILEGED_EEL_IDS | frozenset(range(0x005F, 0x0095))

KOMBI_EEL_LOGICAL_SIZES: frozenset[int] = frozenset(
    {
        KOMBI_EEL_LOGICAL_SIZE,
        KOMBI_EEL_2220_LOGICAL_SIZE,
        KOMBI_EEL_2210_LOGICAL_SIZE,
        KOMBI_EEL_2700_LOGICAL_SIZE,
    }
)

# Verified V850E2 SW 2210 (5E0 920 861 B, Škoda Octavia III) RAM / EEL addresses
KOMBI_2210_RAM_STAGING_ADDR = 0xFEDD2878  # 256-byte NvM staging buffer (8 B header at 0xFEDD2870)
KOMBI_2210_RAM_SL7_KEY_ADDR = 0xFEDD28A0  # 20 B: 16 B FD11 Level 7 key + 4 B CRC32 (+0x28)
KOMBI_2210_RAM_EEL_PHYS_TABLE_ADDR = 0xFEDC8B0C  # .EEL_Data (0x268 B) + .FAL_Data (0x2C B) -> .secdata @ 0xFEDC8DA0

# Verified V850E2 SW 2220 (8V0 920 860 E) NVM / RAM / Retention RAM addresses (from 8v0-860e-app.elf)
KOMBI_2220_SA1_DELTA = 0x4E87  # FUN_ram_00180b44 @ 0x00180B44: key = (seed + 0x4E87) mod 2^32
KOMBI_2220_RAM_STAGING_ADDR = 0xFEDD2458  # 256-byte NvM internal staging buffer (FUN_ram_000ba21a @ 0x000BA21A, NOT wiped)
KOMBI_2220_RAM_SL7_KEY_ADDR = 0xFEDD2480  # 20 B: 16B FD11 Level 7 key + 4B CRC32 (offset +0x28 in 0xFEDD2458)
KOMBI_2220_RAM_EEL_PHYS_TABLE_ADDR = 0xFEDFDE90  # 130 x u16 physical word offsets in 0x02000000..0x02007FFF
KOMBI_2220_RAM_LEVEL_ADDR = 0xFEDC9287  # Current FD11 supplier level byte (FUN_ram_00180ed2 @ 0x00180ED2)
KOMBI_2220_RAM_IMMO_MODE_ADDR = 0xFEDC8C07  # RAM mirror of NVM 0x4D (EEL 0x0068 + 0x4B), checked by FUN_ram_00089088
KOMBI_2220_RAM_ODO_MIRROR_ADDR = 0xFEDC8B70  # RAM mirror of NVM 0x47 (EEL 0x0060 + 0x04..0x0F)
KOMBI_2220_RAM_ODO_METERS_ADDR = 0xFEDC9560  # (&DAT_ram_fedc955c)[1], live odometer in meters (LE32)
KOMBI_2220_RAM_ODO_DPOOL_ADDR = 0xFEDC10EC  # DPOOL 0x226 meters (LE32), read by 22 2203
KOMBI_2220_RETAIN_ODO_DPOOL_ADDR = 0xFF760678  # Retention RAM DPOOL 0x125 meters (LE32)
KOMBI_2220_RAM_S0_ADDR = 0xFEDC8EE0  # 32 B: S0 (16 B) || S1 (16 B) packed by FUN_ram_0017a69a @ 0x0017A69A
KOMBI_2220_RAM_SLOTS_FLAG_ADDR = 0xFEDC8F15  # 1 B: bit 0 = Slot A loaded, bit 1 = Slot B loaded (0x03 = both)
KOMBI_2220_RAM_RECOG_STATE_ADDR = 0xFEDC8E94  # 1 B: transponder recognition state
KOMBI_2220_RAM_LAST_KEY_ID_ADDR = 0xFEDC8D08  # 4 B: last transponder ID read by LF coil (22 02E4)
KOMBI_2220_RAM_SLOT_A_ADDR = 0xFEDC8E30  # 16 B: raw decrypted Slot A plaintext (FUN_ram_00177048, unwiped by 2E FDE3)
KOMBI_2220_RAM_SLOT_B_ADDR = 0xFEDC8E50  # 16 B: raw decrypted Slot B plaintext (FUN_ram_00177048, unwiped by 2E FDE3)
KOMBI_2220_RAM_EEL67_ADDR = 0xFEDC8B99  # 37 B: RAM mirror of NVM 0x4C / EEL 0x0067 (key IDs + allowed/learned)
KOMBI_2220_RAM_EEL68_ADDR = 0xFEDC8BBE  # 75 B: RAM mirror of NVM 0x4D / EEL 0x0068 (VIN, K_c, flags, immo_mode)
KOMBI_2220_RAM_EEL69_ADDR = 0xFEDC8B00  # 32 B: RAM mirror of NVM 0x4E / EEL 0x0069 (S0 || S1)
KOMBI_2220_SECDATA_SCAN_RANGE: tuple[int, int] = (0xFEDC89F8, 0xFEDC92B0)

# Protected EEL blocks 0x0065..0x006F mapped to (nvm_block_id, payload_len) for 2E FD 3A -> ram_staging_addr reload at SL 7
KOMBI_NVM_STAGED_EEL_MAP: dict[int, tuple[int, int]] = {
    0x0065: (0x004A, 12),
    0x0066: (0x004B, 15),
    0x0067: (0x004C, 37),
    0x0068: (0x004D, 75),
    0x0069: (0x004E, 32),
    0x006A: (0x004F, 119),
    0x006B: (0x0050, 48),
    0x006C: (0x0051, 16),
    0x006D: (0x0052, 16),
    0x006E: (0x0053, 2),
    0x006F: (0x0054, 3),
}

# Staged sub-blocks of EEL 0x0063 (126 B) and EEL 0x0064 (146 B on 0310 / 42 B on 2220) loaded into staging RAM at SL 7
KOMBI_FD11_STAGED_SUBBLOCKS: tuple[tuple[str, bytes, int, int, int], ...] = (
    ("0x006316_level6_key", bytes.fromhex("2efd110a01"), 20, 0x0063, 0x16),
    ("0x00632A_level7_key", bytes.fromhex("2efd110a02"), 20, 0x0063, 0x2A),
    ("0x00633E_slot3_key", bytes.fromhex("2efd110a03"), 20, 0x0063, 0x3E),
    ("0x006352_32b_key", bytes.fromhex("2efd1106"), 36, 0x0063, 0x52),
    ("0x006376_flags", bytes.fromhex("2efd110a04"), 8, 0x0063, 0x76),
    ("0x006402_slot5_key", bytes.fromhex("2efd110a05"), 20, 0x0064, 0x02),
    ("0x006416_slot6_key", bytes.fromhex("2efd110a06"), 20, 0x0064, 0x16),
)

KOMBI_VERIFIED_SW_VERSIONS: tuple[str, ...] = (
    "0310",
    "0312",
    "2180",
    "2210",
    "2220",
    "3195",
    "3196",
    "3197",
    "4191",
    "6420",
    "6422",
)
KOMBI_VERIFIED_PART_NUMBERS: tuple[str, ...] = (
    "5NA920740B",
    "5NA920850B",
    "5F0920750E",
    "5F0920759E",
    "5F0920861",
    "5E0920861B",
    "8V0920860E",
    "5G1920958A",
    "5G1920840A",
    "5G1920940A",
    "5G1920895B",
    "5G1920985B",
    "5G1920791",
    "5G1920791A",
    "5G1920791B",
    "5G1920795A",
    "5G1920795B",
    "5NA920791",
    "5NA920791A",
    "5NA920791B",
    "5NA920791C",
    "3G0920740C",
    "3G0920791A",
    "3G0920791B",
    "3G0920791C",
    "3G0920798A",
    "3V0920941",
)

# Gen1 12.3" Active Info Display / FPKS (AID12, V850E2 D70F3525/D70F3526 + Fujitsu Jade-D, EV_DashBoardVDDMQBAB)
_AID12_PART_MIDS: frozenset[str] = frozenset(
    {
        "920771",
        "920791",
        "920794",
        "920795",
        "920798",
        "920871",
        "920891",
        "920894",
        "920895",
        "920971",
        "920981",
        "920985",
        "920991",
        "920995",
    }
)
# Early Gen1 12.3" V850E2 FPKS part numbers that used 920790 / 920890 with EV_DashBoardVDDMQBAB
# before facelift 10.25" RH850 FPK_E switched to 3G0920790E+, 5NA920790D+, 5G1920790D+ (EV_DashBoardVDDMQBA0).
_FPKS_790_PART_NUMBERS: frozenset[str] = frozenset(
    {
        "3G0920790",
        "3G0920790A",
        "3G0920790B",
        "3G0920790C",
        "3G0920790D",
        "3G0920890",
        "3G0920890A",
        "3G0920890B",
        "3G0920890C",
        "3G0920890D",
        "5NA920790",
        "5NA920790A",
        "5NA920790B",
        "5NA920790C",
        "5NA920890",
        "5NA920890A",
        "5NA920890B",
        "5NA920890C",
        "5G1920790",
        "5G1920790A",
        "5G1920790B",
        "5G1920790C",
        "5G1920890",
        "5G1920890A",
        "5G1920890B",
        "5G1920890C",
        "5GG920790",
        "5GG920790A",
    }
)
# RH850 10.25" FPK_E / 8" FPK Basic middle digits and FPK_E-only SW versions
_FPKE_ONLY_PART_MIDS: frozenset[str] = frozenset(
    {"920320", "920340", "920700", "920790", "920800", "920890", "920900"}
)
_FPKE_ONLY_SW_VERSIONS: frozenset[str] = frozenset(
    {
        "0510",
        "0610",
        "0620",
        "0640",
        "1651",
        "1691",
        "1701",
        "1703",
        "1710",
        "1711",
        "4192",
        "4193",
        "4310",
        "4320",
        "5320",
        "5400",
        "6170",
        "6181",
        "6221",
    }
)


def kombi_derive_secdata_addresses(
    phys_table_addr: int,
    eel_ids: dict[int, int] | None = None,
    *,
    n_blocks: int | None = None,
) -> dict[str, Any]:
    """Derive exact V850E2 `.secdata` RAM mirror & LF coil buffer addresses from `.EEL_Data` (`phys_table_addr`, returned by `22 FE30`)."""
    eids = eel_ids or EEL_KOMBI_0310_IDS
    eff_n_blocks = int(n_blocks) if (n_blocks is not None and int(n_blocks) > 0) else len(eids)
    # GHS `.EEL_Data` = 0x164 B state + (eff_n_blocks x u16 physical word offsets), 4-byte aligned:
    #   130 blocks -> 0x268 (SW 2210), 132 blocks -> 0x26C (SW 0310/0312), 134 blocks -> 0x270 (SW 4191).
    eel_data_sz = (0x164 + 2 * max(130, eff_n_blocks) + 3) & ~3
    if int(phys_table_addr) >= 0xFEDF0000:
        secdata_base = KOMBI_2220_SECDATA_SCAN_RANGE[0]
    else:
        secdata_base = (int(phys_table_addr) + eel_data_sz + 0x2C) & 0xFFFFFFFF
    eel66_sz = int(eids.get(0x0066, 22))
    if eel66_sz <= 17:
        return {
            "ram_eel_phys_table_addr": int(phys_table_addr),
            "ram_eel69_addr": secdata_base + 0x108,
            "ram_odo_mirror_addr": secdata_base + 0x178,
            "ram_eel65_addr": secdata_base + 0x184,
            "ram_eel67_addr": secdata_base + 0x1A1,
            "ram_eel68_addr": secdata_base + 0x1C6,
            "ram_immo_mode_addr": secdata_base + 0x20F,
            "ram_slot_a_addr": secdata_base + 0x438,
            "ram_slot_b_addr": secdata_base + 0x458,
            "ram_recog_state_addr": secdata_base + 0x49C,
            "ram_s0_addr": secdata_base + 0x4E8,
            "ram_slots_flag_addr": secdata_base + 0x51D,
            "ram_level_addr": secdata_base + 0x88F,
            "ram_fd11_state_addr": secdata_base + 0x8A1,
            "eel68_kessy_payload_offset": 0x3F,
            "secdata_scan_range": (secdata_base, secdata_base + 0x8B8),
            "secdata_derived": True,
        }
    if eff_n_blocks >= 134:
        # Verified on 3 MB V850E2 SW 4191 (5G1 920 791/A/B, 5G1 920 895/985 B; GHS .secinfo @ 0x12C564..0x12C5F0, .secdata = 0x944 B):
        # full 126 B EEL 0x0068 RAM mirror at +0x19C..+0x21B shifts EEL 0x0067 (+0x21C), Slot A/B (+0x494/+0x4B4), and S0/flag (+0x56C/+0x5A1).
        return {
            "ram_eel_phys_table_addr": int(phys_table_addr),
            "ram_eel69_addr": secdata_base + 0x100,
            "ram_odo_mirror_addr": secdata_base + 0x170,
            "ram_eel65_addr": secdata_base + 0x17C,
            "ram_eel68_addr": secdata_base + 0x19C,
            "ram_immo_mode_addr": secdata_base + 0x1E5,
            "ram_eel67_addr": secdata_base + 0x21C,
            "ram_slot_a_addr": secdata_base + 0x494,
            "ram_slot_b_addr": secdata_base + 0x4B4,
            "ram_recog_state_addr": secdata_base + 0x509,
            "ram_s0_addr": secdata_base + 0x56C,
            "ram_slots_flag_addr": secdata_base + 0x5A1,
            "ram_fd11_state_addr": secdata_base + 0x925,
            "ram_level_addr": secdata_base + 0x938,
            "eel68_kessy_payload_offset": 0x4B,
            "secdata_scan_range": (secdata_base, secdata_base + 0x944),
            "secdata_derived": True,
        }
    return {
        "ram_eel_phys_table_addr": int(phys_table_addr),
        "ram_eel69_addr": secdata_base + 0x108,
        "ram_odo_mirror_addr": secdata_base + 0x178,
        "ram_eel65_addr": secdata_base + 0x184,
        "ram_eel68_addr": secdata_base + 0x1A4,
        "ram_immo_mode_addr": secdata_base + 0x1ED,
        "ram_eel67_addr": secdata_base + 0x1F2,
        "ram_slot_a_addr": secdata_base + 0x474,
        "ram_slot_b_addr": secdata_base + 0x494,
        "ram_recog_state_addr": secdata_base + 0x4D9,
        "ram_s0_addr": secdata_base + 0x53C,
        "ram_slots_flag_addr": secdata_base + 0x571,
        "ram_fd11_state_addr": secdata_base + 0x8C5,
        "ram_level_addr": secdata_base + 0x90B,
        "eel68_kessy_payload_offset": 0x4B,
        "secdata_scan_range": (secdata_base, secdata_base + 0x918),
        "secdata_derived": True,
    }


def get_kombi_sw_profile(
    sw_version: str | None = None,
    part_number: str | None = None,
) -> dict[str, Any]:
    """Return the verified V850E2 Kombi firmware profile (`0310` for `5NA 920 740 B`, `5F0 920 750/759 E` or `2220` for `8V0 920 860 E`)."""
    sw_norm = "".join((sw_version or "").split()).upper()
    pn_norm = "".join((part_number or "").split()).upper()
    if sw_norm == "2210" or pn_norm.startswith(("5E0920861", "5F0920861")):
        sec2210 = kombi_derive_secdata_addresses(KOMBI_2210_RAM_EEL_PHYS_TABLE_ADDR, EEL_KOMBI_2210_IDS)
        lbl_2210 = (
            f"SEAT Kombi MQB V850E2 SW {sw_norm or '2210'} ({pn_norm})"
            if pn_norm.startswith("5F0920861")
            else "Škoda Kombi MQB V850E2 SW 2210 (5E0920861B)"
        )
        return {
            "sw_profile": "2220",
            "platform": "V850E2-KOMBI-2210",
            "target_label": lbl_2210,
            "sa1_delta": KOMBI_2220_SA1_DELTA,
            "sa1_lockout_reset_delta": KOMBI_SA1_LOCKOUT_RESET_DELTA,
            "ram_staging_addr": KOMBI_2210_RAM_STAGING_ADDR,
            "ram_sl7_key_addr": KOMBI_2210_RAM_SL7_KEY_ADDR,
            "ram_eel_phys_table_addr": KOMBI_2210_RAM_EEL_PHYS_TABLE_ADDR,
            "ram_level_addr": sec2210["ram_level_addr"],
            "ram_immo_mode_addr": sec2210["ram_immo_mode_addr"],
            "ram_odo_mirror_addr": sec2210["ram_odo_mirror_addr"],
            "ram_odo_meters_addr": KOMBI_2220_RAM_ODO_METERS_ADDR,
            "ram_odo_dpool_addr": KOMBI_2220_RAM_ODO_DPOOL_ADDR,
            "retain_odo_dpool_addr": KOMBI_2220_RETAIN_ODO_DPOOL_ADDR,
            "eel_ids": EEL_KOMBI_2210_IDS,
            "eel_logical_size": KOMBI_EEL_2210_LOGICAL_SIZE,
            "can_switch_immo_mode0_at_sl7": True,
            "immo_mode0_unlock_method": "fde3_sl7_restore",
            "ram_fd11_state_addr": sec2210["ram_fd11_state_addr"],
            "wr_privileged_eel_ids": KOMBI_2220_WR_PRIVILEGED_EEL_IDS,
            "ram_s0_addr": sec2210["ram_s0_addr"],
            "ram_slots_flag_addr": sec2210["ram_slots_flag_addr"],
            "ram_recog_state_addr": sec2210["ram_recog_state_addr"],
            "ram_last_key_id_addr": None,
            "ram_slot_a_addr": sec2210["ram_slot_a_addr"],
            "ram_slot_b_addr": sec2210["ram_slot_b_addr"],
            "ram_eel65_addr": sec2210["ram_eel65_addr"],
            "ram_eel67_addr": sec2210["ram_eel67_addr"],
            "ram_eel68_addr": sec2210["ram_eel68_addr"],
            "ram_eel69_addr": sec2210["ram_eel69_addr"],
            "eel68_kessy_payload_offset": 0x3F,
            "secdata_scan_range": sec2210["secdata_scan_range"],
            "secdata_derived": True,
            "nvm_block_immo": 0x004C,
            "nvm_block_delta": -1,
        }
    if sw_norm.startswith("22") or pn_norm.startswith("8V0920860"):
        return {
            "sw_profile": "2220",
            "platform": "V850E2-KOMBI-2220",
            "target_label": "Audi Kombi MQB V850E2 SW 2220 (8V0920860E)",
            "sa1_delta": KOMBI_2220_SA1_DELTA,
            "sa1_lockout_reset_delta": KOMBI_SA1_LOCKOUT_RESET_DELTA,
            "ram_staging_addr": KOMBI_2220_RAM_STAGING_ADDR,
            "ram_sl7_key_addr": KOMBI_2220_RAM_SL7_KEY_ADDR,
            "ram_eel_phys_table_addr": KOMBI_2220_RAM_EEL_PHYS_TABLE_ADDR,
            "ram_level_addr": KOMBI_2220_RAM_LEVEL_ADDR,
            "ram_immo_mode_addr": KOMBI_2220_RAM_IMMO_MODE_ADDR,
            "ram_odo_mirror_addr": KOMBI_2220_RAM_ODO_MIRROR_ADDR,
            "ram_odo_meters_addr": KOMBI_2220_RAM_ODO_METERS_ADDR,
            "ram_odo_dpool_addr": KOMBI_2220_RAM_ODO_DPOOL_ADDR,
            "retain_odo_dpool_addr": KOMBI_2220_RETAIN_ODO_DPOOL_ADDR,
            "eel_ids": EEL_KOMBI_2220_IDS,
            "eel_logical_size": KOMBI_EEL_2220_LOGICAL_SIZE,
            "can_switch_immo_mode0_at_sl7": True,
            "immo_mode0_unlock_method": "fde3_sl7_restore",
            "ram_fd11_state_addr": KOMBI_2220_RAM_FD11_STATE_ADDR,
            "wr_privileged_eel_ids": KOMBI_2220_WR_PRIVILEGED_EEL_IDS,
            "ram_s0_addr": KOMBI_2220_RAM_S0_ADDR,
            "ram_slots_flag_addr": KOMBI_2220_RAM_SLOTS_FLAG_ADDR,
            "ram_recog_state_addr": KOMBI_2220_RAM_RECOG_STATE_ADDR,
            "ram_last_key_id_addr": KOMBI_2220_RAM_LAST_KEY_ID_ADDR,
            "ram_slot_a_addr": KOMBI_2220_RAM_SLOT_A_ADDR,
            "ram_slot_b_addr": KOMBI_2220_RAM_SLOT_B_ADDR,
            "ram_eel67_addr": KOMBI_2220_RAM_EEL67_ADDR,
            "ram_eel68_addr": KOMBI_2220_RAM_EEL68_ADDR,
            "ram_eel69_addr": KOMBI_2220_RAM_EEL69_ADDR,
            "eel68_kessy_payload_offset": 0x3F,
            "secdata_scan_range": KOMBI_2220_SECDATA_SCAN_RANGE,
        }
    if pn_norm.startswith("8V0920856") or sw_norm in ("2700", "2800"):
        lbl_sw = sw_norm or "2700"
        lbl_pn = pn_norm or "8V0920856"
        return {
            "sw_profile": "2700",
            "platform": f"RH850-KOMBI-{lbl_sw}",
            "mcu": "Renesas RH850/D1M1H (R7F701407)",
            "is_rh850": True,
            "sa1_ram_locked": True,
            "auto_discovered_ram": True,
            "target_label": f"Audi Kombi MQB RH850 SW {lbl_sw} ({lbl_pn})",
            "sa1_delta": KOMBI_SA1_DELTA,
            "sa1_lockout_reset_delta": KOMBI_SA1_LOCKOUT_RESET_DELTA,
            "cflash_size": KOMBI_2700_CFLASH_SIZE,
            "dflash_base_addr": KOMBI_2700_DFLASH_BASE_ADDR,
            "eel_desc_addr": KOMBI_2700_EEL_DESC_ADDR,
            "ram_staging_addr": KOMBI_RAM_STAGING_ADDR,
            "ram_sl7_key_addr": KOMBI_RAM_SL7_KEY_ADDR,
            "ram_eel_phys_table_addr": KOMBI_2700_RAM_EEL_PHYS_TABLE_ADDR,
            "ram_level_addr": KOMBI_RAM_LEVEL_ADDR,
            "ram_immo_mode_addr": KOMBI_RAM_IMMO_MODE_ADDR,
            "ram_odo_mirror_addr": KOMBI_RAM_ODO_MIRROR_ADDR,
            "ram_odo_meters_addr": KOMBI_RAM_ODO_METERS_ADDR,
            "ram_odo_dpool_addr": KOMBI_RAM_ODO_DPOOL_ADDR,
            "retain_odo_dpool_addr": KOMBI_RETAIN_ODO_DPOOL_ADDR,
            "eel_ids": EEL_KOMBI_2700_IDS,
            "eel_logical_size": KOMBI_EEL_2700_LOGICAL_SIZE,
            "can_switch_immo_mode0_at_sl7": False,
            "immo_mode0_unlock_method": "fde3_sl7_restore",
            "ram_fd11_state_addr": None,
            "wr_privileged_eel_ids": KOMBI_RH850_WR_PRIVILEGED_EEL_IDS,
            "ram_s0_addr": KOMBI_RAM_S0_ADDR,
            "ram_slots_flag_addr": KOMBI_RAM_SLOTS_FLAG_ADDR,
            "ram_recog_state_addr": KOMBI_RAM_RECOG_STATE_ADDR,
            "ram_last_key_id_addr": None,
            "ram_slot_a_addr": KOMBI_RAM_SLOT_A_ADDR,
            "ram_slot_b_addr": KOMBI_RAM_SLOT_B_ADDR,
            "ram_eel67_addr": KOMBI_RAM_EEL67_ADDR,
            "ram_eel68_addr": KOMBI_RAM_EEL68_ADDR,
            "ram_eel69_addr": KOMBI_RAM_EEL69_ADDR,
            "eel68_kessy_payload_offset": 0x4B,
            "secdata_scan_range": (0xFEDA0E70, 0xFEDA2000),
        }
    if sw_norm == "0312" or pn_norm.startswith(("5F0920750", "5F0920759", "5NA920850")):
        lbl_sw = sw_norm or "0310"
        lbl_pn = pn_norm or "5F0920750E"
        brand_lbl = "VW" if lbl_pn.startswith("5NA") else "SEAT"
        return {
            "sw_profile": "0310",
            "platform": f"V850E2-KOMBI-{lbl_sw}",
            "target_label": f"{brand_lbl} Kombi MQB V850E2 SW {lbl_sw} ({lbl_pn})",
            "sa1_delta": KOMBI_SA1_DELTA,
            "sa1_lockout_reset_delta": KOMBI_SA1_LOCKOUT_RESET_DELTA,
            "ram_staging_addr": KOMBI_0312_RAM_STAGING_ADDR,
            "ram_sl7_key_addr": KOMBI_0312_RAM_SL7_KEY_ADDR,
            "ram_eel_phys_table_addr": KOMBI_0312_RAM_EEL_PHYS_TABLE_ADDR,
            "ram_level_addr": KOMBI_0312_RAM_LEVEL_ADDR,
            "ram_immo_mode_addr": KOMBI_0312_RAM_IMMO_MODE_ADDR,
            "ram_odo_mirror_addr": KOMBI_0312_RAM_ODO_MIRROR_ADDR,
            "ram_odo_meters_addr": KOMBI_RAM_ODO_METERS_ADDR,
            "ram_odo_dpool_addr": KOMBI_RAM_ODO_DPOOL_ADDR,
            "retain_odo_dpool_addr": KOMBI_RETAIN_ODO_DPOOL_ADDR,
            "eel_ids": EEL_KOMBI_0310_IDS,
            "eel_logical_size": KOMBI_EEL_LOGICAL_SIZE,
            "can_switch_immo_mode0_at_sl7": True,
            "immo_mode0_unlock_method": "direct_0x3d_ef00684b",
            "ram_fd11_state_addr": None,
            "wr_privileged_eel_ids": KOMBI_WR_PRIVILEGED_EEL_IDS,
            "ram_s0_addr": KOMBI_0312_RAM_S0_ADDR,
            "ram_slots_flag_addr": KOMBI_0312_RAM_SLOTS_FLAG_ADDR,
            "ram_recog_state_addr": KOMBI_0312_RAM_RECOG_STATE_ADDR,
            "ram_last_key_id_addr": None,
            "ram_slot_a_addr": KOMBI_0312_RAM_SLOT_A_ADDR,
            "ram_slot_b_addr": KOMBI_0312_RAM_SLOT_B_ADDR,
            "ram_eel67_addr": KOMBI_0312_RAM_EEL67_ADDR,
            "ram_eel68_addr": KOMBI_0312_RAM_EEL68_ADDR,
            "ram_eel69_addr": KOMBI_0312_RAM_EEL69_ADDR,
            "eel68_kessy_payload_offset": 0x4B,
            "secdata_scan_range": KOMBI_0312_SECDATA_SCAN_RANGE,
            "secdata_derived": True,
        }
    # Verified V850E2 AID12 (SW 2180, 3195, 3196, 3197, 4191), SW 4270 (5G1920658, 5E0920951), SW 4291 (8V0920871F),
    # and SW 642x (5G1920840A, 5G1920958A, 3V0920941) use SA1 delta +0x4E87 (same as SW 2220);
    # automatic +0x4E87 <-> +0xB80B fallback in kombi_extract_sl7_key still covers any exception.
    use_4e87 = sw_norm in ("4191", "4270", "4291", "6420") or sw_norm.startswith(("21", "31", "419", "642"))
    default_sa1_delta = KOMBI_2220_SA1_DELTA if use_4e87 else KOMBI_SA1_DELTA
    default_staging_addr = KOMBI_RAM_STAGING_ADDR
    if (
        pn_norm.startswith(("5G1920895", "5G1920985"))
        or sw_norm == "4191"
        or pn_norm in _FPKS_790_PART_NUMBERS
        or (len(pn_norm) >= 9 and pn_norm[3:9] in _AID12_PART_MIDS)
    ):
        default_staging_addr = 0xFEDDC3E0
    elif pn_norm.startswith(("5G1920840", "5G1920940")):
        default_staging_addr = 0xFEDD4AE8
    elif (pn_norm.startswith("5G1920958") and sw_norm == "6420") or (
        pn_norm.startswith("3V0920") and sw_norm.startswith("642")
    ):
        default_staging_addr = 0xFEDD5708
    return {
        "sw_profile": "0310",
        "platform": "V850E2-KOMBI-0310",
        "target_label": "VW Kombi MQB V850E2 SW 0310 (5NA920740B)",
        "sa1_delta": default_sa1_delta,
        "sa1_lockout_reset_delta": KOMBI_SA1_LOCKOUT_RESET_DELTA,
        "ram_staging_addr": default_staging_addr,
        "ram_sl7_key_addr": default_staging_addr + 0x28,
        "ram_eel_phys_table_addr": KOMBI_RAM_EEL_PHYS_TABLE_ADDR,
        "ram_level_addr": KOMBI_RAM_LEVEL_ADDR,
        "ram_immo_mode_addr": KOMBI_RAM_IMMO_MODE_ADDR,
        "ram_odo_mirror_addr": KOMBI_RAM_ODO_MIRROR_ADDR,
        "ram_odo_meters_addr": KOMBI_RAM_ODO_METERS_ADDR,
        "ram_odo_dpool_addr": KOMBI_RAM_ODO_DPOOL_ADDR,
        "retain_odo_dpool_addr": KOMBI_RETAIN_ODO_DPOOL_ADDR,
        "eel_ids": EEL_KOMBI_0310_IDS,
        "eel_logical_size": KOMBI_EEL_LOGICAL_SIZE,
        "can_switch_immo_mode0_at_sl7": True,
        "immo_mode0_unlock_method": "direct_0x3d_ef00684b",
        "ram_fd11_state_addr": None,
        "wr_privileged_eel_ids": KOMBI_WR_PRIVILEGED_EEL_IDS,
        "ram_s0_addr": KOMBI_RAM_S0_ADDR,
        "ram_slots_flag_addr": KOMBI_RAM_SLOTS_FLAG_ADDR,
        "ram_recog_state_addr": KOMBI_RAM_RECOG_STATE_ADDR,
        "ram_last_key_id_addr": None,
        "ram_slot_a_addr": KOMBI_RAM_SLOT_A_ADDR,
        "ram_slot_b_addr": KOMBI_RAM_SLOT_B_ADDR,
        "ram_eel67_addr": KOMBI_RAM_EEL67_ADDR,
        "ram_eel68_addr": KOMBI_RAM_EEL68_ADDR,
        "ram_eel69_addr": KOMBI_RAM_EEL69_ADDR,
        "eel68_kessy_payload_offset": 0x4B,
        "secdata_scan_range": KOMBI_SECDATA_SCAN_RANGE,
    }


# ────────────────────────────── Checksums & Identification Helpers ──────────────────────────────


def kombi_crc16_ccitt(data: bytes) -> int:
    """CRC-16/CCITT-FALSE (`poly=0x1021, init=0xFFFF`, big-endian in `EEL 0x0030 / 0x0038 / 0x003E / 0x0043`)."""
    return fpke_crc16_ccitt(data)


def _kombi_crc32_ok(payload: bytes, expected_4: bytes) -> bool:
    if len(expected_4) != 4:
        return False
    return (zlib.crc32(payload) & 0xFFFFFFFF) == int.from_bytes(expected_4, "little")


def kombi_eel_count(sw_version: str, part_number: str) -> int:
    """Number of logical records for the layout selected by the existing firmware profile."""
    profile = get_kombi_sw_profile(sw_version=sw_version, part_number=part_number)
    return len(profile["eel_ids"])


def is_kombi_ident(ident: list[dict[str, str]] | dict[str, Any] | None) -> bool:
    """True when UDS identification DIDs belong to a Continental V850E2 MQB `17 Kombi VDD` (not `FPK_E`)."""
    vals: dict[str, str] = {}
    f189_present = False
    f19e_present = False
    if isinstance(ident, list):
        for item in ident:
            if not isinstance(item, dict):
                continue
            did_k = str(item.get("did", "") or "").strip().upper().removeprefix("0X")
            if not did_k:
                continue
            raw_v = item.get("value")
            vals[did_k] = "" if raw_v is None else str(raw_v).strip()
        f189_present = "F189" in vals
        f19e_present = "F19E" in vals
    elif isinstance(ident, dict):
        norm_d = {
            str(k).strip().upper().removeprefix("0X"): ("" if v is None else str(v).strip())
            for k, v in ident.items()
        }
        f189_present = "SW_VERSION" in norm_d or "F189" in norm_d
        f19e_present = "ASAM_ODX" in norm_d or "F19E" in norm_d
        vals = {
            "F187": norm_d.get("PART_NUMBER") or norm_d.get("F187") or "",
            "F189": norm_d.get("SW_VERSION") or norm_d.get("F189") or "",
            "F191": norm_d.get("HW_PART_NUMBER") or norm_d.get("F191") or "",
            "F197": norm_d.get("SYSTEM_NAME") or norm_d.get("F197") or "",
            "F19E": norm_d.get("ASAM_ODX") or norm_d.get("F19E") or "",
            "F17C": norm_d.get("FAZIT") or norm_d.get("F17C") or "",
        }
    if not vals:
        return False
    odx = vals.get("F19E", "").upper()
    sys_name = vals.get("F197", "").upper()
    fazit = vals.get("F17C", "").upper()
    sw = "".join(vals.get("F189", "").split()).upper()
    part = "".join(vals.get("F187", "").split()).upper()
    hardware = "".join(vals.get("F191", "").split()).upper()
    pn = part or hardware
    meta_upper = f"{sys_name} {odx} {fazit}"
    if "FPK" in odx or "FPK" in sys_name or "AU27" in odx:
        return False
    if any(tok in meta_upper for tok in ("VISTEON", "BOSCH", "JCI", "JOHNSON", "MARELLI")):
        return False
    if fazit.startswith(("BVX", "MM7", "MM9", "MM-", "WJ3", "JCI")) or sys_name.startswith("FBEN"):
        return False
    if sw in _FPKE_ONLY_SW_VERSIONS:
        return False

    def _is_fpke_only_part(p: str) -> bool:
        if p.startswith("83A920700"):
            return True
        if len(p) < 9 or p[3:9] not in _FPKE_ONLY_PART_MIDS:
            return False
        if p in _FPKS_790_PART_NUMBERS and "MQBA0" not in odx:
            return False
        return True

    if any(_is_fpke_only_part(p) for p in (part, hardware) if p):
        return False

    def _is_aid12_or_fpks_part(p: str) -> bool:
        return p in _FPKS_790_PART_NUMBERS or (len(p) >= 9 and p[3:9] in _AID12_PART_MIDS)

    # Gen1 12.3" Active Info Display / FPKS (AID12: 5G1/5GG/3G0/5NA/3V0 920 790..D/791/794/795/798/890..D/891/895/971/981/985/991/995):
    # V850E2 D70F3525/D70F3526 units report EV_DashBoardVDDMQBAB + KOMBI and use Kombi SL 7 over UDS 0x714/0x77E.
    if any(_is_aid12_or_fpks_part(p) for p in (part, hardware) if p):
        if "MQBA0" in odx:
            return False
        if sw.startswith(("05", "06", "16", "17", "4192", "4193", "43", "53", "54", "61", "62")):
            return False
        aid_pns = [p for p in (part, hardware) if p and _is_aid12_or_fpks_part(p)]
        all_verified_aid = bool(aid_pns) and all(p in KOMBI_VERIFIED_PART_NUMBERS for p in aid_pns)
        if "VDDMQBAB" in odx and sys_name in ("", "KOMBI"):
            if all_verified_aid and not f189_present:
                return True
            return bool(sw)
        if not odx and not f19e_present and sys_name in ("", "KOMBI"):
            if all_verified_aid:
                return bool(sw) or not f189_present
            if sw in KOMBI_VERIFIED_SW_VERSIONS or sw.startswith(("21", "31", "4191")):
                return True
        return False

    if pn in KOMBI_VERIFIED_PART_NUMBERS:
        return True
    if pn.startswith(
        ("5NA920740", "5NA920850", "8V0920860", "6P0920740", "5F0920750", "5F0920759", "5E0920861", "5G1920840", "5G1920958")
    ):
        return True
    if "MQBA0" in odx:
        return bool(
            ("VDD" in odx or fazit.startswith(("VDD-", "VO3-")))
            and len(pn) >= 9
            and pn[3:9]
            in (
                "920640",
                "920650",
                "920740",
                "920741",
                "920750",
                "920760",
                "920840",
                "920841",
                "920850",
                "920860",
                "920940",
                "920941",
                "920950",
                "920960",
            )
        )
    if "VDDMQBAB" in odx or "DASHBOARDVDDMQBAB" in odx:
        return True
    if len(pn) >= 9 and pn[3:6] == "920" and sw in KOMBI_VERIFIED_SW_VERSIONS:
        return True
    return False


def kombi_support_info(
    ident: list[dict[str, str]] | dict[str, Any] | None = None,
    *,
    f189: str | None = None,
    f187: str | None = None,
    f191: str | None = None,
    f197: str | None = None,
    f19e: str | None = None,
    f17c: str | None = None,
) -> dict[str, Any]:
    """Return official support status and a clear `(PN + SW)` warning for a `17 Kombi VDD` cluster."""
    vals: dict[str, str] = {}
    if isinstance(ident, list):
        vals = {str(it.get("did", "")).upper(): str(it.get("value", "")).strip() for it in ident}
    elif isinstance(ident, dict):
        vals = {
            "F187": str(ident.get("part_number") or ident.get("F187") or "").strip(),
            "F189": str(ident.get("sw_version") or ident.get("F189") or "").strip(),
            "F191": str(ident.get("hw_part_number") or ident.get("F191") or "").strip(),
            "F197": str(ident.get("system_name") or ident.get("F197") or "").strip(),
            "F19E": str(ident.get("asam_odx") or ident.get("F19E") or "").strip(),
            "F17C": str(ident.get("fazit") or ident.get("F17C") or "").strip(),
        }

    pn = (f187 if f187 is not None else (vals.get("F187") or vals.get("F191") or (f191 or ""))).strip()
    sw = (f189 if f189 is not None else vals.get("F189", "")).strip()
    sys_name = (f197 if f197 is not None else vals.get("F197", "")).strip().upper()
    odx = (f19e if f19e is not None else vals.get("F19E", "")).strip().upper()
    fazit = (f17c if f17c is not None else vals.get("F17C", "")).strip().upper()

    if not pn and not sw:
        return {
            "verified": True,
            "part_number": "",
            "sw_version": "",
            "warning": None,
            "tone": "ok",
        }

    pn_norm = "".join(pn.split()).upper()
    sw_norm = "".join(sw.split()).upper()
    meta_upper = f"{sys_name} {odx} {fazit}"
    non_conti = any(tok in meta_upper for tok in ("VISTEON", "BOSCH", "JCI", "JOHNSON", "MARELLI"))

    if non_conti:
        verified = False
    elif sw_norm and pn_norm:
        verified = sw_norm in KOMBI_VERIFIED_SW_VERSIONS and pn_norm in KOMBI_VERIFIED_PART_NUMBERS
    elif sw_norm:
        verified = sw_norm in KOMBI_VERIFIED_SW_VERSIONS
    else:
        verified = pn_norm in KOMBI_VERIFIED_PART_NUMBERS

    warning: str | None = None
    if not verified:
        unit_id = (
            tr("common.part_with_version", pn=pn, sw=sw)
            if pn and sw
            else pn or tr("common.software_with_version", sw=sw)
        )
        warning = tr(
            "core.kombi.kombi_unit_unit_id_not_officially_verified",
            unit_id=unit_id,
        )

    return {
        "verified": verified,
        "part_number": pn,
        "sw_version": sw,
        "warning": warning,
        "tone": "ok" if verified else "warn",
    }


# ────────────────────────────── EEL Container Builders & Parsers ──────────────────────────────


def _scan_eel_t01_drps(
    dflash: bytes,
    *,
    vb_size: int = 0x800,
    n_vb: int = 28,
    base: int = 0,
) -> dict[int, tuple[int, int, int | None]]:
    """Scan all active EEL T01 virtual blocks without filtering by a fixed ID table.

    Returns `{ident: (vb, top_addr, slot_padded)}` where `slot_padded` is the 4-byte-aligned
    slot span to the next record inside the same VB (`top_j - top_{j+1}`), or `None` for the
    last DRP in a VB.
    """
    if len(dflash) < base + n_vb * vb_size:
        return {}

    active_vbs: list[tuple[int, int]] = []
    vb_entries: dict[int, list[tuple[int, int]]] = {}
    for n in range(n_vb):
        b = base + n * vb_size
        w_i0, _w_p, w_a0, _w_a1, w_ec = struct.unpack_from("<5I", dflash, b)
        w_i1 = struct.unpack_from("<I", dflash, b + vb_size - 4)[0]
        if w_i0 == EEL_MARK and w_i1 == EEL_MARK:
            continue
        if w_a0 != EEL_MARK or w_ec == 0xFFFFFFFF or eel_cs24(w_ec) != w_ec:
            continue
        active_vbs.append((n, w_ec & 0xFFFFFF))
        entries: list[tuple[int, int]] = []
        a = b + 0x18
        while a + 0x10 <= b + vb_size - 4:
            m0, m1, m2, drp = struct.unpack_from("<4I", dflash, a)
            if m0 != EEL_MARK or not (m2 == EEL_MARK or m1 == EEL_MARK):
                break
            ident = drp & 0xFFFF
            widx = (drp >> 16) & 0x7FFF
            if 1 <= ident <= 0x3FF and widx >= 0x18 and (widx & 3) == 0 and widx + 4 <= vb_size - 4:
                entries.append((ident, b + widx))
            a += 0x10
        vb_entries[n] = entries

    if not active_vbs:
        return {}

    active_nums = {n for n, _ec in active_vbs}
    ring_start = 0
    if 0 in active_nums and (n_vb - 1) in active_nums and len(active_nums) < n_vb:
        ring_start = n_vb - 1
        while ((ring_start - 1) % n_vb) in active_nums:
            ring_start = (ring_start - 1) % n_vb

    latest: dict[int, tuple[int, int, int | None]] = {}
    for n, _ec in sorted(active_vbs, key=lambda item: (item[1], (item[0] - ring_start) % n_vb)):
        entries = vb_entries.get(n, [])
        for idx, (ident, top) in enumerate(entries):
            slot_padded: int | None = None
            if idx + 1 < len(entries):
                delta = top - entries[idx + 1][1]
                if delta > 0 and (delta & 3) == 0:
                    slot_padded = delta
            latest[ident] = (n, top, slot_padded)
    return latest


def _eel_ref_match_counts(
    dflash: bytes,
    raw_latest: dict[int, tuple[int, int, int | None]],
) -> tuple[int, int, int]:
    """Return `(ok_0310, ok_2220, ok_fpke)` comparing raw DRP record headers to fixed reference tables."""
    ok_0310 = 0
    ok_2220 = 0
    ok_83a = 0
    ok_1703 = 0
    for ident, (_vb, top, _slot) in raw_latest.items():
        hdr_sz = int.from_bytes(dflash[top : top + 2], "little")
        if hdr_sz == EEL_KOMBI_0310_IDS.get(ident, -1):
            ok_0310 += 1
        if hdr_sz == EEL_KOMBI_2220_IDS.get(ident, -1):
            ok_2220 += 1
        if hdr_sz == EEL_83A_IDS.get(ident, -1):
            ok_83a += 1
        if hdr_sz == EEL_1703_IDS.get(ident, -1):
            ok_1703 += 1
    return ok_0310, ok_2220, max(ok_83a, ok_1703)


def _is_rh850_kombi_t01_pool(
    dflash: bytes,
    raw_latest: dict[int, tuple[int, int, int | None]],
) -> bool:
    """Return True when a 64 KiB EEL T01 pool belongs to an RH850 `17 Kombi VDD` (`EV_DashBoardVDDMQBAB`, e.g. `8V0920856 SW 2700`), not `FPK_E`."""
    if not raw_latest:
        return False
    r45_upper = ""
    if 0x0045 in raw_latest:
        vb45, top45, _slot45 = raw_latest[0x0045]
        hdr45 = int.from_bytes(dflash[top45 : top45 + 2], "little")
        if 32 <= hdr45 <= 256 and top45 - ((hdr45 + 3) & ~3) + 4 >= vb45 * 0x800 + 0x18:
            with contextlib.suppress(Exception):
                rec45 = _eel_record_bytes({"base": 0, "vb": 0x800, "ids": {0x0045: hdr45}}, dflash, 0x0045, top45)
                r45_upper = _clean_ascii(rec45[2:]).upper()
    if any(tok in r45_upper for tok in ("MQBA0", "FPK", "AU27")):
        return False
    ok_0310, ok_2220, ok_fpke = _eel_ref_match_counts(dflash, raw_latest)
    ok_2700 = sum(
        1
        for ident, (_vb, top, _slot) in raw_latest.items()
        if int.from_bytes(dflash[top : top + 2], "little") == EEL_KOMBI_2700_IDS.get(ident, -1)
    )
    id1_sz = int.from_bytes(dflash[raw_latest[1][1] : raw_latest[1][1] + 2], "little") if 1 in raw_latest else -1
    max_id = max(raw_latest)
    if "VDDMQBAB" in r45_upper and (max_id > 155 or id1_sz == 88 or ok_2700 > max(ok_0310, ok_2220)):
        return True
    if max_id > 205 or id1_sz >= 200:
        return False
    return bool(
        ok_2700 > ok_fpke
        and ok_2700 > max(ok_0310, ok_2220)
        and (156 <= max_id <= 205 or id1_sz == 88)
    )


def kombi_eel_layout(
    dflash: bytes | None = None,
    *,
    ids: dict[int, int] | None = None,
) -> dict[str, Any]:
    """Return the 28-VB EEL T01 container layout descriptor for Kombi (`0310` 132-record, `2220` 130-record, `2700` 180-record RH850, or dynamic)."""
    chosen_ids = dict(ids) if ids is not None else None
    if chosen_ids is None and dflash is not None and len(dflash) == KOMBI_DFLASH_SYNTH_SIZE:
        raw_latest = _scan_eel_t01_drps(dflash)
        if _is_rh850_kombi_t01_pool(dflash, raw_latest):
            from contitool.core.fpke import _refine_eel_ids_from_dflash

            chosen_ids = _refine_eel_ids_from_dflash(dflash, EEL_KOMBI_2700_IDS, vb_sz=0x800, n_vb=28, base=0)
            for ident, (_vb, top, slot_padded) in raw_latest.items():
                hdr_sz = int.from_bytes(dflash[top : top + 2], "little")
                if 3 <= hdr_sz <= 512 and slot_padded is not None and ((hdr_sz + 3) & ~3) == slot_padded:
                    chosen_ids[ident] = hdr_sz
            max_present = max(raw_latest)
            if max_present > max(chosen_ids):
                for ident in sorted(k for k in raw_latest if k > max(chosen_ids)):
                    hdr_sz = int.from_bytes(dflash[raw_latest[ident][1] : raw_latest[ident][1] + 2], "little")
                    if 3 <= hdr_sz <= 512:
                        chosen_ids[ident] = hdr_sz
        else:
            ok_0310, ok_2220, ok_fpke = _eel_ref_match_counts(dflash, raw_latest)
            has_high_id = any(ident > 130 for ident in raw_latest)
            if not has_high_id and raw_latest and ok_2220 > ok_0310:
                chosen_ids = dict(EEL_KOMBI_2220_IDS)
            else:
                chosen_ids = dict(EEL_KOMBI_0310_IDS)
            # Adapt to self-describing `<H` record headers from other V850E2 SW revisions (e.g. 6P0 920 740 A SW 1422),
            # while strictly refusing to reshape an RH850 FPK_E pool (`162`/`235` IDs, `ID 1 = 252 B`, `ok_fpke >= ok_kombi`).
            ok_kombi = max(ok_0310, ok_2220)
            id1_ok = 1 not in raw_latest or int.from_bytes(dflash[raw_latest[1][1] : raw_latest[1][1] + 2], "little") <= 64
            if raw_latest and max(raw_latest) <= 155 and id1_ok and ok_kombi > ok_fpke:
                adapted: dict[int, int] = {}
                for ident, (_vb, top, slot_padded) in raw_latest.items():
                    hdr_sz = int.from_bytes(dflash[top : top + 2], "little")
                    if 3 <= hdr_sz <= 512 and (slot_padded is None or ((hdr_sz + 3) & ~3) == slot_padded):
                        adapted[ident] = hdr_sz
                if len(adapted) >= 80 and (
                    ok_kombi >= 32 or len(adapted) >= 100 or len(adapted) >= int(len(raw_latest) * 0.85)
                ):
                    for ident, hdr_sz in adapted.items():
                        chosen_ids[ident] = hdr_sz
                    max_present = max(raw_latest)
                    for extra_id in [k for k in chosen_ids if k > max_present]:
                        del chosen_ids[extra_id]
    if chosen_ids is None:
        chosen_ids = dict(EEL_KOMBI_0310_IDS)
    return {
        "vb": 0x800,
        "n_vb": 28,
        "base": 0,
        "threshold": 8,
        "ids": dict(chosen_ids),
    }


def _choose_kombi_eel_ids_for_records(
    records: dict[int, bytes],
    eel_ids: dict[int, int] | None = None,
) -> dict[int, int]:
    if eel_ids is not None:
        return dict(eel_ids)
    r01 = records.get(0x01)
    r6b = records.get(0x6B)
    if (
        max(records, default=0) > 155
        or len(records) == len(EEL_KOMBI_2700_IDS)
        or (r01 is not None and len(r01) in (88, 86))
        or (r6b is not None and len(r6b) in (84, 82))
    ):
        base_ids = dict(EEL_KOMBI_2700_IDS)
    else:
        base_ids = dict(EEL_KOMBI_0310_IDS)
        if 131 not in records and 132 not in records:
            r64 = records.get(0x64)
            r66 = records.get(0x66)
            r03 = records.get(0x03)
            if (
                (r64 is not None and len(r64) in (42, 40))
                or (r66 is not None and len(r66) in (17, 15))
                or (r03 is not None and len(r03) in (174, 172))
                or len(records) == len(EEL_KOMBI_2220_IDS)
            ):
                base_ids = dict(EEL_KOMBI_2220_IDS)
    # If a full dynamic record set (>= 64 records, each with a matching `<H` header) is passed, adapt individual block sizes
    if len(records) >= 64 and all(
        len(raw) >= 3 and int.from_bytes(raw[:2], "little") == len(raw) for raw in records.values()
    ):
        for ident, raw in records.items():
            base_ids[ident] = len(raw)
        max_rec_id = max(records)
        if max_rec_id < max(base_ids):
            for k in [k for k in base_ids if k > max_rec_id]:
                del base_ids[k]
    return base_ids


def _build_empty_eel_t01_pool(first_rec_1: bytes, n_vb: int = 28, vb_size: int = 0x800) -> bytes:
    """Create a clean 64 KiB EEL T01 pool with VB 0 active (`EC = 1`, seeded with record `0x0001`) and VBs `1..n_vb-1` prepared."""
    df = bytearray(b"\xff" * KOMBI_DFLASH_SYNTH_SIZE)
    ec_word = eel_cs24(1)
    struct.pack_into("<5I", df, 0, 0xFFFFFFFF, EEL_MARK, EEL_MARK, EEL_MARK, ec_word)
    sz1 = len(first_rec_1)
    padded1 = (sz1 + 3) & ~3
    rec1 = (struct.pack("<H", sz1) + bytes(first_rec_1[2:sz1])).ljust(padded1, b"\xff")
    top1 = vb_size - 8
    for i in range(0, padded1, 4):
        df[top1 - i : top1 - i + 4] = rec1[i : i + 4]
    drp1 = 1 | (top1 << 16)
    struct.pack_into("<4I", df, 0x18, EEL_MARK, EEL_MARK, EEL_MARK, drp1)
    for vb in range(1, n_vb):
        base = vb * vb_size
        struct.pack_into("<5I", df, base, 0xFFFFFFFF, EEL_MARK, 0xFFFFFFFF, 0xFFFFFFFF, ec_word)
    return bytes(df)


def build_kombi_eel_dflash(
    records: dict[int, bytes],
    *,
    eel_ids: dict[int, int] | None = None,
) -> bytes:
    """Pack `{eel_id: raw_record}` (`132` records on `0310` or `130` records on `2220`) into a valid 64 KiB EEL T01 image.

    Each value in `records` may be either `size` bytes (with the 2-byte `<H` size prefix) or `size - 2` bytes
    (payload only, in which case `struct.pack('<H', size)` is prepended automatically).
    """
    target_ids = _choose_kombi_eel_ids_for_records(records, eel_ids)
    lay = kombi_eel_layout(ids=target_ids)
    norm_updates: dict[int, bytes] = {}
    for ident, exp_size in sorted(target_ids.items()):
        raw = records.get(ident)
        if raw is None:
            norm_updates[ident] = struct.pack("<H", exp_size) + (b"\xff" * (exp_size - 2))
        elif len(raw) == exp_size:
            norm_updates[ident] = struct.pack("<H", exp_size) + bytes(raw[2:])
        elif len(raw) == exp_size - 2:
            norm_updates[ident] = struct.pack("<H", exp_size) + bytes(raw)
        else:
            raise ValueError(
                f"Kombi EEL 0x{ident:04X} record length mismatch: got {len(raw)} B, expected {exp_size} B (or {exp_size - 2} B payload)"
            )
    empty_pool = _build_empty_eel_t01_pool(norm_updates[1])
    return eel_append_records(empty_pool, norm_updates, layout=lay)


def unpack_kombi_logical_eel(blob: bytes) -> dict[int, bytes]:
    """Unpack a contiguous `9,533`-byte (`SW 0310`), `8,334`-byte (`SW 2220`), `8,321`-byte (`SW 2210`), `13,856`-byte (`SW 2700`), or self-describing `<H`-prefixed logical EEL dump."""
    if len(blob) == KOMBI_EEL_LOGICAL_SIZE:
        target_ids: dict[int, int] | None = EEL_KOMBI_0310_IDS
    elif len(blob) == KOMBI_EEL_2220_LOGICAL_SIZE:
        target_ids = EEL_KOMBI_2220_IDS
    elif len(blob) == KOMBI_EEL_2210_LOGICAL_SIZE:
        target_ids = EEL_KOMBI_2210_IDS
    elif len(blob) == KOMBI_EEL_2700_LOGICAL_SIZE:
        target_ids = EEL_KOMBI_2700_IDS
    else:
        target_ids = None
    if target_ids is not None:
        records: dict[int, bytes] = {}
        off = 0
        for ident, sz in sorted(target_ids.items()):
            rec = bytes(blob[off : off + sz])
            records[ident] = struct.pack("<H", sz) + rec[2:]
            off += sz
        return records

    # Self-describing `<H`-prefixed logical stream (from dynamic `22 FE 30` EEL table discovery)
    if 4096 <= len(blob) <= 32768:
        dyn_records: dict[int, bytes] = {}
        off = 0
        ident = 1
        while off + 2 <= len(blob) and ident <= 256:
            sz = int.from_bytes(blob[off : off + 2], "little")
            if not (3 <= sz <= 512) or off + sz > len(blob):
                dyn_records.clear()
                break
            dyn_records[ident] = bytes(blob[off : off + sz])
            off += sz
            ident += 1
        if off == len(blob) and len(dyn_records) >= 64 and 0x0063 in dyn_records and 0x0068 in dyn_records:
            return dyn_records

    raise ValueError(
        f"Expected {KOMBI_EEL_LOGICAL_SIZE}-byte (SW 0310) or {KOMBI_EEL_2220_LOGICAL_SIZE}-byte (SW 2220) logical EEL image, got {len(blob)} bytes"
    )


def _deinterleave_v850_programmer_dflash(data: bytes) -> tuple[bytes, bytes] | None:
    """Detect and de-interleave a 64 KiB V850E2 programmer DataFlash dump (`[data_u32_le, blank_flag_u32_le]` x 8,192)."""
    if len(data) != KOMBI_DFLASH_SYNTH_SIZE:
        return None
    even = bytearray(KOMBI_DFLASH_POOL_SIZE)
    odd = bytearray(KOMBI_DFLASH_POOL_SIZE)
    has_zero = False
    has_ff = False
    for idx in range(0, KOMBI_DFLASH_SYNTH_SIZE, 8):
        flag = int.from_bytes(data[idx + 4 : idx + 8], "little")
        if flag == 0x00000000:
            has_zero = True
        elif flag == 0xFFFFFFFF:
            has_ff = True
        else:
            return None
        dst = idx >> 1
        even[dst : dst + 4] = data[idx : idx + 4]
        odd[dst : dst + 4] = data[idx + 4 : idx + 8]
    if not (has_zero and has_ff):
        return None
    return bytes(even), bytes(odd)


def _kombi_physical_active_vbs(raw_32k: bytes) -> list[tuple[int, int]]:
    """Return ring-rotated `(erase_counter, vb_index)` entries for verified active V850E2 physical DataFlash VBs."""
    vb_size = 0x800
    n_vb = KOMBI_DFLASH_POOL_SIZE // vb_size
    valid_vbs: list[tuple[int, int]] = []
    for blk in range(n_vb):
        base = blk * vb_size
        hdr = struct.unpack_from("<8I", raw_32k, base)
        i0 = hdr[0]
        i1_hdr = hdr[1]
        i1_tail = struct.unpack_from("<I", raw_32k, base + vb_size - 4)[0]
        # Skip erased, invalidated (I0 == I1 == EEL_MARK in either EEL T05 hdr[1] or tail word), or non-EEL blocks
        if i0 == EEL_MARK and (i1_hdr == EEL_MARK or i1_tail == EEL_MARK):
            continue
        if i0 not in (0xFFFFFFFF, EEL_MARK):
            continue
        if EEL_MARK not in hdr[:7]:
            continue
        # Classic V850E2 EEL places erase counter in hdr[7]; EEL T05 places it in hdr[5] (`a0, a1, ec_raw, link_raw, rsv`)
        ec_raw = hdr[7]
        if ec_raw == 0xFFFFFFFF or ((ec_raw >> 24) != 0 and eel_cs24(ec_raw) != ec_raw):
            cand_t05 = hdr[5]
            if (
                hdr[3] == EEL_MARK
                and hdr[4] == EEL_MARK
                and cand_t05 != 0xFFFFFFFF
                and ((cand_t05 >> 24) == 0 or eel_cs24(cand_t05) == cand_t05)
            ):
                ec_raw = cand_t05
            else:
                continue
        ec = ec_raw & 0x00FFFFFF
        if ec == 0x00FFFFFF:
            continue
        valid_vbs.append((ec, blk))

    active_nums = {blk for _ec, blk in valid_vbs}
    ring_start = 0
    if 0 in active_nums and (n_vb - 1) in active_nums and len(active_nums) < n_vb:
        ring_start = n_vb - 1
        while ((ring_start - 1) % n_vb) in active_nums:
            ring_start = (ring_start - 1) % n_vb
    return sorted(valid_vbs, key=lambda item: (item[0], (item[1] - ring_start) % n_vb))


def unpack_kombi_physical_dflash(raw_32k: bytes, *, blank_mask_32k: bytes | None = None) -> dict[int, bytes]:
    """Parse a raw `32,768`-byte (`0x02000000..0x02007FFF`) V850E2 physical DataFlash image into `{eel_id: raw_record}`."""
    if len(raw_32k) != KOMBI_DFLASH_POOL_SIZE:
        raise ValueError(f"Expected {KOMBI_DFLASH_POOL_SIZE}-byte physical V850E2 DataFlash, got {len(raw_32k)} bytes")

    vb_size = 0x800
    block_order = _kombi_physical_active_vbs(raw_32k)
    if not block_order:
        return {}

    def _extract_payload(top_word_off: int, exp_size: int, vb_blk: int) -> tuple[bytes, int] | None:
        top_off = top_word_off * 4
        vb_base = vb_blk * vb_size
        vb_min = vb_base + 0x20
        vb_max = vb_base + vb_size
        padded = (exp_size + 3) & ~3
        bottom_off = top_off - padded + 4
        if top_off < vb_min or top_off + 4 > vb_max or bottom_off < vb_min:
            return None
        out = bytearray()
        cur_off = top_off
        for _ in range(padded // 4):
            out.extend(raw_32k[cur_off : cur_off + 4])
            cur_off -= 4
        rec = bytes(out[:exp_size])
        raw_hdr = int.from_bytes(rec[:2], "little") if len(rec) >= 2 else -1
        return struct.pack("<H", exp_size) + rec[2:], raw_hdr

    def _drp_is_erased(drp_off: int) -> bool:
        if blank_mask_32k is not None:
            m0, m1 = struct.unpack_from("<II", blank_mask_32k, drp_off)
            if m0 != 0x00000000 or m1 != 0x00000000:
                return True
        w0, w1 = struct.unpack_from("<II", raw_32k, drp_off)
        return w0 == 0xFFFFFFFF and w1 == 0xFFFFFFFF

    def _parse_with_table(id_table: dict[int, int]) -> tuple[dict[int, bytes], int, bool]:
        recs: dict[int, bytes] = {}
        hdr_matches = 0
        has_high = False
        for _ec, blk in block_order:
            base = blk * vb_size
            drp_off = base + 0x20
            lowest_payload = base + vb_size
            while drp_off + 8 <= lowest_payload:
                if _drp_is_erased(drp_off):
                    break
                w0, w1 = struct.unpack_from("<II", raw_32k, drp_off)
                ident = w0 & 0xFFFF
                top_w = (w0 >> 16) & 0xFFFF
                if ident not in id_table and (w1 & 0xFFFF) in id_table:
                    ident = w1 & 0xFFFF
                    top_w = (w1 >> 16) & 0xFFFF
                exp_sz = id_table.get(ident)
                if exp_sz is not None and 0 < top_w < (KOMBI_DFLASH_POOL_SIZE // 4):
                    ext = _extract_payload(top_w, exp_sz, blk)
                    if ext is not None:
                        rec, raw_hdr = ext
                        if raw_hdr == exp_sz:
                            recs[ident] = rec
                            hdr_matches += 1
                            padded = (exp_sz + 3) & ~3
                            lowest_payload = min(lowest_payload, top_w * 4 - padded + 4)
                            if 130 < ident <= 132:
                                has_high = True
                drp_off += 8
        return recs, hdr_matches, has_high

    def _parse_dynamic() -> tuple[dict[int, bytes], int]:
        recs: dict[int, bytes] = {}
        hdr_matches = 0
        for _ec, blk in block_order:
            base = blk * vb_size
            drp_off = base + 0x20
            lowest_payload = base + vb_size
            while drp_off + 8 <= lowest_payload:
                if _drp_is_erased(drp_off):
                    break
                w0, w1 = struct.unpack_from("<II", raw_32k, drp_off)
                matched_entry = False
                for w in (w0, w1):
                    ident = w & 0xFFFF
                    top_w = (w >> 16) & 0xFFFF
                    if not (1 <= ident <= 255):
                        continue
                    top_off = top_w * 4
                    if not (base + 0x20 <= top_off <= base + vb_size - 4):
                        continue
                    cand_sz = int.from_bytes(raw_32k[top_off : top_off + 2], "little")
                    if not (3 <= cand_sz <= 512):
                        continue
                    ext = _extract_payload(top_w, cand_sz, blk)
                    if ext is not None:
                        rec, raw_hdr = ext
                        if raw_hdr == cand_sz:
                            recs[ident] = rec
                            hdr_matches += 1
                            padded = (cand_sz + 3) & ~3
                            lowest_payload = min(lowest_payload, top_off - padded + 4)
                            matched_entry = True
                            break
                if not matched_entry and w0 == 0xFFFFFFFF:
                    break
                drp_off += 8
        return recs, hdr_matches

    candidates: list[tuple[int, int, dict[int, bytes]]] = []
    recs_0310, ok_0310, has_high = _parse_with_table(EEL_KOMBI_0310_IDS)
    candidates.append((ok_0310, len(recs_0310), recs_0310))
    if not has_high:
        recs_2220, ok_2220, _ = _parse_with_table(EEL_KOMBI_2220_IDS)
        recs_2210, ok_2210, _ = _parse_with_table(EEL_KOMBI_2210_IDS)
        candidates.append((ok_2220, len(recs_2220), recs_2220))
        candidates.append((ok_2210, len(recs_2210), recs_2210))
    recs_dyn, ok_dyn = _parse_dynamic()
    # Prefer verified static tables on ties; use dynamic `<H` parser when it recovers strictly more records
    best_ok, best_len, best_recs = max(candidates, key=lambda item: (item[0], item[1]))
    if ok_dyn > best_ok and len(recs_dyn) >= best_len and 0x0063 in recs_dyn and 0x0068 in recs_dyn:
        return recs_dyn
    return best_recs


def normalize_kombi_dflash_input(data: bytes) -> bytes:
    """Convert a 32 KiB physical DataFlash dump, 64 KiB V850 programmer interleaved dump, logical EEL dump, or 64 KiB EEL T01 `Dflash.bin` into a 64 KiB EEL T01 image."""
    if len(data) in KOMBI_EEL_LOGICAL_SIZES:
        return build_kombi_eel_dflash(unpack_kombi_logical_eel(data))
    if len(data) == KOMBI_DFLASH_POOL_SIZE and is_kombi_dflash(data):
        return build_kombi_eel_dflash(unpack_kombi_physical_dflash(data))
    if len(data) == KOMBI_DFLASH_SYNTH_SIZE:
        deint = _deinterleave_v850_programmer_dflash(data)
        if deint is not None:
            even_32k, odd_32k = deint
            recs = unpack_kombi_physical_dflash(even_32k, blank_mask_32k=odd_32k)
            if len(recs) >= 60:
                return build_kombi_eel_dflash(recs)
        if is_kombi_dflash(data):
            return bytes(data)
    if 4096 <= len(data) < KOMBI_DFLASH_POOL_SIZE and is_kombi_dflash(data):
        recs = unpack_kombi_logical_eel(data)
        return build_kombi_eel_dflash(recs, eel_ids={k: len(v) for k, v in recs.items()})
    raise ValueError(
        tr("core.kombi.invalid_kombi_dataflash_dump_data_count_b", data_count=len(data))
    )


def is_kombi_dflash(data: bytes) -> bool:
    """True when `data` is a valid Kombi DataFlash dump (`32 KiB` physical, `64 KiB` V850 programmer dump, logical EEL, or `64 KiB` V850E2/RH850 EEL T01)."""
    if len(data) in KOMBI_EEL_LOGICAL_SIZES:
        if len(data) == KOMBI_EEL_2220_LOGICAL_SIZE:
            target_ids = EEL_KOMBI_2220_IDS
        elif len(data) == KOMBI_EEL_2210_LOGICAL_SIZE:
            target_ids = EEL_KOMBI_2210_IDS
        elif len(data) == KOMBI_EEL_2700_LOGICAL_SIZE:
            target_ids = EEL_KOMBI_2700_IDS
        else:
            target_ids = EEL_KOMBI_0310_IDS
        off = 0
        valid_headers = 0
        for _ident, sz in sorted(target_ids.items()):
            hdr = int.from_bytes(data[off : off + 2], "little")
            if hdr == sz:
                valid_headers += 1
            off += sz
        return valid_headers >= 115
    if len(data) == KOMBI_DFLASH_POOL_SIZE:
        try:
            if not _kombi_physical_active_vbs(data):
                return False
            recs = unpack_kombi_physical_dflash(data)
            return len(recs) >= 60
        except Exception:
            return False
    if len(data) == KOMBI_DFLASH_SYNTH_SIZE:
        deint = _deinterleave_v850_programmer_dflash(data)
        if deint is not None:
            even_32k, odd_32k = deint
            try:
                if _kombi_physical_active_vbs(even_32k):
                    recs = unpack_kombi_physical_dflash(even_32k, blank_mask_32k=odd_32k)
                    if len(recs) >= 60:
                        return True
            except Exception:
                pass
        if is_fpke_dflash(data):
            raw_latest = _scan_eel_t01_drps(data)
            if not raw_latest:
                return False
            hdr_slot_ok = 0
            for _ident, (_vb, top, slot_padded) in raw_latest.items():
                hdr_sz = int.from_bytes(data[top : top + 2], "little")
                if 3 <= hdr_sz <= 512 and (slot_padded is None or ((hdr_sz + 3) & ~3) == slot_padded):
                    hdr_slot_ok += 1
            if hdr_slot_ok < 80:
                return False
            if _is_rh850_kombi_t01_pool(data, raw_latest):
                return True
            rsa_end = FPKE_DFLASH_FBL_RSAKEY_OFFSET + FPKE_DFLASH_FBL_RSAKEY_SIZE
            if data[FPKE_DFLASH_FBL_RSAKEY_OFFSET:rsa_end] != b"\xff" * FPKE_DFLASH_FBL_RSAKEY_SIZE:
                return False
            if max(raw_latest) > 155:
                return False
            if 1 in raw_latest and int.from_bytes(data[raw_latest[1][1] : raw_latest[1][1] + 2], "little") > 64:
                return False
            ok_0310, ok_2220, ok_fpke = _eel_ref_match_counts(data, raw_latest)
            if max(ok_0310, ok_2220) <= ok_fpke:
                return False
            return True
        return False
    if 4096 <= len(data) < KOMBI_DFLASH_POOL_SIZE:
        try:
            recs = unpack_kombi_logical_eel(data)
            return len(recs) >= 80 and 0x0063 in recs and 0x0068 in recs
        except Exception:
            return False
    return False


def detect_kombi_files(paths: list[Path]) -> dict[str, Path]:
    """Classify loose files or a directory's contents into `{'dflash', 'eel_logical', 'cflash', 'report'}` for Kombi."""
    found: dict[str, Path] = {}
    candidates: list[Path] = []
    for p in paths:
        if p.is_dir():
            candidates.extend(sorted(c for c in p.iterdir() if c.is_file()))
        elif p.is_file():
            candidates.append(p)
    for p in candidates:
        low = p.name.lower()
        if low.endswith(".json") and ("kombi" in low or "dflash" in low):
            found.setdefault("report", p)
            continue
        try:
            sz = p.stat().st_size
        except OSError:
            continue
        if sz == KOMBI_DFLASH_SYNTH_SIZE:
            raw = p.read_bytes()
            if is_kombi_dflash(raw):
                found["dflash"] = p
        elif sz == KOMBI_DFLASH_POOL_SIZE:
            raw = p.read_bytes()
            if is_kombi_dflash(raw):
                found.setdefault("physical_dflash", p)
                found.setdefault("dflash", p)
        elif sz in KOMBI_EEL_LOGICAL_SIZES or (4096 <= sz < KOMBI_DFLASH_POOL_SIZE and "logical" in low):
            raw = p.read_bytes()
            if is_kombi_dflash(raw):
                found.setdefault("eel_logical", p)
                found.setdefault("dflash", p)
        elif sz in (0x200000, KOMBI_CFLASH_SIZE, 0x400000, KOMBI_2700_CFLASH_SIZE):
            found.setdefault("cflash", p)
    return found


# ────────────────────────────── Kombi V850E2 DataFlash Analysis ──────────────────────────────


def analyze_kombi_dflash(dflash: bytes, cflash: bytes | None = None) -> dict[str, Any]:  # noqa: ARG001
    """Parse a Kombi V850E2 DataFlash image (`64 KiB` EEL T01 or `9,533 B` / `8,334 B` logical EEL) natively without RH850 assumptions."""
    norm_df = normalize_kombi_dflash_input(dflash)
    lay = kombi_eel_layout(norm_df)
    blocks, latest = eel_parse_pool(lay, norm_df)
    state_counts: dict[str, int] = {"active": 0, "prepared": 0, "invalid": 0, "inconsistent": 0}
    for b in blocks:
        state_counts[b["state"]] = state_counts.get(b["state"], 0) + 1

    records: dict[int, bytes] = {}
    sources: dict[str, dict[str, Any]] = {}
    missing_ids: list[str] = []
    for ident in (
        0x30, 0x35, 0x38, 0x3E, 0x43, 0x45, 0x46,
        0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6A, 0x6B, 0x6C, 0x6D, 0x6E,
        0x74, 0x90, 0xAA,
    ):
        if ident not in lay["ids"]:
            continue
        try:
            rec, src = eel_read_record_any(lay, norm_df, ident)
            records[ident] = rec
            sources[f"0x{ident:02X}"] = src
        except KeyError:
            if ident in (0x63, 0x64, 0x67, 0x68, 0x69, 0x6A, 0x6B, 0x6C, 0x6D):
                missing_ids.append(f"0x{ident:02X}")

    items: list[dict[str, Any]] = []
    fd11_id = ""
    if 0x63 in records and len(records[0x63]) >= 0x76:
        r63 = records[0x63]
        fd11_id = r63[0x02:0x11].hex()
        items.append(
            {
                "key_id": "fd11_l0_6",
                "name": "FD11 vendor levels 0..6",
                "hex": r63[0x16:0x26].hex(),
                "role": "FD11 AES-128 key (levels 0..6, EEL 0x63+0x16)",
                "crc_valid": _crc32_le_ok(r63[0x16:0x26], r63[0x26:0x2A]),
            }
        )
        items.append(
            {
                "key_id": "fd11_l7",
                "name": "FD11 vendor level 7",
                "hex": r63[0x2A:0x3A].hex(),
                "role": "FD11 AES-128 key (level 7, EEL 0x63+0x2A)",
                "crc_valid": _crc32_le_ok(r63[0x2A:0x3A], r63[0x3A:0x3E]),
            }
        )
        items.append(
            {
                "key_id": "aux_63_3e",
                "name": "FD11 slot 3 key (0x63+0x3E)",
                "hex": r63[0x3E:0x4E].hex(),
                "role": "FD11 slot 3 auxiliary key (EEL 0x63+0x3E)",
                "crc_valid": _crc32_le_ok(r63[0x3E:0x4E], r63[0x4E:0x52]),
            }
        )
        if r63[0x52:0x72] != b"\xff" * 32:
            items.append(
                {
                    "key_id": "fd11_32b_key",
                    "name": "FD11 32-byte key (0x63+0x52)",
                    "hex": r63[0x52:0x72].hex(),
                    "role": "FD11 32-byte key (EEL 0x63+0x52, 2E FD 11 06)",
                    "crc_valid": _kombi_crc32_ok(r63[0x52:0x72], r63[0x72:0x76]),
                }
            )
    if 0x64 in records and len(records[0x64]) >= 0x2A:
        r64 = records[0x64]
        items.append(
            {
                "key_id": "aux_64_02",
                "name": "FD11 slot 5 key (0x64+0x02)",
                "hex": r64[0x02:0x12].hex(),
                "role": "FD11 slot 5 auxiliary key (EEL 0x64+0x02)",
                "crc_valid": _crc32_le_ok(r64[0x02:0x12], r64[0x12:0x16]),
            }
        )
        if r64[0x16:0x26] != b"\xff" * 16:
            items.append(
                {
                    "key_id": "aux_64_16",
                    "name": "FD11 slot 6 key (0x64+0x16)",
                    "hex": r64[0x16:0x26].hex(),
                    "role": "FD11 slot 6 auxiliary key (EEL 0x64+0x16)",
                    "crc_valid": _crc32_le_ok(r64[0x16:0x26], r64[0x26:0x2A]),
                }
            )
    if 0x68 in records and len(records[0x68]) >= 0x40:
        r68 = records[0x68]
        items.append(
            {
                "key_id": "kc",
                "name": "K_c",
                "hex": r68[0x28:0x38].hex(),
                "role": "Immobilizer master key (EEL 0x68+0x28)",
                "crc_valid": None,
            }
        )
    if 0x6B in records and len(records[0x6B]) == 0x32:
        # V850E2 Kombi (50 B record, 48 B payload):
        #   +0x02..+0x11: CP /4 master VIN[3..16] (14 B + 2 B pad)
        #   +0x12..+0x21: CP /1 GFA (DID 0x00BD, 16 B)
        #   +0x22..+0x31: CP /3 IKA (DID 0x00BE, 16 B)
        r6b = records[0x6B]
        items.append(
            {
                "key_id": "ika_cp3",
                "name": "IKA / CP working key /3",
                "hex": r6b[0x22:0x32].hex(),
                "role": "Component protection individual working key (EEL 0x6B+0x22, UDS 00BE)",
                "crc_valid": None,
            }
        )
        items.append(
            {
                "key_id": "cp1_bank_0",
                "name": "CP /1 bank 0 (GFA)",
                "hex": r6b[0x12:0x22].hex(),
                "role": "Component protection slot 1 / GFA key (EEL 0x6B+0x12, UDS 00BD)",
                "crc_valid": None,
            }
        )
        items.append(
            {
                "key_id": "cp4_vin_tail",
                "name": "CP /4 master VIN[3..16]",
                "hex": r6b[0x02:0x12].hex(),
                "role": "Component protection slot 4 master VIN tail (EEL 0x6B+0x02)",
                "crc_valid": None,
            }
        )
    elif 0x6B in records and len(records[0x6B]) >= 0x52:
        # RH850 Kombi VDD (84 B record, same layout as RH850 FPK_E):
        #   +0x02..+0x11: CP /3 IKA (16 B)
        #   +0x12..+0x51: CP /1 banks 0..3 (4 x 16 B; bank 0 = GFA)
        r6b = records[0x6B]
        items.append(
            {
                "key_id": "ika_cp3",
                "name": "IKA / CP working key /3",
                "hex": r6b[0x02:0x12].hex(),
                "role": "Component protection individual working key (EEL 0x6B+0x02)",
                "crc_valid": None,
            }
        )
        for idx in range(4):
            raw_bank = r6b[0x12 + idx * 16 : 0x22 + idx * 16]
            items.append(
                {
                    "key_id": f"cp1_bank_{idx}",
                    "name": "CP /1 bank 0 (GFA)" if idx == 0 else f"CP /1 bank {idx}",
                    "hex": raw_bank.hex(),
                    "role": (
                        "Component protection slot 1 / GFA key (EEL 0x6B+0x12)"
                        if idx == 0
                        else "Additional CP key-bank material"
                    ),
                    "crc_valid": None,
                }
            )

    known_hex = {it["hex"] for it in items}
    crc_fields: list[dict[str, Any]] = []
    for ident in sorted(latest):
        try:
            vb, top, _ref = latest[ident]
            size = lay["ids"][ident]
            if top - ((size + 3) & ~3) + 4 < lay["base"] + vb * lay["vb"] + 0x18:
                continue
            rec = _eel_record_bytes(lay, norm_df, ident, top)
        except Exception:
            continue
        for off in range(2, len(rec) - 19):
            raw = rec[off : off + 16]
            if raw != b"\xff" * 16 and _crc32_le_ok(raw, rec[off + 16 : off + 20]) and raw.hex() not in known_hex:
                known_hex.add(raw.hex())
                crc_fields.append(
                    {
                        "name": f"EEL 0x{ident:02X}+0x{off:02X}",
                        "hex": raw.hex(),
                        "role": "CRC-valid 16-byte field",
                        "crc_valid": True,
                    }
                )

    r68_opt = records.get(0x68, b"")
    r69_opt = records.get(0x69, b"")
    r6c_opt = records.get(0x6C, b"")
    r6d_opt = records.get(0x6D, b"")
    slot_secrets = {
        "S0": r69_opt[0x02:0x12].hex() if len(r69_opt) >= 0x12 else "",
        "S1": r69_opt[0x12:0x22].hex() if len(r69_opt) >= 0x22 else "",
        "A_crc32_le": r68_opt[0x38:0x3C].hex() if len(r68_opt) >= 0x3C else "",
        "B_crc32_le": r68_opt[0x3C:0x40].hex() if len(r68_opt) >= 0x40 else "",
    }
    is_rh850 = (
        len(lay["ids"]) >= 160
        or lay["ids"].get(0x006B, 50) >= 84
        or lay["ids"].get(0x0001, 5) == 88
    )
    r74_opt = records.get(0x74, b"")
    r90_opt = records.get(0x90, b"")
    cp2_she_prov = bool(
        is_rh850
        and (
            (len(r74_opt) >= 6 and r74_opt[2:6] not in (b"\x00" * 4, b"\xff" * 4))
            or (len(r90_opt) >= 0x20 and r90_opt[0x10:0x20] not in (b"\x00" * 16, b"\xff" * 16))
        )
    )
    cp_err_cnt = int.from_bytes(r6d_opt[0x02:0x04], "little") if len(r6d_opt) >= 0x04 else None
    cp_adapted = (r6d_opt[0x0B] == 1) if len(r6d_opt) >= 0x0C else None
    cp_vin_prefix = _clean_ascii(r6d_opt[0x08:0x0B]) if len(r6d_opt) >= 0x0B else ""
    cp_state = {
        "prng_0": r6c_opt[0x02:0x12].hex() if len(r6c_opt) >= 0x12 else "",
        "record_2_first_10": r6d_opt[0x02:0x0C].hex() if len(r6d_opt) >= 0x0C else "",
        "error_counter": cp_err_cnt if cp_err_cnt != 0xFFFF else None,
        "active": bool(cp_err_cnt is not None and cp_err_cnt != 0xFFFF and cp_err_cnt >= 0x1F and not cp2_she_prov),
        "adapted": True if cp2_she_prov and not cp_adapted else cp_adapted,
        "vin_prefix": cp_vin_prefix,
        "j533_ref_hex": r6d_opt[0x04:0x08].hex().upper() if len(r6d_opt) >= 0x08 else "",
    }
    if is_rh850:
        cp_state["cp2_she_provisioned"] = cp2_she_prov

    r66_raw = records.get(0x66)
    r66_for_immo = r66_raw.ljust(0x16, b"\xff") if (r66_raw is not None and 0x11 <= len(r66_raw) < 0x16) else r66_raw
    immo_cfg = parse_fpke_immo_config(r66_for_immo, records.get(0x68), records.get(0x6E), is_kombi=True)
    odo_info = vote_fpke_odometer(records.get(0x60), records.get(0x35))

    meta: dict[str, Any] = {}
    if 0x68 in records and len(records[0x68]) >= 0x28:
        vin_raw = records[0x68][0x17:0x28]
        if vin_raw not in (b"\x00" * 17, b"\xff" * 17, b"-" * 17):
            vin_str = _clean_ascii(vin_raw)
            if len(vin_str) >= 11 and vin_str.strip("-") != "":
                meta["vin"] = vin_str
    if immo_cfg["immo_mode"] is not None:
        meta["immo_mode"] = immo_cfg["immo_mode"]
    if immo_cfg["power_class"] is not None:
        meta["power_class"] = immo_cfg["power_class_hex"]
        meta["power_class_int"] = immo_cfg["power_class"]
    if immo_cfg["EEL_0x68_present"]:
        meta["partners_mask"] = immo_cfg["partners_mask_hex"]
        meta["adapted_partners"] = immo_cfg["adapted_partner_codes"]
    if 0x45 in records and len(records[0x45]) >= 76:
        r45 = records[0x45]
        sw_tag = _clean_ascii(r45[2:6])
        if sw_tag.isdigit():
            meta["sw_version_eel"] = sw_tag
        odx_str = _clean_ascii(r45[12:37])
        if odx_str:
            meta["asam_odx"] = odx_str
        pn = _clean_ascii(r45[37:49])
        if pn:
            meta["part_number"] = pn
        hw_pn = _clean_ascii(r45[64:76])
        if hw_pn:
            meta["hw_part_number"] = hw_pn
    if 0x46 in records and len(records[0x46]) >= 23:
        ds_pn = _clean_ascii(records[0x46][11:22])
        if ds_pn:
            meta["dataset_pn"] = ds_pn
    is_2220 = (
        not is_rh850
        and (
            lay["ids"].get(0x0066, 22) <= 17
            or meta.get("sw_version_eel") == "2220"
        )
    )
    if 0x30 in records and len(records[0x30]) >= 31:
        r30 = records[0x30]
        meta["coding_hex"] = r30[11:31].hex().upper()
        if len(r30) == 43:
            crc_stored = int.from_bytes(r30[-2:], "big")
            crc_calc = kombi_crc16_ccitt(r30[2:-2])
            if not (is_2220 and crc_stored == 0x0000):
                meta["coding_crc16_hex"] = f"{crc_stored:04X}"
                meta["coding_crc16_valid"] = crc_stored == crc_calc
        elif len(r30) == 44 and is_rh850:
            crc_stored = int.from_bytes(r30[41:43], "big")
            crc_calc = kombi_crc16_ccitt(r30[2:41])
            meta["coding_crc16_hex"] = f"{crc_stored:04X}"
            meta["coding_crc16_valid"] = crc_stored == crc_calc
    if odo_info["odometer_km"] is not None:
        meta["odometer_km"] = odo_info["odometer_km"]
        meta["odometer_unanimous"] = odo_info["unanimous"]
        meta["odometer_repair_count"] = odo_info["repair_count"]

    crc16_checks: dict[str, dict[str, Any]] = {}
    if is_rh850:
        for cid, crc_off in ((0x0030, 41), (0x00AA, 146)):
            rec = records.get(cid)
            if rec is not None and len(rec) >= crc_off + 2 and rec[2:crc_off] != (b"\xff" * (crc_off - 2)):
                c_stored = int.from_bytes(rec[crc_off : crc_off + 2], "big")
                c_calc = kombi_crc16_ccitt(rec[2:crc_off])
                crc16_checks[f"0x{cid:02X}"] = {
                    "stored": f"{c_stored:04X}",
                    "calculated": f"{c_calc:04X}",
                    "valid": c_stored == c_calc,
                }
    else:
        crc16_ids = frozenset({0x003E}) if is_2220 else KOMBI_CRC16_EEL_IDS
        for cid in sorted(crc16_ids):
            rec = records.get(cid)
            if rec is not None and len(rec) >= 6:
                c_stored = int.from_bytes(rec[-2:], "big")
                c_calc = kombi_crc16_ccitt(rec[2:-2])
                crc16_checks[f"0x{cid:02X}"] = {
                    "stored": f"{c_stored:04X}",
                    "calculated": f"{c_calc:04X}",
                    "valid": c_stored == c_calc,
                }

    secret_sources = {k: v for k, v in sources.items() if int(k, 16) >= 0x63}
    rh850_sw = meta.get("sw_version_eel") or "2700"
    return {
        "platform": (
            f"RH850-KOMBI-{rh850_sw}"
            if is_rh850
            else ("V850E2-KOMBI-2220" if is_2220 else "V850E2-KOMBI-0310")
        ),
        "mcu": (
            "Renesas RH850/D1M1H (R7F701407)"
            if is_rh850
            else "Renesas/NEC V850E2/Dx4 (uPD70F3526)"
        ),
        "access_method": (
            "uds_0x23_fd11_sl7_rh850"
            if is_rh850
            else (
                "uds_0x23_fd11_sl7_staging_0xfedd2480"
                if is_2220
                else "uds_0x23_fd11_sl7_staging_0xfedd5530"
            )
        ),
        "sha256": hashlib.sha256(norm_df).hexdigest(),
        "pool": {
            "virtual_blocks": lay["n_vb"],
            "vb_size": lay["vb"],
            "states": state_counts,
            "active_ids": len(latest),
            "total_ids": len(lay["ids"]),
        },
        "metadata": meta,
        "crc16_checks": crc16_checks,
        "immo_config": immo_cfg,
        "odometer": odo_info,
        "fd11_identifier": fd11_id,
        "record_sources": secret_sources,
        "missing_secret_records": missing_ids,
        "items": items,
        "crc_fields": crc_fields,
        "slot_secrets": slot_secrets,
        "component_protection_state": cp_state,
        "transponder_records": parse_fpke_transponders(records.get(0x67), records.get(0x6A)),
    }


def extract_kombi_immo_passport(dflash: bytes, cflash: bytes | None = None) -> dict[str, Any]:
    """Build the read-only ContiTool Immo / WFS5 JSON passport for a Continental V850E2 Kombi (`5NA 920 740 B` / `8V0 920 860 E`)."""
    if is_mqb_immo_bin(dflash):
        return extract_mqb_immo_passport(dflash)
    norm_df = normalize_kombi_dflash_input(dflash)
    info = analyze_kombi_dflash(norm_df, cflash)
    lay = kombi_eel_layout(norm_df)

    raw_recs: dict[int, bytes] = {}
    rec_sources: dict[str, dict[str, Any]] = {}
    for ident in (0x66, 0x67, 0x68, 0x69, 0x6A, 0x6B, 0x6C, 0x6D, 0x6E):
        if ident not in lay["ids"]:
            continue
        with contextlib.suppress(KeyError):
            rec, src = eel_read_record_any(lay, norm_df, ident)
            raw_recs[ident] = rec
            rec_sources[f"0x{ident:02X}"] = src

    r68 = raw_recs.get(0x68)
    r69 = raw_recs.get(0x69)
    r6a = raw_recs.get(0x6A)

    vin_val: str | None = None
    vin_state = "missing"
    if r68 is not None and len(r68) >= 0x28:
        vin_bytes = r68[0x17:0x28]
        if vin_bytes in (b"\xff" * 17, b"\x00" * 17, b"-" * 17):
            vin_state = "empty"
        elif all((48 <= b <= 57) or (65 <= b <= 90) for b in vin_bytes):
            vin_val = vin_bytes.decode("ascii")
            vin_state = "present"
        else:
            vin_state = "corrupted"

    cs_val: str | None = None
    cs_state = "missing"
    if r68 is not None and len(r68) >= 0x38:
        cs_bytes = r68[0x28:0x38]
        if cs_bytes in (b"\xff" * 16, b"\x00" * 16, b"\xaa" * 16):
            cs_state = "empty"
        else:
            cs_val = cs_bytes.hex().upper()
            cs_state = "present"

    vdo_cs_plus: str | None = None
    crc_a_le: str | None = None
    crc_b_le: str | None = None
    vdo_state = "missing"
    if r68 is not None and len(r68) >= 0x40:
        vdo_bytes = r68[0x38:0x40]
        if vdo_bytes in (b"\xff" * 8, b"\x00" * 8):
            vdo_state = "empty"
        else:
            vdo_cs_plus = vdo_bytes.hex().upper()
            crc_a_le = vdo_bytes[:4].hex().upper()
            crc_b_le = vdo_bytes[4:8].hex().upper()
            vdo_state = "present"

    immo_cfg = info["immo_config"]
    tp = info["transponder_records"]

    s0_hex = r69[0x02:0x12].hex().upper() if (r69 is not None and len(r69) >= 0x12) else None
    s1_hex = r69[0x12:0x22].hex().upper() if (r69 is not None and len(r69) >= 0x22) else None
    if r69 is None:
        s0_s1_state = "missing"
    elif s0_hex == "FF" * 16 and s1_hex == "FF" * 16:
        s0_s1_state = "empty_expected_in_mode_1" if immo_cfg.get("immo_mode") == 1 else "empty"
    else:
        s0_s1_state = "present"

    return {
        "schema": "contitool.kombi.immo_passport.v1",
        "read_only": True,
        "platform": info.get("platform", "V850E2-KOMBI-0310"),
        "eel_total_ids": len(lay["ids"]),
        "dflash_sha256": info["sha256"],
        "cflash_sha256": hashlib.sha256(cflash).hexdigest() if cflash is not None else None,
        "record_sources": rec_sources,
        "immo": {
            "personalized": cs_state == "present",
            "vin": vin_val,
            "vin_state": vin_state,
            "cs": cs_val,
            "kc": cs_val,
            "k_ffb": immo_cfg.get("k_ffb_hex") or None,
            "cs_state": cs_state,
            "vdo_cs_plus": vdo_cs_plus,
            "crc32_a_le": crc_a_le,
            "crc32_b_le": crc_b_le,
            "vdo_cs_plus_state": vdo_state,
            "power_class": immo_cfg.get("power_class_byte"),
            "power_class_hex": immo_cfg.get("power_class_hex"),
            "power_class_int": immo_cfg.get("power_class"),
            "status": immo_cfg.get("status_5b") or None,
            "mac_fields": dict(immo_cfg.get("mac_fields") or {}),
            "mac4": immo_cfg.get("mac4") or None,
            "keys": list(tp.get("display_ids") or []),
            "key_slots": list(tp.get("key_ids") or []),
            "counts": {
                "allowed_keys": tp.get("allowed_keys", 0),
                "learned_keys": tp.get("learned_keys", 0),
                "session_xor_flags": tp.get("session_xor_flags", 0),
                "queue_count": tp.get("queue_count", 0),
                "queue_pending_mask": tp.get("queue_pending_mask", 0),
                "queue_flags": tp.get("queue_flags", 0),
            },
            "mode_and_flags": {
                "immo_mode": immo_cfg.get("immo_mode"),
                "identity_counter": immo_cfg.get("identity_counter"),
                "partners_mask": immo_cfg.get("partners_mask"),
                "partners_mask_hex": immo_cfg.get("partners_mask_hex"),
                "adapted_partner_codes": list(immo_cfg.get("adapted_partner_codes") or []),
                "learning_partners_mask": immo_cfg.get("learning_partners_mask", 0),
                "lf_reader_config": immo_cfg.get("lf_reader_config"),
                "immo_flags": immo_cfg.get("immo_flags"),
                "s0_s1_stored_in_0x69": immo_cfg.get("s0_s1_stored_in_0x69", False),
                "cp_deferred": immo_cfg.get("cp_deferred", False),
                "key_transport_raw": immo_cfg.get("key_transport_raw"),
                "key_over_can": immo_cfg.get("key_over_can", False),
                "restart_window_disabled": immo_cfg.get("restart_window_disabled", False),
                "lockout_counters": list(immo_cfg.get("lockout_counters") or []),
                "lock_mode_0x6e": immo_cfg.get("lock_mode_0x6e") or None,
            },
            "partners": list(immo_cfg.get("partners") or []),
            "s0_s1": {
                "state": s0_s1_state,
                "S0": None if s0_hex == "FF" * 16 else s0_hex,
                "S1": None if s1_hex == "FF" * 16 else s1_hex,
            },
            "key_queue_0x6a": {
                "present": r6a is not None,
                "usable_key_data": tp.get("usable_key_data", False),
                "entries": list(tp.get("entries") or []),
            },
        },
        "component_protection_separate": {
            "ika_cp3": next((it["hex"].upper() for it in info["items"] if it["key_id"] == "ika_cp3"), None),
            "cp1_gfa": next((it["hex"].upper() for it in info["items"] if it["key_id"] == "cp1_bank_0"), None),
            "cp4_vin_tail": next((it["hex"].upper() for it in info["items"] if it["key_id"] == "cp4_vin_tail"), None),
            **info["component_protection_state"],
        },
        "cluster_metadata": dict(info["metadata"]),
    }


# ────────────────────────────── Kombi V850E2 Semantic Editor ──────────────────────────────


def apply_kombi_dflash_edits(
    dflash: bytes,
    *,
    vin: str | None = None,
    cs_hex: str | None = None,
    crc_a_hex: str | None = None,
    crc_b_hex: str | None = None,
    slot_s0_hex: str | None = None,
    slot_s1_hex: str | None = None,
    power_class: int | str | None = None,
    immo_mode: int | None = None,
    key_over_can: bool | None = None,
    partners_mask: int | None = None,
    clear_lockouts: bool = False,
    mac_dash_hex: str | None = None,
    partner_macs: dict[str, str] | None = None,
    key_display_ids: list[str | None] | None = None,
    allowed_keys: int | None = None,
    learned_keys: int | None = None,
    session_xor_flags: int | None = None,
    ika_key_hex: str | None = None,
    gfa_key_hex: str | None = None,
    reset_cp_counter: bool = False,
    odometer_km: int | None = None,
    coding_hex: str | None = None,
    cflash: bytes | None = None,  # noqa: ARG001 - kept for signature compatibility
) -> bytes:
    """Selectively update semantic fields in a Kombi V850E2 DataFlash image via EEL T01 append.

    Honors every verified V850E2 `SW 0310` / `SW 2220` firmware invariant:
      - `EEL 0x006B` (`50 B`): `IKA (/3)` at `+0x22..+0x31`, `GFA (/1)` at `+0x12..+0x21`, preserves `CP /4` VIN tail at `+0x02..+0x11`.
      - `EEL 0x0060` (`16 B`): preserves `0xFF 0xFF` alignment pad at `+2..+3` (`eel_off = 4`) and packs `3 x uint32 LE (km // 2)` at `+4..+15`.
      - `EEL 0x0030` (`43 B`): updates 20-byte Long Coding at `+11..+31` and recalculates big-endian CRC-16/CCITT-FALSE at `+41..+42`.
    """
    norm_df = normalize_kombi_dflash_input(dflash)
    lay = kombi_eel_layout(norm_df)

    def _base_record(ident: int) -> bytearray:
        size = lay["ids"][ident]
        with contextlib.suppress(KeyError):
            rec, _src = eel_read_record_any(lay, norm_df, ident)
            return bytearray(rec)
        buf = bytearray(b"\xff" * size)
        buf[:2] = struct.pack("<H", size)
        return buf

    updates: dict[int, bytes] = {}

    # 1. EEL 0x68 (128 B): VIN, CS/Kc, VDO CS+ A/B, PowerClass, partners_mask, immo_mode, key_over_can
    if any(
        x is not None
        for x in (vin, cs_hex, crc_a_hex, crc_b_hex, power_class, immo_mode, key_over_can, partners_mask)
    ) or clear_lockouts:
        r68 = _base_record(0x68)
        if vin is not None:
            v_clean = vin.strip().upper()
            if not v_clean or v_clean in ("—", "-" * 17, "FF" * 17):
                r68[0x17:0x28] = b"\xff" * 17
            else:
                if len(v_clean) != 17 or not all(("0" <= c <= "9") or ("A" <= c <= "Z") for c in v_clean):
                    raise ValueError(
                        tr("common.vin_must_be_exactly_17_ascii_alphanumeric")
                    )
                r68[0x17:0x28] = v_clean.encode("ascii")
        if cs_hex is not None:
            r68[0x28:0x38] = _parse_exact_hex(cs_hex, 16, "CS / Kc")
        if crc_a_hex is not None:
            r68[0x38:0x3C] = _parse_exact_hex(crc_a_hex, 4, "VDO CS+ (Slot A)")
        if crc_b_hex is not None:
            r68[0x3C:0x40] = _parse_exact_hex(crc_b_hex, 4, "VDO CS+ (Slot B)")
        if power_class is not None:
            if isinstance(power_class, str):
                pc_s = power_class.strip().replace("0x", "").replace("0X", "")
                if not pc_s or pc_s in ("—", "-"):
                    pc_val = 0xFF
                else:
                    try:
                        pc_val = int(pc_s, 16)
                    except ValueError as exc:
                        raise ValueError(
                            tr("core.fpke.powerclass_invalid_hex_value_power_class", power_class=power_class)
                        ) from exc
            else:
                pc_val = int(power_class)
            if not (0 <= pc_val <= 0xFF):
                raise ValueError(
                    tr("common.powerclass_must_be_range_0x00_0xff")
                )
            r68[0x40] = pc_val
        is_2220 = (
            lay["ids"].get(0x0066, 22) <= 17
            or (len(r68) >= 0x80 and bytes(r68[0x4D:0x80]) == b"\xff" * 51)
        )
        if partners_mask is not None:
            if is_2220:
                cur_kessy = 0x00 if r68[0x41] == 0xFF else (r68[0x41] & 0xC0)
                r68[0x41] = cur_kessy | (int(partners_mask) & 0x3F)
            else:
                r68[0x41] = int(partners_mask) & 0xFF
        if clear_lockouts:
            r68[0x45:0x4B] = b"\x00" * 6
        if immo_mode is not None:
            r68[0x4B] = int(immo_mode) & 0xFF
            if r68[0x4C] == 0xFF:
                r68[0x4C] = 1
        if key_over_can is not None:
            if is_2220:
                cur_p = 0x00 if r68[0x41] == 0xFF else (r68[0x41] & 0x7F)
                r68[0x41] = cur_p | (0x80 if key_over_can else 0x00)
            else:
                cur_kt = 0x00 if r68[0x4D] == 0xFF else r68[0x4D]
                r68[0x4D] = (cur_kt | 0x80) if key_over_can else (cur_kt & ~0x80)
        if is_2220 and len(r68) >= 0x80:
            r68[0x4D:0x80] = b"\xff" * 51
        updates[0x68] = bytes(r68)

    # 2. EEL 0x66 (22 B on 0310 / 17 B on 2220): Cluster WFS MAC + Partner MAC IDs
    if mac_dash_hex is not None or partner_macs is not None:
        r66 = _base_record(0x66)
        if mac_dash_hex is not None:
            r66[0x02:0x04] = _parse_exact_hex(mac_dash_hex, 2, "MAC DASH")
        if partner_macs is not None:
            alias_map = {"ECU": "MSG_1", "TCU": "GSG", "ELV": "ELV"}
            off_by_code = {code: r66_off for _idx, code, r66_off, *_rest in FPKE_IMMO_PARTNERS}
            for k_code, hex_val in partner_macs.items():
                norm_code = alias_map.get(k_code.upper(), k_code.upper())
                if norm_code not in off_by_code:
                    continue
                off = off_by_code[norm_code]
                if off + 2 <= len(r66) and not (len(r66) == 17 and off >= 0x10):
                    r66[off : off + 2] = _parse_exact_hex(hex_val, 2, f"MAC {norm_code}")
        updates[0x66] = bytes(r66)

    # 3. EEL 0x67 (39 B): Transponder key table & counters
    if any(x is not None for x in (key_display_ids, allowed_keys, learned_keys, session_xor_flags)):
        r67 = _base_record(0x67)
        if key_display_ids is not None:
            if len(key_display_ids) > 8:
                raise ValueError(
                    tr("common.up_8_transponder_key_slots_supported")
                )
            parsed_slots: list[bytes] = []
            for slot in range(8):
                disp = key_display_ids[slot] if slot < len(key_display_ids) else None
                cleaned = (disp or "").strip().replace(" ", "").replace("0x", "").replace("0X", "").upper()
                if not cleaned or cleaned in ("—", "-", "FFFFFFFF"):
                    continue
                if len(cleaned) != 8:
                    raise ValueError(
                        tr("core.fpke.key_slot_expected_8_hex_digits_4", slot=slot + 1)
                    )
                try:
                    val_u32 = int(cleaned, 16)
                except ValueError as exc:
                    raise ValueError(
                        tr("core.fpke.key_slot_invalid_hex_disp", slot=slot + 1, disp=disp)
                    ) from exc
                parsed_slots.append(val_u32.to_bytes(4, "little"))
            for slot in range(8):
                r67[2 + slot * 4 : 6 + slot * 4] = (
                    parsed_slots[slot] if slot < len(parsed_slots) else b"\xff\xff\xff\xff"
                )
            present_count = len(parsed_slots)
        else:
            present_count = 0
            for slot in range(8):
                if r67[2 + slot * 4 : 6 + slot * 4] != b"\xff\xff\xff\xff":
                    present_count += 1
                else:
                    break

        cur_lf = 0x20 if r67[0x23] == 0xFF else r67[0x23]
        cur_learned = present_count if key_display_ids is not None else (cur_lf & 0x0F)
        cur_xor = (cur_lf >> 4) & 0x0F
        if learned_keys is not None:
            cur_learned = max(0, min(8, int(learned_keys)))
        cur_learned = min(cur_learned, present_count)
        for slot in range(cur_learned, 8):
            r67[2 + slot * 4 : 6 + slot * 4] = b"\xff\xff\xff\xff"
        if allowed_keys is not None:
            r67[0x22] = max(0, min(8, int(allowed_keys)))
        elif r67[0x22] == 0xFF or r67[0x22] < cur_learned:
            r67[0x22] = cur_learned
        if session_xor_flags is not None:
            cur_xor = int(session_xor_flags) & 0x0F
        r67[0x23] = (cur_xor << 4) | cur_learned
        if r67[0x24] == 0xFF:
            r67[0x24] = 0
        if r67[0x25] == 0xFF or key_display_ids is not None:
            r67[0x25] = 0
        if r67[0x26] == 0xFF:
            r67[0x26] = 0
        updates[0x67] = bytes(r67)

    # 3b. EEL 0x69 (34 B): Temporary slot secret S0 / S1 and synchronized EEL 0x68[0x44] (payload+0x42) bit 0 flag
    if slot_s0_hex is not None or slot_s1_hex is not None:
        r69 = _base_record(0x69)
        if slot_s0_hex is not None:
            r69[0x02:0x12] = _parse_exact_hex(slot_s0_hex, 16, "Slot S0 (0x69)")
        if slot_s1_hex is not None:
            r69[0x12:0x22] = _parse_exact_hex(slot_s1_hex, 16, "Slot S1 (0x69)")
        updates[0x69] = bytes(r69)
        s0_s1_present = r69[0x02:0x12] != b"\xff" * 16 or r69[0x12:0x22] != b"\xff" * 16
        r68_sync = bytearray(updates[0x68]) if 0x68 in updates else _base_record(0x68)
        cur_flags = 0x00 if r68_sync[0x44] in (0xAA, 0xFF) else r68_sync[0x44]
        new_flags = (cur_flags | 0x01) if s0_s1_present else (cur_flags & ~0x01)
        if r68_sync[0x44] != new_flags or 0x68 in updates:
            r68_sync[0x44] = new_flags
            updates[0x68] = bytes(r68_sync)

    # 4. EEL 0x6B (50 B V850E2 / 84 B RH850) & 0x6D: Component Protection keys & status
    #    V850E2 (50 B): +0x02..+0x11 CP /4 VIN tail, +0x12..+0x21 CP /1 GFA (00BD), +0x22..+0x31 CP /3 IKA (00BE)
    #    RH850  (84 B): +0x02..+0x11 CP /3 IKA,      +0x12..+0x21 CP /1 bank 0 (GFA)
    if ika_key_hex is not None or gfa_key_hex is not None:
        r6b = _base_record(0x6B)
        if len(r6b) >= 0x52:
            if ika_key_hex is not None:
                r6b[0x02:0x12] = _parse_exact_hex(ika_key_hex, 16, "IKA (/3)")
            if gfa_key_hex is not None:
                r6b[0x12:0x22] = _parse_exact_hex(gfa_key_hex, 16, "GFA (/1)")
        else:
            if ika_key_hex is not None:
                r6b[0x22:0x32] = _parse_exact_hex(ika_key_hex, 16, "IKA (/3)")
            if gfa_key_hex is not None:
                r6b[0x12:0x22] = _parse_exact_hex(gfa_key_hex, 16, "GFA (/1)")
        updates[0x6B] = bytes(r6b)

    if reset_cp_counter:
        r6d = _base_record(0x6D)
        r6d[0x02:0x04] = b"\x00\x00"
        if len(r6d) >= 0x0C:
            r6d[0x0B] = 0x01
        updates[0x6D] = bytes(r6d)

    # 5. EEL 0x60 (16 B, eel_off = 4 -> preserve +2..+3 padding) & EEL 0x35 (4 B)
    if odometer_km is not None:
        km = int(odometer_km)
        if not (0 <= km <= 999_998):
            raise ValueError(
                tr("common.odometer_must_be_between_0_999_998")
            )
        if km % 2 != 0:
            raise ValueError(
                tr("core.fpke.eel_0x60_stores_odometer_2_km_units", km=km)
            )
        half = km // 2
        r60 = _base_record(0x60)
        struct.pack_into("<3I", r60, 4, half, half, half)
        updates[0x60] = bytes(r60)
        r35 = _base_record(0x35)
        if r35[2:4] != b"\x00\x00":
            r35[2:4] = b"\x00\x00"
            updates[0x35] = bytes(r35)

    # 6. EEL 0x30 (43 B V850E2 / 44 B RH850): Long Coding (+ big-endian CRC-16/CCITT-FALSE at r30[41:43]; 0x0000 pad on SW 2220)
    if coding_hex is not None:
        r30 = _base_record(0x30)
        new_cod_20 = _parse_exact_hex(coding_hex, 20, "Coding (0x30)", allow_empty=False)
        if bytes(r30[11:31]) != new_cod_20:
            is_2220_pool = len(lay["ids"]) < 160 and lay["ids"].get(0x0066, 22) <= 17
            r30[11:31] = new_cod_20
            if len(r30) == 43 and not (is_2220_pool and bytes(r30[-2:]) == b"\x00\x00"):
                crc16 = kombi_crc16_ccitt(bytes(r30[2:41]))
                struct.pack_into(">H", r30, 41, crc16)
            elif len(r30) == 44:
                crc16 = kombi_crc16_ccitt(bytes(r30[2:41]))
                struct.pack_into(">H", r30, 41, crc16)
            updates[0x30] = bytes(r30)

    changed_updates = {
        ident: rec_bytes
        for ident, rec_bytes in updates.items()
        if rec_bytes != bytes(_base_record(ident))
    }
    if not changed_updates:
        return norm_df
    return eel_append_records(norm_df, changed_updates, layout=lay)


# ────────────────────────────── Kombi Diffs, Transfer Plan & Reports ──────────────────────────────


def extract_kombi_eel_updates(before_dflash: bytes, after_dflash: bytes) -> dict[int, bytes]:
    """Return `{ident: record_bytes}` for every active EEL ID modified between `before_dflash` and `after_dflash`."""
    norm_before = normalize_kombi_dflash_input(before_dflash)
    norm_after = normalize_kombi_dflash_input(after_dflash)
    lay_before = kombi_eel_layout(norm_before)
    lay_after = kombi_eel_layout(norm_after)
    updates: dict[int, bytes] = {}
    for ident in sorted(lay_after["ids"]):
        try:
            rec_after, src_after = eel_read_record_any(lay_after, norm_after, ident)
        except KeyError:
            continue
        if src_after.get("generation") != "current":
            continue
        rec_before: bytes | None = None
        if ident in lay_before["ids"]:
            with contextlib.suppress(KeyError):
                cand, src_before = eel_read_record_any(lay_before, norm_before, ident)
                if src_before.get("generation") == "current":
                    rec_before = cand
        if rec_before != rec_after:
            updates[ident] = rec_after
    return updates


def summarize_kombi_dflash_changes(before_dflash: bytes, after_dflash: bytes) -> dict[str, Any]:
    """Build a human-readable bilingual summary of semantic and EEL changes between two Kombi DataFlash images."""
    norm_before = normalize_kombi_dflash_input(before_dflash)
    norm_after = normalize_kombi_dflash_input(after_dflash)
    updates = extract_kombi_eel_updates(norm_before, norm_after)
    if not updates:
        return {
            "changed": False,
            "is_pure_eel_update": False,
            "eel_pool_append_only": False,
            "changed_eel_ids": [],
            "raw_diff_blocks": 0,
            "lines": [],
            "short_summary": tr("common.no_changes"),
        }

    p1 = extract_kombi_immo_passport(norm_before)
    p2 = extract_kombi_immo_passport(norm_after)
    im1, im2 = p1["immo"], p2["immo"]
    m1, m2 = p1.get("cluster_metadata") or {}, p2.get("cluster_metadata") or {}
    cp1, cp2 = p1.get("component_protection_separate") or {}, p2.get("component_protection_separate") or {}

    lines: list[str] = []
    short_tags: list[str] = []

    if im1.get("vin") != im2.get("vin"):
        lines.append(f"VIN: {im1.get('vin') or '—'} → {im2.get('vin') or '—'}")
        short_tags.append(f"VIN → {im2.get('vin') or '—'}")

    if im1.get("cs") != im2.get("cs"):
        c_old = (im1.get("cs") or "—")[:8]
        c_new = (im2.get("cs") or "—")[:8]
        lines.append(f"CS / Kc: {c_old}… → {c_new}…")
        short_tags.append("CS/Kc")

    if (im1.get("crc32_a_le"), im1.get("crc32_b_le")) != (im2.get("crc32_a_le"), im2.get("crc32_b_le")):
        lines.append(
            f"VDO CS+: {im1.get('crc32_a_le') or '—'}/{im1.get('crc32_b_le') or '—'} → "
            f"{im2.get('crc32_a_le') or '—'}/{im2.get('crc32_b_le') or '—'}"
        )
        short_tags.append("VDO CS+")

    if 0x69 in updates:
        lines.append(tr("common.slots_s0_s1_eel_0x69_updated"))
        short_tags.append("S0/S1")

    if im1.get("power_class_hex") != im2.get("power_class_hex"):
        lines.append(f"PowerClass: {im1.get('power_class_hex') or '—'} → {im2.get('power_class_hex') or '—'}")
        short_tags.append(f"PC → {im2.get('power_class_hex') or '—'}")

    mf1, mf2 = im1.get("mode_and_flags") or {}, im2.get("mode_and_flags") or {}
    if (
        mf1.get("immo_mode") != mf2.get("immo_mode")
        or mf1.get("key_over_can") != mf2.get("key_over_can")
        or mf1.get("partners_mask") != mf2.get("partners_mask")
    ):
        lines.append(
            tr(
                "core.fpke.immo_mode_flags_mode_immo_mode_partners",
                immo_mode=mf2.get('immo_mode'),
                partners_mask_hex=mf2.get('partners_mask_hex'),
            )
        )
        short_tags.append(tr("common.immo_mode"))

    if im1.get("mac_fields") != im2.get("mac_fields") or _partner_mac_map(im1) != _partner_mac_map(im2):
        lines.append(f"MAC IDs (EEL 0x66): MAC4={im1.get('mac4') or '—'} → {im2.get('mac4') or '—'}")
        short_tags.append("MAC")

    cnt1, cnt2 = im1.get("counts") or {}, im2.get("counts") or {}
    if im1.get("keys") != im2.get("keys") or cnt1 != cnt2:
        k_sum = f"{cnt2.get('learned_keys', 0)}/{cnt2.get('allowed_keys', 0)}"
        lines.append(
            tr(
                "core.kombi.keys_transponders_eel_0x67_learned_learned_keys",
                learned_keys=cnt1.get('learned_keys', 0),
                allowed_keys=cnt1.get('allowed_keys', 0),
                k_sum=k_sum,
            )
        )
        short_tags.append(tr("core.kombi.keys_k_sum", k_sum=k_sum))

    odo1, odo2 = m1.get("odometer_km"), m2.get("odometer_km")
    if odo1 != odo2 or 0x60 in updates:
        o1_s = f"{odo1:,}".replace(",", " ") if odo1 is not None else "—"
        o2_s = f"{odo2:,}".replace(",", " ") if odo2 is not None else "—"
        lines.append(tr("core.fpke.odometer_eel_0x60_o1_s_km_o2", o1_s=o1_s, o2_s=o2_s))
        short_tags.append(tr("core.fpke.odo_o2_s_km", o2_s=o2_s))

    if cp1 != cp2 or 0x6B in updates or 0x6D in updates:
        lines.append(
            tr("common.component_protection_eel_0x6b_0x6d_ika_gfa")
        )
        short_tags.append("CP/IKA")

    if m1.get("coding_hex") != m2.get("coding_hex") or 0x30 in updates:
        lines.append(
            tr(
                "core.kombi.coding_eel_0x30_crc_16_coding_crc16",
                coding_crc16_hex=m2.get('coding_crc16_hex', '—'),
                coding_hex=(m2.get('coding_hex') or '—')[:16],
            )
        )
        short_tags.append(tr("common.coding"))

    b2000_ids = [f"0x{i:02X}" for i in sorted(updates) if 0x46 <= i <= 0x5E]
    if b2000_ids:
        lines.append(
            tr(
                "core.fpke.b2000_fault_memory_eel_records_updated",
                items=", ".join(b2000_ids),
            )
        )
        short_tags.append("B2000 / DTC")

    covered_ids = {0x68, 0x69, 0x66, 0x67, 0x60, 0x35, 0x6B, 0x6D, 0x30, *range(0x46, 0x5F)}
    extra_ids = [f"0x{i:02X}" for i in sorted(updates) if i not in covered_ids]
    if extra_ids or not lines:
        if extra_ids:
            lines.append(
                tr("core.fpke.additional_eel_records_items", items=', '.join(extra_ids))
            )
            short_tags.append(f"EEL {', '.join(extra_ids[:3])}")

    short_summary = ", ".join(short_tags[:4])
    if len(short_tags) > 4:
        short_summary += f" (+{len(short_tags) - 4})"

    return {
        "changed": True,
        "is_pure_eel_update": True,
        "eel_pool_append_only": True,
        "changed_eel_ids": [f"0x{i:02X}" for i in sorted(updates)],
        "raw_diff_blocks": len(updates),
        "lines": lines,
        "short_summary": short_summary,
    }


def _extract_donor_passport_any(donor: bytes | dict[str, Any], donor_cflash: bytes | None = None) -> dict[str, Any]:
    """Accept a Kombi DataFlash (`64 KiB` or `9,533 B`), an FPK_E DataFlash (`64 KiB`), a 189-byte `MQB-IMMO.bin`, or an already-parsed Immo JSON passport."""
    if isinstance(donor, dict):
        return donor
    raw = bytes(donor)
    if is_mqb_immo_bin(raw):
        return extract_mqb_immo_passport(raw)
    if is_kombi_dflash(raw):
        return extract_kombi_immo_passport(raw, donor_cflash)
    if is_fpke_dflash(raw):
        from contitool.core.fpke import extract_fpke_immo_passport

        return extract_fpke_immo_passport(raw, donor_cflash)
    raise ValueError(
        tr("core.kombi.unsupported_donor_file_format_raw_count_b", raw_count=len(raw))
    )


def plan_kombi_a_to_b_transfer(
    donor_passport: dict[str, Any],
    recipient_passport: dict[str, Any],
) -> dict[str, Any]:
    """Build a Kombi V850E2 A -> B Immo/CP/Odometer migration plan (supports Kombi or FPK_E donor into Kombi recipient)."""
    im_a = donor_passport.get("immo") or {}
    im_b = recipient_passport.get("immo") or {}
    meta_a = donor_passport.get("cluster_metadata") or {}
    meta_b = recipient_passport.get("cluster_metadata") or {}

    warnings: list[str] = []
    if not im_a.get("personalized"):
        warnings.append(
            tr("core.kombi.donor_not_personalized_cs_k_c_ff")
        )
    if donor_passport.get("platform") != recipient_passport.get("platform"):
        warnings.append(
            tr(
                "core.kombi.cross_platform_transfer_platform_platform_2_only",
                platform=donor_passport.get('platform'),
                platform_2=recipient_passport.get('platform'),
            )
        )
    warnings.append(
        tr("core.kombi.recipient_b_hardware_metadata_0x45_dataset_0x46")
    )

    mf_a = im_a.get("mode_and_flags") or {}
    return {
        "schema": "contitool.kombi.transfer_plan.v1",
        "read_only": True,
        "donor_a": {
            "dflash_sha256": donor_passport.get("dflash_sha256"),
            "platform": donor_passport.get("platform"),
            "part_number": meta_a.get("part_number"),
            "personalized": bool(im_a.get("personalized")),
        },
        "recipient_b": {
            "dflash_sha256": recipient_passport.get("dflash_sha256"),
            "platform": recipient_passport.get("platform"),
            "part_number": meta_b.get("part_number"),
            "personalized": bool(im_b.get("personalized")),
            "current_kc_on_b": im_b.get("cs"),
        },
        "transfer_from_a": {
            "vin": im_a.get("vin"),
            "cs": im_a.get("cs"),
            "k_ffb": im_a.get("k_ffb"),
            "vdo_cs_plus": im_a.get("vdo_cs_plus"),
            "crc32_a_le": im_a.get("crc32_a_le"),
            "crc32_b_le": im_a.get("crc32_b_le"),
            "power_class": im_a.get("power_class"),
            "power_class_hex": im_a.get("power_class_hex"),
            "mac_fields": dict(im_a.get("mac_fields") or {}),
            "mac4": im_a.get("mac4"),
            "keys": list(im_a.get("keys") or []),
            "counts": dict(im_a.get("counts") or {}),
            "partners_mask_hex": mf_a.get("partners_mask_hex"),
            "adapted_partner_codes": list(mf_a.get("adapted_partner_codes") or []),
            "immo_mode": mf_a.get("immo_mode"),
            "key_over_can": mf_a.get("key_over_can"),
            "lf_reader_config": mf_a.get("lf_reader_config"),
        },
        "preserve_on_b": {
            "part_number": meta_b.get("part_number"),
            "sw_version_eel": meta_b.get("sw_version_eel"),
            "dataset_pn": meta_b.get("dataset_pn"),
            "coding_hex": meta_b.get("coding_hex"),
            "odometer_km_on_b": meta_b.get("odometer_km"),
            "current_kc_on_b": im_b.get("cs"),
        },
        "odometer_sync": {
            "donor_a_km": meta_a.get("odometer_km"),
            "recipient_b_km": meta_b.get("odometer_km"),
            "eel_id": "0x60",
        },
        "component_protection_separate": {
            "donor_a": donor_passport.get("component_protection_separate") or {},
            "recipient_b": recipient_passport.get("component_protection_separate") or {},
        },
        "s0_s1_and_0x6a_policy": {
            "donor_s0_s1_state": (im_a.get("s0_s1") or {}).get("state"),
            "donor_0x6a_usable": (im_a.get("key_queue_0x6a") or {}).get("usable_key_data", False),
            "allow_02f7_with_stub_s0_s1": False,
        },
        "warnings": warnings,
    }


def format_kombi_transfer_plan(plan: dict[str, Any]) -> str:
    """Format a human-readable RU/EN A -> B migration plan for Kombi VDD (V850E2/Dx4)."""
    da = plan.get("donor_a") or {}
    rb = plan.get("recipient_b") or {}
    tx = plan.get("transfer_from_a") or {}
    pr = plan.get("preserve_on_b") or {}
    od = plan.get("odometer_sync") or {}
    cp = plan.get("component_protection_separate") or {}
    pol = plan.get("s0_s1_and_0x6a_policy") or {}

    lines = [
        "═" * 72,
        tr("core.kombi.data_migration_plan_b_kombi_vdd_v850e2"),
        "═" * 72,
        f"  {tr("core.kombi.donor"):<26}: {da.get('part_number') or '—'} ({da.get('platform') or '—'})",
        f"  {tr("core.kombi.recipient_b_kombi"):<26}: {rb.get('part_number') or '—'} ({rb.get('platform') or '—'})",
        "",
        tr("core.kombi.1_transferred_donor_recipient_b"),
        f"  VIN (EEL 0x68)            : {tx.get('vin') or '—'}",
        f"  CS / K_c (EEL 0x68)       : {tx.get('cs') or '—'}",
        f"  K_ffb (FFB)               : {tx.get('k_ffb') or '—'}",
        f"  VDO CS+ (A / B)           : {tx.get('crc32_a_le') or '—'} / {tx.get('crc32_b_le') or '—'}",
        f"  PowerClass                : {tx.get('power_class_hex') or '—'}",
        f"  MAC4 (DASH + ECU)         : {tx.get('mac4') or '—'}",
        f"  {tr("core.kombi.wfs5_partners"):<26}: {tx.get('partners_mask_hex') or '—'} ({', '.join(tx.get('adapted_partner_codes') or []) or 'none'})",
        f"  {tr("core.kombi.keys_eel_0x67"):<26}: {', '.join(str(k) for k in (tx.get('keys') or []) if k) or '—'}",
        "",
        tr("core.kombi.2_preserved_recipient_b"),
        f"  Part Number / SW (0x45)   : {pr.get('part_number') or '—'} / {pr.get('sw_version_eel') or '—'}",
        f"  Dataset (0x46)            : {pr.get('dataset_pn') or '—'}",
        f"  Coding (0x30)             : {pr.get('coding_hex') or '—'}",
        "",
        tr("common.3_odometer_component_protection_separate_areas"),
        (
            f"  {tr("common.odometer_b_eel_0x60"):<26}: "
            f"{od.get('donor_a_km')} km  →  {tr("common.current_b")}: {od.get('recipient_b_km')} km"
        ),
        f"  Donor A IKA /3            : {(cp.get('donor_a') or {}).get('ika_cp3') or '—'}",
        f"  Recipient B IKA /3 (0x6B) : {(cp.get('recipient_b') or {}).get('ika_cp3') or '—'}",
        f"  S0/S1 (0x69)              : {pol.get('donor_s0_s1_state')}",
    ]
    if plan.get("warnings"):
        lines.append("")
        lines.append(tr("common.notes_safeguards"))
        for w in plan["warnings"]:
            lines.append(f"  • {w}")
    return "\n".join(lines)


def transfer_kombi_donor_to_target(
    donor: bytes | dict[str, Any],
    target_dflash: bytes,
    *,
    copy_immo: bool = True,
    copy_keys: bool = True,
    copy_odometer: bool = True,
    copy_cp: bool = False,
    donor_cflash: bytes | None = None,
    target_cflash: bytes | None = None,
) -> tuple[bytes, dict[str, Any]]:
    """Transfer selected identity blocks from Donor A (Kombi dump, FPK_E dump, or Immo JSON) into Target B Kombi DataFlash."""
    donor_passport = _extract_donor_passport_any(donor, donor_cflash)
    norm_target = normalize_kombi_dflash_input(target_dflash)

    im_a = donor_passport.get("immo") or {}
    cnt_a = im_a.get("counts") or {}
    mf_a = im_a.get("mode_and_flags") or {}
    cp_a = donor_passport.get("component_protection_separate") or {}
    meta_a = donor_passport.get("cluster_metadata") or {}

    partner_macs: dict[str, str] = {}
    for p in im_a.get("partners") or []:
        if isinstance(p, dict) and p.get("code"):
            partner_macs[str(p["code"])] = str(p["mac_id_hex"]) if p.get("mac_id_hex") else "FFFF"
    if not partner_macs and isinstance(im_a.get("mac_fields"), dict):
        mf_dict = im_a["mac_fields"]
        if any(mf_dict.get(k) for k in ("ecu", "tcu", "elv")):
            for p_code, mf_key in (("MSG_1", "ecu"), ("GSG", "tcu"), ("ELV", "elv")):
                if mf_key in mf_dict:
                    val = mf_dict.get(mf_key)
                    partner_macs[p_code] = str(val) if val else "FFFF"

    raw_mac_dash = (im_a.get("mac_fields") or {}).get("dash")
    mac_dash = str(raw_mac_dash) if raw_mac_dash else None
    donor_pc = im_a.get("power_class_int")
    if donor_pc is None and im_a.get("power_class"):
        donor_pc = str(im_a["power_class"])

    donor_vin = im_a.get("vin") or None
    donor_cs = im_a.get("cs") or None
    donor_crc_a = im_a.get("crc32_a_le") or None
    donor_crc_b = im_a.get("crc32_b_le") or None
    donor_immo_mode = mf_a.get("immo_mode")
    donor_kessy = mf_a.get("key_over_can")
    donor_partners_mask = mf_a.get("partners_mask")
    has_donor_immo = any(
        v is not None
        for v in (donor_vin, donor_cs, donor_crc_a, donor_crc_b, donor_pc, donor_immo_mode, donor_kessy, donor_partners_mask, mac_dash)
    ) or bool(partner_macs)

    raw_keys = im_a.get("keys")
    donor_keys = list(raw_keys) if (isinstance(raw_keys, list) and any(k for k in raw_keys)) else None
    donor_allowed = cnt_a.get("allowed_keys") if donor_keys is not None else None
    donor_learned = cnt_a.get("learned_keys") if donor_keys is not None else None
    donor_xor_flags = cnt_a.get("session_xor_flags") if donor_keys is not None else None
    has_donor_keys = donor_keys is not None

    donor_ika = cp_a.get("ika_cp3") or None
    donor_gfa = cp_a.get("cp1_gfa") or None
    has_donor_cp = bool(donor_ika or donor_gfa)

    donor_odo = meta_a.get("odometer_km")
    if donor_odo is not None:
        donor_odo = int(donor_odo) & ~1  # EEL 0x60 stores 2-km steps

    updated_df = apply_kombi_dflash_edits(
        norm_target,
        vin=donor_vin if copy_immo else None,
        cs_hex=donor_cs if copy_immo else None,
        crc_a_hex=donor_crc_a if copy_immo else None,
        crc_b_hex=donor_crc_b if copy_immo else None,
        power_class=donor_pc if copy_immo else None,
        immo_mode=donor_immo_mode if copy_immo else None,
        key_over_can=(bool(donor_kessy) if donor_kessy is not None else None) if copy_immo else None,
        partners_mask=donor_partners_mask if copy_immo else None,
        clear_lockouts=bool(copy_immo and has_donor_immo),
        mac_dash_hex=mac_dash if copy_immo else None,
        partner_macs=(partner_macs or None) if copy_immo else None,
        key_display_ids=donor_keys if copy_keys else None,
        allowed_keys=donor_allowed if copy_keys else None,
        learned_keys=donor_learned if copy_keys else None,
        session_xor_flags=donor_xor_flags if copy_keys else None,
        odometer_km=donor_odo if (copy_odometer and donor_odo is not None) else None,
        ika_key_hex=donor_ika if copy_cp else None,
        gfa_key_hex=donor_gfa if copy_cp else None,
        reset_cp_counter=bool(copy_cp and has_donor_cp),
        cflash=target_cflash,
    )

    after_passport = extract_kombi_immo_passport(updated_df, target_cflash)
    summary = {
        "copied_sections": {
            "immo": bool(copy_immo and has_donor_immo),
            "keys": bool(copy_keys and has_donor_keys),
            "odometer": copy_odometer and (donor_odo is not None),
            "cp": bool(copy_cp and has_donor_cp),
        },
        "donor_part_number": meta_a.get("part_number"),
        "target_part_number": (after_passport.get("cluster_metadata") or {}).get("part_number"),
        "vin": after_passport["immo"]["vin"],
        "power_class_hex": after_passport["immo"]["power_class_hex"],
        "learned_keys": after_passport["immo"]["counts"]["learned_keys"],
        "odometer_km": (after_passport.get("cluster_metadata") or {}).get("odometer_km"),
    }
    return updated_df, summary


def format_kombi_report(
    *,
    dflash_info: dict[str, Any] | None = None,
    ident: list[dict[str, str]] | None = None,
) -> str:
    """Format a human-readable RU/EN report specifically for Continental VAG Kombi VDD (V850E2/Dx4, SL 7)."""
    lines: list[str] = []
    lines.append("═" * 72)
    lines.append(
        tr("core.kombi.vag_kombi_vdd_instrument_cluster_report_v850e2")
    )
    lines.append("═" * 72)

    if ident:
        lines.append("")
        lines.append(tr("common.uds_identification_0x714_0x77e"))
        for item in ident:
            lbl = localized(item.get('label_ru', item['did']), item.get('label_en', item['did']))
            lines.append(f"  {item['did']}  {lbl:<24} : {item['value']}")

    if dflash_info:
        pool = dflash_info.get("pool") or {}
        meta = dflash_info.get("metadata") or {}
        tot_ids = int(pool.get("total_ids", 132) or 132)
        if tot_ids == len(EEL_KOMBI_2700_IDS):
            log_sz = KOMBI_EEL_2700_LOGICAL_SIZE
        elif tot_ids == len(EEL_KOMBI_2220_IDS):
            log_sz = KOMBI_EEL_2220_LOGICAL_SIZE
        else:
            log_sz = KOMBI_EEL_LOGICAL_SIZE
        lines.append("")
        lines.append(
            tr("core.kombi.kombi_v850e2_dataflash_tot_ids_eel_blocks", tot_ids=tot_ids)
        )
        lines.append(f"  SHA-256                  : {dflash_info.get('sha256', '—')}")
        lines.append(
            tr(
                "core.kombi.eel_records_0x0001_0x_tot_ids_active",
                tot_ids=f'{tot_ids:02X}',
                active_ids=pool.get('active_ids', 0),
                tot_ids_2=tot_ids,
                log_sz=log_sz,
            )
        )
        if meta.get("vin"):
            lines.append(f"  VIN (EEL 0x68 / F190)    : {meta['vin']}")
        if meta.get("part_number"):
            sw_s = f" (SW {meta['sw_version_eel']})" if meta.get("sw_version_eel") else ""
            lines.append(f"  Part Number (EEL 0x45)   : {meta['part_number']}{sw_s}")
        if meta.get("asam_odx"):
            lines.append(f"  ASAM / ODX (EEL 0x45)    : {meta['asam_odx']}")
        if meta.get("dataset_pn"):
            lines.append(f"  Dataset (EEL 0x46)       : {meta['dataset_pn']}")
        if meta.get("coding_hex"):
            crc_ok = meta.get("coding_crc16_valid")
            crc_tag = (
                f"  [CRC-16={meta.get('coding_crc16_hex')}: {'OK' if crc_ok else 'FAIL'}]"
                if crc_ok is not None
                else ""
            )
            lines.append(f"  Coding (EEL 0x30)        : {meta['coding_hex']}{crc_tag}")
        if meta.get("power_class"):
            lines.append(f"  PowerClass (EEL 0x68+40) : {meta['power_class']}")
        if "odometer_km" in meta:
            lines.append(
                f"  Odometer (EEL 0x60)      : {meta['odometer_km']} km "
                f"(unanimous={meta.get('odometer_unanimous')}, repair_cnt={meta.get('odometer_repair_count', 0)})"
            )

        by_id = {it["key_id"]: it for it in dflash_info.get("items", [])}
        immo_cfg = dflash_info.get("immo_config") or {}
        slots = dflash_info.get("slot_secrets") or {}
        tp = dflash_info.get("transponder_records") or {}

        lines.append("")
        lines.append(
            tr("core.kombi.immobilizer_wfs5_passport_eel_0x66_0x67_0x68")
        )
        if "kc" in by_id:
            lines.append(f"  {'CS / K_c (0x68+0x28)':<28} : {by_id['kc']['hex'].upper()}")
        if immo_cfg.get("k_ffb_hex"):
            lines.append(f"  {'K_ffb (AES_Kc(C16), FFB)':<28} : {immo_cfg['k_ffb_hex']}")
        if slots.get("A_crc32_le") or slots.get("B_crc32_le"):
            lines.append(
                f"  {'VDO CS+ (Slot A / B)':<28} : {slots.get('A_crc32_le', '').upper()} / {slots.get('B_crc32_le', '').upper()}"
            )
        if immo_cfg.get("power_class_hex"):
            lines.append(f"  {'PowerClass (P_class)':<28} : {immo_cfg['power_class_hex']}")
        if immo_cfg.get("immo_mode") is not None:
            lines.append(f"  {'Immo Mode (0x68+0x4B)':<28} : {immo_cfg['immo_mode']}")
        if immo_cfg.get("mac4"):
            lines.append(f"  {'MAC4 (DASH + ECU)':<28} : {immo_cfg['mac4']}")
        if immo_cfg.get("EEL_0x68_present") or immo_cfg.get("EEL_0x66_present"):
            if immo_cfg.get("cluster_mac_id"):
                lines.append(f"  {'Cluster MAC ID (DASH)':<28} : {immo_cfg['cluster_mac_id']}")
            lines.append(
                f"  {'Adapted Partners Mask':<28} : {immo_cfg.get('partners_mask_hex', '0x00')} "
                f"({', '.join(immo_cfg.get('adapted_partner_codes') or []) or 'none'})"
            )
            for p in immo_cfg.get("partners", []):
                if p.get("adapted") or p.get("mac_id_hex"):
                    st_lbl = tr("common.adapted") if p.get("adapted") else tr("common.inactive")
                    lines.append(
                        f"    Partner {p['index']} ({p['code']:<5})          : ID={p['mac_id_hex'] or '----'} ({st_lbl}, {localized(p['label_ru'], p['label_en'])})"
                    )
        if tp.get("EEL_0x67_present"):
            from contitool.coil_state import key_slot_states

            ids = tp.get("display_ids") or []
            states = key_slot_states(ids, tp["learned_keys"], tp["allowed_keys"])
            keys_list = [key for key, state in zip(ids, states) if state == "active"]
            lines.append(
                f"  {'Keys (EEL 0x67)':<28} : {tp['learned_keys']}/{tp['allowed_keys']}"
                + (f" ({', '.join(keys_list)})" if keys_list else "")
            )
            if len(keys_list) != tp["learned_keys"] or "invalid" in states:
                lines.append(tr("can.coil.incomplete_list"))
            for index, state in enumerate(states):
                if state in ("invalid", "outside_learned_count"):
                    tag = tr("common.invalid_key_id") if state == "invalid" else tr("core.fpke.outside_learned_count")
                    lines.append(f"    Key {index + 1}: {ids[index] or '—'} ({tag})")
        elif tp:
            lines.append(tr("common.not_read_yet"))
        if slots.get("S0") or slots.get("S1"):
            s0 = tr("common.erased_ff_16") if slots.get("S0") == "ff" * 16 else slots.get("S0", "").upper()
            s1 = tr("common.erased_ff_16") if slots.get("S1") == "ff" * 16 else slots.get("S1", "").upper()
            lines.append(f"  {'Slot S0 / S1 (0x69)':<28} : {s0} / {s1}")

        lines.append("")
        lines.append(
            tr("core.kombi.component_protection_ika_cp_eel_0x6b_50")
        )
        for item in dflash_info.get("items", []):
            if item["key_id"].startswith(("ika_", "cp1_", "cp4_")):
                lines.append(f"  {item['name']:<28} : {item['hex'].upper()}")
        cp_st = dflash_info.get("component_protection_state") or {}
        if cp_st.get("error_counter") is not None:
            lines.append(f"  {'CP Error Counter (0x6D)':<28} : {cp_st['error_counter']} (adapted={cp_st.get('adapted')})")
        if cp_st.get("prng_0"):
            lines.append(f"  {'CP PRNG /0 (EEL 0x6C)':<28} : {cp_st['prng_0'].upper()}")
        if cp_st.get("record_2_first_10"):
            lines.append(f"  {'CP /2 [0..9] (EEL 0x6D)':<28} : {cp_st['record_2_first_10'].upper()}")

        lines.append("")
        lines.append(
            tr("core.kombi.continental_vendor_access_fd11_eel_0x63_0x64")
        )
        if dflash_info.get("fd11_identifier"):
            lines.append(f"  {'FD11 Identifier':<28} : {dflash_info['fd11_identifier'].upper()}")
        for item in dflash_info.get("items", []):
            if item["key_id"].startswith(("fd11_", "aux_")):
                crc_tag = f"  [CRC-32: {'OK' if item['crc_valid'] else 'FAIL'}]" if item["crc_valid"] is not None else ""
                lines.append(f"  {item['name']:<28} : {item['hex'].upper()}{crc_tag}")

    return "\n".join(lines)


def analyze_kombi_b2000_dflash(
    dflash: bytes,
    cflash: bytes | None = None,
) -> dict[str, Any]:
    """Inspect `17 Kombi VDD` DataFlash (`64 KiB` or `EelLogical.bin`) for latched `B2000` slots (`EEL 0x47..0x5E`), `0x60` mileage, and `CRC-16` integrity."""
    norm_df = normalize_kombi_dflash_input(dflash)
    lay = kombi_eel_layout(norm_df)
    tot_ids = len(lay["ids"])
    is_rh850 = (
        tot_ids >= 160
        or lay["ids"].get(0x006B, 50) >= 84
        or lay["ids"].get(0x0001, 5) == 88
    )
    is_2220 = not is_rh850 and lay["ids"].get(0x0066, 22) <= 17
    b2000_map, dem_off = find_cluster_dem_b2000_events(
        cflash,
        family="kombi",
        total_eel_ids=(130 if (is_2220 and 115 <= tot_ids <= 130) else tot_ids),
    )
    has_exact_dem = dem_off is not None

    b2000_slots: list[dict[str, Any]] = []
    other_slots: list[dict[str, Any]] = []
    for eel_id in CLUSTER_B2000_SLOT_EEL_IDS:
        if eel_id not in lay["ids"]:
            continue
        with contextlib.suppress(KeyError):
            rec, _src = eel_read_record_any(lay, norm_df, eel_id)
            if len(rec) < 12 or rec[2] == 0xFF:
                continue
            ev = int(rec[2])
            occ = int(rec[3])
            aging = int(rec[11])
            info = b2000_map.get(ev)
            is_b2000 = info is not None and (has_exact_dem or ev <= 5 or aging == 0xFF)
            slot_entry: dict[str, Any] = {
                "eel_id": eel_id,
                "eel_id_hex": f"0x{eel_id:04X}",
                "event_id": ev,
                "occurrences": occ,
                "aging_counter": aging,
                "payload_hex": rec[2:12].hex().upper(),
                "is_b2000": is_b2000,
                "dtc": info["dtc"] if info and is_b2000 else None,
                "dtc_hex": info["dtc_hex"] if info and is_b2000 else None,
                "display": info["display"] if info and is_b2000 else f"EV_{ev:02X}",
                "description": info["description"] if info and is_b2000 else "",
            }
            if is_b2000:
                b2000_slots.append(slot_entry)
            else:
                other_slots.append(slot_entry)

    rec60: bytes | None = None
    with contextlib.suppress(KeyError):
        rec60, _ = eel_read_record_any(lay, norm_df, 0x0060)
    odo_check = _inspect_eel_0x60_odometer(rec60)

    bad_crc16: list[dict[str, Any]] = []
    if is_rh850:
        for cid, crc_off in ((0x0030, 41), (0x00AA, 146)):
            if cid not in lay["ids"]:
                continue
            with contextlib.suppress(KeyError):
                crec, _ = eel_read_record_any(lay, norm_df, cid)
                if len(crec) >= crc_off + 2 and crec[2:crc_off] != (b"\xff" * (crc_off - 2)):
                    stored_c = int.from_bytes(crec[crc_off : crc_off + 2], "big")
                    calc_c = kombi_crc16_ccitt(crec[2:crc_off])
                    if stored_c != calc_c:
                        bad_crc16.append(
                            {
                                "eel_id": cid,
                                "eel_id_hex": f"0x{cid:04X}",
                                "crc_offset": crc_off,
                                "stored_crc16": f"0x{stored_c:04X}",
                                "calculated_crc16": f"0x{calc_c:04X}",
                            }
                        )
    else:
        crc16_ids = frozenset({0x003E}) if is_2220 else KOMBI_CRC16_EEL_IDS
        for cid in sorted(crc16_ids):
            if cid not in lay["ids"]:
                continue
            with contextlib.suppress(KeyError):
                crec, _ = eel_read_record_any(lay, norm_df, cid)
                if len(crec) >= 6 and crec[2:] != (b"\xff" * (len(crec) - 2)):
                    stored_c = int.from_bytes(crec[-2:], "big")
                    calc_c = kombi_crc16_ccitt(crec[2:-2])
                    if stored_c != calc_c:
                        bad_crc16.append(
                            {
                                "eel_id": cid,
                                "eel_id_hex": f"0x{cid:04X}",
                                "stored_crc16": f"0x{stored_c:04X}",
                                "calculated_crc16": f"0x{calc_c:04X}",
                            }
                        )

    has_speaker_b2000 = any(s.get("event_id") == 4 for s in b2000_slots)
    has_rom_crc_b2000 = any(s.get("event_id") == 0 for s in b2000_slots)
    needs_repair = bool(b2000_slots) or not odo_check["valid"] or bool(bad_crc16)

    return {
        "family": "kombi",
        "dem_table_offset": f"0x{dem_off:06X}" if dem_off is not None else None,
        "b2000_slots": b2000_slots,
        "other_dtc_slots": other_slots,
        "eel_0x46_counters_dirty": False,
        "eel_0x60_check": odo_check,
        "bad_crc16_records": bad_crc16,
        "has_speaker_b2000": has_speaker_b2000,
        "has_rom_crc_b2000": has_rom_crc_b2000,
        "needs_repair": needs_repair,
    }


def repair_kombi_b2000_dflash(
    dflash: bytes,
    cflash: bytes | None = None,
    *,
    clear_all_dtcs: bool = False,
) -> tuple[bytes, dict[str, Any]]:
    """Clear latched `B2000` slots (`EEL 0x47..0x5E`) and repair `EEL 0x60` (`0xA00041`) + `CRC-16` blocks (`0xA00040`) in Kombi DataFlash."""
    norm_df = normalize_kombi_dflash_input(dflash)
    analysis = analyze_kombi_b2000_dflash(norm_df, cflash)
    lay = kombi_eel_layout(norm_df)
    updates: dict[int, bytes] = {}
    cleared_slots: list[dict[str, Any]] = []

    target_slots = list(analysis["b2000_slots"])
    if clear_all_dtcs:
        target_slots.extend(analysis["other_dtc_slots"])

    for slot in target_slots:
        eid = int(slot["eel_id"])
        sz = int(lay["ids"][eid])
        updates[eid] = struct.pack("<H", sz) + (b"\xff" * (sz - 2))
        cleared_slots.append(slot)

    odo_chk = analysis["eel_0x60_check"]
    odo_repaired = False
    if odo_chk.get("present") and not odo_chk.get("valid"):
        half = int(odo_chk.get("repaired_half_km") or 0)
        rec60, _ = eel_read_record_any(lay, norm_df, 0x0060)
        r60 = bytearray(rec60)
        struct.pack_into("<3I", r60, 4, half, half, half)
        updates[0x0060] = bytes(r60)
        odo_repaired = True
        if 0x0035 in lay["ids"]:
            with contextlib.suppress(KeyError):
                rec35, _ = eel_read_record_any(lay, norm_df, 0x0035)
                if len(rec35) >= 4 and rec35[2:4] not in (b"\x00\x00", b"\xff\xff"):
                    r35 = bytearray(rec35)
                    r35[2:4] = b"\x00\x00"
                    updates[0x0035] = bytes(r35)

    repaired_crc16_ids: list[str] = []
    for bad in analysis["bad_crc16_records"]:
        cid = int(bad["eel_id"])
        crec, _ = eel_read_record_any(lay, norm_df, cid)
        rbuf = bytearray(crec)
        crc_off = int(bad.get("crc_offset") or (len(rbuf) - 2))
        struct.pack_into(">H", rbuf, crc_off, kombi_crc16_ccitt(bytes(rbuf[2:crc_off])))
        updates[cid] = bytes(rbuf)
        repaired_crc16_ids.append(f"0x{cid:04X}")

    repaired_df = eel_append_records(norm_df, updates, layout=lay) if updates else norm_df
    after = analyze_kombi_b2000_dflash(repaired_df, cflash)
    return repaired_df, {
        "changed": repaired_df != norm_df,
        "cleared_slots": cleared_slots,
        "counters_0x46_reset": False,
        "odometer_0x60_repaired": odo_repaired,
        "repaired_crc16_ids": repaired_crc16_ids,
        "updated_eel_ids": [f"0x{k:04X}" for k in sorted(updates)],
        "before": analysis,
        "after": after,
    }


analyze_kombi_cflash_speaker = analyze_cluster_speaker_patch
apply_kombi_cflash_speaker_patch = apply_cluster_speaker_patch


__all__ = [
    "EEL_KOMBI_0310_IDS",
    "EEL_KOMBI_2210_IDS",
    "EEL_KOMBI_2220_IDS",
    "EEL_KOMBI_2700_IDS",
    "KOMBI_2700_CFLASH_SIZE",
    "KOMBI_2700_DFLASH_BASE_ADDR",
    "KOMBI_2700_EEL_DESC_ADDR",
    "KOMBI_2700_RAM_EEL_PHYS_TABLE_ADDR",
    "KOMBI_EEL_2210_LOGICAL_SIZE",
    "KOMBI_EEL_2700_LOGICAL_SIZE",
    "KOMBI_RH850_WR_PRIVILEGED_EEL_IDS",
    "KOMBI_2220_FDE3_AFFECTED_EEL_IDS",
    "KOMBI_2220_RAM_EEL_PHYS_TABLE_ADDR",
    "KOMBI_2220_RAM_FD11_STATE_ADDR",
    "KOMBI_2220_RAM_IMMO_MODE_ADDR",
    "KOMBI_2220_RAM_LEVEL_ADDR",
    "KOMBI_2220_RAM_ODO_DPOOL_ADDR",
    "KOMBI_2220_RAM_ODO_METERS_ADDR",
    "KOMBI_2220_RAM_ODO_MIRROR_ADDR",
    "KOMBI_2220_RAM_SL7_KEY_ADDR",
    "KOMBI_2220_RAM_STAGING_ADDR",
    "KOMBI_2220_RETAIN_ODO_DPOOL_ADDR",
    "KOMBI_2220_SA1_DELTA",
    "KOMBI_2220_WR_PRIVILEGED_EEL_IDS",
    "KOMBI_ALIGN4_EEL_IDS",
    "KOMBI_CFLASH_ADDR",
    "KOMBI_CFLASH_SIZE",
    "KOMBI_CRC16_EEL_IDS",
    "KOMBI_DFLASH_BASE_ADDR",
    "KOMBI_2220_RAM_EEL67_ADDR",
    "KOMBI_2220_RAM_EEL68_ADDR",
    "KOMBI_2220_RAM_EEL69_ADDR",
    "KOMBI_2220_RAM_LAST_KEY_ID_ADDR",
    "KOMBI_2220_RAM_RECOG_STATE_ADDR",
    "KOMBI_2220_RAM_S0_ADDR",
    "KOMBI_2220_RAM_SLOTS_FLAG_ADDR",
    "KOMBI_2220_RAM_SLOT_A_ADDR",
    "KOMBI_2220_RAM_SLOT_B_ADDR",
    "KOMBI_2220_SECDATA_SCAN_RANGE",
    "KOMBI_DFLASH_BC_ALIAS_ADDR",
    "KOMBI_DFLASH_POOL_SIZE",
    "KOMBI_DFLASH_SYNTH_SIZE",
    "KOMBI_EEL_2220_LOGICAL_SIZE",
    "KOMBI_EEL_IMMO_MODE_VADDR",
    "KOMBI_EEL_LOGICAL_SIZE",
    "KOMBI_EEL_LOGICAL_SIZES",
    "KOMBI_EEL_VIRTUAL_BASE",
    "KOMBI_FD11_STAGED_SUBBLOCKS",
    "KOMBI_NVM_BLOCK_CODING",
    "KOMBI_NVM_BLOCK_IMMO",
    "KOMBI_NVM_BLOCK_ODO",
    "KOMBI_NVM_BLOCK_ODO_REPAIR",
    "KOMBI_NVM_STAGED_EEL_MAP",
    "KOMBI_RAM_EEL67_ADDR",
    "KOMBI_RAM_EEL68_ADDR",
    "KOMBI_RAM_EEL69_ADDR",
    "KOMBI_RAM_EEL_PHYS_TABLE_ADDR",
    "KOMBI_RAM_EEL_STATE_ADDR",
    "KOMBI_RAM_IMMO_MODE_ADDR",
    "KOMBI_RAM_LEVEL_ADDR",
    "KOMBI_RAM_ODO_DPOOL_ADDR",
    "KOMBI_RAM_ODO_METERS_ADDR",
    "KOMBI_RAM_ODO_MIRROR_ADDR",
    "KOMBI_RAM_RECOG_STATE_ADDR",
    "KOMBI_RAM_S0_ADDR",
    "KOMBI_RAM_SL7_KEY_ADDR",
    "KOMBI_RAM_SLOTS_FLAG_ADDR",
    "KOMBI_RAM_SLOT_A_ADDR",
    "KOMBI_RAM_SLOT_B_ADDR",
    "KOMBI_RAM_STAGING_ADDR",
    "KOMBI_REQUIRED_SL",
    "KOMBI_RETAIN_ODO_DPOOL_ADDR",
    "KOMBI_SA1_DELTA",
    "KOMBI_SA1_LOCKOUT_RESET_DELTA",
    "KOMBI_SECDATA_SCAN_RANGE",
    "KOMBI_UDS_RX_ID",
    "KOMBI_UDS_TX_ID",
    "KOMBI_VERIFIED_PART_NUMBERS",
    "KOMBI_VERIFIED_SW_VERSIONS",
    "KOMBI_VIRGIN_ROM_FD11_ID",
    "KOMBI_VIRGIN_ROM_SL6_KEY",
    "KOMBI_VIRGIN_ROM_SL7_KEY",
    "KOMBI_WR_PRIVILEGED_EEL_IDS",
    "MQB_IMMO_BIN_SIZE",
    "WFS5_PARTNER_CS_SLICES",
    "WFS5_PARTNER_MASK_BITS",
    "analyze_cluster_speaker_patch",
    "analyze_kombi_b2000_dflash",
    "analyze_kombi_cflash_speaker",
    "analyze_kombi_dflash",
    "apply_cluster_speaker_patch",
    "apply_kombi_cflash_speaker_patch",
    "apply_kombi_dflash_edits",
    "build_fd11_proof",
    "build_kombi_eel_dflash",
    "compare_fpke_immo_passports",
    "detect_kombi_files",
    "eel_read_record_any",
    "export_mqb_immo_bin",
    "extract_kombi_eel_updates",
    "extract_kombi_immo_passport",
    "extract_mqb_immo_passport",
    "format_fpke_immo_comparison",
    "format_kombi_report",
    "format_kombi_transfer_plan",
    "format_wfs5_sync_summary",
    "fpke_calculate_s0_s1_from_cs",
    "fpke_compute_dealer_key_sync",
    "fpke_derive_k_ffb",
    "fpke_derive_partner_cs",
    "fpke_describe_sync_modules_mask",
    "fpke_enumerate_elv_cs_candidates",
    "fpke_recover_elv_cs_from_02f9",
    "fpke_s0_s1_from_dealer_key_sync",
    "fpke_verify_s0_s1",
    "get_kombi_sw_profile",
    "is_kombi_dflash",
    "is_kombi_ident",
    "is_mqb_immo_bin",
    "kombi_crc16_ccitt",
    "kombi_eel_layout",
    "kombi_support_info",
    "normalize_kombi_dflash_input",
    "parse_mqb_immo_bin",
    "plan_kombi_a_to_b_transfer",
    "repair_kombi_b2000_dflash",
    "summarize_kombi_dflash_changes",
    "transfer_kombi_donor_to_target",
    "unpack_kombi_logical_eel",
    "unpack_kombi_physical_dflash",
]
