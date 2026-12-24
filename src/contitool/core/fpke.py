"""Offline analysis, EEL T01 record parser, Extra Area decoder, and AES-128-CBC FD11 helpers for VAG FPK_E (Kombi)."""

from __future__ import annotations

import contextlib
import hashlib
from pathlib import Path
import re
import struct
from typing import Any
import zlib

from contitool.core.dtc import describe_fpke
from contitool.i18n import localized, source_pair, tr

FPKE_CFLASH_ADDR = 0x00000000
FPKE_CFLASH_SIZE = 0x00200000  # 2 MiB RH850/D1L Code Flash
FPKE_BFLASH_ADDR = 0x00000000
FPKE_BFLASH_SIZE = 0x00018000  # 96 KiB BootRV40F / BFlash
FPKE_UFLASH_ADDR = 0x01000000
FPKE_UFLASH_SIZE = 0x00008000  # 32 KiB Extended User Area
FPKE_DFLASH_ADDR = 0xFF200000
FPKE_DFLASH_SIZE = 0x00010000  # 64 KiB Data Flash (EEL pool 0x0000..0xDFFF)
FPKE_DFLASH_ICUS_OFFSET = 0x0000F800  # Top 2 KiB (blocks 992..1023, above 992-blk FDL ceiling) reserved for ICU-S2 SHE
FPKE_EXTRA_ADDR = 0xFF300000
FPKE_EXTRA_SIZE = 0x00000100   # 256 B Extra Area (Security / IDCODE / OPBT)

FPKE_CFLASH_CONTROL_PREFIX = bytes.fromhex("8007f010")
EEL_MARK = 0x55555555
FDL_POOL_MAGIC = struct.pack("<HHHH", 8, 64, 0, 0x0380)  # legacy synthetic FDL descriptor
FDL_POOL_MAGIC_120MHZ = struct.pack("<HHHH", 120, 992, 0, 0x0380)  # real RH850/D1L 120 MHz, 992 FDL blks, 0..0x380 EEL

# ID-L table for Audi FPK_E SW 83A (83A920700E, SW 6170/6181, EEL descriptor @ 0x19F150: 235 IDs)
EEL_83A_IDS: dict[int, int] = {
    1: 252, 2: 132, 3: 252, 4: 116, 5: 92, 6: 244, 7: 128, 8: 228, 9: 248, 10: 248,
    11: 252, 12: 254, 13: 132, 14: 164, 15: 248, 16: 200, 17: 248, 18: 200, 19: 248, 20: 200,
    21: 248, 22: 200, 23: 248, 24: 200, 25: 248, 26: 200, 27: 248, 28: 200, 29: 248, 30: 200,
    31: 4, 32: 208, 33: 4, 34: 64, 35: 8, 36: 24, 37: 28, 38: 16, 39: 4, 40: 40,
    41: 4, 42: 8, 43: 16, 44: 201, 45: 240, 46: 90, 47: 24, 48: 44, 49: 208, 50: 26,
    51: 24, 52: 8, 53: 4, 54: 52, 55: 12, 56: 184, 57: 184, 58: 90, 59: 156, 60: 96,
    61: 224, 62: 214, 63: 140, 64: 64, 65: 32, 66: 20, 67: 16, 68: 56, 69: 96, 70: 136,
    71: 12, 72: 12, 73: 12, 74: 12, 75: 12, 76: 12, 77: 12, 78: 12, 79: 12, 80: 12,
    81: 12, 82: 12, 83: 12, 84: 12, 85: 12, 86: 12, 87: 12, 88: 12, 89: 12, 90: 12,
    91: 12, 92: 12, 93: 12, 94: 12, 95: 4, 96: 16, 97: 132, 98: 132, 99: 128, 100: 148,
    101: 36, 102: 24, 103: 40, 104: 128, 105: 36, 106: 124, 107: 84, 108: 20, 109: 100, 110: 4,
    111: 8, 112: 36, 113: 20, 114: 84, 115: 68, 116: 132, 117: 36, 118: 180, 119: 164, 120: 164,
    121: 164, 122: 164, 123: 164, 124: 164, 125: 164, 126: 164, 127: 84, 128: 44, 129: 44, 130: 44,
    131: 44, 132: 44, 133: 44, 134: 44, 135: 44, 136: 44, 137: 44, 138: 44, 139: 44, 140: 44,
    141: 44, 142: 44, 143: 44, 144: 32, 145: 52, 146: 36, 147: 20, 148: 4, 149: 88, 150: 8,
    151: 24, 152: 24, 153: 24, 154: 24, 155: 24, 156: 24, 157: 24, 158: 24, 159: 24, 160: 24,
    161: 24, 162: 24, 163: 24, 164: 24, 165: 24, 166: 24, 167: 52, 168: 200, 169: 84, 170: 218,
    171: 244, 172: 4, 173: 12, 174: 12, 175: 12, 176: 12, 177: 12, 178: 16, 179: 200, 180: 200,
    181: 200, 182: 196, 183: 124, 184: 12, 185: 7, 186: 187, 187: 204, 188: 248, 189: 200, 190: 248,
    191: 200, 192: 248, 193: 200, 194: 248, 195: 200, 196: 248, 197: 200, 198: 248, 199: 200, 200: 248,
    201: 200, 202: 248, 203: 200, 204: 248, 205: 200, 206: 248, 207: 200, 208: 248, 209: 200, 210: 248,
    211: 200, 212: 248, 213: 200, 214: 248, 215: 200, 216: 248, 217: 200, 218: 248, 219: 200, 220: 248,
    221: 200, 222: 248, 223: 200, 224: 248, 225: 200, 226: 248, 227: 200, 228: 248, 229: 200, 230: 248,
    231: 200, 232: 248, 233: 200, 234: 248, 235: 201,
}

# ID-L table for Audi FPK_E SW 4192 (83A920800B, 235 IDs — 5 record lengths differ from SW 6170/6181)
EEL_4192_IDS: dict[int, int] = {
    **EEL_83A_IDS,
    34: 48,
    44: 200,
    58: 84,
    61: 216,
    145: 36,
}

# ID-L table for VW / Skoda FPK_E SW 1703/1711 (5E0920790A, EEL descriptor @ 0x1B87C0: 162 IDs)
EEL_1703_IDS: dict[int, int] = {
    1: 252, 2: 132, 3: 252, 4: 116, 5: 92, 6: 244, 7: 128, 8: 228, 9: 248, 10: 248,
    11: 252, 12: 254, 13: 132, 14: 248, 15: 200, 16: 248, 17: 200, 18: 248, 19: 200, 20: 248,
    21: 200, 22: 248, 23: 200, 24: 248, 25: 200, 26: 248, 27: 200, 28: 248, 29: 200, 30: 164,
    31: 4, 32: 208, 33: 4, 34: 48, 35: 8, 36: 24, 37: 28, 38: 16, 39: 4, 40: 40,
    41: 4, 42: 8, 43: 16, 44: 196, 45: 24, 46: 68, 47: 24, 48: 44, 49: 208, 50: 26,
    51: 24, 52: 8, 53: 4, 54: 52, 55: 12, 56: 134, 57: 184, 58: 84, 59: 156, 60: 96,
    61: 247, 62: 210, 63: 140, 64: 64, 65: 32, 66: 20, 67: 16, 68: 56, 69: 96, 70: 136,
    71: 12, 72: 12, 73: 12, 74: 12, 75: 12, 76: 12, 77: 12, 78: 12, 79: 12, 80: 12,
    81: 12, 82: 12, 83: 12, 84: 12, 85: 12, 86: 12, 87: 12, 88: 12, 89: 12, 90: 12,
    91: 12, 92: 12, 93: 12, 94: 12, 95: 4, 96: 16, 97: 132, 98: 132, 99: 128, 100: 148,
    101: 36, 102: 24, 103: 40, 104: 128, 105: 36, 106: 124, 107: 84, 108: 20, 109: 100, 110: 4,
    111: 8, 112: 36, 113: 20, 114: 84, 115: 68, 116: 132, 117: 36, 118: 180, 119: 164, 120: 164,
    121: 164, 122: 164, 123: 164, 124: 164, 125: 164, 126: 164, 127: 84, 128: 4, 129: 88, 130: 8,
    131: 24, 132: 24, 133: 24, 134: 24, 135: 24, 136: 24, 137: 24, 138: 24, 139: 24, 140: 24,
    141: 24, 142: 24, 143: 24, 144: 24, 145: 24, 146: 24, 147: 52, 148: 48, 149: 84, 150: 218,
    151: 244, 152: 4, 153: 12, 154: 12, 155: 12, 156: 12, 157: 12, 158: 16, 159: 200, 160: 200,
    161: 200, 162: 200,
}

# Immobilizer partner table (ODIS-E STRUC_DataRecorTheftProteDataStateOfImmobSlave + ac-immo-she.md §3.3/§4.1):
# (partner_idx, code, r66_off, did_02ee_off, can_rx, can_tx, group, label_ru, label_en)
FPKE_IMMO_PARTNERS: tuple[tuple[int, str, int, int, int, int, str, str, str], ...] = (
    (0, "MSG_1", 0x04, 2, 0x010, 0x011, "B", *source_pair("labels.core.fpke.ecu_1_engine")),
    (1, "GSG",   0x0E, 6, 0x012, 0x013, "B", *source_pair("labels.core.fpke.tcu_gearbox")),
    (2, "MSG_2", 0x06, 3, 0x014, 0x015, "B", *source_pair("labels.core.fpke.ecu_2_inverter")),
    (3, "MSG_3", 0x08, 4, 0x016, 0x017, "B", "ECU 3", "ECU 3"),
    (4, "MSG_4", 0x0A, 5, 0x018, 0x019, "B", "ECU 4", "ECU 4"),
    (5, "ELV",   0x0C, 7, 0x01A, 0x01B, "A", *source_pair("labels.core.fpke.elv_steering_lock")),
    (6, "OCU",   0x14, 8, 0x01C, 0x01D, "A", *source_pair("labels.core.fpke.ocu_telematics")),
    (7, "VTS",   0x12, 9, 0x01E, 0x01F, "A", *source_pair("labels.core.fpke.vts_vehicle_tracking")),
)

# ────────────────── FPK_E Bootloader (BOLO) & DataFlash .FBL_RSAKEY Constants ──────────────────

FPKE_DFLASH_FBL_RSAKEY_OFFSET = 0xED00          # 0xFF20ED00: 128-byte little-endian RSA-1024 modulus N (e = 3)
FPKE_DFLASH_FBL_RSAKEY_SIZE = 128
FPKE_DFLASH_FBL_RSAKEYVERS_OFFSET = 0xED80      # 0xFF20ED80: 2-byte LE key version (stock 0x0023 -> 23 00)
FPKE_DFLASH_FBL_FDSPROJECTDATA_OFFSET = 0xED82  # 0xFF20ED82: 8-byte FDS project ID (01 00 00 05 81 00 00 FF)

FPKE_STOCK_FBL_RSA_MODULUS_LE = bytes.fromhex(
    "55c69a485d103b92eae1a934d72dc56c5bd471b66cb06d61b967848c9ae430f4"
    "b8ccd38b5f5f0256e87490c5648d7a15218e318b4ee3e5fec82b0ef42d0cb561"
    "ea49b892f495877f9cafd096a3d615646cc83548dbf83b9782080f5114e1c7ad"
    "4466df5acc81905140760a08efe36460df16441e5322b1354e005d0f009be4d0"
)
FPKE_STOCK_FBL_RSA_MODULUS_BE = FPKE_STOCK_FBL_RSA_MODULUS_LE[::-1]
FPKE_STOCK_FBL_RSAKEYVERS = b"\x23\x00"
FPKE_STOCK_FBL_FDSPROJECTDATA = bytes.fromhex("01000005810000ff")

FPKE_CFLASH_BOLO_VERSION_OFFSET = 0x0002FB00
FPKE_CFLASH_FBL_AESKEY_OFFSET = 0x0002FBE0
FPKE_STOCK_FBL_AES_KEY = bytes.fromhex("07002e21b483331f9d6e498ac36f2ca8")
FPKE_VIRGIN_ROM_SL6_KEY = bytes.fromhex("21e61c113628ae60ec12f19aba043815")
FPKE_VIRGIN_ROM_SL7_KEY = bytes.fromhex("24b9848c952a5d29f44d4e23163eef92")
FPKE_VIRGIN_ROM_FD11_ID = bytes.fromhex("0300000007013f002910150001d009")
FPKE_CFLASH_MEMCHECK_APP_OFFSET = 0x00031380
FPKE_CFLASH_MEMCHECK_APP_ENTRIES = 6
FPKE_LOADER_RAM_CODE_ADDR = 0xFEDD4D08

# 38-byte comparison loop inside BOLO `.LOADER_RAM_CODE` `rsa_verify` (0xFEDE9124 on 83A, 0xFEDE909C on 1703/1711)
_FPKE_BOLO_RSA_LOOP_BODY = bytes.fromhex(
    "23f688000a08caf1c309a10f07006010e111ba0541ea9d0041528a000a0680ff89f51d0680ff"
)
_FPKE_BOLO_RSA_PREFIX = bytes.fromhex("e051")          # cmp r0, r10
_FPKE_BOLO_RSA_EPILOGUE = bytes.fromhex("00001c50031e")  # [cmov/nop hi16=0000], mov r28, r10; dispose ...
_FPKE_BOLO_RSA_STOCK_BNE = bytes.fromhex("ea15")       # bne +0x2A (EXIT)
_FPKE_BOLO_RSA_STOCK_CMOV = bytes.fromhex("e2e7")      # cmov z, 1, r28, r28 (low 16 bits)
_FPKE_BOLO_RSA_PATCH_BNE = bytes.fromhex("0052")       # mov 0, r10
_FPKE_BOLO_RSA_PATCH_CMOV = bytes.fromhex("01e2")      # mov 1, r28; nop (with trailing 00 00)



# ────────────────────────────── Pure-Python AES-128-CBC ──────────────────────────────

_AES_SBOX: tuple[int, ...] = (
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
    0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
    0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
    0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
    0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
    0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
    0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
    0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
    0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
    0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
)
_RCON = (0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)


def _xtime(a: int) -> int:
    return ((a << 1) ^ 0x1B) & 0xFF if (a & 0x80) else (a << 1)


def _aes128_expand_key(key: bytes) -> list[list[int]]:
    if len(key) != 16:
        raise ValueError(f"AES-128 key must be 16 bytes, got {len(key)}")
    w = [list(key[i : i + 4]) for i in range(0, 16, 4)]
    for i in range(4, 44):
        temp = list(w[i - 1])
        if i % 4 == 0:
            temp = [_AES_SBOX[temp[1]] ^ _RCON[i // 4], _AES_SBOX[temp[2]], _AES_SBOX[temp[3]], _AES_SBOX[temp[0]]]
        w.append([w[i - 4][j] ^ temp[j] for j in range(4)])
    return [sum(w[r * 4 : (r + 1) * 4], []) for r in range(11)]


def _aes128_encrypt_block(block: bytes, round_keys: list[list[int]]) -> bytes:
    s = [block[i] ^ round_keys[0][i] for i in range(16)]
    for r in range(1, 10):
        s = [_AES_SBOX[b] for b in s]
        s = [
            s[0], s[5], s[10], s[15],
            s[4], s[9], s[14], s[3],
            s[8], s[13], s[2], s[7],
            s[12], s[1], s[6], s[11],
        ]
        out = [0] * 16
        for c in range(4):
            i = c * 4
            a0, a1, a2, a3 = s[i], s[i + 1], s[i + 2], s[i + 3]
            t = a0 ^ a1 ^ a2 ^ a3
            out[i] = a0 ^ t ^ _xtime(a0 ^ a1)
            out[i + 1] = a1 ^ t ^ _xtime(a1 ^ a2)
            out[i + 2] = a2 ^ t ^ _xtime(a2 ^ a3)
            out[i + 3] = a3 ^ t ^ _xtime(a3 ^ a0)
        rk = round_keys[r]
        s = [out[i] ^ rk[i] for i in range(16)]
    s = [_AES_SBOX[b] for b in s]
    s = [
        s[0], s[5], s[10], s[15],
        s[4], s[9], s[14], s[3],
        s[8], s[13], s[2], s[7],
        s[12], s[1], s[6], s[11],
    ]
    rk = round_keys[10]
    return bytes(s[i] ^ rk[i] for i in range(16))


def aes128_cbc_encrypt(key: bytes, iv: bytes, plaintext: bytes) -> bytes:
    """Encrypt `plaintext` (multiple of 16 bytes) with AES-128-CBC (no padding)."""
    if len(iv) != 16:
        raise ValueError(f"AES-128-CBC IV must be 16 bytes, got {len(iv)}")
    if len(plaintext) % 16 != 0:
        raise ValueError(f"AES-128-CBC plaintext must be a multiple of 16 bytes, got {len(plaintext)}")
    rks = _aes128_expand_key(key)
    prev = iv
    out = bytearray()
    for off in range(0, len(plaintext), 16):
        xored = bytes(plaintext[off + i] ^ prev[i] for i in range(16))
        prev = _aes128_encrypt_block(xored, rks)
        out.extend(prev)
    return bytes(out)


def aes128_ecb_encrypt(key: bytes, plaintext: bytes) -> bytes:
    """Encrypt `plaintext` (multiple of 16 bytes) with AES-128-ECB (no padding)."""
    if len(plaintext) % 16 != 0:
        raise ValueError(f"AES-128-ECB plaintext must be a multiple of 16 bytes, got {len(plaintext)}")
    rks = _aes128_expand_key(key)
    out = bytearray()
    for off in range(0, len(plaintext), 16):
        out.extend(_aes128_encrypt_block(plaintext[off : off + 16], rks))
    return bytes(out)


_AES_INV_SBOX: tuple[int, ...] = tuple(
    next(idx for idx, val in enumerate(_AES_SBOX) if val == target) for target in range(256)
)


def _gf_mul(a: int, b: int) -> int:
    res = 0
    for _ in range(8):
        if b & 1:
            res ^= a
        a = _xtime(a)
        b >>= 1
    return res


def _aes128_decrypt_block(block: bytes, round_keys: list[list[int]]) -> bytes:
    s = [block[i] ^ round_keys[10][i] for i in range(16)]
    for r in range(9, 0, -1):
        s = [
            s[0], s[13], s[10], s[7],
            s[4], s[1], s[14], s[11],
            s[8], s[5], s[2], s[15],
            s[12], s[9], s[6], s[3],
        ]
        s = [_AES_INV_SBOX[b] for b in s]
        rk = round_keys[r]
        s = [s[i] ^ rk[i] for i in range(16)]
        out = [0] * 16
        for c in range(4):
            i = c * 4
            a0, a1, a2, a3 = s[i], s[i + 1], s[i + 2], s[i + 3]
            out[i] = _gf_mul(a0, 0x0E) ^ _gf_mul(a1, 0x0B) ^ _gf_mul(a2, 0x0D) ^ _gf_mul(a3, 0x09)
            out[i + 1] = _gf_mul(a0, 0x09) ^ _gf_mul(a1, 0x0E) ^ _gf_mul(a2, 0x0B) ^ _gf_mul(a3, 0x0D)
            out[i + 2] = _gf_mul(a0, 0x0D) ^ _gf_mul(a1, 0x09) ^ _gf_mul(a2, 0x0E) ^ _gf_mul(a3, 0x0B)
            out[i + 3] = _gf_mul(a0, 0x0B) ^ _gf_mul(a1, 0x0D) ^ _gf_mul(a2, 0x09) ^ _gf_mul(a3, 0x0E)
        s = out
    s = [
        s[0], s[13], s[10], s[7],
        s[4], s[1], s[14], s[11],
        s[8], s[5], s[2], s[15],
        s[12], s[9], s[6], s[3],
    ]
    s = [_AES_INV_SBOX[b] for b in s]
    rk0 = round_keys[0]
    return bytes(s[i] ^ rk0[i] for i in range(16))


def aes128_ecb_decrypt(key: bytes, ciphertext: bytes) -> bytes:
    """Decrypt `ciphertext` (multiple of 16 bytes) with AES-128-ECB (no padding)."""
    if len(ciphertext) % 16 != 0:
        raise ValueError(f"AES-128-ECB ciphertext must be a multiple of 16 bytes, got {len(ciphertext)}")
    rks = _aes128_expand_key(key)
    out = bytearray()
    for off in range(0, len(ciphertext), 16):
        out.extend(_aes128_decrypt_block(ciphertext[off : off + 16], rks))
    return bytes(out)


# 10-byte ROM constant for `2E 02E1` MAC block (SW 1703 `0x19D1D8`, SW 83A `0x196E68`)
FPKE_02E1_C10 = bytes.fromhex("01020304050607080910")

# 16-byte ROM constant C16 (FPK_E 83A `0x00197720` / V850E2 Kombi 8V0 `0x0020BD50`) for FFB radio channel secret: `K_ffb = AES128_ECB_ENC(K_c, C16)`
FPKE_FFB_C16 = bytes.fromhex("5837cfd1731411120286804d2facaffe")


def fpke_derive_k_ffb(kc: bytes | str) -> bytes:
    """Derive 16-byte FFB remote key radio-channel secret `K_ffb = AES128_ECB_ENC(K_c, C16)` (`FPK_E` ROM `0x00197720`)."""
    if isinstance(kc, (bytes, bytearray, memoryview)):
        raw = bytes(kc)
    else:
        cleaned = "".join(str(kc).split()).replace("0x", "").replace("0X", "")
        try:
            raw = bytes.fromhex(cleaned)
        except ValueError as exc:
            raise ValueError(f"K_c must be 32 hex digits (16 bytes), got {kc!r}") from exc
    if len(raw) != 16:
        raise ValueError(f"K_c must be 16 bytes (32 hex digits), got {len(raw)} bytes")
    return aes128_ecb_encrypt(raw, FPKE_FFB_C16)


def fpke_crc16_ccitt(data: bytes) -> int:
    """Compute firmware CRC-16/CCITT (`0x13F4A2`: polynomial `0x1021`, init `0xFFFF`)."""
    c = 0xFFFF
    for b in data:
        c ^= b << 8
        for _ in range(8):
            c = ((c << 1) ^ 0x1021) & 0xFFFF if (c & 0x8000) else (c << 1) & 0xFFFF
    return c


def fpke_compute_02e1_mac(kc: bytes, challenge_r: bytes, cmd: int, param: int) -> bytes:
    """Compute 2-byte big-endian MAC for `2E 02E1 <M0> <M1> <C> <P>` (`ac-immo-diag.md` §4.2).

    Commands `0x40` and `0x80` (`P in {0, 1, 2}`) do not use MAC (`00 00`).
    Commands `0x01`, `0x02`, `0x04`, `0x10` use `CRC16_CCITT(AES128_ECB_Kc(C || P || R[0..3] || C10))`.
    """
    c_byte = cmd & 0xFF
    p_byte = param & 0xFF
    if c_byte in (0x40, 0x80):
        return b"\x00\x00"
    if len(kc) != 16:
        raise ValueError(f"K_c must be 16 bytes, got {len(kc)}")
    if len(challenge_r) != 4:
        raise ValueError(f"Challenge R (DID 0x02E0) must be 4 bytes, got {len(challenge_r)}")
    blk = bytes([c_byte, p_byte]) + challenge_r + FPKE_02E1_C10
    crc = fpke_crc16_ccitt(aes128_ecb_encrypt(kc, blk))
    return bytes([(crc >> 8) & 0xFF, crc & 0xFF])


def build_fpke_02e1_request(
    cmd: int,
    param: int,
    *,
    kc: bytes | None = None,
    challenge_r: bytes | None = None,
) -> bytes:
    """Build 7-byte UDS request `2E 02 E1 <M0> <M1> <C> <P>`."""
    c_byte = cmd & 0xFF
    p_byte = param & 0xFF
    if c_byte in (0x40, 0x80):
        mac = b"\x00\x00"
    else:
        if kc is None or challenge_r is None:
            raise ValueError(f"Command 0x{c_byte:02X} requires 16-byte K_c and 4-byte challenge R (0x02E0)")
        mac = fpke_compute_02e1_mac(kc, challenge_r, c_byte, p_byte)
    return bytes([0x2E, 0x02, 0xE1, mac[0], mac[1], c_byte, p_byte])


def fpke_slots_from_s0_s1(s0: bytes, s1: bytes) -> tuple[bytes, bytes]:
    """Reconstruct 16-byte `(slot_a, slot_b)` from `EEL 0x69` `(s0, s1)` (`0x13FC24`, `ac-immo-she.md` §3.3)."""
    if len(s0) != 16 or len(s1) != 16:
        raise ValueError("S0 and S1 must each be 16 bytes")
    slot_a = bytes(s0[0:4]) + bytes(s1[4:12]) + bytes(s0[12:16])
    slot_b = bytes(s1[0:4]) + bytes(s0[4:12]) + bytes(s1[12:16])
    return slot_a, slot_b


def fpke_s0_s1_from_slots(slot_a: bytes, slot_b: bytes) -> tuple[bytes, bytes]:
    """Pack 16-byte `(slot_a, slot_b)` into `EEL 0x69` / `02F7` `(s0, s1)` layout (involutory permutation)."""
    if len(slot_a) != 16 or len(slot_b) != 16:
        raise ValueError("Slot A and Slot B must each be 16 bytes")
    return fpke_slots_from_s0_s1(slot_a, slot_b)


def _swap_8x16_words(block16: bytes) -> bytes:
    """Reverse the order of eight 16-bit words (`0x002146E2` in V850E2 Kombi ROM) for Megamos AES pages."""
    if len(block16) != 16:
        raise ValueError(f"Expected 16-byte block, got {len(block16)} bytes")
    return b"".join(block16[i : i + 2] for i in range(14, -1, -2))


def fpke_compute_dealer_key_sync(
    kc: bytes | str,
    s0: bytes | str,
    s1: bytes | str,
) -> bytes:
    """Compute the 32-byte Megamos AES Dealer Key Sync (`Sync0 || Sync1`, transponder pages 7 & 8).

    Matches `0x00214F02` + `0x002146E2` in V850E2 Kombi ROM (`5NA920850B` SW 0310):
      - `Slot A, Slot B = fpke_slots_from_s0_s1(S0, S1)`
      - `Sync0 = word_swap_8x16(AES128_ECB_ENC(K_c, Slot A))`
      - `Sync1 = word_swap_8x16(AES128_ECB_ENC(K_c, Slot B))`
    """
    kc_b = _parse_exact_hex(kc, 16, "K_c", allow_empty=False) if isinstance(kc, str) else bytes(kc)
    s0_b = _parse_exact_hex(s0, 16, "S0", allow_empty=False) if isinstance(s0, str) else bytes(s0)
    s1_b = _parse_exact_hex(s1, 16, "S1", allow_empty=False) if isinstance(s1, str) else bytes(s1)
    if len(kc_b) != 16 or len(s0_b) != 16 or len(s1_b) != 16:
        raise ValueError("K_c, S0, and S1 must each be 16 bytes")
    slot_a, slot_b = fpke_slots_from_s0_s1(s0_b, s1_b)
    sync0 = _swap_8x16_words(aes128_ecb_encrypt(kc_b, slot_a))
    sync1 = _swap_8x16_words(aes128_ecb_encrypt(kc_b, slot_b))
    return sync0 + sync1


def fpke_s0_s1_from_dealer_key_sync(
    kc: bytes | str,
    sync32: bytes | str,
) -> tuple[bytes, bytes]:
    """Recover `(S0, S1)` from 16-byte `Dash CS` (`K_c`) and 32-byte Megamos AES Dealer Key Sync (`Sync0 || Sync1`)."""
    kc_b = _parse_exact_hex(kc, 16, "K_c", allow_empty=False) if isinstance(kc, str) else bytes(kc)
    sync_b = _parse_exact_hex(sync32, 32, "Dealer Sync", allow_empty=False) if isinstance(sync32, str) else bytes(sync32)
    if len(kc_b) != 16:
        raise ValueError(f"K_c must be 16 bytes, got {len(kc_b)}")
    if len(sync_b) != 32:
        raise ValueError(f"Dealer Sync must be 32 bytes (64 hex digits), got {len(sync_b)}")
    slot_a = aes128_ecb_decrypt(kc_b, _swap_8x16_words(sync_b[:16]))
    slot_b = aes128_ecb_decrypt(kc_b, _swap_8x16_words(sync_b[16:32]))
    return fpke_s0_s1_from_slots(slot_a, slot_b)


# ─────────────── WFS5 Partner CS Slicing & GF(2) CRC-32 S0/S1 / Dealer Sync Solver ───────────────

# Exact byte-slicing map for each WFS5 slave partner's 16-byte key `K_n` from `(S0[0..15], S1[0..15])`:
# Proven identically in RH850 FPK_E (`0x0013FD6E`) and V850E2 Kombi VDD (`0x00215042`).
# Each tuple has 16 `(source_index, byte_offset)` pairs where `source_index == 0` is `S0` and `1` is `S1`.
WFS5_PARTNER_CS_SLICES: dict[str, tuple[tuple[int, int], ...]] = {
    "ecu": tuple((0, i) for i in range(16)),  # Partner 0 (01 Engine, MSG_1, bit 0x01): S0[0:16]
    "tcu": tuple((1, i) for i in range(7)) + tuple((0, i) for i in range(7, 16)),  # Partner 1 (02 TCU, GSG, bit 0x02): S1[0:7] || S0[7:16]
    "msg2": (  # Partner 2 (Inverter / Alt. TCU, MSG_2, bit 0x04): S1[0:2] || S0[2:14] || S1[14:16]
        *((1, i) for i in range(2)),
        *((0, i) for i in range(2, 14)),
        *((1, i) for i in range(14, 16)),
    ),
    "msg3": (  # Partner 3 (MSG_3, bit 0x08): S0[0:4] || S1[4:6] || S0[6:10] || S1[10:12] || S0[12:16]
        *((0, i) for i in range(4)),
        *((1, i) for i in range(4, 6)),
        *((0, i) for i in range(6, 10)),
        *((1, i) for i in range(10, 12)),
        *((0, i) for i in range(12, 16)),
    ),
    "msg4": (  # Partner 4 (MSG_4, bit 0x10): S1[0:1] || S0[1:7] || S1[7:9] || S0[9:15] || S1[15:16]
        (1, 0),
        *((0, i) for i in range(1, 7)),
        (1, 7),
        (1, 8),
        *((0, i) for i in range(9, 15)),
        (1, 15),
    ),
    "elv": (  # Partner 5 (2B ELV / ESCL, bit 0x20): Slot A = S0[0:4] || S1[4:12] || S0[12:16]
        *((0, i) for i in range(4)),
        *((1, i) for i in range(4, 12)),
        *((0, i) for i in range(12, 16)),
    ),
    "ocu": tuple((0, i) for i in range(9)) + tuple((1, i) for i in range(9, 16)),  # Partner 6 (OCU, n=13, bit 0x40): S0[0:9] || S1[9:16]
    "vts": (  # Partner 7 (VTS, n=14, bit 0x80): S0[0:2] || S1[2:6] || S0[6:10] || S1[10:14] || S0[14:16]
        *((0, i) for i in range(2)),
        *((1, i) for i in range(2, 6)),
        *((0, i) for i in range(6, 10)),
        *((1, i) for i in range(10, 14)),
        *((0, i) for i in range(14, 16)),
    ),
}

WFS5_PARTNER_MASK_BITS: dict[str, tuple[int, str, str, str]] = {
    "ecu": (0x01, "MSG_1", "01 ECU двигателя", "01 Engine ECU"),
    "tcu": (0x02, "GSG", "02 КПП (TCU/DSG)", "02 Gearbox (TCU/DSG)"),
    "msg2": (0x04, "MSG_2", "Инвертор / ECU 2", "Inverter / ECU 2"),
    "msg3": (0x08, "MSG_3", "ECU 3", "ECU 3"),
    "msg4": (0x10, "MSG_4", "ECU 4", "ECU 4"),
    "elv": (0x20, "ELV", "2B Защёлка руля (ELV)", "2B Steering Lock (ELV)"),
    "ocu": (0x40, "OCU", "75 Телематика (OCU)", "75 Telematics (OCU)"),
    "vts": (0x80, "VTS", "VTS спутниковый поиск", "VTS Vehicle Tracking"),
}


def _norm_opt_hex(val: bytes | str | None, byte_len: int, label: str) -> bytes | None:
    if val is None:
        return None
    if isinstance(val, (bytes, bytearray, memoryview)):
        raw = bytes(val)
        if not raw:
            return None
    else:
        cleaned = "".join(str(val).split()).replace("0x", "").replace("0X", "")
        if not cleaned or cleaned in ("—", "-"):
            return None
        if len(cleaned) != byte_len * 2 or not all(c in "0123456789abcdefABCDEF" for c in cleaned):
            raise ValueError(
                tr(
                    f"{label}: ожидается {byte_len * 2} HEX-символов ({byte_len} Б), получено {val!r}",
                    f"{label}: expected {byte_len * 2} hex digits ({byte_len} B), got {val!r}",
                )
            )
        raw = bytes.fromhex(cleaned)
    if len(raw) != byte_len:
        raise ValueError(
            tr(
                f"{label}: ожидается {byte_len} байт, получено {len(raw)} байт",
                f"{label}: expected {byte_len} bytes, got {len(raw)} bytes",
            )
        )
    return raw


def _norm_crc32_le_u32(val: bytes | str | int | None, label: str) -> int | None:
    if val is None:
        return None
    if isinstance(val, int) and not isinstance(val, bool):
        return val & 0xFFFFFFFF
    raw = _norm_opt_hex(val, 4, label)
    if raw is None:
        return None
    return int.from_bytes(raw, "little")


def fpke_derive_partner_cs(s0: bytes | str, s1: bytes | str) -> dict[str, str]:
    """Derive all 8 WFS5 slave partner 16-byte CS keys (`K0..K7`) from `(S0, S1)` (`0x0013FD6E` / `0x00215042`)."""
    s0_b = _norm_opt_hex(s0, 16, "S0")
    s1_b = _norm_opt_hex(s1, 16, "S1")
    if s0_b is None or s1_b is None:
        raise ValueError("S0 and S1 must each be 16 bytes")
    pair = (s0_b, s1_b)
    return {
        name: bytes(pair[src_idx][off] for src_idx, off in spec).hex().upper()
        for name, spec in WFS5_PARTNER_CS_SLICES.items()
    }


def fpke_describe_sync_modules_mask(partners_mask: int | None) -> dict[str, Any]:
    """Decode `EEL 0x0068[0x41]` (`partners_mask`) into sync configuration code (`00, 01, 02, 03, 20, 21, 22, 23`) and labels."""
    if partners_mask is None:
        return {
            "mask": None,
            "mask_hex": "",
            "primary_code": "",
            "required_partners": [],
            "label_ru": "Не указана",
            "label_en": "Not specified",
        }
    m = int(partners_mask) & 0xFF
    req_keys: list[str] = []
    names_ru: list[str] = ["Dash"]
    names_en: list[str] = ["Dash"]
    short_names = {
        "ecu": ("ECU", "ECU"),
        "tcu": ("TCU", "TCU"),
        "msg2": ("MSG_2", "MSG_2"),
        "msg3": ("MSG_3", "MSG_3"),
        "msg4": ("MSG_4", "MSG_4"),
        "elv": ("ELV", "ELV"),
        "ocu": ("OCU", "OCU"),
        "vts": ("VTS", "VTS"),
    }
    for key, (bit, _code, _lru, _len) in WFS5_PARTNER_MASK_BITS.items():
        if m & bit:
            req_keys.append(key)
            s_ru, s_en = short_names[key]
            names_ru.append(s_ru)
            names_en.append(s_en)
    primary_code = f"{m:02X}"
    if m == 0:
        lbl_ru = "00 — Только приборка (Only Dash)"
        lbl_en = "00 — Only immo data dash"
    else:
        lbl_ru = f"{primary_code} — {' + '.join(names_ru)}"
        lbl_en = f"{primary_code} — {' + '.join(names_en)}"
    return {
        "mask": m,
        "mask_hex": f"0x{m:02X}",
        "primary_code": primary_code,
        "required_partners": req_keys,
        "label_ru": lbl_ru,
        "label_en": lbl_en,
    }


def _solve_slot_crc32_gf2(
    known_slot: list[int | None],
    target_crc_u32: int,
    slot_label: str,
) -> tuple[bytes, str]:
    """Solve unknown bytes in a 16-byte WFS5 `Slot` (`A` or `B`) so `zlib.crc32(slot) == target_crc_u32` over `GF(2)`.

    Returns `(slot_16b, mode)` where `mode` is:
      - `'exact_known'`: 0 unknown bytes, CRC-32 verified against `target_crc_u32`;
      - `'exact_crc32_recovered'`: 1..4 unknown bytes (8..32 bits), uniquely recovered via linear `GF(2)` inversion;
      - `'synthetic_crc32_matched'`: 5..16 unknown bytes, matched to `target_crc_u32` (prefers symmetric 4-byte cyclic
        tie `X_{j mod 4}` when full-rank 32 so `ECU+ELV` mode `21` reproduces `B[0:4] == B[12:16]` byte-for-byte).
    """
    if len(known_slot) != 16:
        raise ValueError("Slot template must have 16 elements")
    unknown = [idx for idx, val in enumerate(known_slot) if val is None]
    base = bytearray(0 if val is None else (int(val) & 0xFF) for val in known_slot)
    if not unknown:
        got = zlib.crc32(bytes(base)) & 0xFFFFFFFF
        if got != target_crc_u32:
            got_le = struct.pack("<I", got).hex().upper()
            exp_le = struct.pack("<I", target_crc_u32).hex().upper()
            raise ValueError(
                tr(
                    f"Контрольная сумма CRC-32({slot_label}) не совпадает с дампом приборки: получилось {got_le}, в приборке {exp_le}. Проверьте правильность введённых CS.",
                    f"CRC-32({slot_label}) does not match cluster dump: calculated {got_le}, expected {exp_le}. Check the entered CS values.",
                )
            )
        return bytes(base), "exact_known"

    c0 = zlib.crc32(bytes(base)) & 0xFFFFFFFF
    rhs = (target_crc_u32 ^ c0) & 0xFFFFFFFF

    def _run_gf2(col_setters: list[Any], *, require_rank32: bool = False) -> bytes | None:
        n_cols = len(col_setters)
        cols: list[int] = []
        for setter in col_setters:
            probe = bytearray(base)
            setter(probe)
            cols.append((zlib.crc32(bytes(probe)) & 0xFFFFFFFF) ^ c0)
        rows: list[list[int]] = []
        for r in range(32):
            mask = 0
            for c in range(n_cols):
                if (cols[c] >> r) & 1:
                    mask |= 1 << c
            rows.append([mask, (rhs >> r) & 1])
        pivots: list[tuple[int, int]] = []
        cur_row = 0
        for c in range(n_cols):
            if cur_row >= 32:
                break
            piv = next((r for r in range(cur_row, 32) if (rows[r][0] >> c) & 1), None)
            if piv is None:
                continue
            rows[cur_row], rows[piv] = rows[piv], rows[cur_row]
            for r in range(32):
                if r != cur_row and ((rows[r][0] >> c) & 1):
                    rows[r][0] ^= rows[cur_row][0]
                    rows[r][1] ^= rows[cur_row][1]
            pivots.append((cur_row, c))
            cur_row += 1
        if require_rank32 and len(pivots) < 32:
            return None
        for r in range(cur_row, 32):
            if rows[r][0] == 0 and rows[r][1] != 0:
                return None
        out = bytearray(base)
        for r_idx, c_idx in pivots:
            if rows[r_idx][1]:
                col_setters[c_idx](out)
        if (zlib.crc32(bytes(out)) & 0xFFFFFFFF) != target_crc_u32:
            return None
        return bytes(out)

    if len(unknown) > 4:
        cyc_setters = []
        for bit in range(32):
            v_idx, b_idx = bit // 8, bit % 8

            def _make_cyc(vi: int = v_idx, bi: int = b_idx) -> Any:
                def _apply(buf: bytearray) -> None:
                    for j, pos in enumerate(unknown):
                        if (j % 4) == vi:
                            buf[pos] ^= 1 << bi

                return _apply

            cyc_setters.append(_make_cyc())
        cyc_sol = _run_gf2(cyc_setters, require_rank32=True)
        if cyc_sol is not None:
            return cyc_sol, "synthetic_crc32_matched"

    full_setters = []
    for pos in unknown:
        for b_idx in range(8):

            def _make_bit(p: int = pos, bi: int = b_idx) -> Any:
                def _apply(buf: bytearray) -> None:
                    buf[p] ^= 1 << bi

                return _apply

            full_setters.append(_make_bit())
    sol = _run_gf2(full_setters, require_rank32=False)
    if sol is None:
        exp_le = struct.pack("<I", target_crc_u32).hex().upper()
        raise ValueError(
            tr(
                f"Несовместимые байты CS и CRC-32({slot_label}) = {exp_le}: система GF(2) не имеет решения (проверьте введённые CS и дамп приборки).",
                f"Inconsistent CS bytes and CRC-32({slot_label}) = {exp_le}: GF(2) system has no solution (check entered CS values and cluster dump).",
            )
        )
    mode = "exact_crc32_recovered" if len(unknown) <= 4 else "synthetic_crc32_matched"
    return sol, mode


def fpke_calculate_s0_s1_from_cs(
    *,
    dash_cs: bytes | str | None = None,
    crc_a_le: bytes | str | int | None = None,
    crc_b_le: bytes | str | int | None = None,
    s0: bytes | str | None = None,
    s1: bytes | str | None = None,
    ecu_cs: bytes | str | None = None,
    tcu_cs: bytes | str | None = None,
    elv_cs: bytes | str | None = None,
    msg2_cs: bytes | str | None = None,
    msg3_cs: bytes | str | None = None,
    msg4_cs: bytes | str | None = None,
    ocu_cs: bytes | str | None = None,
    vts_cs: bytes | str | None = None,
    partners_mask: int | None = None,
) -> dict[str, Any]:
    """Calculate WFS5 `(S0, S1)`, `(Slot A, Slot B)`, and 32-byte Megamos AES `Dealer Sync` from known ECU CS values.

    Supports all 8 sync configurations (`00, 01, 02, 03, 20, 21, 22, 23`) plus `MSG_2..MSG_4` / `OCU` / `VTS`:
      - Cross-checks every overlapping byte between provided CS values to catch typos / mismatched dumps immediately.
      - Uniquely recovers up to 4 unknown bytes per slot (`Slot A` / `Slot B`) with 100% factory accuracy via `GF(2)`
        CRC-32 inversion (`EEL 0x0068[0x38:0x40]`).
      - Synthesizes unused partner bytes to match `CRC-32(A)` / `CRC-32(B)` when fewer CS values exist on the vehicle
        (reproducing commercial MQB sync generator output `B[0:4] == B[12:16]` on `ECU + ELV` vehicles).
      - Checks `partners_mask` (`EEL 0x0068[0x41]`) and warns explicitly if an adapted ECU in the car was omitted.
    """
    kc_b = _norm_opt_hex(dash_cs, 16, "Dash CS (K_c)")
    crc_a_u32 = _norm_crc32_le_u32(crc_a_le, "CRC-32(Slot A)")
    crc_b_u32 = _norm_crc32_le_u32(crc_b_le, "CRC-32(Slot B)")
    s0_in = _norm_opt_hex(s0, 16, "S0")
    s1_in = _norm_opt_hex(s1, 16, "S1")

    provided_inputs: list[tuple[str, str, bytes]] = []
    for key, label, raw_val in (
        ("ecu", "ECU CS (01)", ecu_cs),
        ("tcu", "TCU CS (02)", tcu_cs),
        ("elv", "ELV CS (2B)", elv_cs),
        ("msg2", "MSG_2 CS", msg2_cs),
        ("msg3", "MSG_3 CS", msg3_cs),
        ("msg4", "MSG_4 CS", msg4_cs),
        ("ocu", "OCU CS", ocu_cs),
        ("vts", "VTS CS", vts_cs),
    ):
        parsed = _norm_opt_hex(raw_val, 16, label)
        if parsed is not None:
            provided_inputs.append((key, label, parsed))

    s_known: tuple[list[int | None], list[int | None]] = ([None] * 16, [None] * 16)
    s_owner: tuple[list[str | None], list[str | None]] = ([None] * 16, [None] * 16)
    input_mode_mask = 0
    provided_keys: list[str] = []

    for arr_idx, arr_label, raw_s in ((0, "S0", s0_in), (1, "S1", s1_in)):
        if raw_s is not None:
            provided_keys.append(arr_label.lower())
            for byte_off, b_val in enumerate(raw_s):
                s_known[arr_idx][byte_off] = b_val
                s_owner[arr_idx][byte_off] = arr_label

    for key, label, cs_bytes in provided_inputs:
        provided_keys.append(key)
        input_mode_mask |= WFS5_PARTNER_MASK_BITS[key][0]
        spec = WFS5_PARTNER_CS_SLICES[key]
        for cs_idx, (arr_idx, byte_off) in enumerate(spec):
            b_val = cs_bytes[cs_idx]
            prev = s_known[arr_idx][byte_off]
            if prev is not None and prev != b_val:
                prev_owner = s_owner[arr_idx][byte_off] or "CS"
                arr_name = "S0" if arr_idx == 0 else "S1"
                raise ValueError(
                    tr(
                        f"Конфликт байтов между {prev_owner} и {label} в {arr_name}[{byte_off}]: 0x{prev:02X} != 0x{b_val:02X}. Блоки от разных машин или ошибка ввода HEX.",
                        f"Byte conflict between {prev_owner} and {label} at {arr_name}[{byte_off}]: 0x{prev:02X} != 0x{b_val:02X}. Dumps belong to different vehicles or hex typo.",
                    )
                )
            s_known[arr_idx][byte_off] = b_val
            if s_owner[arr_idx][byte_off] is None:
                s_owner[arr_idx][byte_off] = label

    known_s0_count = sum(1 for v in s_known[0] if v is not None)
    known_s1_count = sum(1 for v in s_known[1] if v is not None)

    # Partition (S0, S1) into disjoint 16-byte templates for Slot A and Slot B:
    # Slot A = S0[0:4] + S1[4:12] + S0[12:16]
    # Slot B = S1[0:4] + S0[4:12] + S1[12:16]
    tmpl_a: list[int | None] = [*s_known[0][0:4], *s_known[1][4:12], *s_known[0][12:16]]
    tmpl_b: list[int | None] = [*s_known[1][0:4], *s_known[0][4:12], *s_known[1][12:16]]

    unk_a = sum(1 for v in tmpl_a if v is None)
    unk_b = sum(1 for v in tmpl_b if v is None)

    if unk_a > 0 and crc_a_u32 is None:
        raise ValueError(
            tr(
                "Для вычисления недостающих байт Slot A требуется CRC-32(Slot A) из дампа приборки (EEL 0x0068+0x38).",
                "CRC-32(Slot A) from the cluster dump (EEL 0x0068+0x38) is required to solve missing Slot A bytes.",
            )
        )
    if unk_b > 0 and crc_b_u32 is None:
        raise ValueError(
            tr(
                "Для вычисления недостающих байт Slot B требуется CRC-32(Slot B) из дампа приборки (EEL 0x0068+0x3C).",
                "CRC-32(Slot B) from the cluster dump (EEL 0x0068+0x3C) is required to solve missing Slot B bytes.",
            )
        )

    if crc_a_u32 is not None:
        slot_a, slot_a_mode = _solve_slot_crc32_gf2(tmpl_a, crc_a_u32, "Slot A")
    else:
        slot_a = bytes(int(v) for v in tmpl_a if v is not None)
        slot_a_mode = "exact_known"

    if crc_b_u32 is not None:
        slot_b, slot_b_mode = _solve_slot_crc32_gf2(tmpl_b, crc_b_u32, "Slot B")
    else:
        slot_b = bytes(int(v) for v in tmpl_b if v is not None)
        slot_b_mode = "exact_known"

    s0_b, s1_b = fpke_s0_s1_from_slots(slot_a, slot_b)

    # Mark which exact (S0, S1) byte positions are factory-exact (either directly from CS or uniquely recovered by CRC-32 with <= 4 unknown bytes in that slot)
    exact_a = unk_a <= 4
    exact_b = unk_b <= 4
    exact_s0 = [
        (s_known[0][i] is not None) or (exact_a if (i < 4 or i >= 12) else exact_b)
        for i in range(16)
    ]
    exact_s1 = [
        (s_known[1][i] is not None) or (exact_b if (i < 4 or i >= 12) else exact_a)
        for i in range(16)
    ]
    exact_mask = (exact_s0, exact_s1)
    exact_factory = all(exact_s0) and all(exact_s1)

    missing_adapted: list[str] = []
    missing_labels_ru: list[str] = []
    missing_labels_en: list[str] = []
    if partners_mask is not None:
        pm = int(partners_mask) & 0xFF
        for p_key, (p_bit, _p_code, lbl_ru, lbl_en) in WFS5_PARTNER_MASK_BITS.items():
            if pm & p_bit:
                spec = WFS5_PARTNER_CS_SLICES[p_key]
                if not all(exact_mask[arr_i][off_i] for arr_i, off_i in spec):
                    missing_adapted.append(p_key)
                    missing_labels_ru.append(lbl_ru)
                    missing_labels_en.append(lbl_en)

    warnings_ru: list[str] = []
    warnings_en: list[str] = []
    if missing_adapted:
        pm_desc = fpke_describe_sync_modules_mask(partners_mask)
        warnings_ru.append(
            f"Внимание: в приборке прописана конфигурация {pm_desc['label_ru']}, но не введён CS для: "
            f"{', '.join(missing_labels_ru)}. Приборка примет ключ как дилерский, но без родного CS "
            f"эти блоки останутся заблокированы иммобилайзером (если они не обнулены / не immo-off)."
        )
        warnings_en.append(
            f"Warning: cluster sync configuration is {pm_desc['label_en']}, but CS was not provided for: "
            f"{', '.join(missing_labels_en)}. The cluster will accept the dealer key, but those modules "
            f"will remain immobilized unless virginized/re-adapted or immo-off."
        )

    calc_crc_a_le = struct.pack("<I", zlib.crc32(slot_a) & 0xFFFFFFFF).hex().upper()
    calc_crc_b_le = struct.pack("<I", zlib.crc32(slot_b) & 0xFFFFFFFF).hex().upper()

    sync32 = fpke_compute_dealer_key_sync(kc_b, s0_b, s1_b) if kc_b is not None else b""
    k_ffb_hex = fpke_derive_k_ffb(kc_b).hex().upper() if kc_b is not None else ""
    input_desc = fpke_describe_sync_modules_mask(input_mode_mask)
    cluster_desc = fpke_describe_sync_modules_mask(partners_mask)

    return {
        "s0_hex": s0_b.hex().upper(),
        "s1_hex": s1_b.hex().upper(),
        "slot_a_hex": slot_a.hex().upper(),
        "slot_b_hex": slot_b.hex().upper(),
        "crc_a_le_hex": calc_crc_a_le,
        "crc_b_le_hex": calc_crc_b_le,
        "dash_cs_hex": kc_b.hex().upper() if kc_b is not None else "",
        "k_ffb_hex": k_ffb_hex,
        "dealer_sync_hex": sync32.hex().upper(),
        "sync0_hex": sync32[:16].hex().upper() if sync32 else "",
        "sync1_hex": sync32[16:32].hex().upper() if sync32 else "",
        "provided_cs": provided_keys,
        "input_mode_mask": input_mode_mask,
        "input_mode_code": f"{input_mode_mask:02X}",
        "input_mode_label_ru": input_desc["label_ru"],
        "input_mode_label_en": input_desc["label_en"],
        "cluster_partners_mask": int(partners_mask) & 0xFF if partners_mask is not None else None,
        "cluster_mode_label_ru": cluster_desc["label_ru"],
        "cluster_mode_label_en": cluster_desc["label_en"],
        "slot_a_mode": slot_a_mode,
        "slot_b_mode": slot_b_mode,
        "unknown_slot_a_bytes": unk_a,
        "unknown_slot_b_bytes": unk_b,
        "known_s0_bytes": known_s0_count,
        "known_s1_bytes": known_s1_count,
        "exact_factory_s0_s1": exact_factory,
        "elv_256_recoverable": (unk_a == 5 and "ecu" in provided_keys and "tcu" in provided_keys),
        "missing_adapted_partners": missing_adapted,
        "all_adapted_partners_covered": len(missing_adapted) == 0,
        "derived_partner_cs": fpke_derive_partner_cs(s0_b, s1_b),
        "warnings_ru": warnings_ru,
        "warnings_en": warnings_en,
    }


def fpke_enumerate_elv_cs_candidates(
    ecu_cs: bytes | str,
    tcu_cs: bytes | str,
    crc_a_le: bytes | str | int,
) -> list[bytes]:
    """Return all 256 exact 16-byte `2B ELV CS` (`Slot A`) candidates given `ECU CS`, `TCU CS`, and `CRC-32(Slot A)`.

    With `ECU CS` (`S0[0:16]`) and `TCU CS` (`S1[0:7] || S0[7:16]`), 11 of 16 bytes of `Slot A` are known
    (`A[0:4] = S0[0:4]`, `A[4:7] = TCU_CS[4:7]`, `A[12:16] = S0[12:16]`), leaving 5 bytes `A[7:12]`.
    `CRC-32(Slot A)` eliminates 32 of those 40 bits via a single 32x32 `GF(2)` inverse, yielding 256 candidates in <1 ms.
    """
    ecu_b = _norm_opt_hex(ecu_cs, 16, "ECU CS (01)")
    tcu_b = _norm_opt_hex(tcu_cs, 16, "TCU CS (02)")
    target_crc = _norm_crc32_le_u32(crc_a_le, "CRC-32(Slot A)")
    if ecu_b is None or tcu_b is None or target_crc is None:
        raise ValueError("ECU CS, TCU CS, and CRC-32(Slot A) are required")
    if ecu_b[7:16] != tcu_b[7:16]:
        raise ValueError(
            tr(
                "Конфликт байтов между ECU CS и TCU CS в S0[7..15]: блоки от разных машин или ошибка ввода HEX.",
                "Byte conflict between ECU CS and TCU CS at S0[7..15]: dumps belong to different vehicles or hex typo.",
            )
        )

    base = bytearray(16)
    base[0:4] = ecu_b[0:4]
    base[4:7] = tcu_b[4:7]
    base[12:16] = ecu_b[12:16]
    c0 = zlib.crc32(bytes(base)) & 0xFFFFFFFF

    # Precompute CRC delta for each of the 8 bits of A[7]
    b7_deltas: list[int] = []
    for bit in range(8):
        p = bytearray(base)
        p[7] = 1 << bit
        b7_deltas.append(((zlib.crc32(bytes(p)) & 0xFFFFFFFF) ^ c0))

    # Invert 32x32 GF(2) matrix for the 32 bits of A[8:12] once!
    cols32: list[int] = []
    for bit in range(32):
        p = bytearray(base)
        p[8 + (bit // 8)] = 1 << (bit % 8)
        cols32.append(((zlib.crc32(bytes(p)) & 0xFFFFFFFF) ^ c0))

    # Augment 32x32 matrix with 32x32 identity to get exact 32-bit inverse rows
    aug: list[list[int]] = []
    for r in range(32):
        m = 0
        for c in range(32):
            if (cols32[c] >> r) & 1:
                m |= 1 << c
        aug.append([m, 1 << r])
    for c in range(32):
        piv = next((r for r in range(c, 32) if (aug[r][0] >> c) & 1), None)
        if piv is None:
            raise RuntimeError("Unexpected rank deficiency on 4 contiguous CRC-32 bytes")
        aug[c], aug[piv] = aug[piv], aug[c]
        for r in range(32):
            if r != c and ((aug[r][0] >> c) & 1):
                aug[r][0] ^= aug[c][0]
                aug[r][1] ^= aug[c][1]
    inv_rows = [aug[c][1] for c in range(32)]

    base_rhs = target_crc ^ c0
    candidates: list[bytes] = []
    for b7 in range(256):
        rhs = base_rhs
        for bit in range(8):
            if (b7 >> bit) & 1:
                rhs ^= b7_deltas[bit]
        sol32 = 0
        for c in range(32):
            if (inv_rows[c] & rhs).bit_count() & 1:
                sol32 |= 1 << c
        cand = bytearray(base)
        cand[7] = b7
        cand[8] = sol32 & 0xFF
        cand[9] = (sol32 >> 8) & 0xFF
        cand[10] = (sol32 >> 16) & 0xFF
        cand[11] = (sol32 >> 24) & 0xFF
        candidates.append(bytes(cand))
    return candidates


def fpke_recover_elv_cs_from_02f9(
    ecu_cs: bytes | str,
    tcu_cs: bytes | str,
    crc_a_le: bytes | str | int,
    *,
    response_02f9: bytes | str,
    fazit: bytes | str,
    vin: bytes | str,
    did_02ed: bytes | str,
    did_02ee: bytes | str,
    c_diag: bytes | str,
) -> dict[str, Any]:
    """Pinpoint the exact factory `2B ELV CS` (`Slot A`) out of 256 `CRC-32(A)` candidates using one `UDS 22 02F9` read."""
    from contitool.core.elv import elv_compute_02f9_mac

    resp_b = _norm_opt_hex(response_02f9, 5, "DID 0x02F9")
    d_ed = _norm_opt_hex(did_02ed, 10, "DID 0x02ED")
    d_ee = _norm_opt_hex(did_02ee, 10, "DID 0x02EE")
    d_e0 = _norm_opt_hex(c_diag, 4, "DID 0x02E0")
    if resp_b is None or d_ed is None or d_ee is None or d_e0 is None:
        raise ValueError("DIDs 0x02F9 (5 B), 0x02ED (10 B), 0x02EE (10 B), and 0x02E0 (4 B) are required")
    target_mac4 = resp_b[1:5]

    candidates = fpke_enumerate_elv_cs_candidates(ecu_cs, tcu_cs, crc_a_le)
    matches: list[bytes] = []
    for cand in candidates:
        mac5 = elv_compute_02f9_mac(
            cand,
            fazit=fazit,
            vin=vin,
            did_02ed=d_ed,
            did_02ee=d_ee,
            c_diag=d_e0,
        )
        if mac5[1:5] == target_mac4:
            matches.append(cand)

    if len(matches) != 1:
        raise ValueError(
            tr(
                f"Не удалось однозначно подобрать ELV CS по ответу 22 02F9 (совпадений среди 256 кандидатов: {len(matches)}). Проверьте, что 2B ELV адаптирована к этой машине и DID считаны без задержки.",
                f"Could not uniquely recover ELV CS from 22 02F9 response (matches among 256 candidates: {len(matches)}). Verify that 2B ELV is adapted to this vehicle and DIDs were read atomically.",
            )
        )
    elv_key = matches[0]
    return {
        "elv_cs_hex": elv_key.hex().upper(),
        "candidates_tested": len(candidates),
        "did_02f9_hex": resp_b.hex().upper(),
    }


def format_wfs5_sync_summary(
    calc: dict[str, Any],
    *,
    vin: str = "",
    power_class: str | int | None = None,
) -> str:
    """Format a clean text report (`[Sync]_<VIN>.txt`) with `Dealer Sync (32 B)`, `S0 / S1`, and all CS values."""
    lines: list[str] = []
    if calc.get("dealer_sync_hex"):
        lines.append(f"Sync (32 B) : {calc['dealer_sync_hex']}")
        lines.append(f"  Sync0 (P7): {calc.get('sync0_hex', '')}")
        lines.append(f"  Sync1 (P8): {calc.get('sync1_hex', '')}")
        lines.append("")
    if vin:
        lines.append(f"VIN         : {vin}")
    if power_class is not None and str(power_class).strip():
        pc_txt = f"0x{power_class:02X}" if isinstance(power_class, int) else str(power_class).strip().upper()
        lines.append(f"Power Class : {pc_txt}")
    if calc.get("cluster_partners_mask") is not None:
        lines.append(f"Cluster 0x41: {localized(calc['cluster_mode_label_ru'], calc['cluster_mode_label_en'])}")
    lines.append(f"Input Mode  : {localized(calc['input_mode_label_ru'], calc['input_mode_label_en'])}")
    lines.append("")
    if calc.get("dash_cs_hex"):
        lines.append(f"Dash CS     : {calc['dash_cs_hex']}")
    if calc.get("k_ffb_hex"):
        lines.append(f"K_ffb (09)  : {calc['k_ffb_hex']}")
    lines.append(f"CRC-32 A/B  : {calc.get('crc_a_le_hex', '')} / {calc.get('crc_b_le_hex', '')}")
    lines.append("")
    lines.append(f"S0 (16 B)   : {calc['s0_hex']}")
    lines.append(f"S1 (16 B)   : {calc['s1_hex']}")
    lines.append(f"Slot A      : {calc['slot_a_hex']}  [{calc['slot_a_mode']}]")
    lines.append(f"Slot B      : {calc['slot_b_hex']}  [{calc['slot_b_mode']}]")
    lines.append("")
    drv = calc.get("derived_partner_cs") or {}
    lines.append(f"ECU CS (01) : {drv.get('ecu', '')}")
    lines.append(f"TCU CS (02) : {drv.get('tcu', '')}")
    lines.append(f"ELV CS (2B) : {drv.get('elv', '')}")
    if drv.get("ocu"):
        lines.append(f"OCU CS (75) : {drv['ocu']}")
    if drv.get("msg2"):
        lines.append(f"MSG_2 CS    : {drv['msg2']}")
    for w in (calc.get("warnings_ru") if localized("ru", "en") == "ru" else calc.get("warnings_en")) or []:
        lines.append("")
        lines.append(w)
    return "\n".join(lines) + "\n"


def fpke_verify_s0_s1(
    s0: bytes,
    s1: bytes,
    expected_crc_a_le: bytes | str | None = None,
    expected_crc_b_le: bytes | str | None = None,
) -> dict[str, Any]:
    """Verify `S0 / S1` (`EEL 0x69` / RAM `0xFEDF2D44`) against `EEL 0x68` `CRC-32(A)` and `CRC-32(B)` (`VDO CS+`)."""
    if len(s0) != 16 or len(s1) != 16:
        raise ValueError("S0 and S1 must each be 16 bytes")
    slot_a, slot_b = fpke_slots_from_s0_s1(s0, s1)
    crc_a_le = struct.pack("<I", zlib.crc32(slot_a))
    crc_b_le = struct.pack("<I", zlib.crc32(slot_b))

    def _norm_crc(val: bytes | str | None, label: str) -> bytes | None:
        if val is None:
            return None
        if isinstance(val, str):
            cleaned = "".join(val.split()).replace("0x", "").replace("0X", "")
            if not cleaned:
                return None
            if len(cleaned) != 8:
                raise ValueError(f"{label} must be 8 hex digits (4 bytes), got {val!r}")
            try:
                return bytes.fromhex(cleaned)
            except ValueError as exc:
                raise ValueError(f"{label} must be valid hex (4 bytes), got {val!r}") from exc
        raw = bytes(val)
        if len(raw) != 4:
            raise ValueError(f"{label} must be 4 bytes, got {len(raw)} bytes")
        return raw

    exp_a = _norm_crc(expected_crc_a_le, "expected_crc_a_le")
    exp_b = _norm_crc(expected_crc_b_le, "expected_crc_b_le")
    not_blank = (
        s0 not in (b"\xff" * 16, b"\x00" * 16, b"\xaa" * 16)
        and s1 not in (b"\xff" * 16, b"\x00" * 16, b"\xaa" * 16)
    )
    crc_a_ok = True if exp_a is None else (crc_a_le == exp_a)
    crc_b_ok = True if exp_b is None else (crc_b_le == exp_b)
    return {
        "valid": bool(not_blank and crc_a_ok and crc_b_ok),
        "not_blank": not_blank,
        "crc_a_ok": crc_a_ok,
        "crc_b_ok": crc_b_ok,
        "s0_hex": s0.hex().upper(),
        "s1_hex": s1.hex().upper(),
        "slot_a_hex": slot_a.hex().upper(),
        "slot_b_hex": slot_b.hex().upper(),
        "crc_a_le_hex": crc_a_le.hex().upper(),
        "crc_b_le_hex": crc_b_le.hex().upper(),
        "expected_crc_a_le_hex": exp_a.hex().upper() if exp_a else None,
        "expected_crc_b_le_hex": exp_b.hex().upper() if exp_b else None,
    }


def encode_fpke_02f7_config(
    allowed_keys: int,
    partner_mask: int = 0x01,
    key_flags: int = 0x00,
    *,
    force_local_coil: bool = True,
) -> tuple[int, int]:
    """Encode `P[0x42]` and `P[0x43]` of `2E 02F7` as exact inverse of `0x13A99C` (`ac-immo-data.md` §2.4)."""
    if not (1 <= allowed_keys <= 8):
        raise ValueError(f"allowed_keys must be in 1..8, got {allowed_keys}")
    eff_flags = (key_flags & ~0x80) if force_local_coil else (key_flags & 0xFF)
    b42 = allowed_keys & 0x0F
    if partner_mask & 0x80:  # partner 7 -> b42 bit 6
        b42 |= 0x40
    if partner_mask & 0x40:  # partner 6 -> b42 bit 7
        b42 |= 0x80

    b43 = 0
    if eff_flags & 0x80:     # 0x5303 bit 7 (key over CAN) -> b43 bit 0
        b43 |= 0x01
    if eff_flags & 0x40:     # 0x5303 bit 6 (restart window off) -> b43 bit 1
        b43 |= 0x02
    if partner_mask & 0x20:  # partner 5 -> b43 bit 2
        b43 |= 0x04
    if partner_mask & 0x02:  # partner 1 -> b43 bit 3
        b43 |= 0x08
    if partner_mask & 0x01:  # partner 0 (ECU) -> b43 bit 4
        b43 |= 0x10
    if partner_mask & 0x04:  # partner 2 (TCU) -> b43 bit 5
        b43 |= 0x20
    if partner_mask & 0x08:  # partner 3 (ELV) -> b43 bit 6
        b43 |= 0x40
    if partner_mask & 0x10:  # partner 4 -> b43 bit 7
        b43 |= 0x80
    return b42, b43


def build_fpke_02f7_payload(
    *,
    vin: str,
    s0: bytes,
    s1: bytes,
    current_kc: bytes,
    new_kc: bytes | None = None,
    power_class: int,
    allowed_keys: int,
    partner_mask: int = 0x01,
    key_flags: int = 0x00,
    status_5302: int = 0x00,
    force_local_coil: bool = True,
) -> tuple[bytes, bytes]:
    """Build 87-byte `2E 02F7` UDS request (`2E 02 F7 || AES128_ECB_Kc(P[80]) || CRC32_BE(P)`) and 80-byte plaintext."""
    _blank_16 = (b"\xff" * 16, b"\x00" * 16, b"\xaa" * 16)
    vin_clean = vin.strip().upper()
    if len(vin_clean) != 17 or not all(0x20 <= ord(c) < 0x7F for c in vin_clean):
        raise ValueError(
            tr("core.fpke.vin_must_be_17_ascii_characters_got", vin=f'{vin!r}')
        )
    if len(s0) != 16 or len(s1) != 16:
        raise ValueError(
            tr("core.fpke.s0_s1_must_each_be_16_bytes")
        )
    if s0 in _blank_16 or s1 in _blank_16:
        raise ValueError(
            tr("core.fpke.refusing_build_02f7_blank_erased_sentinel_s0")
        )
    if len(current_kc) != 16:
        raise ValueError(
            tr("core.fpke.current_kc_must_be_16_bytes")
        )
    if current_kc in _blank_16:
        raise ValueError(
            tr("core.fpke.refusing_build_02f7_blank_erased_sentinel_current")
        )
    eff_new_kc = current_kc if new_kc is None else new_kc
    if len(eff_new_kc) != 16:
        raise ValueError(
            tr("core.fpke.new_kc_must_be_16_bytes")
        )
    if eff_new_kc in _blank_16:
        raise ValueError(
            tr("core.fpke.refusing_build_02f7_blank_erased_sentinel_new")
        )

    p = bytearray(80)
    p[0x00:0x11] = vin_clean.encode("ascii")
    p[0x11:0x21] = s0
    p[0x21:0x31] = s1
    p[0x31:0x41] = eff_new_kc
    p[0x41] = power_class & 0xFF
    b42, b43 = encode_fpke_02f7_config(
        allowed_keys,
        partner_mask,
        key_flags,
        force_local_coil=force_local_coil,
    )
    p[0x42] = b42
    p[0x43] = b43
    p[0x44] = status_5302 & 0xFF

    plain = bytes(p)
    encrypted = aes128_ecb_encrypt(current_kc, plain)
    crc_be = zlib.crc32(plain).to_bytes(4, "big")
    return b"\x2e\x02\xf7" + encrypted + crc_be, plain


def build_fd11_proof(
    challenge_resp: bytes,
    key: bytes,
    *,
    t16: bytes = bytes(range(16)),
    t8: bytes = bytes(range(0x10, 0x18)),
) -> bytes:
    """Compute the 32-byte AES-128-CBC proof for `2E FD11 04` from a 26-byte `6E FD11 <C8:8><ID:15>` reply."""
    if len(challenge_resp) != 26 or challenge_resp[:3] != b"\x6e\xfd\x11":
        raise ValueError(f"Malformed FD11 challenge response ({len(challenge_resp)} B): {challenge_resp.hex()}")
    if len(t16) != 16 or len(t8) != 8:
        raise ValueError("FD11 t16 must be 16 B and t8 must be 8 B")
    c8_and_id = challenge_resp[3:26]  # 23 bytes: C8 (8 B) || ID (15 B)
    plain = c8_and_id + t8 + b"\x01"  # 32 bytes
    return aes128_cbc_encrypt(key, t16, plain)


# ────────────────────────────── Detection Helpers ──────────────────────────────


FPKE_VERIFIED_SW_VERSIONS: tuple[str, ...] = (
    "6181",
    "5400",
    "5320",
    "4320",
    "4310",
    "4197",
    "4193",
    "4192",
    "1711",
    "1703",
    "1701",
    "1691",
    "1651",
    "0640",
    "0620",
    "0510",
)
FPKE_VERIFIED_PART_NUMBERS: tuple[str, ...] = (
    "83A920700E",
    "83A920700D",
    "83A920700B",
    "83A920800B",
    "83A920700",
    "3V0920790D",
    "3V0920790",
    "6F0920790A",
    "6F0920790",
    "5E0920790A",
    "5F0920790A",
    "5F0920790",
    "2G0920790A",
    "2G0920790",
    "17A920890A",
    "17A920890",
    "17A920790A",
    "17A920790",
    "5NA920790D",
    "5NA920790",
    "565920790A",
    "565920790",
)


def fpke_is_non_continental(
    ident: list[dict[str, str]] | dict[str, Any] | None = None,
    *,
    f197: str | None = None,
    f19e: str | None = None,
    f17c: str | None = None,
) -> bool:
    """Return True when UDS DIDs (`F197`, `F19E`, `F17C`) identify a non-Continental cluster (Bosch Virtual Cockpit, Magneti Marelli, JCI / Visteon)."""
    vals: dict[str, str] = {}
    if isinstance(ident, list):
        vals = {str(it.get("did", "")).upper(): str(it.get("value", "")).strip() for it in ident}
    elif isinstance(ident, dict):
        vals = {
            "F197": str(ident.get("system_name") or ident.get("F197") or "").strip(),
            "F19E": str(ident.get("asam_odx") or ident.get("F19E") or "").strip(),
            "F17C": str(ident.get("fazit") or ident.get("F17C") or "").strip(),
        }
    sys_name = (f197 if f197 is not None else vals.get("F197", "")).strip().upper()
    odx = (f19e if f19e is not None else vals.get("F19E", "")).strip().upper()
    fazit = (f17c if f17c is not None else vals.get("F17C", "")).strip().upper()
    meta_upper = f"{sys_name} {odx} {fazit}"
    if any(tok in meta_upper for tok in ("VISTEON", "BOSCH", "JCI", "JOHNSON", "MARELLI")):
        return True
    if fazit.startswith("BVX") or "EV_DASHBOARDFPKAU" in odx or sys_name.startswith("FBEN"):
        return True
    if fazit.startswith(("MM7", "MM9", "MM-")) or "EV_DASHBOARDMM" in odx:
        return True
    if fazit.startswith(("WJ3", "JCI")) or "EV_DASHBOARDJC" in odx or "EV_DASHBOARDVIST" in odx:
        return True
    return False


def is_fpke_ident(ident: list[dict[str, str]] | dict[str, Any] | None) -> bool:
    """True when UDS identification DIDs belong to a VAG FPK_E (RH850/D1L + R-Car D1) instrument cluster."""
    from contitool.core.kombi import is_kombi_ident

    if not ident or is_kombi_ident(ident) or fpke_is_non_continental(ident):
        return False
    vals: dict[str, str] = {}
    if isinstance(ident, list):
        for item in ident:
            if not isinstance(item, dict):
                continue
            did_k = str(item.get("did", "") or "").strip().upper().removeprefix("0X")
            raw_v = item.get("value")
            if did_k:
                vals[did_k] = "" if raw_v is None else str(raw_v).strip()
    elif isinstance(ident, dict):
        norm_d = {
            str(k).strip().upper().removeprefix("0X"): ("" if v is None else str(v).strip())
            for k, v in ident.items()
        }
        vals = {
            "F187": norm_d.get("PART_NUMBER") or norm_d.get("F187") or "",
            "F191": norm_d.get("HW_PART_NUMBER") or norm_d.get("F191") or "",
            "F197": norm_d.get("SYSTEM_NAME") or norm_d.get("F197") or "",
            "F19E": norm_d.get("ASAM_ODX") or norm_d.get("F19E") or "",
        }
    odx = vals.get("F19E", "").upper()
    sys_name = vals.get("F197", "").upper()
    if "DASHBOARD" in odx or "FPK" in odx or "KOMBI" in sys_name or "FPK" in sys_name:
        return True
    for key in ("F187", "F191"):
        pn = "".join(vals.get(key, "").split()).upper()
        if len(pn) >= 9 and pn[3:6] == "920":
            return True
    return False


_ASCII_ECU_IDENT_DIDS: frozenset[int] = frozenset(
    {0xF187, 0xF191, 0xF189, 0xF1A3, 0xF197, 0xF190, 0xF18C, 0xF17C, 0xF19E, 0xF1A2}
)


def is_uninitialized_ascii_did_bytes(raw: bytes, *, did: int = 0) -> bool:
    """Return True when an ASCII identification DID reply is empty, wiped (`0x00`/`0xFF`), or a `50 03` UDS timing echo (`32 00 C8 …`)."""
    if not raw:
        return True
    if raw in (b"\x00" * len(raw), b"\xff" * len(raw)):
        return True
    if did == 0xF190 and raw == b"-" * len(raw):
        return True
    # Corrupted/uninitialized NvM blocks on Continental RH850/V850 clusters leave the prior `50 03 00 32 00 C8`
    # UDS TX buffer bytes (`32 00 C8 00 ...`) in `62 F1 xx` responses.
    if len(raw) >= 3 and raw[:3] == b"\x32\x00\xc8":
        return True
    trimmed = raw.rstrip(b"\x00\xff ")
    if not trimmed or b"\x00" in trimmed:
        return True
    if did in _ASCII_ECU_IDENT_DIDS and not all(0x20 <= b <= 0x7E for b in trimmed):
        return True
    return False


def sanitize_fpke_did_token(raw: str | None) -> str:
    """Normalize an FPK_E part/SW DID string, rejecting control bytes, all-zero/FF hex, and `3200C8…` UDS buffer echoes."""
    s = str(raw or "")
    if not s or any(ord(ch) < 0x20 or ord(ch) > 0x7E for ch in s):
        return ""
    token = "".join(s.split()).upper()
    if not token or token == "17" or not any(ch.isalnum() for ch in token):
        return ""
    if set(token) <= {"0"} or (len(token) >= 4 and set(token) <= {"F"}):
        return ""
    if len(token) >= 6 and token.startswith("3200C8") and all(ch in "0123456789ABCDEF" for ch in token):
        return ""
    return token


def fpke_support_info(
    ident: list[dict[str, str]] | dict[str, Any] | None = None,
    *,
    f189: str | None = None,
    f187: str | None = None,
    f191: str | None = None,
    f197: str | None = None,
    f19e: str | None = None,
    f17c: str | None = None,
) -> dict[str, Any]:
    """Return official support status and a clear `(PN + SW)` warning for a `17 Kombi / FPK_E` cluster without blocking reads."""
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

    pn_raw = (f187 if f187 is not None else (vals.get("F187") or vals.get("F191") or (f191 or ""))).strip()
    sw_raw = (f189 if f189 is not None else vals.get("F189", "")).strip()
    pn = pn_raw if sanitize_fpke_did_token(pn_raw) else ""
    sw = sw_raw if sanitize_fpke_did_token(sw_raw) else ""
    sys_name = (f197 if f197 is not None else vals.get("F197", "")).strip().upper()
    odx_raw = (f19e if f19e is not None else vals.get("F19E", "")).strip()
    odx = odx_raw.upper() if sanitize_fpke_did_token(odx_raw) else ""
    fazit = (f17c if f17c is not None else vals.get("F17C", "")).strip().upper()

    non_conti = fpke_is_non_continental(ident, f197=f197, f19e=f19e, f17c=f17c)

    if not pn and not sw and not non_conti:
        return {
            "verified": True,
            "non_continental": False,
            "part_number": "",
            "sw_version": "",
            "warning": None,
            "tone": "ok",
        }

    pn_norm = "".join(pn.split()).upper()
    sw_norm = "".join(sw.split()).upper()
    fpk_basic_entry = (
        (len(pn_norm) >= 9 and pn_norm[3:9] in ("920320", "920340"))
        or pn_norm.startswith(("5H0920", "5WA920", "8Y0920"))
    )

    if non_conti or fpk_basic_entry:
        verified = False
    elif sw_norm and pn_norm:
        verified = sw_norm in FPKE_VERIFIED_SW_VERSIONS and pn_norm in FPKE_VERIFIED_PART_NUMBERS
    elif sw_norm:
        verified = sw_norm in FPKE_VERIFIED_SW_VERSIONS
    else:
        verified = pn_norm in FPKE_VERIFIED_PART_NUMBERS

    warning: str | None = None
    if non_conti:
        unit_id = (
            tr("common.part_with_version", pn=pn, sw=sw)
            if pn and sw
            else pn or (tr(
                "common.software_with_version",
                sw=sw,
            ) if sw else 'Bosch / Magneti Marelli / Visteon / JCI')
        )
        warning = tr(
            "core.fpke.unit_unit_id_not_officially_supported_non",
            unit_id=unit_id,
        )
    elif fpk_basic_entry:
        unit_id = (
            tr("common.part_with_version", pn=pn, sw=sw)
            if pn and sw
            else pn or tr("common.software_with_version", sw=sw)
        )
        warning = tr(
            "core.fpke.unit_fpk_basic_entry_not_supported",
            unit_id=unit_id,
        )
    elif not verified:
        unit_id = (
            tr("common.part_with_version", pn=pn, sw=sw)
            if pn and sw
            else pn or tr("common.software_with_version", sw=sw)
        )
        warning = tr(
            "core.fpke.unit_unit_id_not_officially_supported_you",
            unit_id=unit_id,
        )

    return {
        "verified": verified,
        "non_continental": non_conti,
        "fpk_basic_entry": fpk_basic_entry,
        "part_number": pn,
        "sw_version": sw,
        "warning": warning,
        "tone": "ok" if verified else "warn",
    }


def is_fpke_cflash(data: bytes) -> bool:
    """True for a 2 MiB FPK_E RH850/D1L CodeFlash image (rejects V850E2 Kombi, MRR, and BCM flashes)."""
    if len(data) != FPKE_CFLASH_SIZE:
        return False
    # V850E2 Kombi/AID12 vector tables repeat `40 78` (`jr`) at +4..+15; RH850/D1L FPK_E leaves +4..+15 zeroed.
    if data[4:16] == b"\x40\x78" * 6:
        return False
    if data[:4] == FPKE_CFLASH_CONTROL_PREFIX:
        return True
    if b"EV_DashBoardVDDMQBA0" in data[:0x60000] or b"FPKE" in data[:0x60000]:
        return True
    return b"\x08\x4d\xdd\xfe" in data[:0x10000]


def eel_cs24(value: int) -> int:
    """24-bit EEL value with its inverted byte-sum check in bits 31..24."""
    v = value & 0xFFFFFF
    chk = (~((v & 0xFF) + ((v >> 8) & 0xFF) + ((v >> 16) & 0xFF))) & 0xFF
    return v | (chk << 24)


def is_fpke_dflash(data: bytes) -> bool:
    """True for a 64 KiB FPK_E DataFlash image containing a Renesas EEL T01 pool (28 x 2 KiB VBs)."""
    if len(data) != FPKE_DFLASH_SIZE:
        return False
    valid_vbs = 0
    active_or_prep = 0
    for vb in range(28):
        base = vb * 0x800
        i0, p, a0, _a1, ec = struct.unpack_from("<5I", data, base)
        i1 = struct.unpack_from("<I", data, base + 0x7FC)[0]
        if i0 == EEL_MARK and i1 == EEL_MARK:
            valid_vbs += 1
            continue
        if (a0 == EEL_MARK or p == EEL_MARK) and ec != 0xFFFFFFFF and eel_cs24(ec) == ec:
            valid_vbs += 1
            active_or_prep += 1
    return valid_vbs >= 20 and active_or_prep >= 1


def is_fpke_extra_area(data: bytes) -> bool:
    """True for a valid 256-byte RH850 Extra Area dump (`0xFF300000..0xFF3000FF`)."""
    if len(data) != FPKE_EXTRA_SIZE:
        return False
    try:
        validate_fpke_extra_area(data)
        return True
    except RuntimeError:
        return False


def detect_fpke_files(paths: list[Path]) -> dict[str, Path]:
    """Classify loose files or a directory's contents into `{'dflash', 'extra', 'cflash', 'uflash', 'bflash', 'report'}`."""
    found: dict[str, Path] = {}
    uflash_cand: Path | None = None
    candidates: list[Path] = []
    for p in paths:
        if p.is_dir():
            candidates.extend(sorted(c for c in p.iterdir() if c.is_file()))
        elif p.is_file():
            candidates.append(p)
    for p in candidates:
        low = p.name.lower()
        if low.endswith(".json") and "fpke" in low:
            found.setdefault("report", p)
            continue
        try:
            sz = p.stat().st_size
        except OSError:
            continue
        if sz == FPKE_EXTRA_SIZE:
            raw = p.read_bytes()
            if is_fpke_extra_area(raw):
                found.setdefault("extra", p)
        elif sz == FPKE_DFLASH_SIZE:
            raw = p.read_bytes()
            from contitool.core.kombi import is_kombi_dflash

            if is_fpke_dflash(raw) and not is_kombi_dflash(raw):
                found.setdefault("dflash", p)
        elif sz == FPKE_CFLASH_SIZE:
            raw = p.read_bytes()
            if is_fpke_cflash(raw):
                found.setdefault("cflash", p)
        elif sz == FPKE_BFLASH_SIZE and "bflash" in low:
            found.setdefault("bflash", p)
        elif sz == FPKE_UFLASH_SIZE and "uflash" in low:
            uflash_cand = uflash_cand or p
    if found and uflash_cand is not None:
        found.setdefault("uflash", uflash_cand)
    return found


# ────────────────────────────── Extra Area Analysis ──────────────────────────────


def validate_fpke_extra_area(data: bytes) -> None:
    """Enforce structural postconditions on an RH850 Extra Area read (`0xFF300000`)."""
    if len(data) < 0x80:
        raise RuntimeError(f"Extra Area too short: {len(data)} bytes (expected >= 128)")
    invalid_opbt_words = {b"\x00" * 4, b"\xff" * 4, b"\x55" * 4}
    invalid_security_words = {b"\x00" * 4, b"\x55" * 4}
    has_erased_prefix = data[:0x40] == b"\xff" * 0x40
    has_trim_prefix = (
        data[:4] == b"\x5a\xa5\xa5\x5a"
        and data[0x44:0x50] == b"\xff" * 12
        and data[0x64:0x70] in (b"\xff" * 12, b"\x00" * 12)
        and data[0x74:0x80] == b"\xff" * 12
    )
    if not (has_erased_prefix or has_trim_prefix):
        raise RuntimeError("Extra Area structural check failed: reserved prefix 0x00..0x3F is not erased")
    if bytes(data[0x40:0x44]) in invalid_security_words or bytes(data[0x70:0x74]) in invalid_opbt_words:
        raise RuntimeError("Extra Area structural check failed: invalid security or OPBT0 word")


def analyze_fpke_extra_area(data: bytes) -> dict[str, Any]:
    """Decode RH850/D1L Extra Area (`0xFF300000`, 256 bytes): security flags, IDCODE, reset vector, OPBT0."""
    validate_fpke_extra_area(data)
    security = int.from_bytes(data[0x40:0x44], "little")
    opbt0 = int.from_bytes(data[0x70:0x74], "little")
    icu_bound = int.from_bytes(data[0x9C:0xA0], "little") if len(data) >= 0xA0 else None
    idcode = bytes(data[0x50:0x60])
    reset_vec = bytes(data[0x60:0x70])
    return {
        "size": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "security_raw": f"0x{security:08X}",
        "security_bytes": bytes(data[0x40:0x50]).hex(),
        "protection_mode": "Command Protection" if (security & (1 << 24)) else "ID Code Protection",
        "serial_programming_enabled": bool(security & (1 << 27)),
        "command_erase_enabled": bool(security & (1 << 29)),
        "command_write_enabled": bool(security & (1 << 30)),
        "command_read_enabled": bool(security & (1 << 31)),
        "idcode": idcode.hex(),
        "idcode_spaced": " ".join(f"{b:02X}" for b in idcode),
        "idcode_is_blank_ff": idcode == b"\xff" * 16,
        "reset_vector": reset_vec.hex(),
        "opbt0": f"0x{opbt0:08X}",
        "option_bytes": bytes(data[0x70:0x80]).hex(),
        "icu_bound": f"0x{icu_bound:08X}" if icu_bound is not None else None,
    }


# ────────────────────────────── EEL T01 & Secret Extraction ──────────────────────────────


def _refine_eel_ids_from_dflash(
    df: bytes,
    base_ids: dict[int, int],
    *,
    vb_sz: int = 0x800,
    n_vb: int = 28,
    base: int = 0,
) -> dict[int, int]:
    """Adapt EEL ID-L record lengths directly from packed FEE headers & DRP `widx` deltas in `df`.

    Each active EEL T01 virtual block packs records downward from `vb_sz - 8` with a 2-byte little-endian FEE length
    at `b + widx`, so consecutive DRPs satisfy `widx_i - ((hdr_len_i + 3) & ~3) == widx_{i+1}`. Works identically on
    hardware-blank-checked dumps and raw CPU-read (`UDS 0x23`) dumps with floating-gate noise in erased cells.
    """
    votes: dict[int, dict[int, int]] = {}
    for n in range(n_vb):
        b = base + n * vb_sz
        if b + vb_sz > len(df):
            break
        w_p, w_a0, _w_a1, w_ec = struct.unpack_from("<4I", df, b + 4)
        if w_p != EEL_MARK or w_a0 != EEL_MARK or w_ec == 0xFFFFFFFF or eel_cs24(w_ec) != w_ec:
            continue
        nxt_idx = (n + 1) % n_vb
        nxt_b = base + nxt_idx * vb_sz
        limit_addr = b + vb_sz - 4
        has_exact_rwp = False
        if nxt_b + 0x18 <= len(df):
            nxt_p, nxt_a0, _nxt_a1, nxt_ec, nxt_rwp = struct.unpack_from("<5I", df, nxt_b + 4)
            exp_ec = (w_ec & 0xFFFFFF) + (1 if nxt_idx == 0 else 0)
            if (
                nxt_p == EEL_MARK
                and nxt_a0 == EEL_MARK
                and nxt_ec != 0xFFFFFFFF
                and eel_cs24(nxt_ec) == nxt_ec
                and (nxt_ec & 0xFFFFFF) == exp_ec
                and nxt_rwp != 0xFFFFFFFF
                and eel_cs24(nxt_rwp) == nxt_rwp
                and b + 0x18 <= (nxt_rwp & 0xFFFFFF) <= b + vb_sz - 4
            ):
                limit_addr = nxt_rwp & 0xFFFFFF
                has_exact_rwp = True

        a = b + 0x18
        drps: list[tuple[int, int, int]] = []
        while a + 0x10 <= limit_addr:
            w0, w1, w2, drp = struct.unpack_from("<4I", df, a)
            if w0 != EEL_MARK or not (w1 == EEL_MARK or w2 == EEL_MARK):
                break
            ident, widx = drp & 0xFFFF, (drp >> 16) & 0x7FFF
            if not (0x18 <= widx <= vb_sz - 8) or (widx & 3) != 0:
                break
            hdr_len = struct.unpack_from("<H", df, b + widx)[0]
            if not (1 <= hdr_len <= 512):
                break
            drps.append((ident, widx, hdr_len))
            a += 0x10

        if not drps or drps[0][1] != vb_sz - 8:
            continue
        if has_exact_rwp and a != limit_addr:
            continue
        if any(drps[i][1] - ((drps[i][2] + 3) & ~3) != drps[i + 1][1] for i in range(len(drps) - 1)):
            continue
        _last_id, last_widx, last_hdr = drps[-1]
        if last_widx - ((last_hdr + 3) & ~3) + 4 < (a - b):
            continue
        blank_sep = a + 4 <= b + vb_sz and struct.unpack_from("<I", df, a)[0] == 0xFFFFFFFF
        for i, (ident, _widx, hdr_len) in enumerate(drps):
            if i + 1 < len(drps) or has_exact_rwp or blank_sep:
                bucket = votes.setdefault(ident, {})
                bucket[hdr_len] = bucket.get(hdr_len, 0) + (2 if i + 1 < len(drps) else 1)

    max_base = max(base_ids) if base_ids else 0
    refined = dict(base_ids)
    for ident, counts in votes.items():
        if ident in refined:
            best_len, best_score = max(counts.items(), key=lambda kv: (kv[1], kv[0] == refined[ident]))
            if best_score >= 1:
                refined[ident] = best_len
        elif max_base > 200 and max_base < ident <= 512:
            best_len, best_score = max(counts.items(), key=lambda kv: kv[1])
            if best_score >= 1:
                refined[ident] = best_len
    return refined


def fpke_eel_layout(cflash: bytes | dict[str, Any] | None = None, dflash: bytes | None = None) -> dict[str, Any]:
    """Return EEL pool geometry & ID-L map, parsed from `cflash` or auto-detected & refined from `dflash`."""
    if isinstance(cflash, dict) and "ids" in cflash:
        return {
            "vb": int(cflash["vb"]),
            "n_vb": int(cflash["n_vb"]),
            "base": int(cflash["base"]),
            "threshold": int(cflash["threshold"]),
            "ids": dict(cflash["ids"]),
        }
    if isinstance(cflash, (bytes, bytearray, memoryview)) and len(cflash) >= FPKE_CFLASH_SIZE:
        for known_off in (0x19F150, 0x1B87C0, 0x1EAB60):
            if known_off + 0x18 <= len(cflash) and cflash[known_off + 0x10 : known_off + 0x18] in (
                FDL_POOL_MAGIC_120MHZ,
                FDL_POOL_MAGIC,
            ):
                return _parse_eel_desc(cflash, known_off)
        for magic in (FDL_POOL_MAGIC_120MHZ, FDL_POOL_MAGIC):
            at = cflash.find(magic, 0x10)
            while at != -1:
                vblk, _thr, idl, _ram, n_ids = struct.unpack_from("<HHIIH", cflash, at - 0x10)
                if 0 < vblk < 64 and 0 < n_ids < 512 and (idl & 0xFFFFFF) + 4 * n_ids <= len(cflash):
                    cand = _parse_eel_desc(cflash, at - 0x10)
                    if len(cand["ids"]) == n_ids and all(
                        1 <= k <= 512 and 1 <= sz <= 1984 for k, sz in cand["ids"].items()
                    ):
                        return cand
                at = cflash.find(magic, at + 1)

    chosen_ids: dict[int, int] = dict(EEL_83A_IDS)
    if dflash is not None and len(dflash) == FPKE_DFLASH_SIZE:
        ids_83a = _refine_eel_ids_from_dflash(dflash, EEL_83A_IDS, vb_sz=0x800, n_vb=28, base=0)
        ids_1703 = _refine_eel_ids_from_dflash(dflash, EEL_1703_IDS, vb_sz=0x800, n_vb=28, base=0)
        lay_83a = {"vb": 0x800, "n_vb": 28, "base": 0, "threshold": 8, "ids": ids_83a}
        lay_1703 = {"vb": 0x800, "n_vb": 28, "base": 0, "threshold": 8, "ids": ids_1703}
        _, lat_83a = eel_parse_pool(lay_83a, dflash)
        _, lat_1703 = eel_parse_pool(lay_1703, dflash)
        has_high_id = any(ident > 162 for ident in lat_83a)
        chosen_ids = ids_83a
        if not has_high_id and lat_1703:
            ok_83a = sum(
                1 for ident, (_vb, top, _ref) in lat_83a.items()
                if int.from_bytes(dflash[top : top + 2], "little") == ids_83a[ident]
            )
            ok_1703 = sum(
                1 for ident, (_vb, top, _ref) in lat_1703.items()
                if int.from_bytes(dflash[top : top + 2], "little") == ids_1703[ident]
            )
            if ok_1703 > ok_83a:
                chosen_ids = ids_1703

    return {
        "vb": 0x800,
        "n_vb": 28,
        "base": 0,
        "threshold": 8,
        "ids": dict(chosen_ids),
    }


def _parse_eel_desc(cflash: bytes, eel_desc: int) -> dict[str, Any]:
    vblk_blocks, threshold, idl, _ram, n_ids = struct.unpack_from("<HHIIH", cflash, eel_desc)
    _mhz, _fdl_blocks, eel_start, eel_blocks = struct.unpack_from("<HHHH", cflash, eel_desc + 0x10)
    idl_off = idl & 0xFFFFFF
    ids = dict(struct.unpack_from("<HH", cflash, idl_off + 4 * i) for i in range(n_ids))
    vb = vblk_blocks * 64
    return {
        "vb": vb,
        "n_vb": (eel_blocks * 64) // vb,
        "base": eel_start * 64,
        "threshold": threshold,
        "ids": ids,
    }


def eel_remask(lay: dict[str, Any], df: bytes) -> bytearray:
    """Rebuild written-word mask for a 64 KiB DataFlash image from its EEL virtual block headers and DRPs."""
    mask = bytearray(FPKE_DFLASH_SIZE)

    def word(addr: int) -> int:
        return struct.unpack_from("<I", df, addr)[0]

    def put(addr: int) -> None:
        if 0 <= addr <= FPKE_DFLASH_SIZE - 4:
            mask[addr : addr + 4] = b"\xff\xff\xff\xff"

    for n in range(lay["n_vb"]):
        b = lay["base"] + n * lay["vb"]
        for o in (0, 4, 8, 0xC, 0x10, 0x14, lay["vb"] - 4):
            if word(b + o) != 0xFFFFFFFF:
                put(b + o)
        if word(b + 8) != EEL_MARK:
            continue
        a = b + 0x18
        while a + 0x10 <= b + lay["vb"] - 4 and word(a) == EEL_MARK:
            for o in (0, 4, 8):
                if word(a + o) != 0xFFFFFFFF:
                    put(a + o)
            put(a + 0xC)
            drp = word(a + 0xC)
            top = b + ((drp >> 16) & 0x7FFF)
            rec_len = (lay["ids"].get(drp & 0xFFFF, 0) + 3) & ~3 if top > b else 0
            for i in range(0, rec_len, 4):
                if top - i >= b + 0x18:
                    put(top - i)
            a += 0x10
    return mask


def eel_faci_word_mask(lay: dict[str, Any], df: bytes) -> bytearray:
    """Return exact 65,536-byte programmed-word mask (`0xFF*4` = `BCST 1`, `0x00*4` = blank `BCST 0`) for RV40F FACI.

    Handles both blank-checked dumps and raw CPU-read (`UDS 0x23`) dumps where erased RV40F DataFlash cells
    contain floating-gate residue (including ghost `0x55555555` words from prior EEL cycles):
      - `active` VB: marks `P/A0/A1/EC/RWP`, active DRPs up to true separator, and all referenced data words, while
        keeping `I0 (+0x00)`, `[separator .. next_top]`, and `I1 (+vb-4)` genuinely blank (`BCST 0`).
      - `prepared` VB: marks only `P (+0x04)` and valid `EC (+0x10)`, keeping `I0`, `A0`, `A1`, `RWP`, body, and `I1` blank.
      - `invalid` VB: marks valid header/footer markers (`I0`, `I1`, `P`, `A0`, `A1`, `EC`, `RWP`) and historical DRPs/records.
      - Non-EEL tail (`pool_end .. 0xFFFF`): marks words `!= 0xFFFFFFFF`.
    """
    mask = bytearray(FPKE_DFLASH_SIZE)
    vb_sz = lay["vb"]
    n_vb = lay["n_vb"]

    def word(addr: int) -> int:
        return struct.unpack_from("<I", df, addr)[0]

    def put(addr: int) -> None:
        if 0 <= addr <= FPKE_DFLASH_SIZE - 4:
            mask[addr : addr + 4] = b"\xff\xff\xff\xff"

    def _scan_drps(
        b: int,
        limit_addr: int,
        strict_packed: bool,
        *,
        bounded_by_rwp: bool = False,
    ) -> tuple[int, list[tuple[int, int, int]]]:
        a = b + 0x18
        exp_widx = vb_sz - 8
        entries: list[tuple[int, int, int]] = []
        first_packed = False
        while a + 0x10 <= limit_addr and word(a) == EEL_MARK:
            if not (word(a + 4) == EEL_MARK or word(a + 8) == EEL_MARK):
                break
            drp = word(a + 0xC)
            ident, widx = drp & 0xFFFF, (drp >> 16) & 0x7FFF
            rec_sz = lay["ids"].get(ident, 0)
            hdr_sz = (
                struct.unpack_from("<H", df, b + widx)[0]
                if (widx & 3) == 0 and 0x18 <= widx <= vb_sz - 8
                else 0
            )
            if strict_packed:
                if not rec_sz or (widx & 3) != 0 or not (0x18 <= widx <= exp_widx):
                    break
                if hdr_sz != rec_sz:
                    break
                emit_sz = (rec_sz + 3) & ~3
                exp_widx = widx - emit_sz
            elif bounded_by_rwp:
                if not rec_sz or (widx & 3) != 0 or not (0x18 <= widx <= vb_sz - 8):
                    break
                if not entries and widx == vb_sz - 8 and hdr_sz == rec_sz:
                    first_packed = True
                if not first_packed:
                    break
                if widx == exp_widx and hdr_sz == rec_sz:
                    emit_sz = (rec_sz + 3) & ~3
                    exp_widx = widx - emit_sz
                elif 4 <= hdr_sz <= rec_sz:
                    emit_sz = (hdr_sz + 3) & ~3
                else:
                    emit_sz = 0
            else:
                emit_sz = (rec_sz + 3) & ~3 if rec_sz and widx > 0 else 0
            entries.append((a, b + widx, emit_sz))
            a += 0x10
        return a, entries

    def _emit_entries(b: int, entries: list[tuple[int, int, int]]) -> None:
        for drp_addr, top, rec_len in entries:
            put(drp_addr)
            if word(drp_addr + 4) == EEL_MARK:
                put(drp_addr + 4)
            if word(drp_addr + 8) == EEL_MARK:
                put(drp_addr + 8)
            put(drp_addr + 0xC)
            for i in range(0, rec_len, 4):
                if b + 0x18 <= top - i <= b + vb_sz - 8:
                    put(top - i)

    has_fg_noise = False
    vb_meta: list[dict[str, Any]] = []
    for n in range(n_vb):
        b = lay["base"] + n * vb_sz
        w_i0, w_p, w_a0, w_a1, w_ec, w_rwp = struct.unpack_from("<6I", df, b)
        w_i1 = word(b + vb_sz - 4)
        if any(v not in (0xFFFFFFFF, EEL_MARK) for v in (w_i0, w_p, w_a0, w_a1, w_i1)):
            has_fg_noise = True
        ec_ok = w_ec != 0xFFFFFFFF and eel_cs24(w_ec) == w_ec
        rwp_ok = w_rwp != 0xFFFFFFFF and eel_cs24(w_rwp) == w_rwp
        vb_meta.append(
            {
                "b": b,
                "i0": w_i0 == EEL_MARK,
                "i1": w_i1 == EEL_MARK,
                "p": w_p == EEL_MARK,
                "a0": w_a0 == EEL_MARK,
                "a1": w_a1 == EEL_MARK,
                "ec_ok": ec_ok,
                "ec": (w_ec & 0xFFFFFF) if ec_ok else None,
                "rwp_ok": rwp_ok,
                "rwp": (w_rwp & 0xFFFFFF) if rwp_ok else None,
            }
        )

    if has_fg_noise:
        # Reconstruct exact active RWP-linked chain so ghost 0x55555555 words in prepared/erased cells are ignored
        def _is_invalid(idx: int) -> bool:
            return bool(vb_meta[idx]["i0"] and vb_meta[idx]["i1"])

        succ: dict[int, int] = {}
        pred: dict[int, int] = {}
        for n in range(n_vb):
            cur = vb_meta[n]
            nxt_idx = (n + 1) % n_vb
            nxt = vb_meta[nxt_idx]
            if not (cur["p"] and cur["a0"] and cur["ec_ok"] and nxt["p"] and nxt["a0"] and nxt["ec_ok"] and nxt["rwp_ok"]):
                continue
            exp_ec = cur["ec"] + (1 if nxt_idx == 0 else 0)
            rwp_val = nxt["rwp"]
            if (
                nxt["ec"] == exp_ec
                and cur["b"] + 0x18 <= rwp_val <= cur["b"] + vb_sz - 4
                and (rwp_val - (cur["b"] + 0x18)) % 0x10 == 0
            ):
                sep_end, _ = _scan_drps(cur["b"], rwp_val, True)
                if sep_end != rwp_val and rwp_val > cur["b"] + 0x18:
                    sep_end, _ = _scan_drps(cur["b"], rwp_val, False, bounded_by_rwp=True)
                if sep_end == rwp_val:
                    succ[n] = nxt_idx
                    pred[nxt_idx] = n

        # Trace full RWP-linked chains without cutting mid-chain on ghost 0x55555555 residue in I0+I1.
        # In EEL T01 FIFO ring order, true un-erased invalid blocks can only appear at the oldest prefix of an RWP
        # chain — never after a non-invalid (`not (i0 and i1)`) active block.
        starts = [s for s in range(n_vb) if s not in pred] or list(range(n_vb))
        best_chain: list[int] = []
        for start in starts:
            if not (vb_meta[start]["p"] and vb_meta[start]["a0"] and vb_meta[start]["ec_ok"]):
                continue
            full_chain = [start]
            cur_idx = start
            while cur_idx in succ and succ[cur_idx] not in full_chain:
                cur_idx = succ[cur_idx]
                full_chain.append(cur_idx)
            first_active_pos = next((i for i, idx in enumerate(full_chain) if not _is_invalid(idx)), None)
            if first_active_pos is None:
                continue
            last_active_pos = max(i for i, idx in enumerate(full_chain) if not _is_invalid(idx))
            chain = full_chain[first_active_pos : last_active_pos + 1]
            # Validate single-block candidate if not RWP-linked from a predecessor
            if len(chain) == 1 and chain[0] not in pred:
                if not vb_meta[chain[0]]["rwp_ok"]:
                    continue
                _sep, ents = _scan_drps(vb_meta[chain[0]]["b"], vb_meta[chain[0]]["b"] + vb_sz - 4, True)
                if not ents:
                    continue
            if len(chain) > len(best_chain) or (
                len(chain) == len(best_chain)
                and best_chain
                and (vb_meta[chain[-1]]["ec"] or 0) > (vb_meta[best_chain[-1]]["ec"] or 0)
            ):
                best_chain = chain

        active_set = set(best_chain)
        if len(best_chain) <= 1:
            for n, m in enumerate(vb_meta):
                if not _is_invalid(n) and m["p"] and m["a0"] and m["ec_ok"] and m["rwp_ok"]:
                    _sep, ents = _scan_drps(m["b"], m["b"] + vb_sz - 4, True)
                    if ents:
                        active_set.add(n)

        cur_ec = 0
        active_first = 0
        wrapped = False
        if active_set:
            ring_start = 0
            if 0 in active_set and (n_vb - 1) in active_set and len(active_set) < n_vb:
                ring_start = n_vb - 1
                while ((ring_start - 1) % n_vb) in active_set:
                    ring_start = (ring_start - 1) % n_vb
            active_ordered = sorted(
                active_set,
                key=lambda idx: (vb_meta[idx]["ec"] or 0, (idx - ring_start) % n_vb),
            )
            active_first = active_ordered[0]
            active_head = active_ordered[-1]
            wrapped = active_first > active_head
            cur_ec = vb_meta[active_head]["ec"] or 0

        for n, m in enumerate(vb_meta):
            b = m["b"]
            if n in active_set:
                if m["p"]:
                    put(b + 4)
                put(b + 8)
                if m["a1"]:
                    put(b + 0xC)
                if m["ec_ok"]:
                    put(b + 0x10)
                if m["rwp_ok"]:
                    put(b + 0x14)
                has_active_succ = n in succ and succ[n] in active_set
                limit = vb_meta[succ[n]]["rwp"] if has_active_succ else (b + vb_sz - 4)
                _sep, ents = _scan_drps(b, limit, True)
                if has_active_succ and _sep != limit and limit > b + 0x18:
                    _sep, ents = _scan_drps(b, limit, False, bounded_by_rwp=True)
                _emit_entries(b, ents)
            elif m["i0"] and m["i1"]:
                is_true_invalid = n in succ or not active_set
                if not is_true_invalid and m["ec"] is not None:
                    if m["ec"] < cur_ec:
                        is_true_invalid = True
                    elif m["ec"] == cur_ec:
                        if m["rwp_ok"] or (not wrapped and n < active_first):
                            is_true_invalid = True
                        elif m["a0"]:
                            _sep_inv, ents_inv = _scan_drps(b, b + vb_sz - 4, True)
                            if ents_inv:
                                is_true_invalid = True
                if is_true_invalid:
                    put(b)
                    put(b + vb_sz - 4)
                    if m["p"]:
                        put(b + 4)
                    if m["a0"]:
                        put(b + 8)
                        limit = vb_meta[succ[n]]["rwp"] if n in succ else (b + vb_sz - 4)
                        _sep, ents = _scan_drps(b, limit, True)
                        _emit_entries(b, ents)
                    if m["a1"]:
                        put(b + 0xC)
                    if m["ec_ok"]:
                        put(b + 0x10)
                    if m["rwp_ok"]:
                        put(b + 0x14)
                elif m["p"]:
                    put(b + 4)
                    if m["ec_ok"]:
                        put(b + 0x10)
            elif m["p"]:
                put(b + 4)
                if m["ec_ok"]:
                    put(b + 0x10)
    else:
        for n, m in enumerate(vb_meta):
            b = m["b"]
            if m["i0"] and m["i1"]:
                put(b)
                put(b + vb_sz - 4)
                if m["p"]:
                    put(b + 4)
                if m["a0"]:
                    put(b + 8)
                    _sep, ents = _scan_drps(b, b + vb_sz - 4, False)
                    _emit_entries(b, ents)
                if m["a1"]:
                    put(b + 0xC)
                if m["ec_ok"]:
                    put(b + 0x10)
                if m["rwp_ok"]:
                    put(b + 0x14)
            elif m["a0"]:
                if m["p"]:
                    put(b + 4)
                put(b + 8)
                if m["a1"]:
                    put(b + 0xC)
                if m["ec_ok"]:
                    put(b + 0x10)
                if m["rwp_ok"]:
                    put(b + 0x14)
                _sep, ents = _scan_drps(b, b + vb_sz - 4, False)
                _emit_entries(b, ents)
            elif m["p"]:
                put(b + 4)
                if m["ec_ok"]:
                    put(b + 0x10)

    pool_end = lay["base"] + n_vb * vb_sz
    for off in range(pool_end, FPKE_DFLASH_SIZE, 4):
        if word(off) != 0xFFFFFFFF:
            put(off)
    # On RV40F DataFlash an unprogrammed word raises ECC error rather than reading 0xFFFFFFFF.
    # If .FBL_RSAKEY (0xED00..0xED7F) holds a valid 1024-bit modulus, all 32 words must remain marked programmed.
    rsa_end = FPKE_DFLASH_FBL_RSAKEY_OFFSET + FPKE_DFLASH_FBL_RSAKEY_SIZE
    if pool_end <= FPKE_DFLASH_FBL_RSAKEY_OFFSET and rsa_end <= len(df):
        fbl_mod_le = df[FPKE_DFLASH_FBL_RSAKEY_OFFSET:rsa_end]
        if fbl_mod_le != b"\xff" * FPKE_DFLASH_FBL_RSAKEY_SIZE and (fbl_mod_le[-1] & 0x80) != 0 and (fbl_mod_le[0] & 1) == 1:
            for off in range(FPKE_DFLASH_FBL_RSAKEY_OFFSET, rsa_end, 4):
                put(off)
    return mask


def normalize_fpke_dflash_for_faci(
    dflash: bytes,
    cflash: bytes | None = None,
) -> tuple[bytes, bytearray]:
    """Strip CPU-read floating-gate noise from erased EEL cells and return `(clean_dflash, faci_word_mask)`."""
    if len(dflash) != FPKE_DFLASH_SIZE:
        raise ValueError(f"Expected 65,536-byte FPK_E DataFlash, got {len(dflash)} bytes")
    lay = fpke_eel_layout(cflash, dflash)
    mask = eel_faci_word_mask(lay, dflash)
    clean = bytearray(dflash)
    for off in range(0, FPKE_DFLASH_SIZE, 4):
        if not any(mask[off : off + 4]):
            clean[off : off + 4] = b"\xff\xff\xff\xff"
    return bytes(clean), mask


def eel_parse_pool(
    lay: dict[str, Any],
    df: bytes,
    mask: bytearray | bytes | None = None,
) -> tuple[list[dict[str, Any]], dict[int, tuple[int, int, int]]]:
    """Parse EEL T01 virtual blocks and return `(blocks, latest_active_refs)`."""
    if mask is None:
        mask = eel_faci_word_mask(lay, df)

    def word(addr: int) -> int:
        return struct.unpack_from("<I", df, addr)[0]

    def written(addr: int) -> bool:
        return any(mask[addr : addr + 4])

    def mark(addr: int) -> bool:
        return written(addr) and word(addr) == EEL_MARK

    blocks: list[dict[str, Any]] = []
    block_refs: dict[int, list[tuple[int, int, int]]] = {}
    for n in range(lay["n_vb"]):
        b = lay["base"] + n * lay["vb"]
        i0, i1 = mark(b), mark(b + lay["vb"] - 4)
        ec = word(b + 0x10) if written(b + 0x10) else None
        state = (
            "invalid"
            if (i0 and i1)
            else "active"
            if mark(b + 8)
            else "prepared"
            if mark(b + 4)
            else "inconsistent"
        )
        if ec is not None and eel_cs24(ec) != ec:
            state = "inconsistent"
        rec: dict[str, Any] = {
            "vb": n,
            "state": state,
            "ec": None if ec is None else (ec & 0xFFFFFF),
            "refs": 0,
        }
        if state == "active":
            rwp = word(b + 0x14)
            rwp_ok = written(b + 0x14) and eel_cs24(rwp) == rwp
            rec["rwp_ok"] = rwp_ok
            rec["rwp"] = (rwp & 0xFFFFFF) if rwp_ok else None
            a = b + 0x18
            min_bottom = b + lay["vb"] - 4
            refs_in_block: list[tuple[int, int, int]] = []
            while a + 0x10 <= b + lay["vb"] - 4 and mark(a):
                drp = word(a + 0x0C)
                if not (mark(a + 8) or mark(a + 4)):
                    break
                ident, widx = drp & 0xFFFF, (drp >> 16) & 0x7FFF
                if ident in lay["ids"] and widx > 0 and widx + 4 <= lay["vb"] - 4:
                    refs_in_block.append((ident, b + widx, a))
                    padded = (lay["ids"][ident] + 3) & ~3
                    bottom = b + widx - padded + 4
                    if bottom >= b + 0x18 and bottom < min_bottom:
                        min_bottom = bottom
                rec["refs"] += 1
                a += 0x10
            rec["separator"] = a - b
            rec["next_top"] = min_bottom - 4
            block_refs[n] = refs_in_block
        blocks.append(rec)

    active_nums = {b["vb"] for b in blocks if b["state"] == "active"}
    ring_start = 0
    if 0 in active_nums and (lay["n_vb"] - 1) in active_nums and len(active_nums) < lay["n_vb"]:
        ring_start = lay["n_vb"] - 1
        while ((ring_start - 1) % lay["n_vb"]) in active_nums:
            ring_start = (ring_start - 1) % lay["n_vb"]

    def _active_order(blk: dict[str, Any]) -> tuple[int, int]:
        return (blk["ec"] or 0, (blk["vb"] - ring_start) % lay["n_vb"])

    latest: dict[int, tuple[int, int, int]] = {}
    for blk in sorted((b for b in blocks if b["state"] == "active"), key=_active_order):
        for ident, top_addr, ref_addr in block_refs.get(blk["vb"], ()):
            latest[ident] = (blk["vb"], top_addr, ref_addr)
    return blocks, latest


def _eel_record_bytes(lay: dict[str, Any], df: bytes, ident: int, top: int) -> bytes:
    size = lay["ids"][ident]
    padded = (size + 3) & ~3
    return b"".join(df[top - i : top - i + 4] for i in range(0, padded, 4))[:size]


def eel_read_record_any(lay: dict[str, Any], df: bytes, ident: int) -> tuple[bytes, dict[str, Any]]:
    """Read the latest FEE-size-valid instance of EEL `ident`, scanning historical VBs if needed."""
    blocks, latest = eel_parse_pool(lay, df)
    rejected_current: dict[str, Any] | None = None
    size = lay["ids"][ident]
    if ident in latest:
        vb, top, ref = latest[ident]
        padded = (size + 3) & ~3
        if top - padded + 4 >= lay["base"] + vb * lay["vb"] + 0x18:
            record = _eel_record_bytes(lay, df, ident, top)
            fee_ok = int.from_bytes(record[:2], "little") == size
            source: dict[str, Any] = {
                "generation": "current",
                "vb": vb,
                "top": top,
                "ref": ref,
                "state": blocks[vb]["state"],
                "ec": blocks[vb]["ec"],
                "fee_size_valid": fee_ok,
                "sha256": hashlib.sha256(record).hexdigest(),
            }
            if fee_ok:
                return record, source
            rejected_current = source

    active = [b for b in blocks if b["state"] == "active"]
    active_nums = {b["vb"] for b in active}
    ring_start = 0
    if 0 in active_nums and (lay["n_vb"] - 1) in active_nums and len(active_nums) < lay["n_vb"]:
        ring_start = lay["n_vb"] - 1
        while ((ring_start - 1) % lay["n_vb"]) in active_nums:
            ring_start = (ring_start - 1) % lay["n_vb"]
    head = (
        max(active, key=lambda b: (b["ec"] or 0, (b["vb"] - ring_start) % lay["n_vb"]))["vb"]
        if active
        else 0
    )
    padded = (size + 3) & ~3
    candidates: list[tuple[int, int, dict[str, Any], bytes]] = []
    for vb in range(lay["n_vb"]):
        base = lay["base"] + vb * lay["vb"]
        if int.from_bytes(df[base + 8 : base + 12], "little") != EEL_MARK:
            continue
        for ref in range(base + 0x18, base + lay["vb"] - 0x10, 0x10):
            drp = int.from_bytes(df[ref + 0x0C : ref + 0x10], "little")
            if (drp & 0xFFFF) != ident:
                continue
            top = base + ((drp >> 16) & 0x7FFF)
            bottom = top - padded + 4
            if top == base or top + 4 > base + lay["vb"] - 4:
                continue
            if bottom < base + 0x18 or ref + 0x10 > bottom:
                continue
            marker_errors = [
                (int.from_bytes(df[ref + off : ref + off + 4], "little") ^ EEL_MARK).bit_count()
                for off in (0, 4, 8)
            ]
            if marker_errors[0] > 4 or min(marker_errors[1:]) > 4:
                continue
            record = _eel_record_bytes(lay, df, ident, top)
            if int.from_bytes(record[:2], "little") != size:
                continue
            cand_src: dict[str, Any] = {
                "generation": "historical",
                "vb": vb,
                "top": top,
                "ref": ref,
                "state": blocks[vb]["state"],
                "ec": blocks[vb]["ec"],
                "fee_size_valid": True,
                "marker_bit_errors": marker_errors,
                "sha256": hashlib.sha256(record).hexdigest(),
            }
            candidates.append(((head - vb) % lay["n_vb"], -ref, cand_src, record))
    if not candidates:
        raise KeyError(ident)
    _rank, _neg_ref, chosen_src, chosen_rec = min(candidates, key=lambda c: c[:2])
    if rejected_current is not None:
        chosen_src["rejected_current"] = rejected_current
    return chosen_rec, chosen_src


def fpke_extract_dflash_ident(dflash: bytes, cflash: bytes | None = None) -> dict[str, str]:
    """Extract UDS identification (`F189`, `F187`, `F191`, `F19E`, `F1A2`) stored inside FPK_E DataFlash (`EEL 0x45` / `0x44`).

    Used during cluster recovery when live `22 F187` / `22 F189` DIDs in DataFlash were erased on the target ECU.
    """
    if len(dflash) != FPKE_DFLASH_SIZE:
        return {}
    try:
        clean_df, _ = normalize_fpke_dflash_for_faci(dflash, cflash)
        lay = fpke_eel_layout(cflash, clean_df)
    except Exception:
        return {}

    def _clean_ascii(buf: bytes) -> str:
        trimmed = buf.strip(b"\x00\xff ")
        if not trimmed or not all(0x20 <= b <= 0x7E for b in trimmed):
            return ""
        return trimmed.decode("ascii", errors="ignore").strip()

    out: dict[str, str] = {}
    with contextlib.suppress(Exception):
        r45, _ = eel_read_record_any(lay, clean_df, 0x45)
        if r45 and len(r45) >= 76:
            sw = _clean_ascii(r45[2:6])
            if len(sw) == 4 and sw[0].isdigit() and sw.isalnum():
                out["f189"] = sw
            odx_ver = _clean_ascii(r45[6:12])
            if len(odx_ver) == 6 and odx_ver.isdigit():
                out["f1a2"] = odx_ver
            odx_raw = r45[12:37].split(b"\x00", 1)[0].split(b"\xff", 1)[0]
            odx_name = _clean_ascii(odx_raw)
            if odx_name.startswith("EV_"):
                out["f19e"] = odx_name
            pn = _clean_ascii(r45[37:49])
            if len(pn) >= 9 and pn.replace(" ", "").isalnum():
                out["f187"] = "".join(pn.split())
            hw_pn = _clean_ascii(r45[64:76])
            if len(hw_pn) >= 9 and hw_pn.replace(" ", "").isalnum():
                out["f191"] = "".join(hw_pn.split())
    if "f189" not in out:
        with contextlib.suppress(Exception):
            r44, _ = eel_read_record_any(lay, clean_df, 0x44)
            if r44 and len(r44) >= 6:
                sw44 = _clean_ascii(r44[2:6])
                if len(sw44) == 4 and sw44[0].isdigit() and sw44.isalnum():
                    out["f189"] = sw44
    if "f187" not in out:
        with contextlib.suppress(Exception):
            r63, _ = eel_read_record_any(lay, clean_df, 0x63)
            if r63 and len(r63) >= 17:
                tok = _clean_ascii(r63[2:17]).split()
                if tok and len(tok[0]) >= 9 and tok[0][3:6] == "920":
                    out["f187"] = tok[0]
                if len(tok) >= 2 and len(tok[1]) == 4 and tok[1].isdigit() and "f189" not in out:
                    out["f189"] = tok[1]
    return out


def parse_fpke_transponders(r67: bytes | None, r6a: bytes | None) -> dict[str, Any]:
    """Decode transponder slots (`EEL 0x67`) and key queue (`EEL 0x6A`) per `audi-83a-immo-transfer.md` §4.3."""
    if r67 is None or len(r67) < 0x27:
        return {
            "EEL_0x67_present": False,
            "EEL_0x6A_present": r6a is not None,
            "allowed_keys": 0,
            "learned_keys": 0,
            "session_xor_flags": 0,
            "queue_count": 0,
            "queue_pending_mask": 0,
            "queue_flags": 0,
            "key_ids": [],
            "display_ids": [],
            "entries": [],
            "usable_key_data": False,
        }
    allowed = 0 if r67[0x22] == 0xFF else r67[0x22]
    learned_flags = 0 if r67[0x23] == 0xFF else r67[0x23]
    learned = learned_flags & 0x0F
    queue_count = 0 if r67[0x24] == 0xFF else r67[0x24]
    queue_pending_mask = 0 if r67[0x25] == 0xFF else r67[0x25]
    queue_flags = 0 if r67[0x26] == 0xFF else r67[0x26]
    key_ids = []
    display_ids: list[str | None] = []
    for slot in range(8):
        raw = r67[2 + slot * 4 : 6 + slot * 4]
        present = raw != b"\xff" * 4
        within = slot < learned
        disp_u32 = f"{int.from_bytes(raw, 'little'):08X}" if present else None
        display_ids.append(disp_u32)
        state = "active" if (present and within) else ("outside_learned_count" if present else "empty")
        key_ids.append(
            {
                "slot": slot,
                "hex": raw.hex(),
                "display_id": disp_u32,
                "present": present,
                "within_learned_count": within,
                "state": state,
            }
        )
    entries = []
    if r6a is not None and len(r6a) >= 2 + 7 * 17:
        for slot in range(7):
            offset = 2 + slot * 17
            number = r6a[offset]
            raw = r6a[offset + 1 : offset + 17]
            valid_number = 1 <= number <= 8
            entries.append(
                {
                    "slot": slot,
                    "key_number": number,
                    "hex": raw.hex(),
                    "valid_key_number": valid_number,
                    "usable": valid_number and raw not in (b"\xff" * 16, b"\xaa" * 16),
                    "within_queue": slot < queue_count,
                }
            )
    return {
        "EEL_0x67_present": True,
        "EEL_0x6A_present": r6a is not None,
        "allowed_keys": allowed,
        "learned_keys": learned,
        "session_xor_flags": learned_flags >> 4,
        "queue_count": queue_count,
        "queue_pending_mask": queue_pending_mask,
        "queue_flags": queue_flags,
        "key_ids": key_ids,
        "display_ids": display_ids,
        "entries": entries,
        "usable_key_data": any(e["usable"] for e in entries),
    }


def parse_fpke_immo_config(
    r66: bytes | None,
    r68: bytes | None,
    r6e: bytes | None = None,
    *,
    is_kombi: bool = False,
    r67: bytes | None = None,
) -> dict[str, Any]:
    """Decode immobilizer configuration, PowerClass (`r68[0x40]`), MAC4 (`r66[0x02:0x06]`), and 8 partner slots."""
    has_68 = r68 is not None and len(r68) >= 0x4E
    has_66 = r66 is not None and len(r66) >= 0x16
    cs_raw = r68[0x28:0x38] if (r68 is not None and len(r68) >= 0x38) else None
    cs_personalized = cs_raw is not None and cs_raw not in (b"\xff" * 16, b"\x00" * 16, b"\xaa" * 16)
    k_ffb_hex = fpke_derive_k_ffb(cs_raw).hex().upper() if (cs_personalized and cs_raw is not None) else ""
    power_class = r68[0x40] if (r68 is not None and len(r68) > 0x40) else None
    r66_fee_len = int.from_bytes(r66[:2], "little") if (r66 is not None and len(r66) >= 2) else 0
    is_sw2220_layout = bool(
        (r66 is not None and (len(r66) <= 17 or (is_kombi and r66_fee_len == 17)))
        or (
            (is_kombi or r66 is None)
            and (r66 is None or r66_fee_len <= 17)
            and r68 is not None
            and len(r68) >= 0x4E
            and r68[0x41] != 0xFF
            and r68[0x4D:] == b"\xff" * (len(r68) - 0x4D)
        )
    )
    raw_41 = r68[0x41] if (r68 is not None and len(r68) > 0x41 and r68[0x41] != 0xFF) else 0
    if is_sw2220_layout:
        partners_mask = raw_41 & 0x3F
        key_transport = raw_41 & 0xC0
        key_over_can = bool(raw_41 & 0x80)
        restart_window_disabled = bool(raw_41 & 0x40)
    else:
        partners_mask = raw_41
        key_transport = r68[0x4D] if (r68 is not None and len(r68) > 0x4D and r68[0x4D] != 0xFF) else None
        key_over_can = bool(key_transport & 0x80) if key_transport is not None else False
        restart_window_disabled = bool(key_transport & 0x40) if key_transport is not None else False
    lf_cfg = r68[0x42] if (r68 is not None and len(r68) > 0x42) else None
    flags_off = 0x44
    cp_def_mask = 0x04 if (is_kombi or is_sw2220_layout) else 0x02
    immo_flags = r68[flags_off] if (r68 is not None and len(r68) > flags_off) else None
    lockouts = list(r68[0x45:0x4B]) if (r68 is not None and len(r68) >= 0x4B) else []
    immo_mode = r68[0x4B] if (r68 is not None and len(r68) > 0x4B and r68[0x4B] != 0xFF) else None
    identity_cnt = r68[0x4C] if (r68 is not None and len(r68) > 0x4C and r68[0x4C] != 0xFF) else None
    brand_raw = r68[0x16] if (r68 is not None and len(r68) > 0x16 and r68[0x16] != 0xFF) else None
    brand_id = brand_raw if brand_raw is not None else 0x03
    status_5b = (
        bytes([r68[4], r68[3], r68[2], r68[0x40], r68[5]]).hex().upper()
        if (r68 is not None and len(r68) > 0x40)
        else ""
    )
    if r67 is not None and len(r67) >= 0x24:
        cfg_allowed = 0 if r67[0x22] == 0xFF else (r67[0x22] & 0x0F)
        cfg_learned = 0 if r67[0x23] == 0xFF else (r67[0x23] & 0x0F)
    else:
        cfg_allowed = 0
        cfg_learned = 0
    kt_cfg_byte = (
        ((int(key_transport) >> 6) & 0x03)
        if key_transport is not None
        else ((0x02 if key_over_can else 0x00) | (0x01 if restart_window_disabled else 0x00))
    )
    lf_cfg_byte = 0x00 if (lf_cfg is None or lf_cfg == 0xFF) else (lf_cfg & 0xFF)
    flags_cfg_byte = 0x00 if (immo_flags is None or immo_flags in (0xAA, 0xFF)) else (immo_flags & 0xFF)
    brand_cfg_byte = brand_raw if brand_raw is not None else (0x03 if (cs_personalized or immo_mode is not None) else 0x00)
    config_6b = (
        bytes(
            [
                partners_mask & 0xFF,
                lf_cfg_byte,
                kt_cfg_byte,
                ((cfg_learned & 0x0F) << 4) | (cfg_allowed & 0x0F),
                brand_cfg_byte,
                flags_cfg_byte,
            ]
        )
        .hex()
        .upper()
        if (r68 is not None and len(r68) > 0x44)
        else ""
    )

    def _pair_hex(buf: bytes | None, off: int) -> str:
        if buf is None or len(buf) < off + 2:
            return ""
        raw_p = buf[off : off + 2]
        return "" if raw_p == b"\xff\xff" else raw_p.hex().upper()

    cluster_mac_id = _pair_hex(r66, 0x02)
    mac_ecu = _pair_hex(r66, 0x04)
    mac_elv = _pair_hex(r66, 0x0C)
    mac_tcu = _pair_hex(r66, 0x0E)
    mac4 = (
        r66[0x02:0x06].hex().upper()
        if (r66 is not None and len(r66) >= 0x06 and r66[0x02:0x06] != b"\xff\xff\xff\xff")
        else ""
    )
    learning_mask = r66[0x10] if (has_66 and r66[0x10] != 0xFF) else 0

    partners: list[dict[str, Any]] = []
    adapted_codes: list[str] = []
    for p_idx, code, r66_off, did_off, can_rx, can_tx, grp, lbl_ru, lbl_en in FPKE_IMMO_PARTNERS:
        adapted = bool(partners_mask & (1 << p_idx))
        learning = bool(learning_mask & (1 << p_idx))
        id_hex = _pair_hex(r66, r66_off)
        if adapted:
            adapted_codes.append(code)
        partners.append(
            {
                "index": p_idx,
                "code": code,
                "label_ru": lbl_ru,
                "label_en": lbl_en,
                "adapted": adapted,
                "learning": learning,
                "mac_id_hex": id_hex,
                "r66_offset": r66_off,
                "did_02ee_offset": did_off,
                "can_rx": f"0x{can_rx:03X}",
                "can_tx": f"0x{can_tx:03X}",
                "group": grp,
            }
        )

    pc_valid = power_class is not None and (power_class != 0xFF or cs_personalized or immo_mode is not None)
    return {
        "EEL_0x68_present": has_68,
        "EEL_0x66_present": has_66,
        "personalized": cs_personalized,
        "external_immo_5c": False,
        "k_ffb_hex": k_ffb_hex,
        "power_class": power_class if pc_valid else None,
        "power_class_hex": f"0x{power_class:02X}" if pc_valid and power_class is not None else None,
        "power_class_byte": f"{power_class:02X}" if pc_valid and power_class is not None else None,
        "status_5b": status_5b,
        "config_6b": config_6b,
        "brand_id": brand_id,
        "immo_mode": immo_mode,
        "identity_counter": identity_cnt,
        "key_transport_raw": key_transport,
        "key_over_can": key_over_can,
        "restart_window_disabled": restart_window_disabled,
        "lf_reader_config": lf_cfg if (lf_cfg is not None and lf_cfg != 0xFF) else None,
        "immo_flags": immo_flags if (immo_flags is not None and immo_flags != 0xFF) else None,
        "s0_s1_stored_in_0x69": bool(immo_flags & 0x01) if (immo_flags is not None and immo_flags != 0xFF) else False,
        "cp_deferred": bool(immo_flags & cp_def_mask) if (immo_flags is not None and immo_flags != 0xFF) else False,
        "lockout_counters": lockouts,
        "lock_mode_0x6e": r6e[0x02:0x04].hex().upper() if (r6e is not None and len(r6e) >= 4) else "",
        "cluster_mac_id": cluster_mac_id,
        "mac4": mac4,
        "mac_fields": {
            "dash": cluster_mac_id or None,
            "ecu": mac_ecu or None,
            "elv": mac_elv or None,
            "tcu": mac_tcu or None,
        },
        "partners_mask": partners_mask,
        "partners_mask_hex": f"0x{partners_mask:02X}",
        "learning_partners_mask": learning_mask,
        "adapted_partner_codes": adapted_codes,
        "partners": partners,
    }


def decode_fpke_02ed(raw: bytes) -> dict[str, Any]:
    """Decode UDS `DID 0x02ED` (`MAS00077 State of Immobilizer`, 10 bytes, `STRUC_DataRecorImmobDataStateOfImmob`)."""
    life_state = raw[0] if len(raw) > 0 else 0
    identity_cnt = raw[1] if len(raw) > 1 else 0
    brand_id = raw[2] if len(raw) > 2 else 0
    power_class = raw[3] if len(raw) > 3 else None
    learned = raw[4] if len(raw) > 4 else 0
    rem_dl = raw[5] if len(raw) > 5 else 0
    rem_alt = raw[6] if len(raw) > 6 else 0
    cfg_status = raw[8] if len(raw) > 8 else 0
    return {
        "raw_hex": raw.hex().upper(),
        "life_state": life_state,
        "identity_counter": identity_cnt,
        "brand_id": brand_id,
        "power_class": power_class,
        "power_class_hex": f"0x{power_class:02X}" if power_class is not None else None,
        "learned_keys": learned,
        "remaining_keys": rem_dl if rem_dl else rem_alt,
        "config_status": cfg_status,
        "keyless_coded": bool(cfg_status & 0x01),
        "restart_window_disabled": bool(cfg_status & 0x02),
    }


def decode_fpke_02ee(raw: bytes) -> dict[str, Any]:
    """Decode UDS `DID 0x02EE` (`MAS06788 State of Immobilizer Slaves`, 10 bytes)."""
    partners: list[dict[str, Any]] = []
    for p_idx, code, _r66_off, did_off, _rx, _tx, _grp, lbl_ru, lbl_en in FPKE_IMMO_PARTNERS:
        val = raw[did_off] if len(raw) > did_off else 0
        partners.append(
            {
                "index": p_idx,
                "code": code,
                "label_ru": lbl_ru,
                "label_en": lbl_en,
                "status_byte": val,
                "id_known": bool(val & 0x01),
                "adapted": bool(val & 0x02),
                "mac_verified": bool(val & 0x04),
                "response_sent": bool(val & 0x08),
            }
        )
    b0 = raw[0] if len(raw) > 0 else 0
    return {
        "raw_hex": raw.hex().upper(),
        "s0_s1_present": b0,
        "slots_a_b_loaded": raw[1] if len(raw) > 1 else 0,
        "key_status_byte": b0,
        "transponder_var_ok": bool(b0 & 0x80),
        "transponder_known": bool(b0 & 0x40),
        "transponder_locked": bool(b0 & 0x20),
        "partners": partners,
    }


def vote_fpke_odometer(r60: bytes | None, r35: bytes | None = None) -> dict[str, Any]:
    """Decode `EEL 0x60` (`3 x u32` of `km // 2`, 2-of-3 vote @ `0x0D3376`/`0xDDA12`) and `EEL 0x35` status."""
    err_code = r35[2] if (r35 is not None and len(r35) >= 4 and r35[2] != 0xFF) else 0
    repairs = r35[3] if (r35 is not None and len(r35) >= 4 and r35[3] != 0xFF) else 0
    if r60 is None or len(r60) < 16:
        return {
            "present": False,
            "odometer_km": None,
            "copies_km": [],
            "unanimous": False,
            "error_code": err_code,
            "repair_count": repairs,
        }
    c0, c1, c2 = struct.unpack_from("<3I", r60, 4)
    copies_km = [c * 2 if c < 500_000 else None for c in (c0, c1, c2)]
    voted_half: int | None = None
    unanimous = False
    if c0 == c1 == c2 and c0 < 500_000:
        voted_half = c0
        unanimous = True
    elif c0 == c1 and c0 < 500_000:
        voted_half = c0
    elif c0 == c2 and c0 < 500_000:
        voted_half = c0
    elif c1 == c2 and c1 < 500_000:
        voted_half = c1
    else:
        valid = [c for c in (c0, c1, c2) if c < 500_000]
        if valid:
            voted_half = valid[0]
    return {
        "present": voted_half is not None,
        "odometer_km": voted_half * 2 if voted_half is not None else None,
        "copies_km": copies_km,
        "unanimous": unanimous,
        "error_code": err_code,
        "repair_count": repairs,
    }


def _crc32_le_ok(data_16: bytes, expected_4: bytes) -> bool:
    return struct.pack("<I", zlib.crc32(data_16) & 0xFFFFFFFF) == expected_4


def _clean_ascii(raw: bytes) -> str:
    txt = "".join(chr(b) for b in raw if 32 <= b < 127).strip()
    return txt


def analyze_fpke_dflash(dflash: bytes, cflash: bytes | None = None) -> dict[str, Any]:
    """Parse FPK_E 64 KiB DataFlash: EEL pool statistics, cluster metadata, PowerClass, CP/IKA, K_c, FD11, and keys."""
    if len(dflash) != FPKE_DFLASH_SIZE:
        raise ValueError(f"Expected 65,536-byte FPK_E DataFlash, got {len(dflash)} bytes")
    lay = fpke_eel_layout(cflash, dflash)
    blocks, latest = eel_parse_pool(lay, dflash)
    state_counts: dict[str, int] = {"active": 0, "prepared": 0, "invalid": 0, "inconsistent": 0}
    for b in blocks:
        state_counts[b["state"]] = state_counts.get(b["state"], 0) + 1

    records: dict[int, bytes] = {}
    sources: dict[str, dict[str, Any]] = {}
    missing_ids: list[str] = []
    for ident in (
        0x02,
        0x30,
        0x31,
        0x35,
        0x44,
        0x45,
        0x46,
        0x60,
        0x61,
        0x62,
        0x63,
        0x64,
        0x66,
        0x67,
        0x68,
        0x69,
        0x6A,
        0x6B,
        0x6C,
        0x6D,
        0x6E,
        0x74,
        0x7F,
        0x90,
    ):
        if ident not in lay["ids"]:
            continue
        try:
            rec, src = eel_read_record_any(lay, dflash, ident)
            records[ident] = rec
            sources[f"0x{ident:02X}"] = src
        except KeyError:
            if ident in (0x63, 0x64, 0x67, 0x68, 0x69, 0x6A, 0x6B, 0x6C, 0x6D):
                missing_ids.append(f"0x{ident:02X}")

    items: list[dict[str, Any]] = []
    fd11_id = ""
    if 0x63 in records and len(records[0x63]) >= 0x52:
        r63 = records[0x63]
        fd11_id = r63[2:17].hex()
        items.append(
            {
                "key_id": "fd11_l0_6",
                "name": "FD11 vendor levels 0..6",
                "hex": r63[0x16:0x26].hex(),
                "role": "FD11 AES-128 key (levels 0..6)",
                "crc_valid": _crc32_le_ok(r63[0x16:0x26], r63[0x26:0x2A]),
            }
        )
        items.append(
            {
                "key_id": "fd11_l7",
                "name": "FD11 vendor level 7",
                "hex": r63[0x2A:0x3A].hex(),
                "role": "FD11 AES-128 key (level 7)",
                "crc_valid": _crc32_le_ok(r63[0x2A:0x3A], r63[0x3A:0x3E]),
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
    if 0x6B in records and len(records[0x6B]) >= 0x52:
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
            raw = r6b[0x12 + idx * 16 : 0x22 + idx * 16]
            role = (
                "Component protection slot 1 / channel 3 node 0x0E"
                if idx == 0
                else "Additional CP key-bank material"
            )
            items.append(
                {
                    "key_id": f"cp1_bank_{idx}",
                    "name": f"CP /1 bank {idx}",
                    "hex": raw.hex(),
                    "role": role,
                    "crc_valid": None,
                }
            )
    if 0x63 in records and len(records[0x63]) >= 0x52:
        r63 = records[0x63]
        items.append(
            {
                "key_id": "aux_63_3e",
                "name": "FD11 auxiliary field 0x63+0x3E",
                "hex": r63[0x3E:0x4E].hex(),
                "role": "CRC-valid auxiliary field",
                "crc_valid": _crc32_le_ok(r63[0x3E:0x4E], r63[0x4E:0x52]),
            }
        )
    if 0x64 in records and len(records[0x64]) >= 0x16:
        r64 = records[0x64]
        items.append(
            {
                "key_id": "aux_64_02",
                "name": "CRC-valid field 0x64+0x02",
                "hex": r64[0x02:0x12].hex(),
                "role": "CRC-valid auxiliary field",
                "crc_valid": _crc32_le_ok(r64[0x02:0x12], r64[0x12:0x16]),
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
            rec = _eel_record_bytes(lay, dflash, ident, top)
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
    r74_opt = records.get(0x74, b"")
    r90_opt = records.get(0x90, b"")
    cp2_she_prov = bool(
        (len(r74_opt) >= 6 and r74_opt[2:6] not in (b"\x00" * 4, b"\xff" * 4))
        or (len(r90_opt) >= 0x20 and r90_opt[0x10:0x20] not in (b"\x00" * 16, b"\xff" * 16))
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
        "cp2_she_provisioned": cp2_she_prov,
        "vin_prefix": cp_vin_prefix,
        "j533_ref_hex": r6d_opt[0x04:0x08].hex().upper() if len(r6d_opt) >= 0x08 else "",
    }

    immo_cfg = parse_fpke_immo_config(records.get(0x66), records.get(0x68), records.get(0x6E), r67=records.get(0x67))
    tp_records = parse_fpke_transponders(records.get(0x67), records.get(0x6A))
    odo_info = vote_fpke_odometer(records.get(0x60), records.get(0x35))

    # Metadata from EEL 0x02/0x44 (platform), 0x30 (coding), 0x45 (part number), 0x46 (dataset), 0x60 (odometer), 0x68 (VIN/Immo)
    meta: dict[str, Any] = {}
    if 0x68 in records and len(records[0x68]) >= 0x28:
        vin_raw = records[0x68][0x17:0x28]  # 17 bytes @ 0xFEDF52CD (DID 0xF190)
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
    if 0x45 in records and len(records[0x45]) >= 49:
        pn = _clean_ascii(records[0x45][37:49])
        if pn:
            meta["part_number"] = pn
        sw_tag = _clean_ascii(records[0x45][2:6])
        if sw_tag.isdigit():
            meta["sw_version_eel"] = sw_tag
    for plat_id, sl_start, sl_end in ((0x02, 3, 9), (0x44, 34, 46)):
        if plat_id in records and len(records[plat_id]) >= sl_end:
            plat_txt = _clean_ascii(records[plat_id][sl_start:sl_end]).strip("_ ")
            if len(plat_txt) >= 4 and plat_txt[:2] in ("VW", "SK", "SE", "AU"):
                meta["vehicle_platform"] = plat_txt
                break
    if 0x46 in records and len(records[0x46]) >= 23:
        ds_pn = _clean_ascii(records[0x46][11:22])
        if ds_pn:
            meta["dataset_pn"] = ds_pn
    if 0x30 in records and len(records[0x30]) >= 31:
        meta["coding_hex"] = records[0x30][11:31].hex().upper()
    if odo_info["odometer_km"] is not None:
        meta["odometer_km"] = odo_info["odometer_km"]
        meta["odometer_unanimous"] = odo_info["unanimous"]
        meta["odometer_repair_count"] = odo_info["repair_count"]

    pn_upper = str(meta.get("part_number") or "").replace(" ", "").upper()
    plat_upper = str(meta.get("vehicle_platform") or "").upper()
    if (
        not immo_cfg["personalized"]
        and immo_cfg.get("immo_mode") in (None, 0)
        and int(tp_records.get("learned_keys") or 0) == 0
        and (pn_upper.startswith("3G0920") or plat_upper.startswith("VW48"))
    ):
        immo_cfg["external_immo_5c"] = True

    secret_sources = {k: v for k, v in sources.items() if int(k, 16) >= 0x63}
    return {
        "sha256": hashlib.sha256(dflash).hexdigest(),
        "pool": {
            "virtual_blocks": lay["n_vb"],
            "vb_size": lay["vb"],
            "states": state_counts,
            "active_ids": len(latest),
            "total_ids": len(lay["ids"]),
        },
        "metadata": meta,
        "immo_config": immo_cfg,
        "odometer": odo_info,
        "fd11_identifier": fd11_id,
        "record_sources": secret_sources,
        "missing_secret_records": missing_ids,
        "items": items,
        "crc_fields": crc_fields,
        "slot_secrets": slot_secrets,
        "component_protection_state": cp_state,
        "transponder_records": tp_records,
        "fbl_rsa_key": analyze_fpke_dflash_fbl_key(dflash),
    }


# ─────────────── FPK_E Bootloader (BOLO) & DataFlash .FBL_RSAKEY Analysis / Patching ───────────────


def analyze_fpke_dflash_fbl_key(dflash: bytes) -> dict[str, Any]:
    """Inspect `.FBL_RSAKEY` (`0xFF20ED00`, `Dflash.bin[0xED00:0xED80]`, 128 B LE RSA-1024 modulus, `e = 3`)."""
    end_off = FPKE_DFLASH_FBL_RSAKEY_OFFSET + FPKE_DFLASH_FBL_RSAKEY_SIZE
    if len(dflash) < end_off + 10:
        return {
            "present": False,
            "state": "missing",
            "offset": FPKE_DFLASH_FBL_RSAKEY_OFFSET,
            "ecu_addr": f"0x{FPKE_DFLASH_ADDR + FPKE_DFLASH_FBL_RSAKEY_OFFSET:08X}",
            "exponent": 3,
            "modulus_le_hex": "",
            "modulus_be_hex": "",
            "key_version_hex": "",
            "fds_project_data_hex": "",
            "sha256": "",
        }
    mod_le = bytes(dflash[FPKE_DFLASH_FBL_RSAKEY_OFFSET:end_off])
    mod_be = mod_le[::-1]
    vers = bytes(dflash[FPKE_DFLASH_FBL_RSAKEYVERS_OFFSET : FPKE_DFLASH_FBL_RSAKEYVERS_OFFSET + 2])
    fds_proj = bytes(dflash[FPKE_DFLASH_FBL_FDSPROJECTDATA_OFFSET : FPKE_DFLASH_FBL_FDSPROJECTDATA_OFFSET + 8])
    if mod_le == b"\xff" * FPKE_DFLASH_FBL_RSAKEY_SIZE or mod_le == b"\x00" * FPKE_DFLASH_FBL_RSAKEY_SIZE:
        state = "blank"
        present = False
    elif mod_le == FPKE_STOCK_FBL_RSA_MODULUS_LE:
        state = "stock"
        present = True
    elif (mod_be[0] & 0x80) != 0 and (mod_be[-1] & 1) == 1:
        state = "custom"
        present = True
    else:
        state = "invalid"
        present = True
    return {
        "present": present,
        "state": state,
        "offset": FPKE_DFLASH_FBL_RSAKEY_OFFSET,
        "ecu_addr": f"0x{FPKE_DFLASH_ADDR + FPKE_DFLASH_FBL_RSAKEY_OFFSET:08X}",
        "exponent": 3,
        "modulus_le_hex": mod_le.hex().upper(),
        "modulus_be_hex": mod_be.hex().upper(),
        "key_version_hex": vers.hex().upper(),
        "fds_project_data_hex": fds_proj.hex().upper(),
        "sha256": hashlib.sha256(mod_le).hexdigest(),
    }


def apply_fpke_dflash_fbl_rsa_key(
    dflash: bytes,
    modulus: bytes | str | None = None,
    *,
    input_little_endian: bool = False,
    restore_stock: bool = False,
    populate_metadata: bool = False,
) -> bytes:
    """Embed a custom 128-byte RSA-1024 modulus (`e = 3`) or restore the stock VAG modulus in `Dflash.bin[0xED00:0xED80]`.

    By default only two 64-byte DataFlash blocks (`0xED00` and `0xED40`, outside the EEL T01 pool `0x0000..0xDFFF`) are
    modified, allowing `can_fpke_write_dflash` to program the key over CAN in 2 block jobs (< 1 s). Pass
    `populate_metadata=True` to also fill blank/zero `0xED80..0xED89` (`RSAKEYVERS` / `FDSPROJECTDATA`).
    """
    if len(dflash) != FPKE_DFLASH_SIZE:
        raise ValueError(f"Expected 65,536-byte FPK_E DataFlash, got {len(dflash)} bytes")
    if restore_stock:
        mod_le = FPKE_STOCK_FBL_RSA_MODULUS_LE
    else:
        if modulus is None:
            raise ValueError("RSA-1024 modulus is required when restore_stock=False")
        if isinstance(modulus, str):
            raw = _parse_exact_hex(modulus, FPKE_DFLASH_FBL_RSAKEY_SIZE, "FBL RSA-1024 modulus", allow_empty=False)
        else:
            raw = bytes(modulus)
        if len(raw) != FPKE_DFLASH_FBL_RSAKEY_SIZE:
            raise ValueError(f"FBL RSA-1024 modulus must be 128 bytes, got {len(raw)} bytes")
        mod_be = raw[::-1] if input_little_endian else raw
        if (mod_be[0] & 0x80) == 0 or (mod_be[-1] & 1) == 0 or mod_be == b"\xff" * FPKE_DFLASH_FBL_RSAKEY_SIZE or len(set(mod_be)) == 1:
            raise ValueError(
                tr("core.fpke.invalid_rsa_1024_modulus_msb_must_have")
            )
        mod_le = mod_be[::-1]

    out = bytearray(dflash)
    end_off = FPKE_DFLASH_FBL_RSAKEY_OFFSET + FPKE_DFLASH_FBL_RSAKEY_SIZE
    out[FPKE_DFLASH_FBL_RSAKEY_OFFSET:end_off] = mod_le
    if populate_metadata:
        if out[FPKE_DFLASH_FBL_RSAKEYVERS_OFFSET : FPKE_DFLASH_FBL_RSAKEYVERS_OFFSET + 2] in (b"\xff\xff", b"\x00\x00"):
            out[FPKE_DFLASH_FBL_RSAKEYVERS_OFFSET : FPKE_DFLASH_FBL_RSAKEYVERS_OFFSET + 2] = FPKE_STOCK_FBL_RSAKEYVERS
        if out[FPKE_DFLASH_FBL_FDSPROJECTDATA_OFFSET : FPKE_DFLASH_FBL_FDSPROJECTDATA_OFFSET + 8] in (
            b"\xff" * 8,
            b"\x00" * 8,
        ):
            out[FPKE_DFLASH_FBL_FDSPROJECTDATA_OFFSET : FPKE_DFLASH_FBL_FDSPROJECTDATA_OFFSET + 8] = (
                FPKE_STOCK_FBL_FDSPROJECTDATA
            )
    return bytes(out)


def fpke_crc32_app(data: bytes) -> int:
    """Compute the Continental FPK_E `.MemCheckCrcTblApp` inverted CRC-32 (`~zlib.crc32(data, 0xFFFFFFFF)`)."""
    return (~zlib.crc32(data, 0xFFFFFFFF)) & 0xFFFFFFFF


def okumura_lzss_decompress_with_map(comp: bytes) -> tuple[bytes, list[int | None]]:
    """Decompress FPK_E `BOLO` `.LoaderRAMCOPY` Okumura LZSS stream and map each output byte to its literal source index."""
    win = bytearray(4096)
    r = 4096 - 18
    out = bytearray()
    src_map: list[int | None] = []
    i = 0
    n = len(comp)
    while i < n:
        flags = comp[i]
        i += 1
        for bit in range(8):
            if i >= n:
                break
            if (flags >> bit) & 1:
                c_pos = i
                c = comp[i]
                i += 1
                out.append(c)
                src_map.append(c_pos)
                win[r] = c
                r = (r + 1) & 0xFFF
            else:
                if i + 1 >= n:
                    i = n
                    break
                b1 = comp[i]
                b2 = comp[i + 1]
                i += 2
                pos = b1 | ((b2 & 0xF0) << 4)
                length = (b2 & 0x0F) + 3
                for k in range(length):
                    c = win[(pos + k) & 0xFFF]
                    out.append(c)
                    src_map.append(None)
                    win[r] = c
                    r = (r + 1) & 0xFFF
    return bytes(out), src_map


def _find_fpke_bolo_loader_secinfo(cflash: bytes) -> tuple[int, int, int, int] | None:
    """Locate 4-byte aligned `.secinfo` entry `(sec_off, dst=0xFEDD4D08, src_off, comp_len)` in `BOLO` (`0x000000..0x010000`)."""
    if len(cflash) < 0x00030000:
        return None
    target_dst = struct.pack("<I", FPKE_LOADER_RAM_CODE_ADDR)
    pos = 0
    limit = min(len(cflash) - 12, 0x00010000)
    while pos <= limit:
        idx = cflash.find(target_dst, pos, limit)
        if idx == -1:
            break
        if (idx & 3) == 0:
            dst, src, comp_len = struct.unpack_from("<3I", cflash, idx)
            if 0x00010000 <= src <= 0x00028000 and 0x00008000 <= comp_len <= 0x0001C000 and src + comp_len <= 0x00030000:
                return idx, dst, src, comp_len
        pos = idx + 1
    return None


def _analyze_fpke_cflash_bootloader_with_dec(
    cflash: bytes,
) -> tuple[dict[str, Any], tuple[int, int, int, int], bytes, tuple[int, int, int, int]]:
    """Internal implementation returning `(info, secinfo_tuple, decompressed_loader, patch_ram_offsets)`."""
    if len(cflash) < 0x00032000:
        raise ValueError(
            tr("core.fpke.fpk_e_codeflash_image_too_small_cflash", cflash_count=len(cflash))
        )

    bolo_ver_raw = cflash[FPKE_CFLASH_BOLO_VERSION_OFFSET : FPKE_CFLASH_BOLO_VERSION_OFFSET + 4]
    bolo_version = _clean_ascii(bolo_ver_raw) or bolo_ver_raw.hex().upper()
    aes_key = bytes(cflash[FPKE_CFLASH_FBL_AESKEY_OFFSET : FPKE_CFLASH_FBL_AESKEY_OFFSET + 16])

    sec = _find_fpke_bolo_loader_secinfo(cflash)
    if sec is None:
        raise ValueError(
            tr("core.fpke.bolo_loaderramcopy_descriptor_0xfedd4d08_not_found")
        )
    sec_off, dst_ram, src_off, comp_len = sec
    dec, src_map = okumura_lzss_decompress_with_map(cflash[src_off : src_off + comp_len])

    loop_idx = dec.find(_FPKE_BOLO_RSA_LOOP_BODY)
    if loop_idx < 4 or loop_idx + len(_FPKE_BOLO_RSA_LOOP_BODY) + 8 > len(dec):
        raise ValueError(
            tr("core.fpke.rsa_1024_signature_check_routine_not_found")
        )
    if dec.find(_FPKE_BOLO_RSA_LOOP_BODY, loop_idx + 1) != -1:
        raise ValueError(
            tr("core.fpke.multiple_rsa_1024_verification_loop_matches_found")
        )
    prefix_off = loop_idx - 4
    bne_off = loop_idx - 2
    cmov_off = loop_idx + len(_FPKE_BOLO_RSA_LOOP_BODY)
    epilogue_off = cmov_off + 2
    if dec[prefix_off:bne_off] != _FPKE_BOLO_RSA_PREFIX or dec[epilogue_off : epilogue_off + 6] != _FPKE_BOLO_RSA_EPILOGUE:
        raise ValueError(
            tr("core.fpke.unexpected_instructions_surrounding_bolo_rsa_1024")
        )

    bne_bytes = dec[bne_off : bne_off + 2]
    cmov_bytes = dec[cmov_off : cmov_off + 2]
    patch_ram_offsets = (bne_off, bne_off + 1, cmov_off, cmov_off + 1)
    patch_cflash_offsets: list[int] = []
    for r_off in patch_ram_offsets:
        rel_c = src_map[r_off]
        if rel_c is None:
            raise ValueError(
                tr("core.fpke.bolo_rsa_patch_byte_ram_offset_0x", r_off=f'{r_off:X}')
            )
        patch_cflash_offsets.append(src_off + rel_c)

    if bne_bytes == _FPKE_BOLO_RSA_STOCK_BNE and cmov_bytes == _FPKE_BOLO_RSA_STOCK_CMOV:
        state = "stock"
    elif bne_bytes == _FPKE_BOLO_RSA_PATCH_BNE and cmov_bytes == _FPKE_BOLO_RSA_PATCH_CMOV:
        state = "engineering"
    else:
        state = "custom"

    # Parse and verify .MemCheckCrcTblApp (6 entries @ 0x00031380)
    crc_entries: list[dict[str, Any]] = []
    all_crc_valid = True
    for idx in range(FPKE_CFLASH_MEMCHECK_APP_ENTRIES):
        e_off = FPKE_CFLASH_MEMCHECK_APP_OFFSET + idx * 20
        s1, s2, length, stored_crc, flag = struct.unpack_from("<5I", cflash, e_off)
        if s1 == s2 and 0 < length <= len(cflash) and s1 + length <= len(cflash) and flag == 0x55:
            calc_crc = fpke_crc32_app(cflash[s1 : s1 + length])
            valid = calc_crc == stored_crc
        else:
            calc_crc = 0
            valid = False
        if not valid:
            all_crc_valid = False
        crc_entries.append(
            {
                "index": idx,
                "table_offset": f"0x{e_off:06X}",
                "crc_offset": f"0x{e_off + 12:06X}",
                "start": f"0x{s1:06X}",
                "length": f"0x{length:06X}",
                "stored_crc": f"0x{stored_crc:08X}",
                "calculated_crc": f"0x{calc_crc:08X}",
                "valid": valid,
            }
        )

    rsa_fn_ram = dst_ram + (prefix_off - 0x82 if prefix_off >= 0x82 else prefix_off)
    info = {
        "bolo_version": bolo_version,
        "state": state,
        "secinfo_offset": f"0x{sec_off:06X}",
        "loader_ram_addr": f"0x{dst_ram:08X}",
        "loader_rom_offset": f"0x{src_off:06X}",
        "loader_compressed_size": comp_len,
        "loader_decompressed_size": len(dec),
        "rsa_verify_ram_addr": f"0x{rsa_fn_ram:08X}",
        "rsa_bne_ram_addr": f"0x{dst_ram + bne_off:08X}",
        "rsa_cmov_ram_addr": f"0x{dst_ram + cmov_off:08X}",
        "patch_cflash_offsets": [f"0x{o:06X}" for o in patch_cflash_offsets],
        "patch_cflash_offsets_int": patch_cflash_offsets,
        "patch_ram_offsets_int": list(patch_ram_offsets),
        "bne_hex": bne_bytes.hex().upper(),
        "cmov_hex": cmov_bytes.hex().upper(),
        "fbl_aes_key_hex": aes_key.hex().upper(),
        "fbl_aes_key_is_stock": aes_key == FPKE_STOCK_FBL_AES_KEY,
        "memcheck_crc_valid": all_crc_valid,
        "memcheck_bolo_entry": crc_entries[0],
        "memcheck_entries": crc_entries,
        "sha256": hashlib.sha256(cflash).hexdigest(),
    }
    return info, sec, dec, patch_ram_offsets


def analyze_fpke_cflash_bootloader(cflash: bytes) -> dict[str, Any]:
    """Analyze FPK_E `BOLO` (`0x00000000..0x0002FFFF`) LZSS `.LOADER_RAM_CODE` RSA check and `.MemCheckCrcTblApp`."""
    info, _sec, _dec, _ram_offs = _analyze_fpke_cflash_bootloader_with_dec(cflash)
    return info


def apply_fpke_cflash_rsa_patch(
    cflash: bytes,
    *,
    restore_stock: bool = False,
    allow_custom: bool = False,
) -> tuple[bytes, dict[str, Any]]:
    """Patch (or restore) `BOLO` `.LoaderRAMCOPY` RSA-1024 signature check in `Cflash.bin` and update `.MemCheckCrcTblApp[0]`.

    - Replaces the 4 raw LZSS literal bytes of `rsa_verify` (`bne +0x2A` -> `mov 0, r10` and `cmov z, 1, r28, r28` -> `mov 1, r28; nop`).
    - Refuses to overwrite unknown/custom instructions (`state == "custom"`) unless `allow_custom=True`.
    - Verifies that Okumura LZSS decompression into `.LOADER_RAM_CODE` (`0xFEDD4D08`) changes only positions within those 4 bytes
      (guaranteeing zero perturbed LZSS back-references anywhere in `.LOADER_RAM_CODE`).
    - Updates `.MemCheckCrcTblApp[0]` at `0x0003138C` (`fpke_crc32_app(cflash[s1:s1+length])`) and verifies entry `[0]`.
    """
    before, _sec, dec_before, patch_ram_offsets = _analyze_fpke_cflash_bootloader_with_dec(cflash)
    if before["state"] == "custom" and not allow_custom:
        raise ValueError(
            tr(
                "core.fpke.custom_unknown_bolo_rsa_verification_instructions",
                bne_hex=before['bne_hex'],
                cmov_hex=before['cmov_hex'],
            )
        )
    if not before["memcheck_bolo_entry"]["valid"] and not allow_custom:
        raise ValueError(
            tr(
                "core.fpke.bolo_bootloader_checksum_memcheckcrctblapp_0",
                stored_crc=before['memcheck_bolo_entry']['stored_crc'],
                calculated_crc=before['memcheck_bolo_entry']['calculated_crc'],
            )
        )
    c_offs = before["patch_cflash_offsets_int"]
    target_bytes = (
        (_FPKE_BOLO_RSA_STOCK_BNE + _FPKE_BOLO_RSA_STOCK_CMOV)
        if restore_stock
        else (_FPKE_BOLO_RSA_PATCH_BNE + _FPKE_BOLO_RSA_PATCH_CMOV)
    )

    out = bytearray(cflash)
    # Validate .MemCheckCrcTblApp[0] header and confirm all patch bytes lie within its covered range
    s1, s2, length, _old_crc, flag = struct.unpack_from("<5I", out, FPKE_CFLASH_MEMCHECK_APP_OFFSET)
    if (
        s1 != 0
        or s2 != 0
        or flag != 0x55
        or length <= 0
        or s1 + length > len(out)
        or not all(s1 <= c_off < s1 + length for c_off in c_offs)
    ):
        raise RuntimeError(
            tr("core.fpke.invalid_memcheckcrctblapp_0_header_0x00031380_patch")
        )

    for c_off, val in zip(c_offs, target_bytes, strict=True):
        out[c_off] = val

    new_bolo_crc = fpke_crc32_app(bytes(out[s1 : s1 + length]))
    struct.pack_into("<I", out, FPKE_CFLASH_MEMCHECK_APP_OFFSET + 12, new_bolo_crc)

    out_bytes = bytes(out)
    after, _sec2, dec_after, _ram_offs2 = _analyze_fpke_cflash_bootloader_with_dec(out_bytes)
    if len(dec_after) != len(dec_before):
        raise RuntimeError(
            tr("core.fpke.lzss_decompressed_length_changed_after_bolo_rsa")
        )
    expected_ram_set = set(patch_ram_offsets)
    diff_ram_positions = [i for i in range(len(dec_before)) if dec_before[i] != dec_after[i]]
    if not set(diff_ram_positions).issubset(expected_ram_set):
        extra = sorted(set(diff_ram_positions) - expected_ram_set)
        raise RuntimeError(
            tr("core.fpke.patch_perturbed_unexpected_lzss_back_reference", value=[f'0x{p:X}' for p in extra[:4]])
        )

    expected_state = "stock" if restore_stock else "engineering"
    if after["state"] != expected_state or not after["memcheck_bolo_entry"]["valid"]:
        raise RuntimeError(
            tr("core.fpke.post_patch_bolo_state_memcheckcrctblapp_0")
        )
    return out_bytes, after


def sign_fpke_odx_datablock(
    flashdata: bytes,
    *,
    source_start_address: int,
    uncompressed_size: int,
    n_bytes: bytes,
    d_int: int,
    input_modulus_little_endian: bool = False,
) -> bytes:
    """Sign an FPK_E ODX `<FLASHDATA>` block (`SHA-1(BE32(source_start_address) || BE32(uncompressed_size) || flashdata)`) with RSA-1024 (`e = 3`)."""
    from contitool.core.crypto import rsassa_pkcs1_v15_sign, rsassa_pkcs1_v15_verify

    if not (0 <= source_start_address <= 0xFFFFFFFF):
        raise ValueError(
            tr(
                "core.fpke.invalid_source_start_address_expected_uint32_0x",
                source_start_address=f'{source_start_address:X}',
            )
        )
    if not (0 < uncompressed_size <= 0xFFFFFFFF):
        raise ValueError(
            tr("core.fpke.invalid_uncompressed_size_expected_1_0xffffffff", uncompressed_size=uncompressed_size)
        )
    if len(n_bytes) != FPKE_DFLASH_FBL_RSAKEY_SIZE:
        raise ValueError(
            tr("core.fpke.rsa_1024_modulus_must_be_128_bytes", n_bytes_count=len(n_bytes))
        )
    mod_be = n_bytes[::-1] if input_modulus_little_endian else bytes(n_bytes)
    if (mod_be[0] & 0x80) == 0 or (mod_be[-1] & 1) == 0 or mod_be == b"\xff" * FPKE_DFLASH_FBL_RSAKEY_SIZE or len(set(mod_be)) == 1:
        raise ValueError(
            tr("core.fpke.invalid_rsa_1024_modulus_msb_must_have")
        )
    n_int = int.from_bytes(mod_be, "big")
    msg = struct.pack(">II", source_start_address, uncompressed_size) + bytes(flashdata)
    sig = rsassa_pkcs1_v15_sign(msg, n_int, d_int, "sha1")
    if not rsassa_pkcs1_v15_verify(msg, sig, mod_be, 3, "sha1"):
        raise RuntimeError(
            tr("core.fpke.fpk_e_odx_rsa_1024_e_3")
        )
    return sig



# ─────────────── Read-Only Immo 4.0 Exporter, Comparator & A->B Planner ───────────────


def extract_fpke_immo_passport(
    dflash: bytes,
    cflash: bytes | None = None,
) -> dict[str, Any]:
    """Build the verified read-only ContiTool Immo 4.0 JSON container (`audi-83a-immo-transfer.md` §4, §5, §8, §9, §11).

    - Uses `eel_read_record_any()` with FEE-size validation and historical VB fallback.
    - Preserves `record_sources` and SHA-256 of each logical EEL record (`0x66`, `0x67`, `0x68`, `0x69`, `0x6A`, `0x6E`).
    - Explicitly distinguishes `present`, `empty` (`FF…`), `missing`, and `corrupted` values.
    - Keeps Component Protection (`0x6B..0x6D`) and Odometer (`0x60`, `0x35`) strictly separate from the Immo form.
    - Performs zero write operations.
    """
    if is_mqb_immo_bin(dflash):
        return extract_mqb_immo_passport(dflash)
    info = analyze_fpke_dflash(dflash, cflash)
    lay = fpke_eel_layout(cflash, dflash)

    raw_recs: dict[int, bytes] = {}
    rec_sources: dict[str, dict[str, Any]] = {}
    for ident in (0x66, 0x67, 0x68, 0x69, 0x6A, 0x6B, 0x6C, 0x6D, 0x6E):
        if ident not in lay["ids"]:
            continue
        with contextlib.suppress(KeyError):
            rec, src = eel_read_record_any(lay, dflash, ident)
            raw_recs[ident] = rec
            rec_sources[f"0x{ident:02X}"] = src

    r66 = raw_recs.get(0x66)
    r67 = raw_recs.get(0x67)
    r68 = raw_recs.get(0x68)
    r69 = raw_recs.get(0x69)
    r6a = raw_recs.get(0x6A)
    r6e = raw_recs.get(0x6E)

    # VIN classification: present (valid 17-char ASCII [A-Z0-9]), empty (FF/00/'-'), corrupted, or missing
    vin_val: str | None = None
    vin_state = "missing"
    if r68 is not None and len(r68) >= 0x28:
        vin_bytes = r68[0x17:0x28]
        if vin_bytes in (b"\xff" * 17, b"\x00" * 17, b"-" * 17):
            vin_state = "empty"
        else:
            ascii_ok = all((48 <= b <= 57) or (65 <= b <= 90) for b in vin_bytes)
            if ascii_ok:
                vin_val = vin_bytes.decode("ascii")
                vin_state = "present"
            else:
                vin_state = "corrupted"

    # CS / K_c classification
    cs_val: str | None = None
    cs_state = "missing"
    if r68 is not None and len(r68) >= 0x38:
        cs_bytes = r68[0x28:0x38]
        if cs_bytes in (b"\xff" * 16, b"\x00" * 16, b"\xaa" * 16):
            cs_state = "empty"
        else:
            cs_val = cs_bytes.hex().upper()
            cs_state = "present"

    # VDO CS+ (CRC32_A_LE || CRC32_B_LE)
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

    # S0/S1 state (§8: S0/S1=FF... is normal in mode 1; only populated during key learning)
    s0_hex = r69[0x02:0x12].hex().upper() if (r69 is not None and len(r69) >= 0x12) else None
    s1_hex = r69[0x12:0x22].hex().upper() if (r69 is not None and len(r69) >= 0x22) else None
    if r69 is None:
        s0_s1_state = "missing"
    elif s0_hex == "FF" * 16 and s1_hex == "FF" * 16:
        s0_s1_state = "empty_expected_in_mode_1" if immo_cfg.get("immo_mode") == 1 else "empty"
    else:
        s0_s1_state = "present"

    platform = "RH850-FPKE-83A" if len(lay["ids"]) > 162 else "RH850-FPKE-1703"
    return {
        "schema": "contitool.fpke.immo_passport.v1",
        "read_only": True,
        "platform": platform,
        "eel_total_ids": len(lay["ids"]),
        "dflash_sha256": info["sha256"],
        "cflash_sha256": hashlib.sha256(cflash).hexdigest() if isinstance(cflash, (bytes, bytearray, memoryview)) else None,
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
            "config": immo_cfg.get("config_6b") or None,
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
            **info["component_protection_state"],
        },
        "cluster_metadata": dict(info["metadata"]),
    }


# ─────────────── 189-Byte `MQB-IMMO-*.bin` (VVDI2 / Key Tool Plus / Autel) Import & Export ───────────────

MQB_IMMO_BIN_SIZE = 189  # 128 B (EEL 0x0068) + 39 B (EEL 0x0067) + 22 B (EEL 0x0066)


def _split_mqb_immo_records(data: bytes) -> tuple[bytes, bytes, bytes] | None:
    if not isinstance(data, (bytes, bytearray, memoryview)):
        return None
    raw = bytes(data)
    if not (176 <= len(raw) <= 256):
        return None
    len_68 = int.from_bytes(raw[0:2], "little")
    if not (124 <= len_68 <= 132) or len_68 + 4 > len(raw):
        return None
    off_67 = len_68
    len_67 = int.from_bytes(raw[off_67 : off_67 + 2], "little")
    if not (37 <= len_67 <= 44) or off_67 + len_67 + 4 > len(raw):
        return None
    off_66 = off_67 + len_67
    len_66 = int.from_bytes(raw[off_66 : off_66 + 2], "little")
    if not (16 <= len_66 <= 28) or off_66 + len_66 > len(raw):
        return None
    tail = raw[off_66 + len_66 :]
    if tail and any(b not in (0x00, 0xFF) for b in tail):
        return None
    r68 = raw[0:len_68]
    r67 = raw[off_67 : off_67 + len_67]
    r66 = raw[off_66 : off_66 + len_66]
    # Sanity-check EEL 0x0068 structure: brand byte @ 0x16 in {0x00..0x0F, 0xFF} and immo_mode @ 0x4B in {0..8, 0xFF}
    if r68[0x16] not in (*range(16), 0xFF) or r68[0x4B] not in (*range(9), 0xFF):
        return None
    return r68, r67, r66


def is_mqb_immo_bin(data: bytes) -> bool:
    """True when `data` is a 189-byte (or 184..192 B) `MQB-IMMO-*.bin` (`EEL 0x0068 || EEL 0x0067 || EEL 0x0066`) file."""
    return _split_mqb_immo_records(data) is not None


def parse_mqb_immo_bin(data: bytes) -> dict[str, Any]:
    """Parse a `MQB-IMMO-*.bin` file into structured `dflash_info`-compatible metadata, CS, CRCs, MACs, and keys."""
    split = _split_mqb_immo_records(data)
    if split is None:
        raise ValueError(
            tr(
                f"Файл ({len(data)} Б) не является корректным контейнером MQB-IMMO.bin (ожидается EEL 0x68 + 0x67 + 0x66, 189 Б).",
                f"File ({len(data)} B) is not a valid MQB-IMMO.bin container (expected EEL 0x68 + 0x67 + 0x66, 189 B).",
            )
        )
    r68_raw, r67_raw, r66_raw = split
    r68 = struct.pack("<H", 128) + r68_raw[2:128].ljust(126, b"\xff")
    r67 = struct.pack("<H", 39) + r67_raw[2:39].ljust(37, b"\xff")
    r66 = struct.pack("<H", 22) + r66_raw[2:22].ljust(20, b"\xff")

    immo_cfg = parse_fpke_immo_config(r66, r68, None, is_kombi=True, r67=r67)
    tp = parse_fpke_transponders(r67, None)

    vin_bytes = r68[0x17:0x28]
    vin = (
        vin_bytes.decode("ascii", errors="ignore").strip()
        if vin_bytes not in (b"\xff" * 17, b"\x00" * 17, b"-" * 17)
        and all(32 <= b < 127 for b in vin_bytes)
        else ""
    )
    cs_bytes = r68[0x28:0x38]
    dash_cs_hex = "" if cs_bytes in (b"\xff" * 16, b"\x00" * 16, b"\xaa" * 16) else cs_bytes.hex().upper()
    crc_a_hex = "" if r68[0x38:0x3C] in (b"\xff" * 4, b"\x00" * 4) else r68[0x38:0x3C].hex().upper()
    crc_b_hex = "" if r68[0x3C:0x40] in (b"\xff" * 4, b"\x00" * 4) else r68[0x3C:0x40].hex().upper()
    sync_desc = fpke_describe_sync_modules_mask(immo_cfg.get("partners_mask"))

    items: list[dict[str, Any]] = []
    if dash_cs_hex:
        items.append(
            {
                "key_id": "kc",
                "name": "CS / K_c (Immo master key)",
                "hex": dash_cs_hex.lower(),
                "crc_valid": None,
                "role": "EEL 0x68 + 0x28..0x37 (16 B)",
            }
        )

    return {
        "platform": "MQB-IMMO-BIN",
        "source_format": "mqb_immo_bin",
        "read_only": True,
        "sha256": hashlib.sha256(bytes(data)).hexdigest(),
        "metadata": {
            "vin": vin,
            "part_number": "MQB-IMMO",
            "immo_mode": immo_cfg.get("immo_mode"),
        },
        "items": items,
        "immo_config": immo_cfg,
        "sync_modules": sync_desc,
        "slot_secrets": {
            "S0": "ff" * 16,
            "S1": "ff" * 16,
            "A_crc32_le": crc_a_hex.lower(),
            "B_crc32_le": crc_b_hex.lower(),
        },
        "transponder_records": tp,
        "component_protection_state": {
            "error_counter": None,
            "active": False,
            "adapted": False,
            "prng_0": "",
            "record_2_first_10": "",
        },
        "records_raw": {
            0x68: r68,
            0x67: r67,
            0x66: r66,
        },
    }


def extract_mqb_immo_passport(data: bytes) -> dict[str, Any]:
    """Convert a 189-byte `MQB-IMMO-*.bin` file into ContiTool's `contitool.fpke.immo_passport.v1` dictionary."""
    info = parse_mqb_immo_bin(data)
    r68 = info["records_raw"][0x68]
    immo_cfg = info["immo_config"]
    tp = info["transponder_records"]
    vin = info["metadata"]["vin"] or None
    vin_state = "present" if vin else "empty"
    cs_val = next((it["hex"].upper() for it in info["items"] if it["key_id"] == "kc"), None)
    cs_state = "present" if cs_val else "empty"
    crc_a = (info["slot_secrets"]["A_crc32_le"] or "").upper() or None
    crc_b = (info["slot_secrets"]["B_crc32_le"] or "").upper() or None
    vdo_cs_plus = (crc_a + crc_b) if (crc_a and crc_b) else None
    vdo_state = "present" if vdo_cs_plus else "empty"

    return {
        "schema": "contitool.fpke.immo_passport.v1",
        "read_only": True,
        "platform": "MQB-IMMO-BIN",
        "eel_total_ids": 3,
        "dflash_sha256": info["sha256"],
        "cflash_sha256": None,
        "record_sources": {
            "0x68": {"generation": "current", "vb": 0, "top": 0, "ref": 0, "state": "active", "ec": 0, "fee_size_valid": True},
            "0x67": {"generation": "current", "vb": 0, "top": 128, "ref": 0, "state": "active", "ec": 0, "fee_size_valid": True},
            "0x66": {"generation": "current", "vb": 0, "top": 167, "ref": 0, "state": "active", "ec": 0, "fee_size_valid": True},
        },
        "immo": {
            "personalized": cs_state == "present",
            "vin": vin,
            "vin_state": vin_state,
            "cs": cs_val,
            "kc": cs_val,
            "k_ffb": immo_cfg.get("k_ffb_hex") or None,
            "cs_state": cs_state,
            "vdo_cs_plus": vdo_cs_plus,
            "crc32_a_le": crc_a,
            "crc32_b_le": crc_b,
            "vdo_cs_plus_state": vdo_state,
            "power_class": immo_cfg.get("power_class_byte"),
            "power_class_hex": immo_cfg.get("power_class_hex"),
            "power_class_int": immo_cfg.get("power_class"),
            "status": immo_cfg.get("status_5b") or None,
            "config": immo_cfg.get("config_6b") or None,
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
                "s0_s1_stored_in_0x69": False,
                "cp_deferred": immo_cfg.get("cp_deferred", False),
                "key_transport_raw": immo_cfg.get("key_transport_raw"),
                "key_over_can": immo_cfg.get("key_over_can", False),
                "restart_window_disabled": immo_cfg.get("restart_window_disabled", False),
                "lockout_counters": list(immo_cfg.get("lockout_counters") or []),
                "lock_mode_0x6e": None,
            },
            "partners": list(immo_cfg.get("partners") or []),
            "s0_s1": {"state": "missing", "S0": None, "S1": None},
            "key_queue_0x6a": {"present": False, "usable_key_data": False, "entries": []},
        },
        "component_protection_separate": info["component_protection_state"],
        "cluster_metadata": {
            "vin": vin or "",
            "part_number": "MQB-IMMO",
            "immo_mode": r68[0x4B] if r68[0x4B] != 0xFF else None,
        },
    }


def export_mqb_immo_bin(
    dflash: bytes,
    cflash: bytes | None = None,
) -> tuple[bytes, dict[str, Any]]:
    """Export any `17 FPK_E` or `17 Kombi VDD` DataFlash / `EelLogical.bin` dump to 189-byte `MQB-IMMO-<VIN>.bin` format."""
    if is_mqb_immo_bin(dflash):
        parsed = parse_mqb_immo_bin(dflash)
        blob = parsed["records_raw"][0x68] + parsed["records_raw"][0x67] + parsed["records_raw"][0x66]
        return blob, parsed

    from contitool.core.kombi import is_kombi_dflash, kombi_eel_layout, normalize_kombi_dflash_input

    if is_kombi_dflash(dflash):
        norm_df = normalize_kombi_dflash_input(dflash)
        lay = kombi_eel_layout(norm_df)
    else:
        norm_df, _ = normalize_fpke_dflash_for_faci(dflash, cflash)
        lay = fpke_eel_layout(cflash, norm_df)

    raw_recs: dict[int, bytes] = {}
    for ident in (0x68, 0x67, 0x66):
        if ident in lay["ids"]:
            with contextlib.suppress(KeyError):
                rec, _ = eel_read_record_any(lay, norm_df, ident)
                raw_recs[ident] = rec

    if 0x68 not in raw_recs:
        raise ValueError(
            tr(
                "В дампе приборки отсутствует блок иммобилайзера EEL 0x0068 (невозможно экспортировать MQB-IMMO.bin).",
                "Cluster dump does not contain immobilizer block EEL 0x0068 (cannot export MQB-IMMO.bin).",
            )
        )

    r68_src = raw_recs[0x68]
    r67_src = raw_recs.get(0x67, struct.pack("<H", 39) + (b"\xff" * 37))
    r66_src = raw_recs.get(0x66, struct.pack("<H", 22) + (b"\xff" * 20))

    r68_128 = struct.pack("<H", 128) + r68_src[2:128].ljust(126, b"\xff")
    r67_39 = struct.pack("<H", 39) + r67_src[2:39].ljust(37, b"\xff")
    r66_22 = struct.pack("<H", 22) + r66_src[2:22].ljust(20, b"\xff")
    blob = r68_128 + r67_39 + r66_22
    assert len(blob) == MQB_IMMO_BIN_SIZE
    return blob, parse_mqb_immo_bin(blob)


def _partner_mac_map(immo: dict[str, Any], *, secondary_only: bool = False) -> dict[str, str]:
    primary = {"MSG_1", "GSG", "ELV"}
    out: dict[str, str] = {}
    for p in immo.get("partners") or []:
        if isinstance(p, dict) and p.get("code"):
            code = str(p["code"]).upper()
            if secondary_only and code in primary:
                continue
            val = str(p.get("mac_id_hex") or "").upper()
            if val:
                out[code] = val
    return out


def compare_fpke_immo_passports(
    first: dict[str, Any] | bytes,
    second: dict[str, Any] | bytes,
    *,
    cflash_first: bytes | None = None,
    cflash_second: bytes | None = None,
) -> dict[str, Any]:
    """Compare two DFlash dumps or exported Immo passports by semantic Immo fields (`audi-83a-immo-transfer.md` §6.3, §11).

    Does NOT require the full raw 64 KiB DFlash images or physical EEL `vb/top/ref` offsets to be equal.
    """
    def _to_passport(obj: dict[str, Any] | bytes, cf: bytes | None) -> dict[str, Any]:
        if not isinstance(obj, (bytes, bytearray)):
            return obj
        raw_b = bytes(obj)
        if is_mqb_immo_bin(raw_b):
            return extract_mqb_immo_passport(raw_b)
        from contitool.core.kombi import extract_kombi_immo_passport, is_kombi_dflash

        if is_kombi_dflash(raw_b):
            return extract_kombi_immo_passport(raw_b, cf)
        return extract_fpke_immo_passport(raw_b, cf)

    p1 = _to_passport(first, cflash_first)
    p2 = _to_passport(second, cflash_second)
    for passport in (p1, p2):
        immo = passport.get("immo") if isinstance(passport, dict) else None
        if not isinstance(immo, dict):
            raise ValueError(tr("core.fpke.immo_comparison_incomplete"))
        counts = immo.get("counts")
        flags = immo.get("mode_and_flags")
        required = ("vin", "vin_state", "cs", "cs_state", "vdo_cs_plus", "power_class", "mac_fields", "mac4", "keys")
        if (
            not all(field in immo for field in required)
            or not isinstance(counts, dict)
            or not {"allowed_keys", "learned_keys", "session_xor_flags"} <= counts.keys()
            or not isinstance(flags, dict)
            or not {"immo_mode", "partners_mask", "key_over_can"} <= flags.keys()
            or not isinstance(immo.get("partners") or [], list)
            or not isinstance(passport.get("record_sources") or {}, dict)
        ):
            raise ValueError(tr("core.fpke.immo_comparison_incomplete"))
    im1, im2 = p1["immo"], p2["immo"]
    c1, c2 = im1["counts"], im2["counts"]
    mf1, mf2 = im1["mode_and_flags"], im2["mode_and_flags"]

    if im1.get("partners") is not None and im2.get("partners") is not None:
        partner_macs_match = _partner_mac_map(im1) == _partner_mac_map(im2)
    else:
        partner_macs_match = _partner_mac_map(im1, secondary_only=True) == _partner_mac_map(im2, secondary_only=True)

    checks: dict[str, bool] = {
        "vin": im1["vin"] == im2["vin"] and im1["vin_state"] == im2["vin_state"],
        "cs": im1["cs"] == im2["cs"] and im1["cs_state"] == im2["cs_state"],
        "vdo_cs_plus": im1["vdo_cs_plus"] == im2["vdo_cs_plus"],
        "power_class": im1["power_class"] == im2["power_class"],
        "mac_fields": im1["mac_fields"] == im2["mac_fields"],
        "partner_macs": partner_macs_match,
        "mac4": im1["mac4"] == im2["mac4"],
        "keys": im1["keys"] == im2["keys"],
        "allowed_keys": c1["allowed_keys"] == c2["allowed_keys"],
        "learned_keys": c1["learned_keys"] == c2["learned_keys"],
        "session_xor_flags": c1["session_xor_flags"] == c2["session_xor_flags"],
        "immo_mode": mf1["immo_mode"] == mf2["immo_mode"],
        "partners_mask": mf1["partners_mask"] == mf2["partners_mask"],
        "key_over_can": mf1["key_over_can"] == mf2["key_over_can"],
    }
    src1_68 = (p1.get("record_sources") or {}).get("0x68") or {}
    src2_68 = (p2.get("record_sources") or {}).get("0x68") or {}
    if not isinstance(src1_68, dict) or not isinstance(src2_68, dict):
        raise ValueError(tr("core.fpke.immo_comparison_incomplete"))

    def same_digest(a: Any, b: Any) -> bool:
        return (
            isinstance(a, str) and isinstance(b, str)
            and len(a) == 64 and all(c in "0123456789abcdefABCDEF" for c in a)
            and a.lower() == b.lower()
        )

    r68_sha_equal = same_digest(src1_68.get("sha256"), src2_68.get("sha256"))
    mismatches = [k for k, ok in checks.items() if not ok]
    return {
        "semantic_match": len(mismatches) == 0,
        "mismatched_fields": mismatches,
        "field_checks": checks,
        "r68_sha256_equal": r68_sha_equal,
        "dflash_sha256_equal": same_digest(p1.get("dflash_sha256"), p2.get("dflash_sha256")),
        "physical_vb_differs": (src1_68.get("vb"), src1_68.get("top")) != (src2_68.get("vb"), src2_68.get("top")),
    }


def plan_fpke_a_to_b_transfer(
    donor_dflash: bytes,
    recipient_dflash: bytes,
    *,
    donor_cflash: bytes | None = None,
    recipient_cflash: bytes | None = None,
) -> dict[str, Any]:
    """Build a static, read-only Donor A -> Recipient B transfer plan per `audi-83a-immo-transfer.md` §7–§12.

    Separates:
    - `transfer_from_a`: semantic Immo fields (`VIN`, `CS`/`K_c`, `CRC A/B`, `PowerClass`, `MAC DASH/ECU/ELV/TCU`, 8 key IDs & counters);
    - `preserve_on_b`: Recipient B's own coding (`0x30`), hardware/part number (`0x45`), dataset (`0x46`), current `K_c` on B, and FD11 keys (`0x63`);
    - `component_protection`: separate CP assessment (`0x6B..0x6D`) per §9;
    - `odometer`: Donor A vs Recipient B mileage (`0x60`, `0x35`).
    Performs zero writes and never clones raw DFlash.
    """
    donor = extract_fpke_immo_passport(donor_dflash, donor_cflash)
    recipient = extract_fpke_immo_passport(recipient_dflash, recipient_cflash)
    im_a = donor["immo"]
    im_b = recipient["immo"]
    meta_a = donor["cluster_metadata"]
    meta_b = recipient["cluster_metadata"]

    warnings: list[str] = []
    if not im_a["personalized"]:
        warnings.append(
            tr("common.donor_not_personalized_cs_empty_ff_16")
        )
    if im_a["vin_state"] != "present":
        warnings.append(
            tr("cli.main.donor_vin_state_vin_state", vin_state=im_a['vin_state'])
        )
    if im_a["s0_s1"]["state"] != "present":
        warnings.append(
            tr("common.donor_s0_s1_0x69_empty_normal_mode")
        )

    return {
        "schema": "contitool.fpke.transfer_plan.v1",
        "read_only": True,
        "raw_dflash_clone_prohibited": True,
        "donor_a": {
            "dflash_sha256": donor["dflash_sha256"],
            "platform": donor["platform"],
            "part_number": meta_a.get("part_number"),
            "personalized": im_a["personalized"],
        },
        "recipient_b": {
            "dflash_sha256": recipient["dflash_sha256"],
            "platform": recipient["platform"],
            "part_number": meta_b.get("part_number"),
            "personalized": im_b["personalized"],
            "current_kc_on_b": im_b["cs"],
        },
        "transfer_from_a": {
            "vin": im_a["vin"],
            "cs": im_a["cs"],
            "k_ffb": im_a["k_ffb"],
            "vdo_cs_plus": im_a["vdo_cs_plus"],
            "crc32_a_le": im_a["crc32_a_le"],
            "crc32_b_le": im_a["crc32_b_le"],
            "power_class": im_a["power_class"],
            "power_class_hex": im_a["power_class_hex"],
            "mac_fields": dict(im_a["mac_fields"]),
            "mac4": im_a["mac4"],
            "keys": list(im_a["keys"]),
            "counts": dict(im_a["counts"]),
            "partners_mask_hex": im_a["mode_and_flags"]["partners_mask_hex"],
            "adapted_partner_codes": list(im_a["mode_and_flags"]["adapted_partner_codes"]),
            "immo_mode": im_a["mode_and_flags"]["immo_mode"],
            "key_over_can": im_a["mode_and_flags"]["key_over_can"],
            "lf_reader_config": im_a["mode_and_flags"]["lf_reader_config"],
        },
        "preserve_on_b": {
            "part_number": meta_b.get("part_number"),
            "sw_version_eel": meta_b.get("sw_version_eel"),
            "dataset_pn": meta_b.get("dataset_pn"),
            "coding_hex": meta_b.get("coding_hex"),
            "odometer_km_on_b": meta_b.get("odometer_km"),
            "current_kc_on_b": im_b["cs"],
        },
        "odometer_sync": {
            "donor_a_km": meta_a.get("odometer_km"),
            "recipient_b_km": meta_b.get("odometer_km"),
            "eel_id": "0x60",
        },
        "component_protection_separate": {
            "donor_a": donor["component_protection_separate"],
            "recipient_b": recipient["component_protection_separate"],
        },
        "s0_s1_and_0x6a_policy": {
            "donor_s0_s1_state": im_a["s0_s1"]["state"],
            "donor_0x6a_usable": im_a["key_queue_0x6a"]["usable_key_data"],
            "allow_02f7_with_stub_s0_s1": False,
        },
        "warnings": warnings,
    }


# ─────────────── EEL T01 Journaled Record Writer & Non-Destructive Dump Editor ───────────────


def _parse_exact_hex(val: str, byte_len: int, field_name: str, *, allow_empty: bool = True) -> bytes:
    cleaned = "".join(val.split()).replace("0x", "").replace("0X", "")
    if not cleaned or cleaned in ("—", "-"):
        if allow_empty:
            return b"\xff" * byte_len
        raise ValueError(
            tr(
                "core.fpke.field_name_expected_byte_len_hex_digits",
                field_name=field_name,
                byte_len=byte_len * 2,
                byte_len_2=byte_len,
            )
        )
    if len(cleaned) != byte_len * 2:
        raise ValueError(
            tr(
                "core.fpke.field_name_expected_byte_len_hex_digits_2",
                field_name=field_name,
                byte_len=byte_len * 2,
                byte_len_2=byte_len,
                cleaned_count=len(cleaned),
            )
        )
    try:
        return bytes.fromhex(cleaned)
    except ValueError as exc:
        raise ValueError(
            tr("core.fpke.field_name_invalid_hex_string_val", field_name=field_name, val=val)
        ) from exc


def eel_append_records(
    dflash: bytes,
    updates: dict[int, bytes],
    cflash: bytes | None = None,
    *,
    layout: dict[str, Any] | None = None,
) -> bytes:
    """Append updated EEL T01 records into a 64 KiB DataFlash image (`ac-eel.md` §2.3–2.4).

    - Writes only changed logical records into the active head virtual block (or activates the next
      virtual block in ring order when the head VB is full).
    - Enforces the 2-byte FEE length header `struct.pack('<H', size)` at `rec[0:2]`.
    - Verifies that every written record reads back as `generation == 'current'` via `eel_read_record_any()`.
    """
    if len(dflash) != FPKE_DFLASH_SIZE:
        raise ValueError(
            tr("core.fpke.expected_65_536_byte_dataflash_got_dflash", dflash_count=len(dflash))
        )
    if not updates:
        return bytes(dflash)

    lay = layout if layout is not None else fpke_eel_layout(cflash, dflash)
    df = bytearray(dflash)
    pending: list[tuple[int, bytes]] = []
    for ident, raw_rec in updates.items():
        if ident not in lay["ids"]:
            raise KeyError(
                tr("core.fpke.eel_id_0x_ident_not_defined_layout", ident=f'{ident:02X}')
            )
        size = lay["ids"][ident]
        if len(raw_rec) != size:
            raise ValueError(
                tr(
                    "core.fpke.eel_0x_ident_record_must_be_size",
                    ident=f'{ident:02X}',
                    size=size,
                    raw_rec_count=len(raw_rec),
                )
            )
        norm_rec = struct.pack("<H", size) + bytes(raw_rec[2:])
        with contextlib.suppress(KeyError):
            cur_rec, cur_src = eel_read_record_any(lay, bytes(df), ident)
            if cur_src.get("generation") == "current" and cur_rec == norm_rec:
                continue
        pending.append((ident, norm_rec))

    if not pending:
        return bytes(df)

    for ident, rec in pending:
        size = lay["ids"][ident]
        padded = (size + 3) & ~3
        faci_mask = eel_faci_word_mask(lay, bytes(df))
        blocks, _ = eel_parse_pool(lay, bytes(df), faci_mask)
        active_nums = {b["vb"] for b in blocks if b["state"] == "active"}
        ring_start = 0
        if 0 in active_nums and (lay["n_vb"] - 1) in active_nums and len(active_nums) < lay["n_vb"]:
            ring_start = lay["n_vb"] - 1
            while ((ring_start - 1) % lay["n_vb"]) in active_nums:
                ring_start = (ring_start - 1) % lay["n_vb"]

        active_sorted = sorted(
            (b for b in blocks if b["state"] == "active"),
            key=lambda blk: (blk["ec"] or 0, (blk["vb"] - ring_start) % lay["n_vb"]),
        )
        if not active_sorted:
            raise RuntimeError(
                tr("core.fpke.no_active_eel_virtual_blocks_found_dataflash")
            )
        head = active_sorted[-1]
        b_addr = lay["base"] + head["vb"] * lay["vb"]
        ref_addr = b_addr + int(head.get("separator", 0x18))
        next_top = int(head.get("next_top", b_addr + lay["vb"] - 8))

        # Leave at least one clean 4-byte separator word (`ref_addr + 0x10 .. ref_addr + 0x13`) between refs and data.
        # Check `faci_mask` rather than raw `0xFF` bytes so CPU-read (`UDS 0x23`) dumps with floating-gate residue in
        # erased RV40F DataFlash cells still append inside `VB_head` without false rollover.
        fits = (
            ref_addr + 0x14 <= next_top - padded + 4
            and not any(faci_mask[ref_addr : ref_addr + 0x14])
            and not any(faci_mask[next_top - padded + 4 : next_top + 4])
        )
        if not fits:
            next_vb = (head["vb"] + 1) % lay["n_vb"]
            if blocks[next_vb]["state"] == "active":
                raise RuntimeError(
                    tr("core.fpke.eel_pool_full_next_virtual_block_vb", next_vb=next_vb)
                )
            remaining_free = sum(
                1 for blk in blocks if blk["vb"] != next_vb and blk["state"] in ("prepared", "invalid")
            )
            if remaining_free < 1:
                raise RuntimeError(
                    tr("core.fpke.eel_pool_exhausted_least_one_prepared_invalidated")
                )
            nb = lay["base"] + next_vb * lay["vb"]
            old_sep = ref_addr  # full DataFlash pool byte offset of previous head's separator (`0x14D10A`)
            df[old_sep : old_sep + 4] = b"\xff\xff\xff\xff"
            expected_ec = (1 if head["ec"] is None else head["ec"]) + (1 if next_vb == 0 else 0)
            if (
                blocks[next_vb]["state"] == "prepared"
                and (blocks[next_vb]["ec"] or 0) == expected_ec
                and not any(faci_mask[nb + 0x18 : nb + lay["vb"] - 4])
            ):
                df[nb : nb + 4] = b"\xff\xff\xff\xff"
                df[nb + 0x18 : nb + lay["vb"]] = b"\xff" * (lay["vb"] - 0x18)
                struct.pack_into("<I", df, nb + 0x08, EEL_MARK)
                struct.pack_into("<I", df, nb + 0x14, eel_cs24(old_sep))
                struct.pack_into("<I", df, nb + 0x0C, EEL_MARK)
            else:
                df[nb : nb + lay["vb"]] = b"\xff" * lay["vb"]
                struct.pack_into(
                    "<5I",
                    df,
                    nb,
                    0xFFFFFFFF,
                    EEL_MARK,
                    EEL_MARK,
                    EEL_MARK,
                    eel_cs24(expected_ec),
                )
                struct.pack_into("<I", df, nb + 0x14, eel_cs24(old_sep))
            b_addr = nb
            ref_addr = nb + 0x18
            next_top = nb + lay["vb"] - 8

        padded_bytes = rec + b"\xff" * (padded - size)
        for i in range(0, padded, 4):
            df[next_top - i : next_top - i + 4] = padded_bytes[i : i + 4]
        widx = next_top - b_addr
        drp = (ident & 0xFFFF) | ((widx & 0x7FFF) << 16)
        struct.pack_into("<4I", df, ref_addr, EEL_MARK, EEL_MARK, EEL_MARK, drp)
        df[ref_addr + 0x10 : ref_addr + 0x14] = b"\xff\xff\xff\xff"

    out_bytes = bytes(df)
    for ident, expected_rec in pending:
        read_back, src = eel_read_record_any(lay, out_bytes, ident)
        if src.get("generation") != "current" or read_back != expected_rec:
            raise RuntimeError(
                tr("core.fpke.post_write_verification_failed_eel_0x_ident", ident=f'{ident:02X}')
            )
    return out_bytes


def _sync_eel66_learning_mask(
    r66: bytearray,
    *,
    effective_partners_mask: int,
    explicit_codes: set[str] | None = None,
    has_mask_context: bool = True,
) -> None:
    """Synchronize `EEL 0x0066[0x10]` (`learning_partners_mask`) with partner `IDp` slots.

    In RH850 (`0x00138280`) and V850E2 (`0x00192516` / `0x0017368E`) cluster firmware, each bit
    `(1 << p_idx)` in `r66[0x10]` indicates whether partner `p_idx`'s `IDp` is still unlearned (`1`)
    or locked (`0`). Leaving bit `p_idx` set (`1`) when adapting an already-paired partner (such as
    `2B ELV`, bit `0x20`) causes the cluster to clear `id_ok` back to `0` on every `0x01A` reply
    and refuse unlock even when `Slot A` (`CS`) and `r66[0x0C:0x0E]` (`IDp`) match.
    """
    if len(r66) <= 0x10:
        return
    edited = explicit_codes or set()
    mask_val = r66[0x10]
    for p_idx, code, off, *_rest in FPKE_IMMO_PARTNERS:
        if off == 0x10 or off + 2 > len(r66) or (len(r66) == 17 and off >= 0x10):
            continue
        bit = 1 << p_idx
        slot_bytes = bytes(r66[off : off + 2])
        if slot_bytes == b"\xff\xff":
            mask_val |= bit
        elif (effective_partners_mask & bit) or (code in edited and (p_idx < 6 or not has_mask_context)):
            mask_val &= ~bit
    r66[0x10] = mask_val


def apply_fpke_dflash_edits(
    dflash: bytes,
    *,
    vin: str | None = None,
    cs_hex: str | None = None,
    crc_a_hex: str | None = None,
    crc_b_hex: str | None = None,
    slot_s0_hex: str | None = None,
    slot_s1_hex: str | None = None,
    power_class: int | str | None = None,
    status_hex: str | None = None,
    config_hex: str | None = None,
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
    cflash: bytes | None = None,
) -> bytes:
    """Selectively update semantic fields in a 64 KiB FPK_E DataFlash image via EEL T01 append.

    Never overwrites unrelated bytes inside `EEL 0x68`, `0x66`, `0x67`, `0x69`, `0x6B`, `0x6D`, `0x60`, or `0x30`.
    Note: `odometer_km` must be an even integer in `0..999,998` because `EEL 0x60` stores mileage in 2-km units (`km // 2`).
    """
    if len(dflash) != FPKE_DFLASH_SIZE:
        raise ValueError(
            tr("core.fpke.expected_65_536_byte_fpk_e_dataflash", dflash_count=len(dflash))
        )
    lay = fpke_eel_layout(cflash, dflash)

    def _base_record(ident: int) -> bytearray:
        size = lay["ids"][ident]
        with contextlib.suppress(KeyError):
            rec, _src = eel_read_record_any(lay, dflash, ident)
            return bytearray(rec)
        buf = bytearray(b"\xff" * size)
        buf[:2] = struct.pack("<H", size)
        return buf

    updates: dict[int, bytes] = {}

    # 1. EEL 0x68 (VIN, CS/Kc, CRC A/B, Status/Config, PowerClass, partners_mask, immo_mode, key_over_can)
    cfg_key_counts: tuple[int, int] | None = None
    if any(
        x is not None
        for x in (
            vin,
            cs_hex,
            crc_a_hex,
            crc_b_hex,
            status_hex,
            config_hex,
            power_class,
            immo_mode,
            key_over_can,
            partners_mask,
        )
    ) or clear_lockouts:
        r68 = _base_record(0x68)
        is_sw2220_r68 = lay["ids"].get(0x0066, 24) <= 17
        if status_hex is not None:
            st_b = _parse_exact_hex(status_hex, 5, "Status")
            r68[0x04] = st_b[0]
            r68[0x03] = st_b[1]
            r68[0x02] = st_b[2]
            r68[0x40] = st_b[3]
            r68[0x05] = st_b[4]
        if config_hex is not None:
            cfg_clean = "".join(config_hex.split()).replace("0x", "").replace("0X", "")
            if cfg_clean and cfg_clean not in ("—", "-"):
                cfg_b = _parse_exact_hex(config_hex, 6, "Config", allow_empty=False)
                kt_raw = cfg_b[2]
                if kt_raw <= 0x03:
                    kt_bits = kt_raw
                elif (kt_raw & 0x3F) == 0:
                    kt_bits = (kt_raw >> 6) & 0x03
                else:
                    raise ValueError(
                        tr("core.fpke.invalid_immo_config_key_transport_byte", byte_hex=f"0x{kt_raw:02X}")
                    )
                cfg_learned = (cfg_b[3] >> 4) & 0x0F
                cfg_allowed = cfg_b[3] & 0x0F
                if cfg_learned > 8 or cfg_allowed > 8:
                    raise ValueError(
                        tr("common.up_8_transponder_key_slots_supported")
                    )
                cfg_key_counts = (cfg_learned, cfg_allowed)
                if is_sw2220_r68:
                    r68[0x41] = ((kt_bits & 0x03) << 6) | (cfg_b[0] & 0x3F)
                else:
                    r68[0x41] = cfg_b[0]
                    cur_kt_68 = 0x00 if r68[0x4D] == 0xFF else r68[0x4D]
                    r68[0x4D] = (cur_kt_68 & 0x3F) | ((kt_bits & 0x03) << 6)
                r68[0x42] = cfg_b[1]
                r68[0x16] = cfg_b[4]
                r68[0x44] = cfg_b[5]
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
        if partners_mask is not None:
            r68[0x41] = int(partners_mask) & 0xFF
        if clear_lockouts:
            r68[0x45:0x4B] = b"\x00" * 6
        if immo_mode is not None:
            r68[0x4B] = int(immo_mode) & 0xFF
            if r68[0x4C] == 0xFF:
                r68[0x4C] = 1
        if key_over_can is not None:
            cur_kt = 0x00 if r68[0x4D] == 0xFF else r68[0x4D]
            r68[0x4D] = (cur_kt | 0x80) if key_over_can else (cur_kt & ~0x80)
        updates[0x68] = bytes(r68)

    # 2. EEL 0x66 (Cluster WFS MAC + Partner MAC IDs + r66[0x10] learning_partners_mask)
    need_r66_mask_sync = any(x is not None for x in (partner_macs, partners_mask, config_hex))
    if mac_dash_hex is not None or need_r66_mask_sync:
        base_r66 = _base_record(0x66)
        r66 = bytearray(base_r66)
        if mac_dash_hex is not None:
            r66[0x02:0x04] = _parse_exact_hex(mac_dash_hex, 2, "MAC DASH")
        edited_partner_codes: set[str] = set()
        if partner_macs is not None:
            alias_map = {
                "ECU": "MSG_1",
                "TCU": "GSG",
                "ELV": "ELV",
            }
            off_by_code = {code: r66_off for _idx, code, r66_off, *_rest in FPKE_IMMO_PARTNERS}
            for k_code, hex_val in partner_macs.items():
                norm_code = alias_map.get(k_code.upper(), k_code.upper())
                if norm_code not in off_by_code:
                    continue
                off = off_by_code[norm_code]
                if off != 0x10 and off + 2 <= len(r66) and not (len(r66) == 17 and off >= 0x10):
                    r66[off : off + 2] = _parse_exact_hex(hex_val, 2, f"MAC {norm_code}")
                    edited_partner_codes.add(norm_code)
        if need_r66_mask_sync:
            r68_for_66 = updates.get(0x68) or _base_record(0x68)
            is_sw2220_for_66 = len(r66) <= 17 or lay["ids"].get(0x0066, 24) <= 17
            raw_pm_68 = 0 if r68_for_66[0x41] == 0xFF else int(r68_for_66[0x41])
            eff_pm_66 = (raw_pm_68 & 0x3F) if is_sw2220_for_66 else raw_pm_68
            _sync_eel66_learning_mask(
                r66,
                effective_partners_mask=eff_pm_66,
                explicit_codes=edited_partner_codes,
                has_mask_context=(partners_mask is not None or config_hex is not None),
            )
        if mac_dash_hex is not None or partner_macs is not None or r66 != base_r66:
            updates[0x66] = bytes(r66)

    # 3. EEL 0x67 (Transponder key table & counters)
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
        # Keep learned_keys consistent with populated slots and blank out unused slots >= cur_learned with 0xFFFFFFFF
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
        # Byte +0x24 is EEL 0x6A pending key queue_count; +0x25 is failed-UHF key mask (latches DTC B128B00); +0x26 is queue flags.
        if r67[0x24] == 0xFF:
            r67[0x24] = 0
        if r67[0x25] == 0xFF or key_display_ids is not None:
            r67[0x25] = 0
        if r67[0x26] == 0xFF:
            r67[0x26] = 0
        updates[0x67] = bytes(r67)
    elif cfg_key_counts is not None:
        r67 = _base_record(0x67)
        cur_allowed_67 = 0 if r67[0x22] == 0xFF else (r67[0x22] & 0x0F)
        cur_learned_67 = 0 if r67[0x23] == 0xFF else (r67[0x23] & 0x0F)
        if cfg_key_counts != (cur_learned_67, cur_allowed_67):
            cur_xor_67 = ((0x20 if r67[0x23] == 0xFF else r67[0x23]) >> 4) & 0x0F
            r67[0x22] = cfg_key_counts[1]
            r67[0x23] = (cur_xor_67 << 4) | cfg_key_counts[0]
            if r67[0x24] == 0xFF:
                r67[0x24] = 0
            if r67[0x25] == 0xFF:
                r67[0x25] = 0
            if r67[0x26] == 0xFF:
                r67[0x26] = 0
            updates[0x67] = bytes(r67)

    # 3b. EEL 0x69 (Temporary slot secret S0 / S1) and synchronized EEL 0x68[0x44] bit 0 flag
    if slot_s0_hex is not None or slot_s1_hex is not None:
        r69 = _base_record(0x69)
        if slot_s0_hex is not None:
            r69[0x02:0x12] = _parse_exact_hex(slot_s0_hex, 16, "Slot S0 (0x69)")
        if slot_s1_hex is not None:
            r69[0x12:0x22] = _parse_exact_hex(slot_s1_hex, 16, "Slot S1 (0x69)")
        updates[0x69] = bytes(r69)
        s0_s1_present = r69[0x02:0x12] != b"\xff" * 16 or r69[0x12:0x22] != b"\xff" * 16
        r68_sync = bytearray(updates[0x68]) if 0x68 in updates else _base_record(0x68)
        cur_flags = 0x00 if r68_sync[0x44] == 0xFF else r68_sync[0x44]
        new_flags = (cur_flags | 0x01) if s0_s1_present else (cur_flags & ~0x01)
        if r68_sync[0x44] != new_flags or 0x68 in updates:
            r68_sync[0x44] = new_flags
            updates[0x68] = bytes(r68_sync)

    # 4. EEL 0x6B & 0x6D (Component Protection keys & adaptation status)
    if ika_key_hex is not None or gfa_key_hex is not None:
        r6b = _base_record(0x6B)
        if ika_key_hex is not None:
            r6b[0x02:0x12] = _parse_exact_hex(ika_key_hex, 16, "IKA (/3)")
        if gfa_key_hex is not None:
            r6b[0x12:0x22] = _parse_exact_hex(gfa_key_hex, 16, "GFA (/1)")
        updates[0x6B] = bytes(r6b)

    if reset_cp_counter:
        r6d = _base_record(0x6D)
        r6d[0x02:0x04] = b"\x00\x00"
        if len(r6d) >= 0x0C:
            r6d[0x0B] = 0x01
        updates[0x6D] = bytes(r6d)

    # 5. EEL 0x60 / 0x35 (Odometer) and EEL 0x30 (Long coding)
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
        if r60[2:4] == b"\xff\xff":
            r60[2:4] = b"\x00\x00"
        struct.pack_into("<3I", r60, 4, half, half, half)
        updates[0x60] = bytes(r60)
        if 0x35 in lay["ids"]:
            r35 = _base_record(0x35)
            r35[2:4] = b"\x00\x00"
            updates[0x35] = bytes(r35)

    if coding_hex is not None:
        r30 = _base_record(0x30)
        r30[11:31] = _parse_exact_hex(coding_hex, 20, "Coding (0x30)", allow_empty=False)
        updates[0x30] = bytes(r30)

    return eel_append_records(dflash, updates, cflash)


def transfer_fpke_donor_to_target(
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
    """Transfer selected identity blocks from Donor A (64 KiB DFlash or Immo JSON) into Target B DFlash via EEL T01 append.

    Always preserves Target B's hardware records (`0x45` part number/SW, `0x46` dataset, `0x30` coding, `0x63` FD11 keys,
    and calibration records `0x01..0x2F`).
    """
    if isinstance(donor, (bytes, bytearray)):
        from contitool.core.kombi import extract_kombi_immo_passport, is_kombi_dflash

        donor_bytes = bytes(donor)
        if is_kombi_dflash(donor_bytes):
            donor_passport = extract_kombi_immo_passport(donor_bytes, donor_cflash)
        else:
            donor_passport = extract_fpke_immo_passport(donor_bytes, donor_cflash)
    else:
        donor_passport = donor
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

    raw_donor_odo = meta_a.get("odometer_km")
    donor_odo = (int(raw_donor_odo) & ~1) if raw_donor_odo is not None else None

    updated_df = apply_fpke_dflash_edits(
        target_dflash,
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
        odometer_km=donor_odo if copy_odometer else None,
        ika_key_hex=donor_ika if copy_cp else None,
        gfa_key_hex=donor_gfa if copy_cp else None,
        reset_cp_counter=bool(copy_cp and has_donor_cp),
        cflash=target_cflash,
    )

    after_passport = extract_fpke_immo_passport(updated_df, target_cflash)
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


def extract_fpke_eel_updates(
    before_dflash: bytes,
    after_dflash: bytes,
    cflash: bytes | None = None,
) -> dict[int, bytes]:
    """Return `{ident: record_bytes}` for every active EEL ID added or modified in `after_dflash` vs `before_dflash`."""
    lay_before = fpke_eel_layout(cflash, before_dflash)
    lay_after = fpke_eel_layout(cflash, after_dflash)
    updates: dict[int, bytes] = {}
    for ident in sorted(lay_after["ids"]):
        try:
            rec_after, src_after = eel_read_record_any(lay_after, after_dflash, ident)
        except KeyError:
            continue
        if src_after.get("generation") != "current":
            continue
        rec_before: bytes | None = None
        if ident in lay_before["ids"]:
            with contextlib.suppress(KeyError):
                cand, src_before = eel_read_record_any(lay_before, before_dflash, ident)
                if src_before.get("generation") == "current":
                    rec_before = cand
        if rec_before != rec_after:
            updates[ident] = rec_after
    return updates


def summarize_fpke_dflash_changes(
    before_dflash: bytes,
    after_dflash: bytes,
    cflash: bytes | None = None,
) -> dict[str, Any]:
    """Build a human-readable bilingual summary of semantic and EEL changes between two 64 KiB FPK_E DataFlash images."""
    norm_before, mask_before = normalize_fpke_dflash_for_faci(before_dflash, cflash)
    norm_after, mask_after = normalize_fpke_dflash_for_faci(after_dflash, cflash)
    updates = extract_fpke_eel_updates(norm_before, norm_after, cflash)

    is_pure_eel_update = False
    eel_pool_append_only = False
    if updates:
        with contextlib.suppress(Exception):
            lay_chk = fpke_eel_layout(cflash, norm_after)
            pool_end = lay_chk["base"] + lay_chk["n_vb"] * lay_chk["vb"]
            replayed, mask_replayed = normalize_fpke_dflash_for_faci(
                eel_append_records(norm_before, updates, cflash),
                cflash,
            )
            if (norm_after[:pool_end] == replayed[:pool_end]) and (mask_after[:pool_end] == mask_replayed[:pool_end]):
                eel_pool_append_only = True
            elif all(
                any(mask_after[off : off + 4]) and norm_before[off : off + 4] == norm_after[off : off + 4]
                for off in range(0, pool_end, 4)
                if any(mask_before[off : off + 4])
            ):
                eel_pool_append_only = True
            if (
                eel_pool_append_only
                and norm_before[pool_end:] == norm_after[pool_end:]
                and mask_before[pool_end:] == mask_after[pool_end:]
            ):
                is_pure_eel_update = True

    raw_diff_blocks = sum(
        1
        for blk_off in range(0, FPKE_DFLASH_SIZE, 64)
        if norm_before[blk_off : blk_off + 64] != norm_after[blk_off : blk_off + 64]
        or mask_before[blk_off : blk_off + 64] != mask_after[blk_off : blk_off + 64]
    )
    changed = bool(updates) or raw_diff_blocks > 0
    if not changed:
        return {
            "changed": False,
            "is_pure_eel_update": False,
            "eel_pool_append_only": False,
            "changed_eel_ids": [],
            "raw_diff_blocks": 0,
            "lines": [],
            "short_summary": tr("common.no_changes"),
        }

    p1 = extract_fpke_immo_passport(norm_before, cflash)
    p2 = extract_fpke_immo_passport(norm_after, cflash)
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

    if im1.get("status") != im2.get("status"):
        lines.append(f"Status: {im1.get('status') or '—'} → {im2.get('status') or '—'}")
        if im1.get("power_class_hex") == im2.get("power_class_hex"):
            short_tags.append("Status")

    if im1.get("config") != im2.get("config"):
        lines.append(f"Config: {im1.get('config') or '—'} → {im2.get('config') or '—'}")
        short_tags.append("Config")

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

    if (
        im1.get("mac_fields") != im2.get("mac_fields")
        or _partner_mac_map(im1) != _partner_mac_map(im2)
        or mf1.get("learning_partners_mask") != mf2.get("learning_partners_mask")
    ):
        lines.append(f"MAC IDs (EEL 0x66): MAC4={im1.get('mac4') or '—'} → {im2.get('mac4') or '—'}")
        short_tags.append("MAC")

    cnt1, cnt2 = im1.get("counts") or {}, im2.get("counts") or {}
    if im1.get("keys") != im2.get("keys") or cnt1 != cnt2:
        k_Summary = f"{cnt2.get('learned_keys', 0)}/{cnt2.get('allowed_keys', 0)}"
        lines.append(
            tr(
                "core.fpke.keys_transponders_eel_0x67_learned_learned_keys",
                learned_keys=cnt1.get('learned_keys', 0),
                allowed_keys=cnt1.get('allowed_keys', 0),
                k_summary=k_Summary,
            )
        )
        short_tags.append(tr("core.fpke.keys_k_summary", k_summary=k_Summary))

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
            tr("core.fpke.coding_eel_0x30_coding_hex", coding_hex=(m2.get('coding_hex') or '—')[:16])
        )
        short_tags.append(tr("common.coding"))

    fbl1 = analyze_fpke_dflash_fbl_key(norm_before)
    fbl2 = analyze_fpke_dflash_fbl_key(norm_after)
    if fbl1.get("modulus_le_hex") != fbl2.get("modulus_le_hex"):
        st_lbl_map = {
            "stock": tr("common.factory_vag"),
            "custom": tr("core.fpke.custom_rsa_1024"),
            "blank": tr("core.fpke.blank_ff"),
            "invalid": tr("core.fpke.invalid"),
        }
        s1_txt = st_lbl_map.get(str(fbl1.get("state")), str(fbl1.get("state")))
        s2_txt = st_lbl_map.get(str(fbl2.get("state")), str(fbl2.get("state")))
        lines.append(
            tr(
                "core.fpke.fbl_rsa_1024_key_0xff20ed00_s1_txt",
                s1_txt=s1_txt,
                s2_txt=s2_txt,
                modulus_be_hex=(fbl2.get('modulus_be_hex') or '—')[:12],
            )
        )
        short_tags.append(tr("core.fpke.fbl_rsa_key"))


    b2000_ids = [f"0x{i:02X}" for i in sorted(updates) if 0x46 <= i <= 0x5E]
    if b2000_ids:
        lines.append(
            tr(
                "core.fpke.b2000_fault_memory_eel_records_updated",
                items=", ".join(b2000_ids),
            )
        )
        short_tags.append("B2000 / DTC")

    dataset_covered_ids: set[int] = set()
    with contextlib.suppress(Exception):
        from contitool.core.fpke_dataset import (
            FPKE_DATASET_EXTRA_EEL_IDS,
            analyze_fpke_dataset,
        )

        ds1 = analyze_fpke_dataset(norm_before, cflash)
        ds2 = analyze_fpke_dataset(norm_after, cflash)
        if ds1.get("supported") and ds2.get("supported"):
            if 0x3B in updates or ds1.get("carline_row") != ds2.get("carline_row"):
                dataset_covered_ids.add(0x3B)
                lines.append(
                    tr(
                        "core.fpke_dataset.summary_carline_changed",
                        before=ds1.get("carline_label", "—"),
                        after=ds2.get("carline_label", "—"),
                    )
                )
                short_tags.append(tr("core.fpke_dataset.tag_carline"))
            if ds1.get("body_col") != ds2.get("body_col") or ds1.get("active_tank_slot") != ds2.get("active_tank_slot"):
                lines.append(
                    tr(
                        "core.fpke_dataset.summary_body_slot_changed",
                        body_after=ds2.get("body_label", "—"),
                        slot_after=ds2.get("active_tank_slot"),
                    )
                )
            tank_pairs = ds2["layout"]["tank_pairs"]
            changed_slots: list[str] = []
            for k, (e_id, o_id) in enumerate(tank_pairs):
                if e_id in updates or o_id in updates:
                    dataset_covered_ids.add(e_id)
                    dataset_covered_ids.add(o_id)
                    changed_slots.append(str(k))
            if changed_slots:
                lines.append(
                    tr("core.fpke_dataset.summary_tanks_changed", slots=", ".join(changed_slots))
                )
                short_tags.append(
                    tr("core.fpke_dataset.tag_tanks", slots=",".join(changed_slots[:4]))
                )
            changed_extra = [eid for eid in FPKE_DATASET_EXTRA_EEL_IDS if eid in updates]
            if changed_extra:
                dataset_covered_ids.update(changed_extra)
                lines.append(
                    tr(
                        "core.fpke_dataset.summary_extra_changed",
                        records=", ".join(f"0x{eid:02X}" for eid in changed_extra),
                    )
                )
                short_tags.append(tr("core.fpke_dataset.tag_dataset_params"))

    covered_ids = {0x68, 0x69, 0x66, 0x67, 0x60, 0x35, 0x6B, 0x6D, 0x30, *range(0x46, 0x5F), *dataset_covered_ids}
    extra_ids = [f"0x{i:02X}" for i in sorted(updates) if i not in covered_ids]
    if extra_ids or not lines:
        if extra_ids:
            lines.append(
                tr("core.fpke.additional_eel_records_items", items=', '.join(extra_ids))
            )
            short_tags.append(f"EEL {', '.join(extra_ids[:3])}")
        elif raw_diff_blocks:
            lines.append(
                tr("core.fpke.direct_dataflash_image_changes_raw_diff_blocks", raw_diff_blocks=raw_diff_blocks)
            )
            short_tags.append(tr("core.fpke.raw_diff_blocks_dataflash_blocks", raw_diff_blocks=raw_diff_blocks))

    short_summary = ", ".join(short_tags[:4])
    if len(short_tags) > 4:
        short_summary += f" (+{len(short_tags) - 4})"

    return {
        "changed": True,
        "is_pure_eel_update": is_pure_eel_update,
        "eel_pool_append_only": eel_pool_append_only,
        "changed_eel_ids": [f"0x{i:02X}" for i in sorted(updates)],
        "raw_diff_blocks": raw_diff_blocks,
        "lines": lines,
        "short_summary": short_summary,
    }


# ────────────────────────────── Bilingual Text Reports ──────────────────────────────


def format_fpke_immo_comparison(
    cmp_res: dict[str, Any],
    passport_a: dict[str, Any],
    passport_b: dict[str, Any],
) -> str:
    """Format a clear RU/EN semantic comparison report for two FPK_E DataFlash dumps."""
    lines: list[str] = []
    lines.append("═" * 72)
    lines.append(tr("core.fpke.fpk_e_immobilizer_passport_comparison_b"))
    lines.append("═" * 72)
    verdict = (
        tr("core.fpke.semantic_immo_fields_match")
        if cmp_res["semantic_match"]
        else tr("core.fpke.differences_found_items", items=', '.join(cmp_res['mismatched_fields']))
    )
    lines.append(f"  {tr("core.fpke.verdict"):<26}: {verdict}")
    lines.append(f"  DFlash A SHA-256          : {passport_a.get('dflash_sha256', '—')}")
    lines.append(f"  DFlash B SHA-256          : {passport_b.get('dflash_sha256', '—')}")
    lines.append(
        f"  EEL 0x68 SHA-256          : "
        f"{tr("core.fpke.identical") if cmp_res['r68_sha256_equal'] else tr("core.fpke.different")}"
    )
    if cmp_res.get("physical_vb_differs"):
        lines.append(
            tr("core.fpke.physical_eel_vb_offset_differs_expected_journaled")
        )
    lines.append("")
    lines.append(tr("core.fpke.field_field_verification"))
    im1, im2 = passport_a["immo"], passport_b["immo"]
    rows = (
        ("VIN", im1["vin"] or f"<{im1['vin_state']}>", im2["vin"] or f"<{im2['vin_state']}>", cmp_res["field_checks"]["vin"]),
        ("CS / Kc", im1["cs"] or f"<{im1['cs_state']}>", im2["cs"] or f"<{im2['cs_state']}>", cmp_res["field_checks"]["cs"]),
        ("VDO CS+ (CRC A/B)", im1["vdo_cs_plus"] or "—", im2["vdo_cs_plus"] or "—", cmp_res["field_checks"]["vdo_cs_plus"]),
        ("PowerClass", im1.get("power_class_hex") or "—", im2.get("power_class_hex") or "—", cmp_res["field_checks"]["power_class"]),
        ("MAC4 (DASH+ECU)", im1["mac4"] or "—", im2["mac4"] or "—", cmp_res["field_checks"]["mac4"]),
        (
            "Keys (learned/allowed)",
            f"{im1['counts']['learned_keys']}/{im1['counts']['allowed_keys']} {im1['keys']}",
            f"{im2['counts']['learned_keys']}/{im2['counts']['allowed_keys']} {im2['keys']}",
            cmp_res["field_checks"]["keys"]
            and cmp_res["field_checks"]["learned_keys"]
            and cmp_res["field_checks"]["allowed_keys"],
        ),
        (
            "Partners mask",
            im1["mode_and_flags"].get("partners_mask_hex") or "—",
            im2["mode_and_flags"].get("partners_mask_hex") or "—",
            cmp_res["field_checks"]["partners_mask"],
        ),
    )
    for label, v1, v2, ok in rows:
        mark = "OK" if ok else "DIFF"
        lines.append(f"  [{mark:<4}] {label:<22}: {v1}" + ("" if ok else f"  !=  {v2}"))
    return "\n".join(lines)


def format_fpke_transfer_plan(plan: dict[str, Any]) -> str:
    """Format a human-readable RU/EN static Donor A -> Recipient B transfer plan."""
    da = plan["donor_a"]
    rb = plan["recipient_b"]
    ta = plan["transfer_from_a"]
    pb = plan["preserve_on_b"]
    od = plan["odometer_sync"]
    cp = plan["component_protection_separate"]
    pol = plan["s0_s1_and_0x6a_policy"]

    lines: list[str] = []
    lines.append("═" * 72)
    lines.append(tr("core.fpke.static_fpk_e_transfer_plan_donor_recipient"))
    lines.append("═" * 72)
    lines.append(
        f"  {tr("core.fpke.donor_source"):<26}: "
        f"{da.get('part_number') or '—'} ({da['platform']}, SHA-256 {da['dflash_sha256'][:16]}…)"
    )
    lines.append(
        f"  {tr("core.fpke.recipient_b_target"):<26}: "
        f"{rb.get('part_number') or '—'} ({rb['platform']}, SHA-256 {rb['dflash_sha256'][:16]}…)"
    )

    lines.append("")
    lines.append(tr("core.fpke.1_transferred_donor_vehicle_identity"))
    lines.append(f"  VIN (EEL 0x68+0x17)       : {ta.get('vin') or '—'}")
    lines.append(f"  CS / Kc (EEL 0x68+0x28)   : {ta.get('cs') or '—'}")
    lines.append(f"  VDO CS+ (CRC-32 A / B)    : {ta.get('crc32_a_le') or '—'} / {ta.get('crc32_b_le') or '—'}")
    lines.append(f"  PowerClass (EEL 0x68+40)  : {ta.get('power_class_hex') or '—'}")
    mf = ta.get("mac_fields") or {}
    lines.append(
        f"  MAC IDs (EEL 0x66)        : DASH={mf.get('dash') or '—'}  ECU={mf.get('ecu') or '—'}  "
        f"TCU={mf.get('tcu') or '—'}  ELV={mf.get('elv') or '—'}  (MAC4={ta.get('mac4') or '—'})"
    )
    lines.append(
        f"  {tr("core.fpke.adapted_partners"):<26}: {ta.get('partners_mask_hex')} "
        f"({', '.join(ta.get('adapted_partner_codes') or []) or 'none'})"
    )
    cnt = ta.get("counts") or {}
    active_keys = [f"K{i + 1}:{k}" for i, k in enumerate(ta.get("keys") or []) if k]
    lines.append(
        f"  {tr("core.fpke.transponders_eel_0x67"):<26}: "
        f"learned={cnt.get('learned_keys', 0)}, allowed={cnt.get('allowed_keys', 0)}, "
        f"XOR=0x{cnt.get('session_xor_flags', 0):X}  [{', '.join(active_keys) or 'empty'}]"
    )

    lines.append("")
    lines.append(tr("core.fpke.2_preserved_recipient_b_hardware_calibration"))
    lines.append(f"  Part Number / SW (0x45)   : {pb.get('part_number') or '—'} / {pb.get('sw_version_eel') or '—'}")
    lines.append(f"  Dataset (EEL 0x46)        : {pb.get('dataset_pn') or '—'}")
    lines.append(f"  Coding (EEL 0x30)         : {pb.get('coding_hex') or '—'}")
    lines.append(f"  Current Kc on B           : {pb.get('current_kc_on_b') or '—'}")

    lines.append("")
    lines.append(tr("common.3_odometer_component_protection_separate_areas"))
    lines.append(
        f"  {tr("common.odometer_b_eel_0x60"):<26}: "
        f"{od.get('donor_a_km')} km  →  {tr("common.current_b")}: {od.get('recipient_b_km')} km"
    )
    lines.append(f"  Donor A IKA /3 (0x6B)     : {(cp.get('donor_a') or {}).get('ika_cp3') or '—'}")
    lines.append(f"  Recipient B IKA /3 (0x6B) : {(cp.get('recipient_b') or {}).get('ika_cp3') or '—'}")
    lines.append(
        f"  S0/S1 (0x69)              : {pol.get('donor_s0_s1_state')} | "
        f"02F7 stub S0/S1 allowed={pol.get('allow_02f7_with_stub_s0_s1')}"
    )

    if plan.get("warnings"):
        lines.append("")
        lines.append(tr("common.notes_safeguards"))
        for w in plan["warnings"]:
            lines.append(f"  • {w}")
    return "\n".join(lines)


def format_fpke_report(
    *,
    dflash_info: dict[str, Any] | None = None,
    extra_info: dict[str, Any] | None = None,
    ident: list[dict[str, str]] | None = None,
    idauth_info: dict[str, Any] | None = None,
    bolo_info: dict[str, Any] | None = None,
) -> str:
    """Format a human-readable RU/EN report for FPK_E DataFlash EEL secrets and Extra Area."""
    lines: list[str] = []
    lines.append("═" * 72)
    lines.append(tr("core.fpke.vag_fpk_e_instrument_cluster_report_rh850"))
    lines.append("═" * 72)

    if ident:
        lines.append("")
        lines.append(tr("common.uds_identification_0x714_0x77e"))
        for item in ident:
            lbl = localized(item.get('label_ru', item['did']), item.get('label_en', item['did']))
            lines.append(f"  {item['did']}  {lbl:<24} : {item['value']}")

    if extra_info:
        lines.append("")
        lines.append(tr("core.fpke.extra_area_rh850_configuration_0xff300000"))
        lines.append(f"  SHA-256                  : {extra_info['sha256']}")
        lines.append(f"  Security word            : {extra_info['security_raw']} ({extra_info['protection_mode']})")
        lines.append(
            f"  Serial Programming       : {'enabled' if extra_info['serial_programming_enabled'] else 'disabled'} | "
            f"Erase={'on' if extra_info['command_erase_enabled'] else 'off'} "
            f"Write={'on' if extra_info['command_write_enabled'] else 'off'} "
            f"Read={'on' if extra_info['command_read_enabled'] else 'off'}"
        )
        lines.append(f"  IDCODE (0xFF300050)      : {extra_info['idcode_spaced']}")
        lines.append(f"  OPBT0  (0xFF300070)      : {extra_info['opbt0']}")
        if extra_info.get("icu_bound"):
            lines.append(f"  ICU bound (0xFF30009C)   : {extra_info['icu_bound']}")
        if idauth_info and idauth_info.get("idst_after_idcode") is not None:
            accepted = idauth_info["idst_after_idcode"] == "00000000"
            verdict = tr("core.fpke.accepted_00000000") if accepted else tr("core.fpke.rejected")
            lines.append(
                f"  IDAUTH                   : {verdict} "
                f"({idauth_info.get('idst_before')} -> {idauth_info.get('idst_after_idcode')} -> relock {idauth_info.get('idst_after_relock')})"
            )

    if dflash_info:
        pool = dflash_info["pool"]
        st = pool["states"]
        lines.append("")
        lines.append(tr("core.fpke.renesas_eel_t01_pool_dataflash_64_kb"))
        lines.append(f"  SHA-256                  : {dflash_info['sha256']}")
        lines.append(
            tr(
                "core.fpke.virtual_blocks_28_active_active_prepared_prepared",
                active=st.get('active', 0),
                prepared=st.get('prepared', 0),
                invalid=st.get('invalid', 0),
                inconsistent=st.get('inconsistent', 0),
            )
        )
        lines.append(
            tr(
                "core.fpke.active_id_l_records_active_ids_total",
                active_ids=pool['active_ids'],
                total_ids=pool['total_ids'],
            )
        )
        meta = dflash_info.get("metadata") or {}
        if meta.get("vin"):
            lines.append(f"  VIN (EEL 0x68 / F190)    : {meta['vin']}")
        if meta.get("part_number"):
            lines.append(f"  Part Number (EEL 0x45)   : {meta['part_number']}")
        if meta.get("dataset_pn"):
            lines.append(f"  Dataset (EEL 0x46)       : {meta['dataset_pn']}")
        if meta.get("coding_hex"):
            lines.append(f"  Coding (EEL 0x30)        : {meta['coding_hex']}")
        if meta.get("power_class"):
            lines.append(f"  PowerClass (EEL 0x68+40) : {meta['power_class']}")
        if "odometer_km" in meta:
            lines.append(f"  Odometer (EEL 0x60)      : {meta['odometer_km']} km")

        by_id = {it["key_id"]: it for it in dflash_info.get("items", [])}
        immo_cfg = dflash_info.get("immo_config") or {}
        slots = dflash_info.get("slot_secrets") or {}

        lines.append("")
        lines.append(tr("core.fpke.immobilizer_immo_4_0_passport_eel_0x66"))
        if immo_cfg.get("external_immo_5c"):
            lines.append(
                tr("core.fpke.vw48x_3g0_architecture_wfs5c_resides_05_25")
            )
        if "kc" in by_id:
            lines.append(f"  {'CS / K_c (0x68+0x28)':<28} : {by_id['kc']['hex'].upper()}")
        if immo_cfg.get("k_ffb_hex"):
            lines.append(f"  {'K_ffb (AES_Kc(C16), FFB)':<28} : {immo_cfg['k_ffb_hex']}")
        if slots.get("A_crc32_le") or slots.get("B_crc32_le"):
            lines.append(
                f"  {'VDO CS+ (CRC-32 A / B)':<28} : {slots.get('A_crc32_le', '').upper()} / {slots.get('B_crc32_le', '').upper()}"
            )
        if immo_cfg.get("power_class_hex"):
            lines.append(f"  {'PowerClass (P_class)':<28} : {immo_cfg['power_class_hex']}")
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
        if slots.get("S0") or slots.get("S1"):
            s0 = tr("common.erased_ff_16") if slots.get("S0") == "ff" * 16 else slots.get("S0", "").upper()
            s1 = tr("common.erased_ff_16") if slots.get("S1") == "ff" * 16 else slots.get("S1", "").upper()
            lines.append(f"  {'Slot S0 / S1 (0x69)':<28} : {s0} / {s1}")

        lines.append("")
        lines.append(tr("core.fpke.component_protection_ika_cp_eel_0x6b_0x6c"))
        for item in dflash_info.get("items", []):
            if item["key_id"].startswith(("ika_", "cp1_")):
                lines.append(f"  {item['name']:<28} : {item['hex'].upper()}")
        cp_st = dflash_info.get("component_protection_state") or {}
        if cp_st.get("error_counter") is not None:
            lines.append(f"  {'CP Error Counter (0x6D)':<28} : {cp_st['error_counter']} (adapted={cp_st.get('adapted')})")
        if cp_st.get("prng_0"):
            lines.append(f"  {'CP PRNG /0 (EEL 0x6C)':<28} : {cp_st['prng_0'].upper()}")
        if cp_st.get("record_2_first_10"):
            lines.append(f"  {'CP /2 [0..9] (EEL 0x6D)':<28} : {cp_st['record_2_first_10'].upper()}")

        lines.append("")
        lines.append(tr("core.fpke.continental_vendor_access_fd11_eel_0x63_0x64"))
        if dflash_info.get("fd11_identifier"):
            lines.append(f"  {'FD11 Identifier':<28} : {dflash_info['fd11_identifier']}")
        for item in dflash_info.get("items", []):
            if item["key_id"].startswith(("fd11_", "aux_")):
                crc_tag = f"  [CRC-32: {'OK' if item['crc_valid'] else 'FAIL'}]" if item["crc_valid"] is not None else ""
                lines.append(f"  {item['name']:<28} : {item['hex'].upper()}{crc_tag}")

        if dflash_info.get("record_sources"):
            lines.append("")
            lines.append(tr("core.fpke.eel_record_sources"))
            for ident_hex, src in dflash_info["record_sources"].items():
                gen = tr("core.fpke.active") if src["generation"] == "current" else tr("core.fpke.historical")
                lines.append(
                    f"  {ident_hex}: {gen:<12} | VB {src['vb']:2d} | top=0x{src['top']:04X} | "
                    f"state={src['state']:<8} | EC={src['ec']} | FEE={'OK' if src['fee_size_valid'] else 'FAIL'}"
                )

        tp = dflash_info.get("transponder_records") or {}
        if tp.get("EEL_0x67_present"):
            lines.append("")
            lines.append(tr("core.fpke.transponders_keys_eel_0x67_0x6a"))
            lines.append(
                tr(
                    "core.fpke.allowed_allowed_keys_learned_learned_keys_session",
                    allowed_keys=tp['allowed_keys'],
                    learned_keys=tp['learned_keys'],
                    session_xor_flags=f"{tp['session_xor_flags']:X}",
                )
            )
            from contitool.coil_state import key_slot_states

            keys = tp.get("key_ids") or []
            states = key_slot_states([key.get("display_id") for key in keys], tp["learned_keys"], tp["allowed_keys"])
            labels = {
                "active": tr("common.learned"),
                "outside_learned_count": tr("core.fpke.outside_learned_count"),
                "invalid": tr("common.invalid_key_id"),
            }
            if states.count("active") != tp["learned_keys"] or "invalid" in states:
                lines.append(tr("can.coil.incomplete_list"))
            for k, state in zip(keys, states):
                if state != "empty":
                    disp = k.get("display_id") or k["hex"].upper()
                    lines.append(f"    Key {k['slot'] + 1}: {disp}  (raw: {k['hex'].upper()}, {labels[state]})")
        elif tp:
            lines.append(tr("common.not_read_yet"))

        fbl_key = dflash_info.get("fbl_rsa_key") or {}
        if fbl_key.get("state"):
            lines.append("")
            lines.append(tr("core.fpke.fbl_bootloader_rsa_1024_key_0xff20ed00"))
            lines.append(f"  {'State':<28} : {fbl_key['state']} (e={fbl_key.get('exponent', 3)}, ver={fbl_key.get('key_version_hex') or '—'})")
            if fbl_key.get("fds_project_data_hex"):
                lines.append(f"  {'FDS Project Data (0xED82)':<28} : {fbl_key['fds_project_data_hex']}")
            if fbl_key.get("modulus_be_hex"):
                lines.append(f"  {'Modulus N (BE, 128 B)':<28} : {fbl_key['modulus_be_hex'][:32]}…{fbl_key['modulus_be_hex'][-16:]}")

    if bolo_info:
        b_entry = bolo_info.get("memcheck_bolo_entry") or {}
        lines.append("")
        lines.append(tr("core.fpke.bolo_bootloader_codeflash_0x000000_0x02ffff"))
        lines.append(f"  {'BOLO Version (0x02FB00)':<28} : {bolo_info.get('bolo_version', '—')} ({bolo_info.get('state', '—')})")
        lines.append(
            f"  {'Loader .secinfo -> RAM':<28} : {bolo_info.get('secinfo_offset', '—')} -> {bolo_info.get('loader_ram_addr', '—')} "
            f"(ROM {bolo_info.get('loader_rom_offset', '—')}, {bolo_info.get('loader_compressed_size', 0)} -> {bolo_info.get('loader_decompressed_size', 0)} B)"
        )
        lines.append(
            f"  {'rsa_verify check bytes':<28} : bne @ {bolo_info.get('rsa_bne_ram_addr', '—')} = {bolo_info.get('bne_hex', '—')}, "
            f"cmov @ {bolo_info.get('rsa_cmov_ram_addr', '—')} = {bolo_info.get('cmov_hex', '—')}"
        )
        if bolo_info.get("patch_cflash_offsets"):
            lines.append(f"  {'Cflash LZSS patch offsets':<28} : {', '.join(bolo_info['patch_cflash_offsets'])}")
        if b_entry:
            lines.append(
                f"  {'.MemCheckCrcTblApp[0]':<28} : {b_entry.get('start', '—')}..+{b_entry.get('length', '—')} "
                f"CRC={b_entry.get('stored_crc', '—')} ({'OK' if b_entry.get('valid') else 'FAIL'}; "
                f"all6={'OK' if bolo_info.get('memcheck_crc_valid') else 'MODIFIED'})"
            )
        if bolo_info.get("fbl_aes_key_hex"):
            lines.append(f"  {'.FBL_AESKEY (0x02FBE0)':<28} : {bolo_info['fbl_aes_key_hex']}")

    return "\n".join(lines)


# ────────────────────────────── Cluster B2000 Fault Memory & Speaker Self-Test Repair ──────────────────────────────

CLUSTER_B2000_COUNTER_EEL_ID = 0x0046
CLUSTER_B2000_SLOT_EEL_IDS: tuple[int, ...] = tuple(range(0x0047, 0x005F))  # 24 x 12-byte ERS slots (IDs 71..94)

_COMMON_B2000_EVENTS: dict[int, tuple[int, int]] = {
    0: (0xA00042, 0x03C4),  # B200041 ROM CRC check failed
    1: (0xA00041, 0x03C4),  # B200041 EEPROM mileage area (EEL 0x0060)
    2: (0xA00040, 0x03C4),  # B200041 EEPROM speed curve / CRC-16 area
    3: (0xA00043, 0x02C4),  # B200043 RAM / CAN RAM check failed
    4: (0xA00044, 0x02C4),  # B200041 Internal speaker / acoustic self-test fault
}


def find_cluster_dem_table(cflash: bytes | None) -> tuple[int, list[tuple[int, int, int]]] | None:
    """Locate the Continental cluster DEM event table (`<u32 dtc, u16 flags, u16 0>`) in CodeFlash / PFlash."""
    if not cflash or len(cflash) < 64:
        return None
    sig = struct.pack("<I", 0x00A00042)
    pos = 0
    while True:
        idx = cflash.find(sig, pos)
        if idx == -1 or idx + 48 > len(cflash):
            return None
        pos = idx + 1
        if (idx & 3) != 0:
            continue
        d1, d2, d3, d4 = (
            struct.unpack_from("<I", cflash, idx + 8)[0],
            struct.unpack_from("<I", cflash, idx + 16)[0],
            struct.unpack_from("<I", cflash, idx + 24)[0],
            struct.unpack_from("<I", cflash, idx + 32)[0],
        )
        if (d1, d2, d3, d4) == (0x00A00041, 0x00A00040, 0x00A00043, 0x00A00044):
            entries: list[tuple[int, int, int]] = []
            for ev in range(260):
                off = idx + 8 * ev
                if off + 8 > len(cflash):
                    break
                dtc, flg, pad = struct.unpack_from("<IHH", cflash, off)
                if pad != 0 or dtc > 0xFFFFFF or flg == 0:
                    break
                entries.append((ev, dtc, flg))
            return idx, entries


def find_cluster_dem_b2000_events(
    cflash: bytes | None = None,
    *,
    family: str = "fpke",
    total_eel_ids: int | None = None,
) -> tuple[dict[int, dict[str, Any]], int | None]:
    """Return `({event_id: info_dict}, dem_offset_or_none)` for all non-eraseable / `B2000` events."""
    dem = find_cluster_dem_table(cflash)
    out: dict[int, dict[str, Any]] = {}
    if dem is not None:
        dem_off, entries = dem
        for ev, dtc, flg in entries:
            if (dtc >> 16) == 0xA0 or dtc == 0x0100E4 or (flg & 0x0040) != 0:
                disp, desc = describe_fpke(dtc)
                out[ev] = {
                    "event_id": ev,
                    "dtc": dtc,
                    "dtc_hex": f"0x{dtc:06X}",
                    "flags": flg,
                    "flags_hex": f"0x{flg:04X}",
                    "display": disp or "B2000",
                    "description": desc,
                }
        return out, dem_off

    raw_map: dict[int, tuple[int, int]] = dict(_COMMON_B2000_EVENTS)
    fam = (family or "fpke").strip().lower()
    if fam == "fpke":
        raw_map.update(
            {
                5: (0xA00048, 0x02C4),
                6: (0xA00049, 0x03C4),
                7: (0xA00050, 0x03C4),
            }
        )
        if total_eel_ids is not None and total_eel_ids <= 170:
            raw_map[110] = (0xA00000, 0x02C4)
            raw_map[167] = (0x0100E4, 0x0084)
        elif total_eel_ids is not None and total_eel_ids >= 200:
            raw_map[124] = (0xA00000, 0x02C4)
            raw_map[188] = (0x0100E4, 0x0084)
        else:
            raw_map.update(
                {
                    110: (0xA00000, 0x02C4),
                    124: (0xA00000, 0x02C4),
                    167: (0x0100E4, 0x0084),
                    188: (0x0100E4, 0x0084),
                }
            )
    else:
        raw_map[5] = (0xA00049, 0x03C2)
        if total_eel_ids == 130:
            raw_map[119] = (0xA00000, 0x06C1)
        elif total_eel_ids is not None and total_eel_ids >= 134:
            raw_map[122] = (0xA00000, 0x06C1)
            raw_map[173] = (0xA00050, 0x00C4)
            raw_map[174] = (0x0100E4, 0x00C4)
        elif total_eel_ids == 132:
            raw_map[121] = (0xA00000, 0x06C1)
        else:
            raw_map.update(
                {
                    119: (0xA00000, 0x06C1),
                    121: (0xA00000, 0x06C1),
                    122: (0xA00000, 0x06C1),
                    173: (0xA00050, 0x00C4),
                    174: (0x0100E4, 0x00C4),
                }
            )

    for ev, (dtc, flg) in sorted(raw_map.items()):
        disp, desc = describe_fpke(dtc)
        out[ev] = {
            "event_id": ev,
            "dtc": dtc,
            "dtc_hex": f"0x{dtc:06X}",
            "flags": flg,
            "flags_hex": f"0x{flg:04X}",
            "display": disp or "B2000",
            "description": desc,
        }
    return out, None


def _inspect_eel_0x60_odometer(rec60: bytes | None, *, fallback_km: int | None = None) -> dict[str, Any]:
    """Validate `EEL 0x0060` (`16 B`: `10 00 ff ff` + `3 x uint32 LE` of `km // 2`) for `0xA00041` plausibility."""
    if rec60 is None or len(rec60) < 16:
        return {"present": False, "valid": True, "words": [], "repaired_half_km": None}
    w0, w1, w2 = struct.unpack_from("<3I", rec60, 4)
    words = [w0, w1, w2]
    if w0 == w1 == w2 == 0xFFFFFFFF:
        return {"present": True, "valid": True, "virgin": True, "words": words, "repaired_half_km": None}
    valid_copies = [w for w in words if w < 500_000]
    is_valid = (w0 == w1 == w2) and w0 < 500_000
    if is_valid:
        return {"present": True, "valid": True, "virgin": False, "words": words, "repaired_half_km": w0}
    if len(valid_copies) >= 2 and (valid_copies[0] == valid_copies[1] or (len(valid_copies) == 3 and valid_copies[1] == valid_copies[2])):
        chosen = valid_copies[0] if valid_copies.count(valid_copies[0]) >= 2 else valid_copies[1]
    elif valid_copies:
        chosen = sorted(valid_copies)[len(valid_copies) // 2]
    elif fallback_km is not None and 0 <= int(fallback_km) <= 999_998:
        chosen = int(fallback_km) // 2
    else:
        chosen = 0
    return {
        "present": True,
        "valid": False,
        "virgin": False,
        "words": words,
        "repaired_half_km": chosen,
        "repaired_km": chosen * 2,
    }


def analyze_fpke_b2000_dflash(
    dflash: bytes,
    cflash: bytes | None = None,
) -> dict[str, Any]:
    """Inspect `17 FPK_E` `64 KiB` DataFlash for latched `B2000` fault slots (`EEL 0x47..0x5E`), `0x46` counters, and `0x60` mileage consistency."""
    if len(dflash) != FPKE_DFLASH_SIZE:
        raise ValueError(
            tr("core.fpke.expected_65_536_byte_dataflash_got_dflash", dflash_count=len(dflash))
        )
    lay = fpke_eel_layout(cflash, dflash)
    tot_ids = len(lay["ids"])
    b2000_map, dem_off = find_cluster_dem_b2000_events(cflash, family="fpke", total_eel_ids=tot_ids)
    has_exact_dem = dem_off is not None

    b2000_slots: list[dict[str, Any]] = []
    other_slots: list[dict[str, Any]] = []
    for eel_id in CLUSTER_B2000_SLOT_EEL_IDS:
        if eel_id not in lay["ids"]:
            continue
        with contextlib.suppress(KeyError):
            rec, _src = eel_read_record_any(lay, dflash, eel_id)
            if len(rec) < 12 or rec[2] == 0xFF:
                continue
            ev = int(rec[2])
            occ = int(rec[3])
            aging = int(rec[11])
            info = b2000_map.get(ev)
            is_b2000 = info is not None and (has_exact_dem or ev <= 7 or aging == 0xFF)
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

    counters_dirty = False
    counters_tail_hex = ""
    if CLUSTER_B2000_COUNTER_EEL_ID in lay["ids"]:
        with contextlib.suppress(KeyError):
            rec46, _ = eel_read_record_any(lay, dflash, CLUSTER_B2000_COUNTER_EEL_ID)
            if len(rec46) >= 136:
                tail = bytes(rec46[120:136])
                counters_tail_hex = tail.hex().upper()
                counters_dirty = tail != (b"\x00" * 16) and tail != (b"\xff" * 16)

    rec60: bytes | None = None
    with contextlib.suppress(KeyError):
        rec60, _ = eel_read_record_any(lay, dflash, 0x0060)
    odo_check = _inspect_eel_0x60_odometer(rec60)
    has_speaker_b2000 = any(s.get("event_id") == 4 for s in b2000_slots)
    has_rom_crc_b2000 = any(s.get("event_id") == 0 for s in b2000_slots)
    needs_repair = bool(b2000_slots) or counters_dirty or not odo_check["valid"]

    return {
        "family": "fpke",
        "dem_table_offset": f"0x{dem_off:06X}" if dem_off is not None else None,
        "b2000_slots": b2000_slots,
        "other_dtc_slots": other_slots,
        "eel_0x46_counters_dirty": counters_dirty,
        "eel_0x46_tail_hex": counters_tail_hex,
        "eel_0x60_check": odo_check,
        "has_speaker_b2000": has_speaker_b2000,
        "has_rom_crc_b2000": has_rom_crc_b2000,
        "needs_repair": needs_repair,
    }


def repair_fpke_b2000_dflash(
    dflash: bytes,
    cflash: bytes | None = None,
    *,
    clear_all_dtcs: bool = False,
) -> tuple[bytes, dict[str, Any]]:
    """Clear latched `B2000` slots (`EEL 0x47..0x5E`), reset `EEL 0x46[120:136]` counters, and repair `EEL 0x60` if inconsistent."""
    analysis = analyze_fpke_b2000_dflash(dflash, cflash)
    lay = fpke_eel_layout(cflash, dflash)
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

    if analysis["eel_0x46_counters_dirty"]:
        rec46, _ = eel_read_record_any(lay, dflash, CLUSTER_B2000_COUNTER_EEL_ID)
        r46 = bytearray(rec46)
        r46[120:136] = b"\x00" * 16
        updates[CLUSTER_B2000_COUNTER_EEL_ID] = bytes(r46)

    odo_chk = analysis["eel_0x60_check"]
    odo_repaired = False
    if odo_chk.get("present") and not odo_chk.get("valid"):
        half = int(odo_chk.get("repaired_half_km") or 0)
        rec60, _ = eel_read_record_any(lay, dflash, 0x0060)
        r60 = bytearray(rec60)
        struct.pack_into("<3I", r60, 4, half, half, half)
        updates[0x0060] = bytes(r60)
        odo_repaired = True
        if 0x0035 in lay["ids"]:
            with contextlib.suppress(KeyError):
                rec35, _ = eel_read_record_any(lay, dflash, 0x0035)
                if len(rec35) >= 4 and rec35[2:4] not in (b"\x00\x00", b"\xff\xff"):
                    r35 = bytearray(rec35)
                    r35[2:4] = b"\x00\x00"
                    updates[0x0035] = bytes(r35)

    repaired_df = eel_append_records(dflash, updates, cflash=cflash, layout=lay) if updates else bytes(dflash)
    after = analyze_fpke_b2000_dflash(repaired_df, cflash)
    return repaired_df, {
        "changed": repaired_df != bytes(dflash),
        "cleared_slots": cleared_slots,
        "counters_0x46_reset": bool(analysis["eel_0x46_counters_dirty"]),
        "odometer_0x60_repaired": odo_repaired,
        "updated_eel_ids": [f"0x{k:04X}" for k in sorted(updates)],
        "before": analysis,
        "after": after,
    }


def _encode_v850_bcond16(disp_bytes: int, cond: int) -> bytes:
    """Encode 16-bit V850E2 / RH850 `Bcond disp9` instruction (`dddd d101 1ddd cccc`)."""
    if disp_bytes % 2 != 0 or not (-256 <= disp_bytes <= 254):
        raise ValueError(f"Invalid 9-bit Bcond displacement: {disp_bytes}")
    d = (disp_bytes >> 1) & 0xFF
    hw = ((d & 0xF8) << 8) | 0x0580 | ((d & 0x07) << 4) | (cond & 0x0F)
    return struct.pack("<H", hw)


_PAT_CLUSTER_SPEAKER_SAMPLE = re.compile(
    rb"[\x9a\x9c]\xf7\x01\x00\xe3\x0f\x03\x00\xc1\xf2[\xd9\xdb]\xf1\x80\x0c"
    rb"\x01\x0e(?P<lo>..)\x01\x06(?P<span>..)(?P<bnh>[\x89\x99\xa9\xb9\xc9\xd9\xe9\xf9][\x05\x0d])"
    rb"(?P<body>.{6,18}?)"
    rb"(?P<br_fail>\xd5\x05|\xc5\x15|\x00\x00)"
    rb"\x06\x0a(?P<pass_tail>\x5c\x0f\x00\x00\x01\x52|\x5a\x0f\x00\x00\x01\xe2\xc3\xdf\x01\x00\xc2\x05\xdd\x27\x00\x00\xe5\x05\xdd\xd7)",
    re.DOTALL,
)

_PAT_CLUSTER_SPEAKER_FINISH = re.compile(
    rb"\x66\x0a(?P<pre>(?:\x3b\x06....)?)"
    rb"(?P<bnl_fail>[\x89\x99\xa9\xb9\xc9\xd9\xe9\xf9][\x05\x0d]|\x00\x00)"
    rb"\x04\x32(?P<jarl_chk>....)"
    rb"(?P<clr_body>.{8,20}?)"
    rb"(?P<bne_relatch>[\x8a\x9a\xaa\xba\xca\xda\xea\xfa][\x05\x0d]|\x00\x00)"
    rb"(?P<br_end>[\x85\x95\xa5\xb5\xc5\xd5\xe5\xf5][\x05\x0d])"
    rb"(?P<set_body>.{8,20}?)"
    rb"\x04\x32\x01\x3a",
    re.DOTALL,
)


def _is_cluster_memcheck_slot(cflash: bytes, off: int) -> bool:
    """Return True if `cflash[off:off+20]` is a structurally valid `.MemCheckCrcTblApp` 20-byte descriptor."""
    if off < 0 or off + 20 > len(cflash):
        return False
    s1, s2, ln, scrc, flg = struct.unpack_from("<5I", cflash, off)
    if flg not in (0x55, 0xFF):
        return False
    if s2 not in (0, s1) or not (0x20 <= ln <= len(cflash)) or s1 + ln > len(cflash) or (s1 & 0xF) != 0:
        return False
    if not (off + 20 <= s1 or off >= s1 + ln):
        return False
    if flg == 0xFF and scrc != 0xFFFFFFFF:
        return False
    return True


def _scan_cluster_memcheck_entries(cflash: bytes, patch_offsets: tuple[int, ...]) -> list[dict[str, Any]]:
    """Locate `.MemCheckCrcTblApp` 20-byte `<s1, s2, length, expected_crc32, flag>` descriptors in CodeFlash / PFlash."""
    entries: list[dict[str, Any]] = []
    limit = len(cflash) - 20
    for off in range(0, limit + 1, 4):
        if not _is_cluster_memcheck_slot(cflash, off):
            continue
        s1, s2, ln, scrc, flg = struct.unpack_from("<5I", cflash, off)
        covers = any(s1 <= p_off < s1 + ln for p_off in patch_offsets)
        active = flg == 0x55
        has_neighbor = _is_cluster_memcheck_slot(cflash, off - 20) or _is_cluster_memcheck_slot(cflash, off + 20)
        # Filter out isolated 0xFF padding or unrelated 5-word patterns in code/data before running multi-MiB CRC-32.
        if not active and not (covers and has_neighbor):
            continue
        calc = fpke_crc32_app(cflash[s1 : s1 + ln])
        valid = (calc == scrc) if active else (scrc == 0xFFFFFFFF)
        if active and not valid and not has_neighbor:
            continue
        entries.append(
            {
                "table_offset_int": off,
                "table_offset": f"0x{off:06X}",
                "crc_offset_int": off + 12,
                "crc_offset": f"0x{off + 12:06X}",
                "start_int": s1,
                "start": f"0x{s1:06X}",
                "start2": f"0x{s2:06X}",
                "length_int": ln,
                "length": f"0x{ln:06X}",
                "stored_crc_int": scrc,
                "stored_crc": f"0x{scrc:08X}",
                "calculated_crc_int": calc,
                "calculated_crc": f"0x{calc:08X}",
                "flag": flg,
                "active": active,
                "valid": valid,
                "covers_patch": covers,
            }
        )
    return entries


def analyze_cluster_speaker_patch(cflash: bytes) -> dict[str, Any]:
    """Auto-discover the internal speaker / gong self-test (`event_id = 4` / `0xA00044` `B200041`) in `FPK_E` or `Kombi` CodeFlash / PFlash."""
    if not cflash or len(cflash) < 0x40000:
        raise ValueError(
            tr("core.fpke.speaker_patch_invalid_cflash_size", size=len(cflash) if cflash else 0)
        )
    s_matches = list(_PAT_CLUSTER_SPEAKER_SAMPLE.finditer(cflash))
    if not s_matches:
        raise ValueError(tr("core.fpke.speaker_selftest_signature_not_found"))
    if len(s_matches) > 1:
        raise ValueError(
            tr("core.fpke.speaker_selftest_signature_ambiguous", count=len(s_matches))
        )
    sm = s_matches[0]
    s_off = sm.start()
    br_off = sm.start("br_fail")
    exp_br = b"\xd5\x05" if len(sm.group("pass_tail")) == 6 else b"\xc5\x15"

    win_start = s_off + 0x80
    win_end = min(len(cflash), s_off + 0x280)
    f_matches = list(_PAT_CLUSTER_SPEAKER_FINISH.finditer(cflash, win_start, win_end))
    if len(f_matches) != 1:
        raise ValueError(tr("core.fpke.speaker_finish_signature_not_found"))
    fm = f_matches[0]
    f_off = fm.start()
    bnl_off = fm.start("bnl_fail")
    bne_off = fm.start("bne_relatch")
    set_off = fm.start("set_body")
    ev4_off = fm.end() - 4
    exp_bnl = _encode_v850_bcond16(set_off - bnl_off, 0x9)
    exp_bne = _encode_v850_bcond16(ev4_off - bne_off, 0xA)

    cur_br = bytes(cflash[br_off : br_off + 2])
    cur_bnl = bytes(cflash[bnl_off : bnl_off + 2])
    cur_bne = bytes(cflash[bne_off : bne_off + 2])
    if (cur_br, cur_bnl, cur_bne) == (exp_br, exp_bnl, exp_bne):
        state = "stock"
    elif (cur_br, cur_bnl, cur_bne) == (b"\x00\x00", b"\x00\x00", b"\x00\x00"):
        state = "speaker_disabled"
    else:
        state = "custom"

    lo_neg = struct.unpack("<h", sm.group("lo"))[0]
    span_neg = struct.unpack("<h", sm.group("span"))[0]
    adc_low = -lo_neg
    adc_high = adc_low + (-span_neg - 1)

    patch_offs = (br_off, bnl_off, bne_off)
    mchk = _scan_cluster_memcheck_entries(cflash, patch_offs)
    covering = [e for e in mchk if e["covers_patch"]]
    covering_active = [e for e in covering if e["active"]]
    covering_valid = all(e["valid"] for e in covering) and (bool(covering) or len(cflash) < 0x180000)

    return {
        "state": state,
        "cflash_size": len(cflash),
        "sample_func_offset_int": s_off,
        "sample_func_offset": f"0x{s_off:06X}",
        "finish_func_offset_int": f_off,
        "finish_func_offset": f"0x{f_off:06X}",
        "adc_window": (adc_low, adc_high),
        "patch_offsets_int": patch_offs,
        "patch_offsets": [f"0x{o:06X}" for o in patch_offs],
        "current_bytes_hex": [cur_br.hex().upper(), cur_bnl.hex().upper(), cur_bne.hex().upper()],
        "stock_bytes_hex": [exp_br.hex().upper(), exp_bnl.hex().upper(), exp_bne.hex().upper()],
        "stock_bytes": (exp_br, exp_bnl, exp_bne),
        "memcheck_covering_entries": covering,
        "memcheck_active_covering_count": len(covering_active),
        "memcheck_covering_valid": covering_valid,
        "sha256": hashlib.sha256(cflash).hexdigest(),
    }


def apply_cluster_speaker_patch(
    cflash: bytes,
    *,
    restore_stock: bool = False,
) -> tuple[bytes, dict[str, Any]]:
    """Disable (or restore) the cluster internal speaker self-test (`0xA00044` `B200041`) and recalculate `.MemCheckCrcTblApp` CRC-32."""
    before = analyze_cluster_speaker_patch(cflash)
    if before["state"] == "custom":
        raise ValueError(
            tr(
                "core.fpke.speaker_patch_custom_bytes_refused",
                offsets=", ".join(before["patch_offsets"]),
            )
        )
    if len(cflash) >= 0x180000 and not before["memcheck_covering_entries"]:
        raise RuntimeError(tr("core.fpke.speaker_patch_memcheck_entry_missing"))
    if any(e["active"] and not e["valid"] for e in before["memcheck_covering_entries"]):
        bad = next(e for e in before["memcheck_covering_entries"] if e["active"] and not e["valid"])
        raise ValueError(
            tr(
                "core.fpke.speaker_patch_existing_crc_invalid",
                crc_offset=bad["crc_offset"],
                stored_crc=bad["stored_crc"],
                calculated_crc=bad["calculated_crc"],
            )
        )

    out = bytearray(cflash)
    patch_offs = before["patch_offsets_int"]
    replacements = before["stock_bytes"] if restore_stock else (b"\x00\x00", b"\x00\x00", b"\x00\x00")
    for off, repl in zip(patch_offs, replacements, strict=True):
        out[off : off + 2] = repl

    for entry in before["memcheck_covering_entries"]:
        if not entry["active"]:
            continue
        s1 = int(entry["start_int"])
        ln = int(entry["length_int"])
        new_crc = fpke_crc32_app(bytes(out[s1 : s1 + ln]))
        struct.pack_into("<I", out, int(entry["crc_offset_int"]), new_crc)

    out_bytes = bytes(out)
    after = analyze_cluster_speaker_patch(out_bytes)
    exp_state = "stock" if restore_stock else "speaker_disabled"
    if after["state"] != exp_state or not after["memcheck_covering_valid"]:
        raise RuntimeError(tr("core.fpke.speaker_patch_post_verify_failed"))
    return out_bytes, after


analyze_fpke_cflash_speaker = analyze_cluster_speaker_patch
apply_fpke_cflash_speaker_patch = apply_cluster_speaker_patch
