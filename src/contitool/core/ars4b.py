"""Continental ARS4B ACC radar (2Q0 907 572 xx) offline core: constants, keys, image and state parsing.

Hardware & firmware references:
  - 2Q0 907 572 AA (SW X390) and 2Q0 907 572 K (SW 0231): NXP S32R274, PowerPC e200 VLE, big-endian.
  - CFlash 2 MiB @ 0x00F80000 (application 0x00FC0000..0x0117FFFF), DFlash 64 KiB @ 0x00800000,
    SRAM @ 0x40000000.
  - Diagnostics: UDS ISO-TP 0x757 -> 0x7C1 (Extended CAN, J533 RSCAN0 channel 2).
  - Calibration / memory: ASAM XCP on CAN 0x1BFEBA00 -> 0x1BFEBA01 (29-bit Extended ID).
  - Component protection (KS): 0x17FC0157 -> 0x17FE0157, status 0x17FE0257.

Every address below was measured on a physical 2Q0 907 572 AA (SW X390) unit; the K/0231 values come from
static analysis of the ODX image. Anything not measured is marked as such in the docstring of the item.
"""

from __future__ import annotations

import contextlib
import dataclasses
import hashlib
import io
import json
from pathlib import Path
import re
import struct
import xml.etree.ElementTree as ET
import zipfile
import zlib
from typing import Any

from contitool.i18n import localized, source_pair, source_text, tr

# ── CAN & UDS Identifiers ───────────────────────────────────────────────────
ARS4B_UDS_TX_ID = 0x757
ARS4B_UDS_RX_ID = 0x7C1
ARS4B_UDS_FUNC_ID = 0x7DF
ARS4B_KS_RX_ID = 0x17FC0157
ARS4B_KS_TX_ID = 0x17FE0157
ARS4B_KS_STATUS_ID = 0x17FE0257
ARS4B_XCP_TX_ID = 0x1BFEBA00
ARS4B_XCP_RX_ID = 0x1BFEBA01

# ── Security Access ─────────────────────────────────────────────────────────
# Application UDS 27 03/04 (level 3): key = seed + 0x4E87, one immediate constant in the handler
# (0x0106E862 in the K/0231 image). Measured on AA/X390 with several seeds.
ARS4B_LOGIN_ADDEND = 0x4E87
# Bootloader UDS 27 11/12: the standard VAG SA2 script, interpreted by the VFBL VM.
ARS4B_VFBL_SA2_BYTECODE = bytes.fromhex("6807824a06930e52540d814a058754696d53494c")
# VFBL XCP UNLOCK (resource 0x01 DOWNLOAD): seed is a RAM word at 0x4000884C, key is the T3 transform.
ARS4B_XCP_SEED_ADDR = 0x4000884C

# ── Memory Map ──────────────────────────────────────────────────────────────
ARS4B_CFLASH_BASE = 0x00F80000
ARS4B_CFLASH_SIZE = 0x00200000
ARS4B_APP_BASE = 0x00FC0000
ARS4B_APP_HEADER = 0x01000000
ARS4B_APP_GRM_RECORD = 0x01000010
ARS4B_APP_DESCRIPTOR = 0x0100001C
ARS4B_APP_CRC_FIELD = 0x0100002C
ARS4B_DFLASH_ADDR = 0x00800000
ARS4B_DFLASH_SIZE = 0x00010000  # 64 KiB readable DataFlash window on S32R274 (0x00800000..0x0080FFFF)
ARS4B_DFLASH_MAX_DUMP_SIZE = 0x00020000
ARS4B_VFBL_BASE = 0x00FA0000
ARS4B_VFBL_SIZE = 0x00020000
ARS4B_BRES_BASE = 0x00F98000
ARS4B_BRES_SIZE = 0x00003D00
ARS4B_HW_DATASET_ADDR = 0x00F9D3B8  # Individual radar Production/HW Dataset in CFlash (between BRES and VFBL)
ARS4B_HW_DATASET_SIZE = 0x00000068  # Covers FAZIT (+0x00), HW PN (+0x17), K_NVM (+0x25), default slots (+0x35..+0x65)
ARS4B_FEE_CLUSTER0_ADDR = 0x00808000  # AUTOSAR FEE cluster 0 (32 KiB)
ARS4B_FEE_CLUSTER1_ADDR = 0x00810000  # AUTOSAR FEE cluster 1 (32 KiB)
ARS4B_FEE_CLUSTER_SIZE = 0x00008000
ARS4B_FEE_BLOCK_GFA = 0x0023  # NvM Block 35 (Slot 3 = GFA, 16 B AES-128-ECB(K_NVM) + 2 B CRC-16)
ARS4B_FEE_BLOCK_IKA = 0x0024  # NvM Block 36 (Slot 0 = IKA, 16 B AES-128-ECB(K_NVM) + 2 B CRC-16)
ARS4B_FEE_BLOCK_KS_META = 0x0026  # NvM Block 38 (Slot 2 = KS_META, 16 B AES-128-ECB(K_NVM) + 2 B CRC-16)
ARS4B_SRAM_ADDR = 0x40000000

# ── RAM cells (measured on AA/X390) ─────────────────────────────────────────
ARS4B_RAM_AUX = 0x4015506C  # 16 B, AES-128-ECB(IKA, ARS4B_IKA_CHECK_PLAINTEXT)
ARS4B_RAM_IKA = 0x4015508C  # 16 B, component protection individual key
ARS4B_RAM_IKA_INV = 0x4015509C  # 16 B, bitwise complement ~IKA
ARS4B_RAM_GFA = 0x4015507C  # 16 B, group key
ARS4B_VIRGIN_IKA = bytes.fromhex("12cd2c891c9b3e92ee36fe7691aee244")  # Shared VAG factory Virgin radar IKA
ARS4B_IKA_CHECK_PLAINTEXT = bytes.fromhex("56765434256789afdbca987523465fba")
ARS4B_VIRGIN_IKA_CHECK_CT = bytes.fromhex("fb1691ce6b50ca63a0fa86836c0fd11f")
ARS4B_RAM_KS_META = 0x40155048  # 16 B; CP counter at +0x0E..+0x0F (u16 BE)
ARS4B_RAM_CP_MIRROR = 0x40154FF2  # u16 BE, what CP_IsActive compares
ARS4B_RAM_CP_TIMER = 0x40154FF8  # u32, 0x7530 on the first cycle
ARS4B_RAM_CP_FROZEN = 0x40154FFD  # 1 = timer does not count down
ARS4B_RAM_CP_ACTION = 0x40155000  # current CP action pointer (CP_Init: 0x0106A8B4)
ARS4B_RAM_CP_ACTION2 = 0x40155004  # second action pointer (CP_Init: 0x0106AC7E)
ARS4B_RAM_CP_STATE = 0x4015500B  # state byte
ARS4B_RAM_CP_BLOCK = 0x40154FF0  # 16 B window covering mirror, timer, flags, pointers
ARS4B_RAM_SWAP_TABLE = 0x401556F8  # 4 entries x 16 B, variant level byte at +3
ARS4B_RAM_SWAP_STATE = 0x40155320  # 32 B: licensed flags, levels, init pointer
ARS4B_RAM_NVM_JOB = 0x400076A4  # NvM job structure base
ARS4B_RAM_NVM_BUFFER = 0x5080FCF8  # NvM data buffer (69 B for block 14)
ARS4B_RAM_ERASE_CACHE = 0x40005B48  # VFBL "already erased" cache, read bytewise by the erase gate

# ── DIDs ────────────────────────────────────────────────────────────────────
ARS4B_DID_XCP_GATE = 0x51CC  # 2E 51CC 01 -> NvM block 2 = 0xDCBA + XCP on
ARS4B_DID_IKA = 0x00BE
ARS4B_DID_GFA = 0x00BD
ARS4B_DID_SWAP_FSID_LIST = 0x3C00  # 22 3C00 -> up to 4 x <fsid:4B, status:1B> (0xFF = licensed)
ARS4B_DID_SWAP_VCRN = 0x3C0A  # 22 3C0A -> 5-byte Individualization Characteristic (VCRN)

# ── NvM block 2 (XCP startup gate) & block 6 (application launch gate) ──────
ARS4B_NVM2_XCP_GATE_BLOCK = 4  # FEE block_id 0x0004 -> vfbl_table[1] (18 B = 0x0012, no CRC)
ARS4B_NVM2_XCP_GATE_PAYLOAD = b"\xdc\xba" + bytes(16)
ARS4B_NVM6_VALID = (0xAAFFAFFE, 0xCCFFCFFE)
ARS4B_NVM6_INVALID = 0x33003001

# ── Component protection ────────────────────────────────────────────────────
ARS4B_CP_ACTIVE_THRESHOLD = 0x1E  # CP is "active" while the counter is above 30
ARS4B_CP_META_GATE_BYTE = 0x0C  # KS_META[0x0C] bit 1 gates DID 0x51CC
ARS4B_CP_META_GATE_MASK = 0x02
# CP fault codes the application reports over UDS 19 02 FF. The table in `core/dtc_ars4b.py` maps
# 0xD10000 -> U110000 (no basic setting), 0xEA6100 -> U110100 (CP active) and 0xD20000 -> U111400 (GFA key);
# 0xD01100 / 0xD01000 were observed on an earlier build and are kept so that build is still classified.
ARS4B_CP_DTC_CODES: frozenset[int] = frozenset({0xD10000, 0xEA6100, 0xD20000, 0xD01100, 0xD01000})


def app_security_key(seed: int) -> int:
    """UDS `27 04` key for the application level 3: `seed + 0x4E87` modulo 2^32."""
    return (int(seed) + ARS4B_LOGIN_ADDEND) & 0xFFFFFFFF


def vfbl_xcp_key(seed: int) -> int:
    """XCP `UNLOCK` key (resource 0x01) used by the VFBL slave: the T3 transform."""
    return (((int(seed) << 1) + 3) | 0x01100110) & 0xFFFFFFFF


def ars4b_nvm_job_fields(base: int = ARS4B_RAM_NVM_JOB) -> dict[str, int]:
    """Return AUTOSAR `Fee` workspace field addresses relative to `base` (`0x400076A4` on VFBL 0220/0380/0383)."""
    b = int(base)
    return {
        "buffer": b + 0x88,
        "length": b + 0x8C,
        "block": b + 0x8E,
        "offset": b + 0x90,
        "type": b + 0x92,
        "state": b + 0x9B,
        "result": b + 0x9C,
        "flags": b + 0xAE,
    }


def resolve_ars4b_vfbl_ram_layout(vfbl_code: bytes | bytearray | memoryview) -> dict[str, int | None]:
    """Extract `nvm_job_base` (`Fee_Global`) and `erase_cache_addr` from PowerPC VLE VFBL code bytes.

    Older 2016 VFBL builds (e.g. `2Q0907572E` HW `H01` / SW `X150`) have a slightly shifted `.bss` layout
    in SRAM (`0x40000000..0x4001FFFF`) compared to `0220` / `0380` / `0383`. Scanning the VFBL `Fee` and
    erase-gate routines in CodeFlash (`0x00FA0000..0x00FBFFFF`) recovers the exact runtime SRAM addresses.
    """
    raw = bytes(vfbl_code)
    nvm_job_base: int | None = None
    erase_cache_addr: int | None = None

    # 1a. Primary VLE match in Fee_Write / Fee_Invalidate:
    #     e_lis rD, 0x4000|0x4001; e_add16i rD, rD, simm16; e_lbz r0, 0xAE(rD); e_stw rS, 0x88(rD)
    n = len(raw)
    for off in range(0, max(0, n - 15), 2):
        w0 = (raw[off] << 8) | raw[off + 1]
        if (w0 & 0xFC1F) != 0x7008:
            continue
        w1 = (raw[off + 2] << 8) | raw[off + 3]
        if w1 not in (0xE000, 0xE001, 0xE002):
            continue
        reg = (w0 >> 5) & 0x1F
        hi_adj = w1 & 0x03
        w2 = (raw[off + 4] << 8) | raw[off + 5]
        if w2 != (0x1C00 | (reg << 5) | reg):
            continue
        simm = struct.unpack_from(">h", raw, off + 6)[0]
        addr = (((0x4000 + hi_adj) << 16) + simm) & 0xFFFFFFFF
        w4 = (raw[off + 8] << 8) | raw[off + 9]
        w5 = (raw[off + 10] << 8) | raw[off + 11]
        if nvm_job_base is None and w4 == (0x3000 | reg) and w5 == 0x00AE:
            w7 = (raw[off + 14] << 8) | raw[off + 15]
            if w7 == 0x0088 and 0x40000000 <= addr < 0x40020000:
                nvm_job_base = addr
        if erase_cache_addr is None:
            lbzx = struct.unpack_from(">I", raw, off + 8)[0]
            if (lbzx & 0xFFFF07FF) == (0x7C0000AE | (reg << 16)) and raw[off + 12 : off + 14] in (b"\x2a\x10", b"\x2a\x00"):
                if 0x40000000 <= addr < 0x40020000:
                    erase_cache_addr = addr

    # 1b. Secondary VLE match via consecutive AUTOSAR Fee_GetStatus (+0x9B) & Fee_GetJobResult (+0x9C) getters:
    #     e_lis r3, 0x4000..0x4002; e_lbz r3, state(r3); se_blr; [se_illegal]; e_lis r3, ...; e_lbz r3, state+1(r3); se_blr
    if nvm_job_base is None:
        for m in re.finditer(
            rb"\x70\x68\xe0([\x00-\x02])\x30\x63(..)\x00\x04(?:\x00\x00)?\x70\x68\xe0([\x00-\x02])\x30\x63(..)\x00\x04",
            raw,
            re.DOTALL,
        ):
            a1 = (((0x4000 + m.group(1)[0]) << 16) + struct.unpack(">h", m.group(2))[0]) & 0xFFFFFFFF
            a2 = (((0x4000 + m.group(3)[0]) << 16) + struct.unpack(">h", m.group(4))[0]) & 0xFFFFFFFF
            if a2 == a1 + 1 and b"\x00\xae" in raw[max(0, m.start() - 96) : m.start()]:
                cand = a1 - 0x9B
                if 0x40000000 <= cand < 0x40020000:
                    nvm_job_base = cand
                    break

    return {
        "nvm_job_base": nvm_job_base,
        "erase_cache_addr": erase_cache_addr,
    }


def block_crc32(image: bytes | bytearray | memoryview, crc_offset: int) -> int:
    """CRC-32 of a flash block image with its own 4-byte CRC field cut out.

    The descriptor (magic `aa 5a a5 55`, base, end, polynomial `0x04C11DB7`, CRC, `54 45 a5 5a`) stores an
    IEEE CRC-32 over the whole block with the CRC field removed. Verified on four images: application
    AA `0x5C454FC3`, VFBL `0x42FDEEE5`, DFlash `0xADECB679`, application K/0231 `0xD4D4CCBC`.
    """
    mv = memoryview(image)
    return zlib.crc32(bytes(mv[:crc_offset]) + bytes(mv[crc_offset + 4 :])) & 0xFFFFFFFF


def verify_block_crc(image: bytes | bytearray | memoryview, crc_offset: int) -> tuple[int, int]:
    """Return `(stored, calculated)` CRC-32 of a block image."""
    mv = memoryview(image)
    stored = int.from_bytes(bytes(mv[crc_offset : crc_offset + 4]), "big")
    return stored, block_crc32(mv, crc_offset)


def nvm6_is_valid(word: int) -> bool:
    """True when the first word of NvM block 6 passes the VFBL launch gate `0x00FACAA0()`."""
    return (int(word) & 0xFFFFFFFF) in ARS4B_NVM6_VALID


@dataclasses.dataclass(frozen=True)
class SwapEntry:
    """One 16-byte row of the SWaP/FEC variant table at `0x401556F8`."""

    index: int
    key: bytes  # first three bytes, matched by 0x010EAF86
    level: int  # byte +3: the variant level actually in force
    licensed: bool  # byte +8: 0xFF licensed, 0xB0 not licensed
    raw: bytes


def parse_swap_table(blob: bytes | bytearray | memoryview) -> list[SwapEntry]:
    """Parse the 64-byte SWaP table (`4 x 16 B`) read from RAM.

    An all-`0xFF` row is an unused slot and is returned with `level = 0` and `licensed = False`.
    """
    mv = memoryview(blob)
    if len(mv) < 64:
        raise ValueError(tr("core.ars4b.swap_table_must_be_64_bytes_long"))
    out: list[SwapEntry] = []
    for i in range(4):
        row = bytes(mv[i * 16 : (i + 1) * 16])
        if row == b"\xff" * 16:
            out.append(SwapEntry(index=i, key=b"", level=0, licensed=False, raw=row))
            continue
        out.append(
            SwapEntry(
                index=i,
                key=row[:3],
                level=row[3],
                licensed=row[8] == 0xFF,
                raw=row,
            )
        )
    return out


# ── Human-readable MQB 4-group SWaP / FeC model (1000900x .. 1000930x) ──────
ARS4B_DEFAULT_SWAP_GROUPS: tuple[int, int, int, int] = (8, 3, 5, 7)

ARS4B_SWAP_GROUPS: tuple[dict[str, Any], ...] = (
    {
        "group_index": 0,
        "base_fsid": 0x10009000,
        "title_ru": source_text("labels.core.ars4b.group_0_base_package_acc_front_assist", "ru"),
        "title_en": source_text("labels.core.ars4b.group_0_base_package_acc_front_assist", "en"),
        "variants": {
            0: (0x00000000, *source_pair("labels.core.ars4b.disabled_no_acc")),
            1: (0x10009001, *source_pair("labels.core.ars4b.10009001_acc_low_160_km_h_basis")),
            2: (0x10009002, *source_pair("labels.core.ars4b.10009002_acc_low_160_km_h_follow")),
            3: (0x10009003, *source_pair("labels.core.ars4b.10009003_acc_low_160_km_h_stop")),
            4: (0x10009004, *source_pair("labels.core.ars4b.10009004_front_assist_cityanb_only_no_acc")),
            5: (0x10009005, *source_pair("labels.core.ars4b.10009005_cityanb_only_no_acc")),
            6: (0x10009006, *source_pair("labels.core.ars4b.10009006_acc_high_210_km_h_basis")),
            7: (0x10009007, *source_pair("labels.core.ars4b.10009007_acc_high_210_km_h_follow")),
            8: (0x10009008, *source_pair("labels.core.ars4b.10009008_acc_high_210_km_h_stop")),
        },
    },
    {
        "group_index": 1,
        "base_fsid": 0x10009100,
        "title_ru": source_text("labels.core.ars4b.group_1_acc_extensions_pacc_traffic_jam", "ru"),
        "title_en": source_text("labels.core.ars4b.group_1_acc_extensions_pacc_traffic_jam", "en"),
        "variants": {
            0: (0x00000000, *source_pair("labels.core.ars4b.disabled_cars_without_mib_navigation")),
            1: (0x10009101, *source_pair("labels.core.ars4b.10009101_predictive_acc_pacc")),
            2: (0x10009102, *source_pair("labels.core.ars4b.10009102_traffic_jam_assist_stauassistent_tja")),
            3: (0x10009103, *source_pair(
                "labels.core.ars4b.10009103_pacc_traffic_jam_assist_stauassistent_tja",
            )),
        },
    },
    {
        "group_index": 2,
        "base_fsid": 0x10009200,
        "title_ru": source_text("labels.core.ars4b.group_2_front_assist_pedestrian_cyclist_protection", "ru"),
        "title_en": source_text("labels.core.ars4b.group_2_front_assist_pedestrian_cyclist_protection", "en"),
        "variants": {
            0: (0x00000000, *source_pair("labels.core.ars4b.disabled")),
            1: (0x10009201, *source_pair("labels.core.ars4b.10009201_awv_1_2_warning_only")),
            2: (0x10009202, *source_pair("labels.core.ars4b.10009202_awv_1_2_warning_braking")),
            3: (0x10009203, *source_pair("labels.core.ars4b.10009203_awv_1_2_3_no_pedestrian")),
            4: (0x10009204, *source_pair("labels.core.ars4b.10009204_awv_1_2_3_pedestrian_protection")),
            5: (0x10009205, *source_pair("labels.core.ars4b.10009205_awv_1_2_3_pedestrian_vfgs")),
        },
    },
    {
        "group_index": 3,
        "base_fsid": 0x10009300,
        "title_ru": source_text("labels.core.ars4b.group_3_awv_extensions_emergency_turn_oncoming", "ru"),
        "title_en": source_text("labels.core.ars4b.group_3_awv_extensions_emergency_turn_oncoming", "en"),
        "variants": {
            0: (0x00000000, *source_pair("labels.core.ars4b.disabled")),
            1: (0x10009301, *source_pair("labels.radar.variant_10009301")),
            2: (0x10009302, *source_pair("labels.core.ars4b.10009302_turn_off_assist_abbiegeassistent")),
            3: (0x10009303, *source_pair(
                "labels.core.ars4b.10009303_oncoming_vehicle_braking_awv_gegenverkehr",
            )),
            4: (0x10009304, *source_pair("labels.radar.variant_10009304")),
            5: (0x10009305, *source_pair("labels.radar.variant_10009305")),
            6: (0x10009306, *source_pair("labels.radar.variant_10009306")),
            7: (0x10009307, *source_pair("labels.core.ars4b.10009307_emergency_turn_off_oncoming_full")),
        },
    },
)

ARS4B_SWAP_PRESETS: tuple[dict[str, Any], ...] = (
    {
        "id": "full_pacc",
        "groups": (8, 3, 5, 7),
        "title_ru": source_text("labels.core.ars4b.maximum_acc_high_210_stop_go_pacc", "ru"),
        "title_en": source_text("labels.core.ars4b.maximum_acc_high_210_stop_go_pacc", "en"),
    },
    {
        "id": "acc_high_no_pacc",
        "groups": (8, 0, 5, 0),
        "title_ru": source_text("labels.core.ars4b.acc_high_210_stop_go_front_assist", "ru"),
        "title_en": source_text("labels.core.ars4b.acc_high_210_stop_go_front_assist", "en"),
    },
    {
        "id": "acc_high_pacc_emg",
        "groups": (8, 3, 5, 1),
        "title_ru": source_text("labels.core.ars4b.acc_high_210_stop_go_pacc_tja", "ru"),
        "title_en": source_text("labels.core.ars4b.acc_high_210_stop_go_pacc_tja", "en"),
    },
    {
        "id": "acc_high_tja_only",
        "groups": (8, 2, 5, 1),
        "title_ru": source_text("labels.core.ars4b.acc_high_210_stop_go_traffic_jam", "ru"),
        "title_en": source_text("labels.core.ars4b.acc_high_210_stop_go_traffic_jam", "en"),
    },
    {
        "id": "acc_low_pacc",
        "groups": (3, 3, 5, 7),
        "title_ru": source_text("labels.core.ars4b.acc_low_160_stop_go_pacc_tja", "ru"),
        "title_en": source_text("labels.core.ars4b.acc_low_160_stop_go_pacc_tja", "en"),
    },
    {
        "id": "acc_low_no_pacc",
        "groups": (3, 0, 3, 0),
        "title_ru": source_text("labels.core.ars4b.acc_low_160_stop_go_front_assist", "ru"),
        "title_en": source_text("labels.core.ars4b.acc_low_160_stop_go_front_assist", "en"),
    },
    {
        "id": "awv_only",
        "groups": (0, 0, 5, 0),
        "title_ru": source_text("labels.core.ars4b.front_assist_only_awv_pedestrian_cyclist_no", "ru"),
        "title_en": source_text("labels.core.ars4b.front_assist_only_awv_pedestrian_cyclist_no", "en"),
    },
)


def ars4b_fsid_label(fsid: int) -> tuple[str, str]:
    """Return human-readable `(ru, en)` description for a 32-bit VAG FeC / SWaP FS-ID (`0x10009001..0x10009307`)."""
    ru, en = _variant_labels(fsid)
    return _without_code(ru), _without_code(en)


def _without_code(label: str) -> str:
    """Remove the leading display code only after resolving the complete label."""
    return label.split("·", 1)[-1].strip() if "·" in label else label


def _variant_labels(fsid: int) -> tuple[str, str]:
    code = int(fsid) & 0xFFFFFFFF
    for grp in ARS4B_SWAP_GROUPS:
        for _v, (v_fsid, ru_txt, en_txt) in grp["variants"].items():
            if int(v_fsid) == code and code != 0:
                return ru_txt, en_txt
    if code in (0x10009000, 0x10009100, 0x10009200, 0x10009300):
        return source_pair("labels.core.ars4b.feature_disabled")
    return source_pair("common.fec_code", code=f"{code:08X}")


def ars4b_validate_swap_groups(groups: tuple[int, ...] | list[int]) -> tuple[int, int, int, int]:
    """Validate `(g0, g1, g2, g3)` against allowed FeC variant indices in `ARS4B_SWAP_GROUPS`."""
    if len(groups) != 4:
        raise ValueError(tr("core.ars4b.exactly_4_swap_groups_g0_g3_required"))
    norm = tuple(int(v) for v in groups)
    for idx, val in enumerate(norm):
        allowed = ARS4B_SWAP_GROUPS[idx]["variants"]
        if val not in allowed:
            valid_list = ", ".join(str(k) for k in sorted(allowed))
            raise ValueError(
                tr(
                    "core.ars4b.invalid_variant_val_swap_group_idx_allowed",
                    val=val,
                    idx=idx,
                    valid_list=valid_list,
                )
            )
    return (norm[0], norm[1], norm[2], norm[3])


def ars4b_describe_swap_groups(groups: tuple[int, ...] | list[int]) -> list[dict[str, Any]]:
    """Return 4 decoded FeC rows for `(g0, g1, g2, g3)`."""
    g = ars4b_validate_swap_groups(groups)
    rows: list[dict[str, Any]] = []
    for idx, level in enumerate(g):
        meta = ARS4B_SWAP_GROUPS[idx]
        fsid, ru_txt, en_txt = meta["variants"][level]
        rows.append(
            {
                "group": idx,
                "level": level,
                "active": level > 0,
                "fsid": f"0x{fsid:08X}" if fsid else "—",
                "fsid_short": f"{fsid:08X}" if fsid else "—",
                "group_title": localized(meta['title_ru'], meta['title_en']),
                "label": _without_code(localized(ru_txt, en_txt)),
            }
        )
    return rows


def ars4b_describe_swap_entry(entry: SwapEntry | dict[str, Any], fallback_index: int = 0) -> dict[str, Any]:
    """Convert a live RAM `SwapEntry` (or status JSON dict) into a clear FeC code & human-readable label."""
    if isinstance(entry, SwapEntry):
        idx = entry.index
        key_hex = entry.key.hex().upper()
        level = int(entry.level)
        licensed = bool(entry.licensed)
    else:
        idx = int(entry.get("index", fallback_index))
        key_hex = str(entry.get("key") or "").strip().upper()
        level = int(entry.get("level") or 0)
        licensed = bool(entry.get("licensed", False))

    grp_idx = idx if 0 <= idx < 4 else 0
    if len(key_hex) == 6 and key_hex.startswith("10009") and key_hex[5] in "0123":
        grp_idx = int(key_hex[5])
    meta = ARS4B_SWAP_GROUPS[grp_idx]
    base_fsid = int(meta["base_fsid"])
    if len(key_hex) == 6 and key_hex not in ("000000", "FFFFFF"):
        try:
            base_fsid = int(key_hex, 16) << 8
        except ValueError:
            pass
    fsid = (base_fsid | (level & 0xFF)) if (licensed or level > 0) else 0
    if fsid:
        ru_lbl, en_lbl = _variant_labels(fsid)
        code_txt = f"{fsid:08X}"
    else:
        ru_lbl, en_lbl = source_pair("labels.core.ars4b.not_activated")
        code_txt = f"{base_fsid:08X}"[:7] + "x"
    return {
        "index": idx,
        "group": grp_idx,
        "fsid_hex": f"0x{fsid:08X}" if fsid else "—",
        "code": code_txt,
        "level": level,
        "licensed": licensed,
        "group_title": localized(meta['title_ru'], meta['title_en']),
        "label": _without_code(localized(ru_lbl, en_lbl)),
        "status_text": tr("common.active_2") if (licensed and level > 0) else tr("core.ars4b.inactive"),
    }


def parse_uds_swap_3c00(payload: bytes | bytearray | memoryview) -> list[dict[str, Any]]:
    """Parse UDS `22 3C00` (`FS-ID` status list, up to `4 x <fsid:4B, status:1B>`) into a 4-row `swap_table`.

    Verified on `2Q0907572AB` SW `0397` (`0x010EA8B0` + `0x010E80F0`): for each populated slot in
    `0x401556F8` (`row[0..3] != FF FF FF FF`), `DID 0x3C00` emits `row[0..3]` (`fsid`, 4 B BE) followed
    by `row[8]` (`status`, `0xFF` = licensed / valid, `0xB0` or `0x00` = not enabled); when empty it
    emits 5 zero bytes (`00 00 00 00 00`).
    """
    raw = bytes(payload)
    if len(raw) >= 3 and raw[0] == 0x62 and raw[1:3] == b"\x3c\x00":
        raw = raw[3:]
    by_group: dict[int, dict[str, Any]] = {}
    extra_rows: list[dict[str, Any]] = []
    for off in range(0, (len(raw) // 5) * 5, 5):
        rec = raw[off : off + 5]
        fsid = int.from_bytes(rec[:4], "big")
        status = rec[4]
        if fsid in (0x00000000, 0xFFFFFFFF):
            continue
        key_bytes = rec[:3]
        level = rec[3]
        licensed = status == 0xFF
        grp_idx: int | None = None
        if rec[0] == 0x10 and rec[1] == 0x00 and (rec[2] & 0xF0) == 0x90 and (rec[2] & 0x0F) < 4:
            grp_idx = rec[2] & 0x0F
        row = {
            "index": grp_idx if grp_idx is not None else len(by_group) + len(extra_rows),
            "key": key_bytes.hex(),
            "level": int(level),
            "licensed": licensed,
            "uds_status": f"0x{status:02X}",
        }
        if grp_idx is not None and grp_idx not in by_group:
            by_group[grp_idx] = row
        else:
            extra_rows.append(row)

    out: list[dict[str, Any]] = []
    extra_iter = iter(extra_rows)
    for idx in range(4):
        if idx in by_group:
            row = dict(by_group[idx])
            row["index"] = idx
            out.append(row)
        else:
            fallback = next(extra_iter, None)
            if fallback is not None:
                row = dict(fallback)
                row["index"] = idx
                out.append(row)
            else:
                base_prefix = (int(ARS4B_SWAP_GROUPS[idx]["base_fsid"]) >> 8).to_bytes(3, "big").hex()
                out.append(
                    {
                        "index": idx,
                        "key": base_prefix,
                        "level": 0,
                        "licensed": False,
                        "uds_status": "0x00",
                    }
                )
    return out


def ars4b_describe_swap_table(entries: list[SwapEntry] | list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Decode all 4 rows of the ARS4B RAM SWaP table into human-readable FeC entries."""
    if not entries:
        return []
    return [ars4b_describe_swap_entry(item, i) for i, item in enumerate(entries)]


@dataclasses.dataclass(frozen=True)
class CpState:
    """Component protection state read from the `0x40154FF0..0x40154FFF` window."""

    counter: int  # u16 BE mirror at 0x40154FF2
    timer: int  # u32 at 0x40154FF8
    frozen: bool  # 0x40154FFD
    state: int  # 0x4015500B (only present when the full 32-byte window was read)

    @property
    def active(self) -> bool:
        return self.counter > ARS4B_CP_ACTIVE_THRESHOLD


def parse_cp_state(blob: bytes | bytearray | memoryview) -> CpState:
    """Parse the CP window starting at `0x40154FF0` (16 or 32 bytes).

    With the application patched `cp_off` (`CP_Main` -> `se_blr`) the whole window reads as zero while the
    source bytes at `0x40155056/0x40155057` still hold the counter: that combination is the proof that the
    CP machine never runs.
    """
    mv = memoryview(blob)
    if len(mv) < 16:
        raise ValueError(tr("core.ars4b.cp_state_window_needs_least_16_bytes"))
    counter = int.from_bytes(bytes(mv[2:4]), "big")
    timer = int.from_bytes(bytes(mv[8:12]), "big")
    frozen = bool(mv[0x0D])
    state = int(mv[0x1B]) if len(mv) >= 0x1C else 0
    return CpState(counter=counter, timer=timer, frozen=frozen, state=state)


def cp_source_counter(ks_meta: bytes | bytearray | memoryview) -> int:
    """Counter CP would load from `KS_META[0x0E..0x0F]` (RAM `0x40155056`)."""
    mv = memoryview(ks_meta)
    if len(mv) < 16:
        raise ValueError(tr("core.ars4b.ks_meta_must_be_16_bytes_long"))
    return int.from_bytes(bytes(mv[0x0E:0x10]), "big")


def _ident_value(ident: list[dict[str, Any]], did: str) -> str:
    want = did.upper()
    for item in ident or ():
        if str(item.get("did", "")).upper() == want:
            return str(item.get("value", "")).strip()
    return ""


BOSCH_PART_PREFIXES = ("3Q0", "3QF", "5Q0")
CONTINENTAL_PART_PREFIXES = ("2Q0", "5WA", "7N0")


def is_ars4b_ident(ident: list[dict[str, Any]]) -> bool:
    """True when the identification DIDs describe a Continental ARS4B radar rather than a Bosch MRR.

    Continental part numbers start with `2Q0` / `5WA` / `7N0` and the system name (DID `F197`) carries
    `CONTI` or `ARS`; Bosch containers are `3Q0 907 572`, `3QF 907 561` and `5Q0 907 572`.
    """
    pn = re.sub(r"\s+", "", (_ident_value(ident, "F187") or _ident_value(ident, "F191"))).upper()
    if pn.startswith(BOSCH_PART_PREFIXES):
        return False
    if pn.startswith(CONTINENTAL_PART_PREFIXES):
        return True
    system = _ident_value(ident, "F197").upper()
    return ("CONTI" in system) or ("ARS" in system)


def ars4b_support_info(ident: list[dict[str, Any]]) -> dict[str, Any]:
    """Support verdict for a discovered unit, in the shape `can/ecus.py::_apply_slave_support` expects.

    All 14 known `2Q0 907 572` software versions (`0155..0397`, `P380`, `X371..X390`) have pre-verified
    RAM and Code Flash profiles in `ARS4B_SW_PROFILES`; unseen `2Q0 907 572` versions are auto-resolved via
    the `~IKA` RAM invariant and VLE instruction signatures.
    """
    if not is_ars4b_ident(ident):
        return {
            "verified": False,
            "tone": "error",
            "warning": tr("core.ars4b.not_continental_ars4b_radar_2q0_907_572"),
        }
    sw = _ident_value(ident, "F189").upper()
    if sw and sw not in ARS4B_SW_PROFILES:
        return {
            "verified": True,
            "tone": "info",
            "warning": tr(
                "core.ars4b.continental_2q0_radar_sw_sw_version_not",
                sw=sw,
                items=', '.join(ARS4B_SW_PROFILES),
            ),
        }
    return {"verified": True, "tone": "info", "warning": None}


# ── Block descriptor ────────────────────────────────────────────────────────
ARS4B_APP_DESCRIPTOR_OFFSET = 0x04001C  # VA 0x0100001C inside an image based at 0x00FC0000
ARS4B_DESCRIPTOR_MARKER = 0xAA5AA555
ARS4B_DESCRIPTOR_TAIL = 0x5445A55A


@dataclasses.dataclass(frozen=True)
class BlockDescriptor:
    """Integrity descriptor stored in every flash block of this platform."""

    marker: int
    base: int
    end: int
    polynomial: int
    crc: int
    tail: int

    @property
    def length(self) -> int:
        """Byte length of the region the descriptor covers."""
        return self.end - self.base + 1

    @property
    def valid(self) -> bool:
        return self.marker == ARS4B_DESCRIPTOR_MARKER and self.tail == ARS4B_DESCRIPTOR_TAIL


def parse_descriptor(image: bytes | bytearray | memoryview, *, offset: int = ARS4B_APP_DESCRIPTOR_OFFSET) -> BlockDescriptor:
    """Read the descriptor at `0x0100001C` (`aa 5a a5 55 | base | end | poly | CRC | 54 45 a5 5a`)."""
    mv = memoryview(image)
    off = int(offset)
    if len(mv) < off + 24:
        raise ValueError(tr("core.ars4b.image_too_short_descriptor"))
    marker, base, end, polynomial, crc, tail = struct.unpack_from(">IIIIII", mv, off)
    return BlockDescriptor(marker=marker, base=base, end=end, polynomial=polynomial, crc=crc, tail=tail)


ARS4B_GRMSTRM_MAGIC = b"GRMSTRM\x00"


def is_ars4b_dflash_bytes(raw: bytes | bytearray | memoryview) -> bool:
    """True when `raw` matches an ARS4B DataFlash dump (`32,728..131,072` B starting with `GRMSTRM\\0`)."""
    mv = memoryview(raw)
    if not (32_728 <= len(mv) <= ARS4B_DFLASH_MAX_DUMP_SIZE):
        return False
    if bytes(mv[:8]) != ARS4B_GRMSTRM_MAGIC:
        return False
    if b"ARS410" in bytes(mv[:0x100]):
        return True
    try:
        desc = parse_descriptor(mv, offset=0x0C)
    except ValueError:
        return False
    return desc.valid and desc.base == ARS4B_DFLASH_ADDR


def is_ars4b_app_bytes(raw: bytes | bytearray | memoryview) -> bool:
    """True when `raw` matches an ARS4B application image (`GRMSTRM\\0` at `+0x40010` and valid descriptor @ `0x00FC0000`)."""
    mv = memoryview(raw)
    if len(mv) < 0x40060:
        return False
    if bytes(mv[0x40010:0x40018]) != ARS4B_GRMSTRM_MAGIC:
        return False
    try:
        desc = parse_descriptor(mv)
    except ValueError:
        return False
    return desc.valid and desc.base == ARS4B_APP_BASE


# ── Bootloader SecurityAccess (SA2 script VM, UDS 27 11/12) ────────────────
def vfbl_sa2_key(seed: int, program: bytes = ARS4B_VFBL_SA2_BYTECODE) -> int:
    """Run the VAG SA2 bytecode of the VFBL and return the `27 12` key.

    The VFBL interprets the script itself; the host only has to replay it. Verified against the
    physical AA/X390 unit: `27 11` seed, `27 12` key, positive answer `67 12`.
    """
    value = int(seed) & 0xFFFFFFFF
    carry = 0
    pc = 0
    loop_start = 0
    count = 0
    for _ in range(1000):
        op = program[pc]
        pc += 1
        if op == 0x81:  # rotate left
            carry = value >> 31
            value = ((value << 1) | carry) & 0xFFFFFFFF
        elif op == 0x82:  # rotate right
            carry = value & 1
            value = (value >> 1) | (carry << 31)
        elif op == 0x68:  # loop header: <count>
            count = program[pc]
            pc += 1
            loop_start = pc
        elif op == 0x49:  # loop back while count > 1
            if count:
                count -= 1
                if count:
                    pc = loop_start
        elif op == 0x4A:  # skip <displacement> when carry is clear
            displacement = program[pc]
            pc += 1
            if carry == 0:
                pc += displacement
        elif op in (0x87, 0x93):  # XOR / ADD 32-bit immediate
            operand = int.from_bytes(program[pc : pc + 4], "big")
            pc += 4
            if op == 0x87:
                value ^= operand
                carry = 0
            else:
                result = value + operand
                value = result & 0xFFFFFFFF
                carry = int(result > 0xFFFFFFFF)
        elif op == 0x4C:  # return
            return value
        else:
            raise ValueError(
                tr("core.ars4b.invalid_sa2_opcode_op_offset_pc", op=f'{op:#x}', pc=f'{pc - 1:#x}')
            )
    raise ValueError(tr("core.ars4b.sa2_instruction_limit_exceeded"))


# ── Component protection key containers (UDS 2E 00BE / 2E 00BD) ────────────
# The ARS4B container is the VW CP container with a `00 00` trailer for BOTH DIDs. Measured on the
# emulator with the K/0231 image: trailer `80 00` on 00BE is rejected with NRC 0x31, a 32-byte body
# without a trailer is rejected with NRC 0x13, `00 00` is accepted. Not yet written on a physical unit.
ARS4B_CP_CONTAINER_TAIL = b"\x00\x00"


def build_cp_key_container(current_ika_16b: bytes, new_key_16b: bytes) -> bytes:
    """Build the 34-byte `2E 00BE` / `2E 00BD` container: AES-128-ECB under the current IKA, both
    halves reversed, plus the `00 00` trailer."""
    from contitool.core.bcm import bcm_aes128_ecb_encrypt

    if len(current_ika_16b) != 16:
        raise ValueError(tr("core.ars4b.current_ika_must_be_16_bytes"))
    if len(new_key_16b) != 16:
        raise ValueError(tr("core.ars4b.new_key_must_be_16_bytes"))
    inverted = bytes(b ^ 0xFF for b in new_key_16b)
    c1 = bcm_aes128_ecb_encrypt(current_ika_16b, new_key_16b)[::-1]
    c2 = bcm_aes128_ecb_encrypt(current_ika_16b, inverted)[::-1]
    return c1 + c2 + ARS4B_CP_CONTAINER_TAIL


def unpack_cp_key_container(current_ika_16b: bytes, container_34b: bytes) -> dict[str, Any]:
    """Decrypt a container and report whether its two halves are complementary."""
    from contitool.core.bcm import bcm_aes128_ecb_decrypt

    if len(container_34b) != 34:
        raise ValueError(tr("core.ars4b.cp_container_must_be_34_bytes"))
    plain1 = bcm_aes128_ecb_decrypt(current_ika_16b, bytes(container_34b[:16])[::-1])
    plain2 = bcm_aes128_ecb_decrypt(current_ika_16b, bytes(container_34b[16:32])[::-1])
    return {
        "new_key_hex": plain1.hex(),
        "complement_hex": plain2.hex(),
        "trailer_hex": bytes(container_34b[32:34]).hex(),
        "valid_complement": plain2 == bytes(b ^ 0xFF for b in plain1),
    }


def verify_ram_ika_invariant(
    ika_16b: bytes,
    *,
    aux_16b: bytes | None = None,
    ika_inv_16b: bytes | None = None,
) -> dict[str, Any]:
    """Verify the ARS4B RAM IKA cryptographic invariants (`~IKA` at `0x4015509C` and `AUX` AES check at `0x4015506C`).

    In virgin factory state before any `00BD` write, `inv_ok` is True while `aux_ok` may be False, so
    `ram_layout_valid` tracks `bool(inv_ok)` when `ika_inv_16b` is supplied (falling back to `bool(aux_ok)`).
    On older software (`K/0231`, `H/0155`, etc.) where `0x4015508C` is not the CP key table, `inv_ok` is False.
    """
    from contitool.core.bcm import bcm_aes128_ecb_encrypt

    ika = bytes(ika_16b)
    if len(ika) != 16:
        raise ValueError(tr("core.ars4b.ika_must_be_16_bytes"))
    if aux_16b is not None and len(aux_16b) != 16:
        raise ValueError(tr("core.ars4b.aux_block_must_be_16_bytes"))
    if ika_inv_16b is not None and len(ika_inv_16b) != 16:
        raise ValueError(tr("core.ars4b.ika_block_must_be_16_bytes"))

    expected_inv = bytes(b ^ 0xFF for b in ika)
    expected_aux = bcm_aes128_ecb_encrypt(ika, ARS4B_IKA_CHECK_PLAINTEXT)
    inv_ok: bool | None = (bytes(ika_inv_16b) == expected_inv) if ika_inv_16b is not None else None
    aux_ok: bool | None = (bytes(aux_16b) == expected_aux) if aux_16b is not None else None
    verified = (inv_ok is not False) and (aux_ok is not False) and (ika_inv_16b is not None or aux_16b is not None)
    ram_layout_valid = bool(inv_ok) if inv_ok is not None else bool(aux_ok)
    return {
        "inv_ok": inv_ok,
        "aux_ok": aux_ok,
        "verified": verified,
        "ram_layout_valid": ram_layout_valid,
        "expected_inv_hex": expected_inv.hex(),
        "expected_aux_hex": expected_aux.hex(),
    }


# ── Multi-version application profiles & VLE signature layout resolver ───────
@dataclasses.dataclass(frozen=True)
class PatchSite:
    """One instruction-level change of the verified `cp_off` + `swap` patch."""

    va: int
    stock: bytes
    patched: bytes
    what: str


ARS4B_APP_CRC_FIELD_OFFSET = 0x04002C  # VA 0x0100002C inside an image based at 0x00FC0000
ARS4B_APP_COMPENSATION_OFFSET = 0x0402B8  # VA 0x010002B8, an erased (0xFFFFFFFF) field in the header

_ARS4B_STUB_STOCK_GEN1 = bytes.fromhex("182106f00080d5011881800879fffcd700d32a13e2034803e809c201")
_ARS4B_STUB_STOCK_GEN2 = bytes.fromhex("182106f00080d5011881800879fffd0b00d32a13e2034803e809c201")


def _encode_vle_e_lis(reg: int, hi16: int) -> bytes:
    """Encode 32-bit PowerPC VLE `e_lis rD, imm16`."""
    h = int(hi16) & 0xFFFF
    word = 0x7000E000 | ((int(reg) & 0x1F) << 21) | (((h >> 11) & 0x1F) << 16) | (h & 0x7FF)
    return word.to_bytes(4, "big")


def _encode_vle_e_li(reg: int, imm11: int) -> bytes:
    """Encode 32-bit PowerPC VLE `e_li rD, uimm11` (`0..2047`)."""
    word = (0x1C << 26) | ((int(reg) & 0x1F) << 21) | (int(imm11) & 0x7FF)
    return word.to_bytes(4, "big")


def _encode_vle_e_add16i(rt: int, ra: int, lo16: int) -> bytes:
    """Encode 32-bit PowerPC VLE `e_add16i rT, rA, simm16`."""
    word = 0x1C000000 | ((int(rt) & 0x1F) << 21) | ((int(ra) & 0x1F) << 16) | (int(lo16) & 0xFFFF)
    return word.to_bytes(4, "big")


def _encode_vle_e_lbz(rt: int, ra: int, disp16: int) -> bytes:
    """Encode 32-bit PowerPC VLE `e_lbz rT, d16(rA)`."""
    word = (0x0C << 26) | ((int(rt) & 0x1F) << 21) | ((int(ra) & 0x1F) << 16) | (int(disp16) & 0xFFFF)
    return word.to_bytes(4, "big")


def _encode_vle_se_blr() -> bytes:
    return (4).to_bytes(2, "big")


def _encode_vle_se_nop() -> bytes:
    return (0x44 << 8).to_bytes(2, "big")


def _encode_vle_se_add(rx: int, ry: int) -> bytes:
    return ((0x04 << 8) | ((int(ry) & 0x0F) << 4) | (int(rx) & 0x0F)).to_bytes(2, "big")


def _encode_vle_se_li(rx: int, ui7: int) -> bytes:
    return ((0x48 << 8) | ((int(ui7) & 0x7F) << 4) | (int(rx) & 0x0F)).to_bytes(2, "big")


def _encode_vle_se_cmpli(rx: int, val_1_to_32: int) -> bytes:
    return ((0x22 << 8) | (((int(val_1_to_32) - 1) & 0x1F) << 4) | (int(rx) & 0x0F)).to_bytes(2, "big")


def _encode_vle_se_slwi(rx: int, sh5: int) -> bytes:
    return ((0x6C << 8) | ((int(sh5) & 0x1F) << 4) | (int(rx) & 0x0F)).to_bytes(2, "big")


def _encode_vle_se_bseti(rx: int, bit5: int) -> bytes:
    return ((0x64 << 8) | ((int(bit5) & 0x1F) << 4) | (int(rx) & 0x0F)).to_bytes(2, "big")


def _encode_vle_se_lbz(rz: int, sd4: int, rx: int) -> bytes:
    return ((0x08 << 12) | ((int(sd4) & 0x0F) << 8) | ((int(rz) & 0x0F) << 4) | (int(rx) & 0x0F)).to_bytes(2, "big")


def _encode_vle_se_stb(rz: int, sd4: int, rx: int) -> bytes:
    return ((0x09 << 12) | ((int(sd4) & 0x0F) << 8) | ((int(rz) & 0x0F) << 4) | (int(rx) & 0x0F)).to_bytes(2, "big")


def _encode_vle_se_lwz(rz: int, byte_off: int, rx: int) -> bytes:
    return ((0x0C << 12) | (((int(byte_off) // 4) & 0x0F) << 8) | ((int(rz) & 0x0F) << 4) | (int(rx) & 0x0F)).to_bytes(
        2, "big"
    )


def _encode_vle_se_stw(rz: int, byte_off: int, rx: int) -> bytes:
    return ((0x0D << 12) | (((int(byte_off) // 4) & 0x0F) << 8) | ((int(rz) & 0x0F) << 4) | (int(rx) & 0x0F)).to_bytes(
        2, "big"
    )


def _encode_vle_se_branch(op_hi8: int, byte_disp: int) -> bytes:
    return (((int(op_hi8) & 0xFF) << 8) | ((int(byte_disp) // 2) & 0xFF)).to_bytes(2, "big")


def _encode_vle_e_bl(src_va: int, dst_va: int) -> bytes:
    """Encode 32-bit PowerPC VLE `e_bl target` (25-bit signed displacement, LK=1)."""
    disp = int(dst_va) - int(src_va)
    if disp % 2 != 0 or not -(1 << 24) <= disp < (1 << 24):
        raise ValueError(
            tr("core.ars4b.vle_e_bl_displacement_out_range_0x", src_va=f'{src_va:08X}', dst_va=f'{dst_va:08X}')
        )
    return (0x78000001 | (disp & 0x01FFFFFE)).to_bytes(4, "big")


def _decode_vle_e_lis(word: int) -> tuple[int, int] | None:
    if (word & 0xFC00F800) != 0x7000E000:
        return None
    rd = (word >> 21) & 0x1F
    imm16 = (((word >> 16) & 0x1F) << 11) | (word & 0x7FF)
    return rd, imm16


def _decode_vle_pair_addr(w1: int, w2: int, *, reg: int | None = None) -> int | None:
    """Decode `e_lis rX, hi` + `e_add16i rX, rX, simm16` (or `e_lhz rY, simm16(rX)`) into a 32-bit VA."""
    lis = _decode_vle_e_lis(w1)
    if lis is None:
        return None
    rd, hi16 = lis
    if reg is not None and rd != reg:
        return None
    op2 = (w2 >> 26) & 0x3F
    rt = (w2 >> 21) & 0x1F
    ra = (w2 >> 16) & 0x1F
    if op2 == 0x07 and rt == rd and ra == rd:  # e_add16i rD, rD, simm16
        lo = w2 & 0xFFFF
    elif op2 == 0x16 and ra == rd:  # e_lhz rT, d16(rD)
        lo = w2 & 0xFFFF
    else:
        return None
    simm = lo - 0x10000 if (lo & 0x8000) else lo
    return ((hi16 << 16) + simm) & 0xFFFFFFFF


def _decode_vle_e_bl(src_va: int, word: int) -> int | None:
    if (word & 0xFC000001) != 0x78000001:
        return None
    li24 = word & 0x01FFFFFE
    if li24 & 0x01000000:
        li24 -= 0x02000000
    return (int(src_va) + li24) & 0xFFFFFFFF


@dataclasses.dataclass(frozen=True)
class Ars4bSwProfile:
    """RAM and Code Flash layout for a `2Q0 907 572` ARS4B software version."""

    sw_version: str
    cp_block_ram: int
    swap_table_ram: int
    swap_state_ram: int
    self_check_va: int
    cp_is_active_va: int
    cp_main_va: int
    cp_action2_va: int
    cp_action2_stock: bytes
    swap_gate_va: int
    swap_level_va: int
    swap_level_stock: bytes
    swap_caller_va: int
    swap_caller_stock: bytes
    swap_stub_va: int
    swap_stub_stock: bytes

    @property
    def ram_cp_mirror(self) -> int:
        return self.cp_block_ram + 0x02

    @property
    def ram_cp_action(self) -> int:
        return self.cp_block_ram + 0x10

    @property
    def ram_cp_action2(self) -> int:
        return self.cp_block_ram + 0x14

    @property
    def ram_ks_meta(self) -> int:
        return self.cp_block_ram + 0x58

    @property
    def ram_aux(self) -> int:
        return self.cp_block_ram + 0x7C

    @property
    def ram_gfa(self) -> int:
        return self.cp_block_ram + 0x8C

    @property
    def ram_ika(self) -> int:
        return self.cp_block_ram + 0x9C

    @property
    def ram_ika_inv(self) -> int:
        return self.cp_block_ram + 0xAC

    def patch_sites(self) -> tuple[PatchSite, ...]:
        """Return the 8 canonical `PatchSite` entries for this software build."""
        return (
            PatchSite(0x010002B8, bytes.fromhex("ffffffff"), bytes.fromhex("d40803aa"), "CRC-32 compensation field"),
            PatchSite(
                self.self_check_va,
                bytes.fromhex("7c630034"),
                bytes.fromhex("70600020"),
                "application self-check: cntlzw r3,r3 -> e_li r3,0x20",
            ),
            PatchSite(
                self.cp_is_active_va,
                bytes.fromhex("7c600026"),
                bytes.fromhex("70600000"),
                "CP_IsActive: mfcr r3 -> e_li r3,0",
            ),
            PatchSite(
                self.cp_main_va,
                bytes.fromhex("182106f0"),
                bytes.fromhex("00040000"),
                "CP_Main entry -> se_blr",
            ),
            PatchSite(
                self.cp_action2_va,
                self.cp_action2_stock,
                bytes.fromhex("00040000"),
                "second CP action -> se_blr",
            ),
            PatchSite(
                self.swap_gate_va,
                bytes.fromhex("1800e04f"),
                bytes.fromhex("70000000"),
                "SWaP: e_xori r0,r0,0x4f -> e_li r0,0",
            ),
            PatchSite(
                self.swap_level_va,
                self.swap_level_stock,
                bytes.fromhex("70600003"),
                f"SWaP level: e_bl 0x{self.swap_stub_va:08X} -> e_li r3,3",
            ),
            PatchSite(
                self.swap_caller_va,
                self.swap_caller_stock,
                _encode_vle_e_li(3, 1),
                "SWaP caller: e_bl -> e_li r3,1",
            ),
        )


def _mk_sw_profile(
    sw: str,
    *,
    cp_block: int,
    swap_table: int,
    swap_state: int,
    self_check: int,
    cp_active: int,
    cp_main: int,
    cp_act2: int,
    cp_act2_hex: str,
    swap_gate: int,
    swap_level: int,
    swap_level_hex: str,
    swap_caller: int,
    swap_caller_hex: str,
    swap_stub: int,
    stub_stock: bytes,
) -> Ars4bSwProfile:
    return Ars4bSwProfile(
        sw_version=sw,
        cp_block_ram=cp_block,
        swap_table_ram=swap_table,
        swap_state_ram=swap_state,
        self_check_va=self_check,
        cp_is_active_va=cp_active,
        cp_main_va=cp_main,
        cp_action2_va=cp_act2,
        cp_action2_stock=bytes.fromhex(cp_act2_hex),
        swap_gate_va=swap_gate,
        swap_level_va=swap_level,
        swap_level_stock=bytes.fromhex(swap_level_hex),
        swap_caller_va=swap_caller,
        swap_caller_stock=bytes.fromhex(swap_caller_hex),
        swap_stub_va=swap_stub,
        swap_stub_stock=stub_stock,
    )


ARS4B_SW_PROFILES: dict[str, Ars4bSwProfile] = {
    "0155": _mk_sw_profile(
        "0155",
        cp_block=0x400C9CD8,
        swap_table=0x400CA380,
        swap_state=0x400CA008,
        self_check=0x010908AA,
        cp_active=0x01094074,
        cp_main=0x0109409C,
        cp_act2=0x01094474,
        cp_act2_hex="7060e109",
        swap_gate=0x01108394,
        swap_level=0x011083A4,
        swap_level_hex="780007f5",
        swap_caller=0x0110B508,
        swap_caller_hex="79ffce2d",
        swap_stub=0x01108B98,
        stub_stock=_ARS4B_STUB_STOCK_GEN1,
    ),
    "0156": _mk_sw_profile(
        "0156",
        cp_block=0x400C9CDC,
        swap_table=0x400CA388,
        swap_state=0x400CA00C,
        self_check=0x0109208E,
        cp_active=0x01095858,
        cp_main=0x01095880,
        cp_act2=0x01095C58,
        cp_act2_hex="7060e109",
        swap_gate=0x0110A5C0,
        swap_level=0x0110A5D0,
        swap_level_hex="780007f5",
        swap_caller=0x0110D734,
        swap_caller_hex="79ffce2d",
        swap_stub=0x0110ADC4,
        stub_stock=_ARS4B_STUB_STOCK_GEN1,
    ),
    "0231": _mk_sw_profile(
        "0231",
        cp_block=0x400CC264,
        swap_table=0x400CC920,
        swap_state=0x400CC594,
        self_check=0x010973D2,
        cp_active=0x0109AE20,
        cp_main=0x0109AE48,
        cp_act2=0x0109B220,
        cp_act2_hex="7060e10a",
        swap_gate=0x01116D64,
        swap_level=0x01116D74,
        swap_level_hex="780007f5",
        swap_caller=0x01119ED8,
        swap_caller_hex="79ffce2d",
        swap_stub=0x01117568,
        stub_stock=_ARS4B_STUB_STOCK_GEN1,
    ),
    "0233": _mk_sw_profile(
        "0233",
        cp_block=0x400CC264,
        swap_table=0x400CC920,
        swap_state=0x400CC594,
        self_check=0x0109661A,
        cp_active=0x0109A068,
        cp_main=0x0109A090,
        cp_act2=0x0109A468,
        cp_act2_hex="7060e10a",
        swap_gate=0x011162F0,
        swap_level=0x01116300,
        swap_level_hex="780007f5",
        swap_caller=0x01119464,
        swap_caller_hex="79ffce2d",
        swap_stub=0x01116AF4,
        stub_stock=_ARS4B_STUB_STOCK_GEN1,
    ),
    "0342": _mk_sw_profile(
        "0342",
        cp_block=0x400CCA04,
        swap_table=0x400CD0CC,
        swap_state=0x400CCD34,
        self_check=0x0109F46E,
        cp_active=0x010A2EBC,
        cp_main=0x010A2EE4,
        cp_act2=0x010A32BC,
        cp_act2_hex="7060e10a",
        swap_gate=0x0111B340,
        swap_level=0x0111B350,
        swap_level_hex="780007f5",
        swap_caller=0x0111E4B4,
        swap_caller_hex="79ffce2d",
        swap_stub=0x0111BB44,
        stub_stock=_ARS4B_STUB_STOCK_GEN1,
    ),
    "0372": _mk_sw_profile(
        "0372",
        cp_block=0x400CCC6C,
        swap_table=0x400CD364,
        swap_state=0x400CCF9C,
        self_check=0x010A65A2,
        cp_active=0x010A9FF0,
        cp_main=0x010AA018,
        cp_act2=0x010AA3F0,
        cp_act2_hex="7060e10b",
        swap_gate=0x01123308,
        swap_level=0x01123318,
        swap_level_hex="780007f5",
        swap_caller=0x0112647C,
        swap_caller_hex="79ffce2d",
        swap_stub=0x01123B0C,
        stub_stock=_ARS4B_STUB_STOCK_GEN1,
    ),
    "X371": _mk_sw_profile(
        "X371",
        cp_block=0x400CCC6C,
        swap_table=0x400CD364,
        swap_state=0x400CCF9C,
        self_check=0x010A66B2,
        cp_active=0x010AA100,
        cp_main=0x010AA128,
        cp_act2=0x010AA500,
        cp_act2_hex="7060e10b",
        swap_gate=0x01123428,
        swap_level=0x01123438,
        swap_level_hex="780007f5",
        swap_caller=0x0112659C,
        swap_caller_hex="79ffce2d",
        swap_stub=0x01123C2C,
        stub_stock=_ARS4B_STUB_STOCK_GEN1,
    ),
    "P380": _mk_sw_profile(
        "P380",
        cp_block=0x40154F18,
        swap_table=0x40155620,
        swap_state=0x40155248,
        self_check=0x01066F9E,
        cp_active=0x0106A52C,
        cp_main=0x0106A554,
        cp_act2=0x0106A91E,
        cp_act2_hex="7060e107",
        swap_gate=0x010E9080,
        swap_level=0x010E9090,
        swap_level_hex="78000745",
        swap_caller=0x010EBE0C,
        swap_caller_hex="79ffd21d",
        swap_stub=0x010E97D4,
        stub_stock=_ARS4B_STUB_STOCK_GEN2,
    ),
    "X381": _mk_sw_profile(
        "X381",
        cp_block=0x40154FD0,
        swap_table=0x401556D8,
        swap_state=0x40155300,
        self_check=0x010672B6,
        cp_active=0x0106A844,
        cp_main=0x0106A86C,
        cp_act2=0x0106AC36,
        cp_act2_hex="7060e107",
        swap_gate=0x010EAAA0,
        swap_level=0x010EAAB0,
        swap_level_hex="78000741",
        swap_caller=0x010ED82C,
        swap_caller_hex="79ffd21d",
        swap_stub=0x010EB1F0,
        stub_stock=_ARS4B_STUB_STOCK_GEN2,
    ),
    "0383": _mk_sw_profile(
        "0383",
        cp_block=0x40154FF0,
        swap_table=0x401556F8,
        swap_state=0x40155320,
        self_check=0x010671B6,
        cp_active=0x0106A744,
        cp_main=0x0106A76C,
        cp_act2=0x0106AB36,
        cp_act2_hex="7060e107",
        swap_gate=0x010EA6E0,
        swap_level=0x010EA6F0,
        swap_level_hex="78000741",
        swap_caller=0x010ED46C,
        swap_caller_hex="79ffd21d",
        swap_stub=0x010EAE30,
        stub_stock=_ARS4B_STUB_STOCK_GEN2,
    ),
    "X383": _mk_sw_profile(
        "X383",
        cp_block=0x40154FF0,
        swap_table=0x401556F8,
        swap_state=0x40155320,
        self_check=0x010672B6,
        cp_active=0x0106A844,
        cp_main=0x0106A86C,
        cp_act2=0x0106AC36,
        cp_act2_hex="7060e107",
        swap_gate=0x010EAAC0,
        swap_level=0x010EAAD0,
        swap_level_hex="78000741",
        swap_caller=0x010ED84C,
        swap_caller_hex="79ffd21d",
        swap_stub=0x010EB210,
        stub_stock=_ARS4B_STUB_STOCK_GEN2,
    ),
    "0396": _mk_sw_profile(
        "0396",
        cp_block=0x40154FF0,
        swap_table=0x401556F8,
        swap_state=0x40155320,
        self_check=0x0106645A,
        cp_active=0x010699E8,
        cp_main=0x01069A10,
        cp_act2=0x01069DDA,
        cp_act2_hex="7060e107",
        swap_gate=0x010E79D0,
        swap_level=0x010E79E0,
        swap_level_hex="78000741",
        swap_caller=0x010EA75C,
        swap_caller_hex="79ffd21d",
        swap_stub=0x010E8120,
        stub_stock=_ARS4B_STUB_STOCK_GEN2,
    ),
    "0397": _mk_sw_profile(
        "0397",
        cp_block=0x40154FF0,
        swap_table=0x401556F8,
        swap_state=0x40155320,
        self_check=0x0106645A,
        cp_active=0x010699E8,
        cp_main=0x01069A10,
        cp_act2=0x01069DDA,
        cp_act2_hex="7060e107",
        swap_gate=0x010E79D0,
        swap_level=0x010E79E0,
        swap_level_hex="78000741",
        swap_caller=0x010EA75C,
        swap_caller_hex="79ffd21d",
        swap_stub=0x010E8120,
        stub_stock=_ARS4B_STUB_STOCK_GEN2,
    ),
    "X390": _mk_sw_profile(
        "X390",
        cp_block=0x40154FF0,
        swap_table=0x401556F8,
        swap_state=0x40155320,
        self_check=0x010672FE,
        cp_active=0x0106A88C,
        cp_main=0x0106A8B4,
        cp_act2=0x0106AC7E,
        cp_act2_hex="7060e107",
        swap_gate=0x010EAB20,
        swap_level=0x010EAB30,
        swap_level_hex="78000741",
        swap_caller=0x010ED8AC,
        swap_caller_hex="79ffd21d",
        swap_stub=0x010EB270,
        stub_stock=_ARS4B_STUB_STOCK_GEN2,
    ),
    "0401": _mk_sw_profile(
        "0401",
        cp_block=0x40154FF0,
        swap_table=0x401556F8,
        swap_state=0x40155320,
        self_check=0x010664E6,
        cp_active=0x01069A74,
        cp_main=0x01069A9C,
        cp_act2=0x01069E66,
        cp_act2_hex="7060e107",
        swap_gate=0x010E7A70,
        swap_level=0x010E7A80,
        swap_level_hex="78000741",
        swap_caller=0x010EA7FC,
        swap_caller_hex="79ffd21d",
        swap_stub=0x010E81C0,
        stub_stock=_ARS4B_STUB_STOCK_GEN2,
    ),
}

ARS4B_DEFAULT_SW_PROFILE: Ars4bSwProfile = ARS4B_SW_PROFILES["X390"]
ARS4B_APP_PATCH_SITES: tuple[PatchSite, ...] = ARS4B_DEFAULT_SW_PROFILE.patch_sites()

# Distinct RAM profiles (ordered newest -> oldest) for live XCP `~IKA` auto-probing on unknown SW builds.
ARS4B_RAM_PROBE_PROFILES: tuple[Ars4bSwProfile, ...] = (
    ARS4B_SW_PROFILES["X390"],
    ARS4B_SW_PROFILES["X381"],
    ARS4B_SW_PROFILES["P380"],
    ARS4B_SW_PROFILES["0372"],
    ARS4B_SW_PROFILES["0342"],
    ARS4B_SW_PROFILES["0231"],
    ARS4B_SW_PROFILES["0156"],
    ARS4B_SW_PROFILES["0155"],
)


def resolve_ars4b_sw_profile(sw_version: str | None) -> Ars4bSwProfile | None:
    """Return the pre-verified `Ars4bSwProfile` for `sw_version` (e.g. `'X390'`, `'0231'`), or `None`."""
    if not sw_version:
        return None
    key = str(sw_version).strip().upper()
    return ARS4B_SW_PROFILES.get(key)


def app_offset(va: int, *, base: int = ARS4B_APP_BASE) -> int:
    """File offset of a virtual address inside an application image."""
    off = int(va) - int(base)
    if off < 0:
        raise ValueError(tr("core.ars4b.address_below_image_base"))
    return off


def solve_crc_compensation(image: bytes, *, crc_offset: int, field_offset: int) -> bytes:
    """Return the four field bytes that keep the block CRC-32 equal to its stored value.

    CRC-32 is linear over GF(2), so the 32 bits of the field are solved as a 32x32 system instead of
    being searched. The field must be inside the CRC-covered region and outside the CRC field itself.
    """
    stored = int.from_bytes(image[crc_offset : crc_offset + 4], "big")
    base = bytearray(image)
    base[field_offset : field_offset + 4] = b"\x00\x00\x00\x00"
    base_crc = block_crc32(base, crc_offset)
    target = base_crc ^ stored
    columns: list[int] = []
    for bit in range(32):
        probe = bytearray(base)
        probe[field_offset + (bit // 8)] |= 1 << (7 - (bit % 8))
        columns.append(block_crc32(probe, crc_offset) ^ base_crc)
    # Solve columns * mask == target over GF(2), mask bit i = field bit i (MSB first).
    rows: list[tuple[int, int]] = []
    for out_bit in range(32):
        coeff = 0
        for bit in range(32):
            if (columns[bit] >> out_bit) & 1:
                coeff |= 1 << bit
        rows.append((coeff, (target >> out_bit) & 1))
    for col in range(32):
        pivot = next((r for r in range(col, 32) if (rows[r][0] >> col) & 1), None)
        if pivot is None:
            raise ValueError(tr("core.ars4b.crc_compensation_field_does_not_affect_checksum"))
        rows[col], rows[pivot] = rows[pivot], rows[col]
        for r in range(32):
            if r != col and ((rows[r][0] >> col) & 1):
                rows[r] = (rows[r][0] ^ rows[col][0], rows[r][1] ^ rows[col][1])
    field = bytearray(4)
    for r in range(32):
        if rows[r][1]:
            field[r // 8] |= 1 << (7 - (r % 8))
    return bytes(field)


ARS4B_SWAP_STUB_VA = ARS4B_DEFAULT_SW_PROFILE.swap_stub_va
ARS4B_SWAP_STUB_STOCK = _ARS4B_STUB_STOCK_GEN2


def _build_legacy_swap_stub_prefix(stub_va: int) -> bytes:
    """Return the pre-rc27 24-byte VLE prefix (kept for backwards-compatible stub decoding)."""
    table_va = (int(stub_va) + 24) & 0xFFFFFFFF
    lo16 = table_va & 0xFFFF
    hi16 = ((table_va + (0x10000 if (lo16 & 0x8000) else 0)) >> 16) & 0xFFFF
    return (
        _encode_vle_e_lbz(0, 3, 2)
        + ((0x06 << 26) | (3 << 14) | 3).to_bytes(4, "big")
        + _encode_vle_e_lis(3, hi16)
        + _encode_vle_e_add16i(3, 3, lo16)
        + ((0x1F << 26) | (3 << 21) | (3 << 16) | (0x57 << 1)).to_bytes(4, "big")
        + _encode_vle_se_blr()
        + (0).to_bytes(2, "big")
    )


def _build_swap_stub_prefix(stub_va: int) -> bytes:
    """Build the 24-byte bounds-checked VLE prefix loading `table[r3[2] - 0x90]` for `0x90..0x93`, else `0`."""
    table_va = (int(stub_va) + 24) & 0xFFFFFFFF
    lo16 = table_va & 0xFFFF
    hi16 = ((table_va + (0x10000 if (lo16 & 0x8000) else 0)) >> 16) & 0xFFFF
    return (
        _encode_vle_se_lbz(0, 2, 3)
        + _encode_vle_e_add16i(0, 0, (-0x90) & 0xFFFF)
        + _encode_vle_se_li(3, 0)
        + _encode_vle_se_cmpli(0, 4)
        + _encode_vle_se_branch(0xE0, 12)
        + _encode_vle_e_lis(3, hi16)
        + _encode_vle_se_add(3, 0)
        + _encode_vle_e_lbz(3, 3, lo16)
        + _encode_vle_se_blr()
    )


_ARS4B_SWAP_STUB_PREFIX = _build_swap_stub_prefix(ARS4B_SWAP_STUB_VA)


def build_ars4b_swap_group_stub(
    groups: tuple[int, ...] | list[int],
    *,
    stub_va: int = ARS4B_SWAP_STUB_VA,
) -> bytes:
    """Build the 28-byte per-group SWaP lookup routine placed at `stub_va`."""
    g0, g1, g2, g3 = ars4b_validate_swap_groups(groups)
    return _build_swap_stub_prefix(stub_va) + bytes((g0, g1, g2, g3))


def decode_ars4b_swap_group_stub(
    raw: bytes | bytearray | memoryview,
    *,
    stub_va: int | None = None,
) -> tuple[int, int, int, int] | None:
    """Extract `(g0, g1, g2, g3)` from a 28-byte SWaP group stub (current or legacy), or return `None`."""
    b = bytes(raw)
    if len(b) != 28:
        return None
    if stub_va is not None:
        if b[:24] not in (_build_swap_stub_prefix(stub_va), _build_legacy_swap_stub_prefix(stub_va)):
            return None
    else:
        new_head = (
            _encode_vle_se_lbz(0, 2, 3)
            + _encode_vle_e_add16i(0, 0, (-0x90) & 0xFFFF)
            + _encode_vle_se_li(3, 0)
            + _encode_vle_se_cmpli(0, 4)
            + _encode_vle_se_branch(0xE0, 12)
        )
        if b[:12] == new_head and b[16:18] == _encode_vle_se_add(3, 0) and b[22:24] == _encode_vle_se_blr():
            lis = _decode_vle_e_lis(int.from_bytes(b[12:16], "big"))
            w_lbz = int.from_bytes(b[18:22], "big")
            if lis is None or lis[0] != 3 or ((w_lbz >> 16) & 0xFFFF) != ((0x0C << 10) | (3 << 5) | 3):
                return None
            lo = w_lbz & 0xFFFF
            simm = lo - 0x10000 if (lo & 0x8000) else lo
            table_va = ((lis[1] << 16) + simm) & 0xFFFFFFFF
            if not (ARS4B_APP_BASE <= table_va < ARS4B_CFLASH_BASE + ARS4B_CFLASH_SIZE):
                return None
        else:
            leg = _build_legacy_swap_stub_prefix(ARS4B_SWAP_STUB_VA)
            if b[:8] != leg[:8] or b[16:24] != leg[16:24]:
                return None
            w1 = int.from_bytes(b[8:12], "big")
            w2 = int.from_bytes(b[12:16], "big")
            table_va_opt = _decode_vle_pair_addr(w1, w2, reg=3)
            if table_va_opt is None or not (ARS4B_APP_BASE <= table_va_opt < ARS4B_CFLASH_BASE + ARS4B_CFLASH_SIZE):
                return None
    cand = (b[24], b[25], b[26], b[27])
    try:
        return ars4b_validate_swap_groups(cand)
    except ValueError:
        return None


_RE_SELF_CHECK = re.compile(rb"(?:\x7c\x63\x00\x34|\x70\x60\x00\x20)\x68\x53\xe8\x02\x48\x03", re.DOTALL)
_RE_CP_IS_ACTIVE = re.compile(
    rb"\x70\x00\xb8\x1e(?:\x7c\x60\x00\x26|\x70\x60\x00\x00)\x74\x63\x17\xff\x00\xd3\x00\x04",
    re.DOTALL,
)
_RE_SWAP_GATE_LEVEL = re.compile(
    rb"\x18\x60\xc8\x4f(?:\x18\x00\xe0\x4f|\x70\x00\x00\x00).\x0d\x7c\x1e\x00\x34\x68\x5e\xe6\x05\x01\xf3",
    re.DOTALL,
)


def _profile_matches_image_context(raw: bytes, prof: Ars4bSwProfile, *, base: int = ARS4B_APP_BASE) -> bool:
    """Fast `<50 us` check that `raw` carries the immutable VLE instructions surrounding `prof`'s patch sites."""
    n = len(raw)
    sc_off = prof.self_check_va - base
    ca_off = prof.cp_is_active_va - base
    cm_off = prof.cp_main_va - base
    sg_off = prof.swap_gate_va - base
    st_off = prof.swap_stub_va - base
    if min(sc_off, ca_off - 4, cm_off - 8, sg_off - 4, st_off) < 0:
        return False
    if max(sc_off + 10, ca_off + 14, cm_off + 4, sg_off + 24, st_off + 42) > n:
        return False
    return (
        raw[sc_off + 4 : sc_off + 10] == b"\x68\x53\xe8\x02\x48\x03"
        and raw[ca_off - 4 : ca_off] == b"\x70\x00\xb8\x1e"
        and raw[ca_off + 4 : ca_off + 12] == b"\x74\x63\x17\xff\x00\xd3\x00\x04"
        and raw[cm_off - 8 : cm_off] == b"\x48\x13\x00\x04\x48\x03\x00\x04"
        and raw[sg_off - 4 : sg_off] == b"\x18\x60\xc8\x4f"
        and raw[sg_off + 6 : sg_off + 16] == b"\x7c\x1e\x00\x34\x68\x5e\xe6\x05\x01\xf3"
        and raw[st_off + 36 : st_off + 42] == b"\x6c\x40\x7c\x63\x00\xae"
    )


def locate_ars4b_app_layout(
    image: bytes | bytearray | memoryview,
    *,
    base: int = ARS4B_APP_BASE,
) -> Ars4bSwProfile:
    """Locate all 8 CP / SWaP patch sites, the 28-byte SWaP group stub, and RAM addresses in any `2Q0 907 572` image.

    1. Checks the 14 pre-verified `ARS4B_SW_PROFILES` against immutable surrounding VLE instructions (`<50 us`).
    2. Otherwise runs a full PowerPC VLE signature scan across `image` (works on both stock and already-patched dumps
       of any `2Q0 907 572` software build).
    3. Falls back to `ARS4B_DEFAULT_SW_PROFILE` (`X390`) for minimal synthetic unit-test buffers.
    """
    raw = bytes(image)
    for prof in ARS4B_SW_PROFILES.values():
        if _profile_matches_image_context(raw, prof, base=base):
            if prof.sw_version in ("0396", "0397"):
                # Both 0396 (AA) and 0397 (AB) share identical code/RAM offsets; pick matching version tag if embedded.
                if b"0397" in raw[0x40000:0x40400] and "0397" in ARS4B_SW_PROFILES:
                    return ARS4B_SW_PROFILES["0397"]
                return ARS4B_SW_PROFILES["0396"]
            return prof

    # Full dynamic VLE signature scan for unseen 2Q0 907 572 firmware builds
    sc_off: int | None = None
    for m in _RE_SELF_CHECK.finditer(raw):
        if b"TRM\x00GRMS" in raw[m.start() : m.start() + 64]:
            sc_off = m.start()
            break
    m_ca = _RE_CP_IS_ACTIVE.search(raw)
    m_sw = _RE_SWAP_GATE_LEVEL.search(raw)
    if sc_off is None or m_ca is None or m_sw is None:
        return ARS4B_DEFAULT_SW_PROFILE

    ca_off = m_ca.start() + 4
    cp_block_ram = ARS4B_DEFAULT_SW_PROFILE.cp_block_ram
    if m_ca.start() >= 8:
        w_lis = int.from_bytes(raw[m_ca.start() - 8 : m_ca.start() - 4], "big")
        w_lhz = int.from_bytes(raw[m_ca.start() - 4 : m_ca.start()], "big")
        mirror_addr = _decode_vle_pair_addr(w_lis, w_lhz)
        if mirror_addr is not None:
            cp_block_ram = (mirror_addr - 2) & 0xFFFFFFFF

    cm_anchor = raw.find(b"\x48\x13\x00\x04\x48\x03\x00\x04", ca_off + 8, min(len(raw), ca_off + 64))
    if cm_anchor < 0:
        return ARS4B_DEFAULT_SW_PROFILE
    cm_off = cm_anchor + 8
    cp_main_va = base + cm_off

    # Locate CP_Action2 via CP_Init storing &CP_Action2 into [cp_block_ram + 0x14] (`e_stw rT, lo16(rA)`)
    act2_va: int | None = None
    act2_disp16 = (cp_block_ram + 0x14) & 0xFFFF
    init_start = max(0, (ca_off - 0x500) & ~1)
    for pos in range(init_start, max(init_start, ca_off - 8), 2):
        w1 = int.from_bytes(raw[pos : pos + 4], "big")
        w2 = int.from_bytes(raw[pos + 4 : pos + 8], "big")
        w3 = int.from_bytes(raw[pos + 8 : pos + 12], "big")
        if (w3 & 0xFC00FFFF) == (0x54000000 | act2_disp16):
            rt = (w3 >> 21) & 0x1F
            cand_va = _decode_vle_pair_addr(w1, w2, reg=rt)
            if cand_va is not None and base <= cand_va < base + len(raw) and cand_va != cp_main_va:
                act2_va = cand_va
                break
    if act2_va is None:
        for pos in range(init_start, max(init_start, ca_off - 8), 2):
            w1 = int.from_bytes(raw[pos : pos + 4], "big")
            w2 = int.from_bytes(raw[pos + 4 : pos + 8], "big")
            if _decode_vle_pair_addr(w1, w2) == cp_main_va:
                for pos2 in range(pos + 8, min(ca_off, pos + 0x60), 2):
                    a1 = int.from_bytes(raw[pos2 : pos2 + 4], "big")
                    a2 = int.from_bytes(raw[pos2 + 4 : pos + 8], "big")
                    cand_va = _decode_vle_pair_addr(a1, a2)
                    if cand_va is not None and base <= cand_va < base + len(raw) and cand_va != cp_main_va:
                        act2_va = cand_va
                        break
                if act2_va is not None:
                    break
    if act2_va is None:
        return ARS4B_DEFAULT_SW_PROFILE
    act2_off = act2_va - base
    act2_cur = raw[act2_off : act2_off + 4]
    if act2_cur != b"\x00\x04\x00\x00":
        act2_stock = act2_cur
    else:
        act2_stock = _encode_vle_e_lis(3, ((act2_va + 0x8000) >> 16) & 0xFFFF)

    sg_off = m_sw.start() + 4
    sl_off = m_sw.start() + 20
    swap_gate_va = base + sg_off
    swap_level_va = base + sl_off

    # Locate 28-byte SWaP stub and RAM SWaP table
    sl_word = int.from_bytes(raw[sl_off : sl_off + 4], "big")
    stub_va = _decode_vle_e_bl(swap_level_va, sl_word)
    if stub_va is None or not (base <= stub_va <= base + len(raw) - 42):
        stub_va = None
        scan_lo = min(len(raw), (sl_off + 0x500) & ~1)
        scan_hi = min(len(raw) - 14, sl_off + 0xA00)
        for pos in range(scan_lo, scan_hi, 2):
            if raw[pos + 8 : pos + 14] == b"\x6c\x40\x7c\x63\x00\xae":
                w1 = int.from_bytes(raw[pos : pos + 4], "big")
                w2 = int.from_bytes(raw[pos + 4 : pos + 8], "big")
                if _decode_vle_pair_addr(w1, w2, reg=3) is not None and pos >= 28:
                    stub_va = base + (pos - 28)
                    break
    if stub_va is None:
        return ARS4B_DEFAULT_SW_PROFILE
    stub_off = stub_va - base
    swap_level_stock = _encode_vle_e_bl(swap_level_va, stub_va)
    swap_table_ram = ARS4B_DEFAULT_SW_PROFILE.swap_table_ram
    if stub_off + 36 <= len(raw):
        tw1 = int.from_bytes(raw[stub_off + 28 : stub_off + 32], "big")
        tw2 = int.from_bytes(raw[stub_off + 32 : stub_off + 36], "big")
        t_addr = _decode_vle_pair_addr(tw1, tw2, reg=3)
        if t_addr is not None:
            swap_table_ram = (t_addr - 3) & 0xFFFFFFFF

    stub_cur = raw[stub_off : stub_off + 28]
    if decode_ars4b_swap_group_stub(stub_cur, stub_va=stub_va) is None and stub_cur[:4] == b"\x18\x21\x06\xf0":
        stub_stock = stub_cur
    else:
        stub_stock = _ARS4B_STUB_STOCK_GEN2 if cp_block_ram >= 0x40100000 else _ARS4B_STUB_STOCK_GEN1

    # Locate SWaP caller via the untouched wrapper calling sw_eval
    sw_eval_off: int | None = None
    for pos in range(sg_off & ~1, max(0, sg_off - 0x100), -2):
        if raw[pos : pos + 2] == b"\x18\x21" and raw[pos + 4 : pos + 6] == b"\x00\x80":
            sw_eval_off = pos
            break
    if sw_eval_off is None:
        return ARS4B_DEFAULT_SW_PROFILE
    sw_eval_va = base + sw_eval_off
    eval_caller_off: int | None = None
    caller_scan_lo = sl_off & ~1
    caller_scan_hi = min(len(raw) - 4, sl_off + 0x8000)
    for pos in range(caller_scan_lo, caller_scan_hi, 2):
        w = int.from_bytes(raw[pos : pos + 4], "big")
        if _decode_vle_e_bl(base + pos, w) == sw_eval_va:
            eval_caller_off = pos
            break
    if eval_caller_off is None:
        return ARS4B_DEFAULT_SW_PROFILE

    swap_caller_off: int | None = None
    for pos in range(max(0, eval_caller_off - 10), max(0, eval_caller_off - 0x80), -2):
        if raw[pos : pos + 2] == b"\x18\x21" and raw[pos + 4 : pos + 6] == b"\x00\x80":
            swap_caller_off = pos + 8
            break
    if swap_caller_off is None:
        return ARS4B_DEFAULT_SW_PROFILE
    swap_caller_va = base + swap_caller_off
    caller_cur = raw[swap_caller_off : swap_caller_off + 4]
    if caller_cur not in (_encode_vle_e_li(3, 1), _encode_vle_e_li(3, 0)):
        swap_caller_stock = caller_cur
    else:
        pre_target_va = (sw_eval_va - (0x40 if cp_block_ram >= 0x40100000 else 0x48)) & 0xFFFFFFFF
        swap_caller_stock = _encode_vle_e_bl(swap_caller_va, pre_target_va)

    swap_state_ram = (cp_block_ram + 0x330) & 0xFFFFFFFF
    st_hit = raw.find(b"\x80\x0f\x81\x5f\x82\x6f")
    if st_hit >= 12:
        sw1 = int.from_bytes(raw[st_hit - 12 : st_hit - 8], "big")
        sw2 = int.from_bytes(raw[st_hit - 4 : st_hit], "big")
        s_addr = _decode_vle_pair_addr(sw1, sw2)
        if s_addr is not None:
            swap_state_ram = (s_addr - 4) & 0xFFFFFFFF

    return Ars4bSwProfile(
        sw_version="auto",
        cp_block_ram=cp_block_ram,
        swap_table_ram=swap_table_ram,
        swap_state_ram=swap_state_ram,
        self_check_va=base + sc_off,
        cp_is_active_va=base + ca_off,
        cp_main_va=cp_main_va,
        cp_action2_va=act2_va,
        cp_action2_stock=act2_stock,
        swap_gate_va=swap_gate_va,
        swap_level_va=swap_level_va,
        swap_level_stock=swap_level_stock,
        swap_caller_va=swap_caller_va,
        swap_caller_stock=swap_caller_stock,
        swap_stub_va=stub_va,
        swap_stub_stock=stub_stock,
    )


def _is_valid_patched_site_bytes(
    va: int,
    current: bytes,
    site: PatchSite,
    *,
    swap_level_va: int = 0x010EAB30,
    stub_groups: tuple[int, int, int, int] | None = None,
) -> bool:
    if current == site.patched:
        return True
    if va == swap_level_va and len(current) == 4:
        if current[:3] == b"\x70\x60\x00" and 1 <= current[3] <= 255:
            return True
        if current == site.stock and stub_groups is not None:
            return True
    return False


def ars4b_describe_patched_swap(groups: tuple[int, ...] | list[int]) -> list[dict[str, Any]]:
    """Return 4 decoded FeC rows in `_build_swap_table` shape for patched `(g0, g1, g2, g3)` (tolerates arbitrary 0..255 levels)."""
    rows: list[dict[str, Any]] = []
    for idx in range(4):
        level = int(groups[idx]) if idx < len(groups) else 0
        meta = ARS4B_SWAP_GROUPS[idx]
        base_fsid = int(meta["base_fsid"])
        active = level > 0
        if level in meta["variants"]:
            fsid, ru_txt, en_txt = meta["variants"][level]
            code_txt = f"{fsid:08X}" if fsid else (f"{base_fsid:08X}"[:7] + "x")
        elif active:
            fsid = base_fsid | (level & 0xFF)
            ru_txt, en_txt = _variant_labels(fsid)
            code_txt = f"{fsid:08X}"
        else:
            fsid = 0
            ru_txt, en_txt = source_pair("labels.core.ars4b.disabled_patch")
            code_txt = f"{base_fsid:08X}"[:7] + "x"
        rows.append(
            {
                "index": idx,
                "group": idx,
                "code": code_txt,
                "fsid": f"0x{fsid:08X}" if fsid else "—",
                "fsid_short": f"{fsid:08X}" if fsid else "—",
                "level": level,
                "licensed": active,
                "active": active,
                "status_text": tr("core.ars4b.patched") if active else tr("core.ars4b.disabled"),
                "group_title": localized(meta['title_ru'], meta['title_en']),
                "label": _without_code(localized(ru_txt, en_txt)),
            }
        )
    return rows


def inspect_live_patch_sites(
    site_bytes: dict[int, bytes],
    *,
    stub_bytes: bytes = b"",
    profile: Ars4bSwProfile | None = None,
    crc_stored: int | None = None,
    crc_calculated: int | None = None,
) -> dict[str, Any]:
    """Classify CP / SWaP patch state from a map of `{va: bytes}` (either from an image or live XCP reads)."""
    prof = profile or ARS4B_DEFAULT_SW_PROFILE
    sites = prof.patch_sites()
    stub_groups = decode_ars4b_swap_group_stub(stub_bytes, stub_va=prof.swap_stub_va)
    swap_mode = "stock"
    swap_level_out: int | None = None
    swap_groups_out: list[int] | None = None
    if stub_groups is not None:
        swap_mode = "groups"
        swap_groups_out = list(stub_groups)

    crc_known = crc_stored is not None and crc_calculated is not None
    crc_ok = bool(crc_known and crc_stored == crc_calculated)

    points: list[dict[str, Any]] = []
    state_by_va: dict[int, str] = {}
    patched = 0
    stock = 0
    comp_index: int | None = None

    for site in sites:
        if site.va not in site_bytes and not crc_known and site.va == 0x010002B8:
            continue
        current = bytes(site_bytes.get(site.va, b""))
        if len(current) == len(site.stock) and _is_valid_patched_site_bytes(
            site.va,
            current,
            site,
            swap_level_va=prof.swap_level_va,
            stub_groups=stub_groups,
        ):
            state = "patched"
            patched += 1
            if site.va == prof.swap_level_va and current[:3] == _encode_vle_e_li(3, 0)[:3]:
                swap_mode = "uniform"
                swap_level_out = current[3]
                swap_groups_out = [current[3]] * 4
        elif current == site.stock:
            state = "stock"
            stock += 1
        elif site.va == prof.swap_caller_va and current == _encode_vle_e_li(3, 0):
            state = "legacy"
            if site_bytes.get(prof.swap_level_va, b"")[:3] == _encode_vle_e_li(3, 0)[:3]:
                lvl_b = site_bytes[prof.swap_level_va][3]
                if 1 <= lvl_b <= 255:
                    swap_mode = "uniform"
                    swap_level_out = lvl_b
                    swap_groups_out = [lvl_b] * 4
        else:
            state = "unexpected"
            if site.va == 0x010002B8 and len(current) == 4:
                comp_index = len(points)
        what_txt = site.what
        if site.va == prof.swap_level_va and stub_groups is not None and current == site.stock:
            what_txt = f"SWaP 4-group table @ 0x{prof.swap_stub_va:08X} -> {tuple(stub_groups)}"
        elif site.va == prof.swap_caller_va and state == "legacy":
            what_txt = "SWaP caller: legacy e_li r3,0 (RAM FeC inactive — re-patch to e_li r3,1)"
        state_by_va[site.va] = state
        points.append(
            {
                "va": f"0x{site.va:08X}",
                "state": state,
                "current": current.hex(),
                "stock": site.stock.hex(),
                "patched": site.patched.hex(),
                "what": what_txt,
            }
        )

    if comp_index is not None and (patched > 0 or state_by_va.get(prof.swap_caller_va) == "legacy") and (crc_ok or not crc_known):
        points[comp_index]["state"] = "patched"
        state_by_va[0x010002B8] = "patched"
        patched += 1

    cp_vas = (prof.cp_is_active_va, prof.cp_main_va, prof.cp_action2_va)
    sw_vas = (prof.swap_gate_va, prof.swap_level_va, prof.swap_caller_va)
    cp_states = [state_by_va.get(v, "unexpected") for v in cp_vas]
    sw_states = [state_by_va.get(v, "unexpected") for v in sw_vas]
    swap_legacy_caller = state_by_va.get(prof.swap_caller_va) == "legacy"

    if all(s == "patched" for s in cp_states):
        cp_state = "patched"
    elif all(s == "stock" for s in cp_states):
        cp_state = "stock"
    elif any(s == "patched" for s in cp_states):
        cp_state = "partial"
    else:
        cp_state = "unexpected"

    if all(s == "patched" for s in sw_states):
        swap_state = "patched"
    elif swap_legacy_caller and state_by_va.get(prof.swap_gate_va) == "patched" and state_by_va.get(prof.swap_level_va) == "patched":
        swap_state = "legacy"
    elif all(s == "stock" for s in sw_states) and stub_groups is None:
        swap_state = "stock"
    elif any(s in ("patched", "legacy") for s in sw_states) or stub_groups is not None:
        swap_state = "partial"
    else:
        swap_state = "unexpected"

    swap_patched = swap_state == "patched" and swap_groups_out is not None
    swap_rows = ars4b_describe_patched_swap(swap_groups_out) if swap_patched and swap_groups_out is not None else []

    out: dict[str, Any] = {
        "sw_profile": prof.sw_version,
        "sites": points,
        "patched_sites": patched,
        "stock_sites": stock,
        "total_sites": len(points),
        "cp_patched": cp_state == "patched",
        "cp_state": cp_state,
        "self_check_patched": state_by_va.get(prof.self_check_va) == "patched",
        "swap_patched": swap_patched,
        "swap_legacy_caller": swap_legacy_caller,
        "swap_legacy_groups": swap_groups_out if swap_legacy_caller else None,
        "swap_state": swap_state,
        "swap_mode": swap_mode if swap_patched else ("stock" if swap_state == "stock" else swap_mode),
        "swap_level": swap_level_out if swap_patched else None,
        "swap_groups": swap_groups_out if swap_patched else None,
        "swap_rows": swap_rows,
    }
    if crc_known:
        out["crc32_stored"] = f"0x{int(crc_stored):08X}"
        out["crc32_calculated"] = f"0x{int(crc_calculated):08X}"
        out["crc32_ok"] = crc_ok
    return out


_ARS4B_51CC_GATE_RE = re.compile(
    b"\x67\xf0\xe2.\x88\x01\x67\xe0(\xe6\x03|\x44\x00)\x48\x03\xe8.\x4a\x20\x48\x13",
    re.DOTALL,
)
_ARS4B_51CC_SHUTOFF_RE = re.compile(
    b"\x73\xfb\x04\xba\x0c\xf0(\xe2.|\xe8.)\x70\x04\x03\x45",
    re.DOTALL,
)


def locate_ars4b_xcp_gate_lock(
    image: bytes | bytearray | memoryview,
    *,
    base: int = ARS4B_APP_BASE,
) -> dict[str, Any] | None:
    """Locate the series-SW (`0155..0397`) `DID 0x51CC` write gate and startup XCP `0x2345` auto-shutoff.

    Engineering / pre-series firmwares (`P380`, `X371`, `X381`, `X383`, `X390`) omit both checks and return `None`.
    """
    raw = bytes(image)
    g_hits = [m for m in _ARS4B_51CC_GATE_RE.finditer(raw) if m.start() % 2 == 0]
    s_hits = [m for m in _ARS4B_51CC_SHUTOFF_RE.finditer(raw) if m.start() % 2 == 0]
    if len(g_hits) != 1 or len(s_hits) != 1:
        return None
    g_off = g_hits[0].start() + 8  # `e6 03` (`se_beq -> NRC 0x22`) vs `44 00` (`se_nop`)
    s_off = s_hits[0].start() + 6  # `e2 XX` (`se_bne skip_2345`) vs `e8 XX` (`se_b skip_2345`)
    if not (0 < s_off - g_off <= 0x200):
        return None
    g_cur = raw[g_off : g_off + 2]
    s_cur = raw[s_off : s_off + 2]
    patched = g_cur == b"\x44\x00" and s_cur[0] == 0xE8
    return {
        "gate_va": base + g_off,
        "gate_offset": g_off,
        "gate_current": g_cur,
        "gate_patched_bytes": b"\x44\x00",
        "shutoff_va": base + s_off,
        "shutoff_offset": s_off,
        "shutoff_current": s_cur,
        "shutoff_patched_bytes": bytes([0xE8, s_cur[1]]),
        "state": "patched" if patched else "locked",
    }


# ── CP automaton fault-code suppression (event service 0x0117C584) ──────────
# The CP state machine raises its fault codes itself through the event service wrapper
# (r3 = u16 event id, r4 = u8 status: 0 = PASSED, 1 = FAILED). With CP disabled the action pointer
# stays at its init value, so the "no basic setting" monitor takes the FAILED branch and the unit
# keeps reporting U110000. These patterns neutralise the FAILED raises only; the PASSED raises
# (`48 04`) stay untouched.
_ARS4B_CP_EVENT_PATCHES: tuple[tuple[str, bytes, int, bytes, bytes, str], ...] = (
    (
        "ed_u110000",
        bytes.fromhex("e206706000ed4814"),
        0,
        bytes.fromhex("e206"),
        bytes.fromhex("e806"),
        "U110000 (event 0xED): skip branch made unconditional, FAILED raise removed",
    ),
    (
        "ee_u110100",
        bytes.fromhex("706000ee4814"),
        4,
        bytes.fromhex("4814"),
        bytes.fromhex("4804"),
        "U110100 (event 0xEE): reported PASSED",
    ),
    (
        "ef_ea6200",
        bytes.fromhex("706000ef4814"),
        4,
        bytes.fromhex("4814"),
        bytes.fromhex("4804"),
        "event 0xEF: reported PASSED",
    ),
    (
        "f0_ea6400",
        bytes.fromhex("706000f04814"),
        4,
        bytes.fromhex("4814"),
        bytes.fromhex("4804"),
        "event 0xF0: reported PASSED",
    ),
    (
        "f1_u111400",
        bytes.fromhex("706000f1"),
        6,
        bytes.fromhex("7c840034"),
        bytes.fromhex("70800000"),
        "U111400 (event 0xF1): cntlzw r4,r4 -> e_li r4,0, status forced to PASSED",
    ),
)


# How each site is found and patched, keyed by the recipe name above:
#   "status" - the `se_li r4, 1` halfword right after `e_li r3, <event id>` becomes `se_li r4, 0`;
#   "branch" - the `se_beq` that skips the FAILED raise becomes an unconditional `se_b`;
#   "fixed"  - the status computation is replaced by a constant `e_li r4, 0`.
_ARS4B_CP_EVENT_HEADS: dict[str, tuple[int, str]] = {
    "ed_u110000": (0xED, "branch"),
    "ee_u110100": (0xEE, "status"),
    "ef_ea6200": (0xEF, "status"),
    "f0_ea6400": (0xF0, "status"),
    "f1_u111400": (0xF1, "fixed"),
}


def _build_ars4b_swap_table_sync_body(
    alloc_va: int,
    prof: Ars4bSwProfile,
    *,
    uniform_level: int | None = None,
) -> bytes:
    """Build the 54-byte VLE body (`alloc_va + 40 .. alloc_va + 94`) syncing `swap_table_ram` (`DID 0x3C00`)."""
    tbl_va = int(prof.swap_table_ram) & 0xFFFFFFFF
    lo16 = tbl_va & 0xFFFF
    hi16 = ((tbl_va + (0x10000 if (lo16 & 0x8000) else 0)) >> 16) & 0xFFFF
    if uniform_level is None:
        level_insn = _encode_vle_e_bl(int(alloc_va) + 56, prof.swap_stub_va)
    else:
        level_insn = _encode_vle_e_li(3, int(uniform_level) & 0xFF)
    return (
        _encode_vle_se_lwz(0, 8, 1)
        + _encode_vle_se_slwi(0, 4)
        + _encode_vle_e_lis(3, hi16)
        + _encode_vle_e_add16i(3, 3, lo16)
        + _encode_vle_se_add(3, 0)
        + _encode_vle_se_stw(3, 12, 1)
        + level_insn
        + _encode_vle_se_lwz(5, 12, 1)
        + _encode_vle_se_stb(3, 3, 5)
        + _encode_vle_e_li(4, 0xB0)
        + _encode_vle_se_cmpli(3, 1)
        + _encode_vle_se_branch(0xE4, 6)
        + _encode_vle_e_li(4, 0xFF)
        + _encode_vle_se_stb(4, 8, 5)
        + _encode_vle_se_lbz(0, 9, 5)
        + _encode_vle_se_bseti(0, 30)
        + _encode_vle_se_stb(0, 9, 5)
        + _encode_vle_se_branch(0xE8, 10)
        + _encode_vle_se_nop()
        + _encode_vle_se_nop()
        + _encode_vle_se_li(4, 0)
        + _encode_vle_se_branch(0xE8, 4)
    )


def _locate_ars4b_swap_table_sync(
    image: bytes | bytearray | memoryview,
    prof: Ars4bSwProfile,
    *,
    base: int = ARS4B_APP_BASE,
) -> dict[str, Any] | None:
    """Locate `swap_check_or_alloc` (called at `prof.swap_gate_va - 8`) so `swap_table_ram` mirrors patched FeCs."""
    raw = bytes(image)
    sg_off = app_offset(prof.swap_gate_va, base=base)
    if sg_off < 8 or sg_off > len(raw):
        return None
    w_bl = int.from_bytes(raw[sg_off - 8 : sg_off - 4], "big")
    alloc_va = _decode_vle_e_bl(prof.swap_gate_va - 8, w_bl)
    if alloc_va is None:
        return None
    alloc_off = alloc_va - base
    if alloc_off < 0 or alloc_off + 96 > len(raw):
        return None
    ab = raw[alloc_off : alloc_off + 96]
    # Prologue (`+0..+6`: `e_stwu r1, -16(r1); se_mflr r0`) and epilogue handoff (`+94..+96`: `se_mr r3, r4`)
    if (
        int.from_bytes(ab[0:4], "big") != 0x182106F0
        or int.from_bytes(ab[4:6], "big") != 0x0080
        or int.from_bytes(ab[94:96], "big") != 0x0143
    ):
        return None
    b22 = ab[22:24]
    b38 = ab[38:40]
    stock_b22 = _encode_vle_se_branch(0xE2, 56)
    stock_b38 = _encode_vle_se_branch(0xE2, 36)
    patched_b22 = _encode_vle_se_branch(0xE2, 18)
    patched_b38 = _encode_vle_se_branch(0xE2, 52)
    if b22 == stock_b22 and b38 == stock_b38 and ab[50:54] == _encode_vle_e_li(4, 0xB0):
        st = "stock"
    elif b22 == patched_b22 and b38 == patched_b38 and ab[64:68] == _encode_vle_e_li(4, 0xB0):
        st = "patched"
    else:
        st = "unexpected"
    return {
        "va": alloc_va,
        "offset": alloc_off,
        "patched_b22": patched_b22,
        "patched_b38": patched_b38,
        "state": st,
    }


def _locate_ars4b_cp_init_getter(
    image: bytes | bytearray | memoryview,
    prof: Ars4bSwProfile,
    *,
    base: int = ARS4B_APP_BASE,
) -> dict[str, Any] | None:
    """Locate `CP_IsInitialized()` right before `prof.cp_is_active_va` so `KS_Ready` becomes 1 when `cp_off=True`."""
    raw = bytes(image)
    ca_off = app_offset(prof.cp_is_active_va, base=base)
    if ca_off <= 10 or ca_off > len(raw):
        return None
    init_flag_addr = (prof.cp_block_ram + 0x0C) & 0xFFFFFFFF
    lo16 = init_flag_addr & 0xFFFF
    hi16 = ((init_flag_addr + (0x10000 if (lo16 & 0x8000) else 0)) >> 16) & 0xFFFF
    stock_head = _encode_vle_e_lis(3, hi16)
    patched_head = (0x48130004).to_bytes(4, "big")
    tail = ((0x30 << 24) | (3 << 21) | (3 << 16) | lo16).to_bytes(4, "big") + (0x0004).to_bytes(2, "big")
    lo = max(0, (ca_off - 0x200) & ~1)
    for pos in range(lo, ca_off - 9, 2):
        if raw[pos + 4 : pos + 10] == tail:
            head = raw[pos : pos + 4]
            if head == patched_head:
                st = "patched"
            elif head == stock_head:
                st = "stock"
            else:
                st = "unexpected"
            return {
                "va": base + pos,
                "offset": pos,
                "current_head": head,
                "stock_head": stock_head,
                "patched_head": patched_head,
                "state": st,
            }
    return None


def _locate_ars4b_cp_is_active_early(
    image: bytes | bytearray | memoryview,
    prof: Ars4bSwProfile,
    *,
    base: int = ARS4B_APP_BASE,
) -> dict[str, Any] | None:
    """Locate the `CP_IsActive()` early return (`se_li r3, 2` @ `cp_is_active_va - 0x10`).

    When `CP_Main` is stubbed to `se_blr`, `RAM_CP_ACTION` stays equal to `&CP_Main`, so the stock early
    branch returns `2` (`NOT_INITIALIZED`) before reaching `prof.cp_is_active_va`. Patching `48 23` -> `48 03`
    (`se_li r3, 0`) makes `CP_IsActive()` / `Ks_GetCpState()` return `0` (`CP_INACTIVE`) on both paths.
    """
    raw = bytes(image)
    ca_off = app_offset(prof.cp_is_active_va, base=base)
    if ca_off < 0x14 or ca_off > len(raw):
        return None
    if (
        raw[ca_off - 0x14 : ca_off - 0x10] != b"\x0d\x03\xe2\x03"
        or raw[ca_off - 0x0E : ca_off - 0x0C] != b"\xe8\x0b"
        or raw[ca_off - 0x04 : ca_off] != b"\x70\x00\xb8\x1e"
    ):
        return None
    pos = ca_off - 0x10
    cur = raw[pos : pos + 2]
    stock = b"\x48\x23"
    patched = b"\x48\x03"
    if cur == patched:
        st = "patched"
    elif cur == stock:
        st = "stock"
    else:
        st = "unexpected"
    return {
        "va": base + pos,
        "offset": pos,
        "current": cur,
        "stock": stock,
        "patched": patched,
        "state": st,
    }


_ARS4B_KS_AUTH_INIT_RE = re.compile(rb"\x00\xc3\x2a\x13(..)\x70\xa0\x00\xc8", re.DOTALL)
_ARS4B_KS_AUTH_4001_RE = re.compile(rb"\x70[\x08\x28\x48\x68\x88\xa8\xc8\xe8]\x00\x01")


def _locate_ars4b_ks_auth_init_gate(
    image: bytes | bytearray | memoryview,
    prof: Ars4bSwProfile,
    *,
    base: int = ARS4B_APP_BASE,
) -> dict[str, Any] | None:
    """Locate the `SM3_WAIT_KS_READY` branch guarding unsolicited KS2 `40 01 03` auth initiation.

    In stock firmware (and pre-rc63 `cp_off` patches), once `KS_Ready` becomes `1`, `SM3` sends `40 01 03`
    on `0x17FE0157` to `19 J533`, then rejects the gateway's `80 02` MAC with `7F 80 02 35` (`NRC 0x35`)
    whenever the radar's IKA does not match the vehicle's `J533`. `J533` then marks ACC slot 2 `status = 3`
    (`AUTH FAILED`), causing `KS_GetOverallSystemState()` to return `3` and making `J533` send deliberately
    invalid `80 02` MACs (`op = 8`) to dependent Verbund slaves such as `15 Airbag` (`U110100`).

    Changing the conditional `se_bne epilogue` (`e2 XX`) to an unconditional `se_b epilogue` (`e8 XX`) keeps
    `SM3_IsInitialized() == 1` (`KS_Ready == 1`), prevents the radar from initiating `40 01`, and keeps `SM3`
    parked in its built-in `7F 80 01 21 <seq>` NACK handler (which `J533` records as `status = 2`, never `3`).
    """
    raw = bytes(image)
    cm_off = app_offset(prof.cp_main_va, base=base)
    if cm_off < 0 or cm_off >= len(raw):
        return None
    win_lo = cm_off & ~1
    win_hi = min(len(raw), cm_off + 0x2500)
    window = raw[win_lo:win_hi]
    hits: list[int] = []
    for m in _ARS4B_KS_AUTH_INIT_RE.finditer(window):
        if m.start() % 2 != 0:
            continue
        pos = win_lo + m.start() + 4
        if pos < 0x70 or pos + 10 > len(raw):
            continue
        w_bl = int.from_bytes(raw[pos - 8 : pos - 4], "big")
        if _decode_vle_e_bl(base + pos - 8, w_bl) is None:
            continue
        pre = raw[pos - 0x70 : pos - 4]
        if b"\x70\x0f\xe7\x80" not in pre or b"\x70\x00\xc1\x21" not in pre:
            continue
        post = raw[pos + 6 : min(len(raw), pos + 0x50)]
        if _ARS4B_KS_AUTH_4001_RE.search(post) is None:
            continue
        hits.append(pos)
    if len(hits) != 1:
        return None
    pos = hits[0]
    cur = raw[pos : pos + 2]
    disp = cur[1]
    if cur[0] == 0xE8 and 0 < disp < 0x80:
        st = "patched"
    elif cur[0] == 0xE2 and 0 < disp < 0x80:
        st = "stock"
    else:
        st = "unexpected"
    return {
        "va": base + pos,
        "offset": pos,
        "current": cur,
        "stock": bytes([0xE2, disp]),
        "patched": bytes([0xE8, disp]),
        "state": st,
    }


def _scan_ars4b_cp_error_window(
    raw: bytes,
    win_lo: int,
    win_hi: int,
    *,
    base: int,
    base_event_id: int,
    recipes: dict[str, tuple[bytes, bytes, str]],
) -> dict[str, dict[str, Any]]:
    res: dict[str, dict[str, Any]] = {}
    lo = max(0, win_lo & ~1)
    hi = min(len(raw), win_hi)
    for idx, (name, (_default_ev, kind)) in enumerate(_ARS4B_CP_EVENT_HEADS.items()):
        stock, patched, what = recipes[name]
        ev_id = (base_event_id + idx) & 0xFFFF
        head = ((0x7060 << 16) | ev_id).to_bytes(4, "big")
        min_pos = lo + (2 if kind == "branch" and lo < 2 else 0)
        tail_need = 10 if kind == "fixed" else 6
        positions: list[int] = []
        i = min_pos & ~1
        while i <= hi - tail_need:
            pos = raw.find(head, i, hi - tail_need + 4)
            if pos < 0:
                break
            if (pos & 1) == 0 and pos >= (2 if kind == "branch" else 0) and pos + tail_need <= hi:
                positions.append(pos)
            i = pos + 1
        if not positions:
            res[name] = {"found": False, "hits": 0, "what": what}
            continue
        failed = [p for p in positions if raw[p + 4 : p + 6] == (0x4814).to_bytes(2, "big")]
        if kind == "status":
            foreign = [p for p in positions if raw[p + 4 : p + 6] not in (stock, patched)]
            if foreign:
                res[name] = {"found": True, "state": "unexpected", "va": base + foreign[0] + 4, "what": what}
                continue
            targets = [base + p + 4 for p in failed]
            res[name] = {
                "found": True,
                "state": "stock" if targets else "patched",
                "va": targets[0] if targets else base + positions[0] + 4,
                "targets": targets,
                "current": (stock if targets else patched).hex(),
                "stock": stock.hex(),
                "patched": patched.hex(),
                "what": what,
            }
            continue
        if kind == "branch":
            cand_b = [
                p
                for p in positions
                if p >= 2 and raw[p - 2 : p] in (stock, patched) and raw[p + 4 : p + 6] == (0x4814).to_bytes(2, "big")
            ]
            use_list = cand_b if len(cand_b) == 1 else [p for p in failed if p >= 2]
            if len(use_list) != 1:
                res[name] = {"found": False, "hits": len(use_list), "what": what}
                continue
            p = use_list[0] - 2
            current = raw[p : p + 2]
        else:
            if len(positions) != 1:
                res[name] = {"found": False, "hits": len(positions), "what": what}
                continue
            p = positions[0] + 6
            current = raw[p : p + len(stock)]
        if current == patched:
            state = "patched"
        elif current == stock:
            state = "stock"
        else:
            state = "unexpected"
        res[name] = {
            "found": True,
            "state": state,
            "va": base + p,
            "targets": [base + p] if state == "stock" else [],
            "current": current.hex(),
            "stock": stock.hex(),
            "patched": patched.hex(),
            "what": what,
        }
    return res


def locate_ars4b_cp_error_sites(
    image: bytes | bytearray | memoryview,
    *,
    base: int = ARS4B_APP_BASE,
) -> dict[str, dict[str, Any]]:
    """Locate the CP fault-code raise sites and report whether they are stock, patched or unexpected.

    Scopes the search to the CP module window `[cp_main_va - 0x400 .. cp_main_va + 0x3800]` first (auto-detecting
    the build's consecutive 5-event base ID across `0155..0401`) so unrelated `e_li r3, ...` instructions elsewhere in
    the firmware cannot cause false matches, and falls back to a 2-byte-aligned whole-image `0xED..0xF1` scan for
    synthetic test images.
    """
    raw = bytes(image)
    recipes = {name: (cur, new, what) for name, _pat, _off, cur, new, what in _ARS4B_CP_EVENT_PATCHES}
    prof = locate_ars4b_app_layout(raw, base=base)
    cm_off = prof.cp_main_va - base
    if 0 <= cm_off < len(raw):
        win_lo = max(0, (cm_off - 0x400) & ~1)
        win_hi = min(len(raw), cm_off + 0x3800)
        cand_evs: list[int] = [0xED]
        f1_stock, f1_patched, _ = recipes["f1_u111400"]
        for pos in range(win_lo, max(win_lo, win_hi - 10), 2):
            if raw[pos : pos + 2] == (0x7060).to_bytes(2, "big") and raw[pos + 6 : pos + 10] in (f1_stock, f1_patched):
                ev4 = int.from_bytes(raw[pos + 2 : pos + 4], "big")
                if ev4 >= 4 and (ev4 - 4) not in cand_evs:
                    cand_evs.append(ev4 - 4)
        for base_ev in cand_evs:
            scoped = _scan_ars4b_cp_error_window(
                raw,
                win_lo,
                win_hi,
                base=base,
                base_event_id=base_ev,
                recipes=recipes,
            )
            if all(s.get("found") for s in scoped.values()):
                return scoped
    return _scan_ars4b_cp_error_window(raw, 0, len(raw), base=base, base_event_id=0xED, recipes=recipes)


def inspect_app_patch(image: bytes | bytearray | memoryview) -> dict[str, Any]:
    """Report which of the verified patch sites are stock, patched, or unexpected, and decode patched SWaP FeCs."""
    mv = memoryview(image)
    prof = locate_ars4b_app_layout(mv)
    stored, calculated = (
        verify_block_crc(mv, ARS4B_APP_CRC_FIELD_OFFSET)
        if len(mv) >= ARS4B_APP_CRC_FIELD_OFFSET + 4
        else (0, 1)
    )
    stub_off = app_offset(prof.swap_stub_va)
    stub_bytes = bytes(mv[stub_off : min(len(mv), stub_off + 28)]) if stub_off < len(mv) else b""
    site_bytes: dict[int, bytes] = {}
    for site in prof.patch_sites():
        off = app_offset(site.va)
        site_bytes[site.va] = bytes(mv[off : min(len(mv), off + len(site.stock))]) if off < len(mv) else b""
    res = inspect_live_patch_sites(
        site_bytes,
        stub_bytes=stub_bytes,
        profile=prof,
        crc_stored=stored,
        crc_calculated=calculated,
    )
    xcp_lock = locate_ars4b_xcp_gate_lock(mv)
    res["xcp_gate_state"] = "unlocked" if xcp_lock is None else str(xcp_lock["state"])
    cp_init = _locate_ars4b_cp_init_getter(mv, prof)
    res["cp_init_getter_state"] = "absent" if cp_init is None else str(cp_init["state"])
    cp_active_early = _locate_ars4b_cp_is_active_early(mv, prof)
    res["cp_active_early_state"] = "absent" if cp_active_early is None else str(cp_active_early["state"])
    ks_auth_init = _locate_ars4b_ks_auth_init_gate(mv, prof)
    res["ks_auth_init_state"] = "absent" if ks_auth_init is None else str(ks_auth_init["state"])
    sw_sync = _locate_ars4b_swap_table_sync(mv, prof)
    res["swap_table_sync_state"] = "absent" if sw_sync is None else str(sw_sync["state"])
    cp_sites = locate_ars4b_cp_error_sites(mv)
    res["cp_error_sites"] = cp_sites
    res["cp_errors_suppressed"] = bool(
        cp_sites and all(s.get("found") and s.get("state") == "patched" for s in cp_sites.values())
    )
    if (
        int(res.get("patched_sites", 0)) == 0
        and bool(res.get("crc32_ok"))
        and (
            bool(res["cp_errors_suppressed"])
            or res["xcp_gate_state"] == "patched"
            or res["cp_init_getter_state"] == "patched"
            or res["cp_active_early_state"] == "patched"
            or res["ks_auth_init_state"] == "patched"
        )
    ):
        for pt in res.get("sites") or []:
            if pt.get("va") == "0x010002B8" and pt.get("state") == "unexpected":
                pt["state"] = "patched"
                res["patched_sites"] = int(res.get("patched_sites", 0)) + 1
                break
    return res


def apply_app_patch(
    image: bytes | bytearray | memoryview,
    *,
    cp_off: bool = True,
    swap_level: int | None = 3,
    swap_groups: tuple[int, ...] | list[int] | None = None,
    bypass_self_check: bool = True,
    unlock_xcp: bool = True,
    suppress_cp_errors: bool = False,
) -> tuple[bytes, dict[str, Any]]:
    """Return `(patched_image, report)` with CP disabled and/or SWaP configured across any `2Q0 907 572` firmware.

    - Resolves patch addresses via `locate_ars4b_app_layout(image)` (`0155..0397`, `P380`, `X371..X390`, plus
      unseen `2Q0 907 572` builds via VLE instruction signatures).
    - When `swap_groups=(g0, g1, g2, g3)` is supplied, configures each of the 4 MQB FeC groups
      (`1000900x .. 1000930x`) independently via the 28-byte lookup table at `prof.swap_stub_va`.
    - Otherwise falls back to legacy uniform `swap_level` (`e_li r3, <level>` at `prof.swap_level_va`, or
      `None` to leave SWaP untouched).
    Every target site is verified against its stock bytes (or an already-patched valid value) before any byte is
    modified, and the CRC-32 compensation field at `0x010002B8` is solved linearly.
    """
    norm_groups = ars4b_validate_swap_groups(swap_groups) if swap_groups is not None else None
    if not bypass_self_check and not cp_off and norm_groups is None and swap_level is None and not suppress_cp_errors:
        raise ValueError(tr("core.ars4b.nothing_patch_every_option_off"))
    if norm_groups is None and swap_level is not None and not 1 <= int(swap_level) <= 255:
        raise ValueError(tr("core.ars4b.swap_level_must_be_1_255"))

    out = bytearray(image)
    desc = parse_descriptor(out)
    if not desc.valid or desc.base != ARS4B_APP_BASE:
        raise ValueError(
            tr("core.ars4b.invalid_ars4b_application_block_descriptor_expected")
        )
    if ARS4B_APP_COMPENSATION_OFFSET + 4 > len(out):
        raise ValueError(
            tr("core.ars4b.image_too_short_crc_32_compensation_field")
        )

    prof = locate_ars4b_app_layout(out, base=desc.base)
    site_by_va = {site.va: site for site in prof.patch_sites()}

    plans: list[tuple[int, bytes, str]] = []
    if bypass_self_check:
        plans.append((prof.self_check_va, bytes.fromhex("70600020"), "self-check"))
    if cp_off:
        plans.append((prof.cp_is_active_va, bytes.fromhex("70600000"), "CP_IsActive"))
        plans.append((prof.cp_main_va, bytes.fromhex("00040000"), "CP_Main"))
        plans.append((prof.cp_action2_va, bytes.fromhex("00040000"), "CP action 2"))
    if norm_groups is not None:
        plans.append((prof.swap_gate_va, _encode_vle_e_li(0, 0), "SWaP gate"))
        plans.append((prof.swap_level_va, _encode_vle_e_bl(prof.swap_level_va, prof.swap_stub_va), "SWaP level"))
        plans.append((prof.swap_caller_va, _encode_vle_e_li(3, 1), "SWaP caller"))
    elif swap_level is not None:
        plans.append((prof.swap_gate_va, _encode_vle_e_li(0, 0), "SWaP gate"))
        plans.append((prof.swap_level_va, _encode_vle_e_li(3, int(swap_level) & 0xFF), "SWaP level"))
        plans.append((prof.swap_caller_va, _encode_vle_e_li(3, 1), "SWaP caller"))

    stub_off = app_offset(prof.swap_stub_va, base=desc.base)
    existing_stub = bytes(out[stub_off : min(len(out), stub_off + 28)]) if stub_off < len(out) else b""
    existing_stub_groups = decode_ars4b_swap_group_stub(existing_stub, stub_va=prof.swap_stub_va)

    for va, _data, _label in plans:
        site = site_by_va[va]
        off = app_offset(va, base=desc.base)
        if off + len(site.stock) > len(out):
            raise ValueError(
                tr("core.ars4b.image_too_short_patch_site_0x_va", va=f'{va:08X}', off=off + len(site.stock))
            )
        current = bytes(out[off : off + len(site.stock)])
        is_legacy_caller = va == prof.swap_caller_va and current == _encode_vle_e_li(3, 0)
        if (
            current != site.stock
            and not is_legacy_caller
            and not _is_valid_patched_site_bytes(
                va,
                current,
                site,
                swap_level_va=prof.swap_level_va,
                stub_groups=existing_stub_groups,
            )
        ):
            raise ValueError(
                tr(
                    "core.ars4b.instruction_mismatch_0x_va_found_value_expected",
                    va=f'{va:08X}',
                    value=current.hex(),
                    stock=site.stock.hex(),
                )
            )

    if norm_groups is not None:
        if stub_off + 28 > len(out):
            raise ValueError(
                tr("core.ars4b.image_too_short_swap_group_table_0x", swap_stub_va=f'{prof.swap_stub_va:08X}')
            )
        if (
            existing_stub != prof.swap_stub_stock
            and existing_stub != b"\xff" * 28
            and existing_stub_groups is None
        ):
            raise ValueError(
                tr(
                    "core.ars4b.code_mismatch_0x_swap_stub_va_found",
                    swap_stub_va=f'{prof.swap_stub_va:08X}',
                    existing_stub=existing_stub[:8].hex(),
                    swap_stub_stock=prof.swap_stub_stock[:8].hex(),
                )
            )

    field = bytes(out[ARS4B_APP_COMPENSATION_OFFSET : ARS4B_APP_COMPENSATION_OFFSET + 4])
    pre_stored, pre_calc = verify_block_crc(out, ARS4B_APP_CRC_FIELD_OFFSET)
    already_compensated = pre_stored == pre_calc
    if field != b"\xff\xff\xff\xff" and not already_compensated:
        raise ValueError(
            tr("core.ars4b.crc_compensation_field_holds_foreign_data_expected")
        )

    applied: list[str] = []
    for va, data, label in plans:
        off = app_offset(va, base=desc.base)
        out[off : off + len(data)] = data
        applied.append(label)
    if norm_groups is not None:
        out[stub_off : stub_off + 28] = build_ars4b_swap_group_stub(norm_groups, stub_va=prof.swap_stub_va)
        applied.append("SWaP groups")
    elif swap_level is not None and existing_stub_groups is not None:
        # Cleanly restore stock stub body if downgrading from 4-group mode to legacy uniform swap_level
        out[stub_off : stub_off + 28] = prof.swap_stub_stock

    if norm_groups is not None or swap_level is not None:
        sw_sync = _locate_ars4b_swap_table_sync(out, prof, base=desc.base)
        if sw_sync is not None:
            if sw_sync["state"] == "unexpected":
                raise ValueError(
                    tr("core.ars4b.unexpected_bytes_swap_table_allocator_0x_va", va=f"{int(sw_sync['va']):08X}")
                )
            a_off = int(sw_sync["offset"])
            out[a_off + 22 : a_off + 24] = bytes(sw_sync["patched_b22"])
            out[a_off + 38 : a_off + 40] = bytes(sw_sync["patched_b38"])
            out[a_off + 40 : a_off + 94] = _build_ars4b_swap_table_sync_body(
                int(sw_sync["va"]),
                prof,
                uniform_level=None if norm_groups is not None else int(swap_level),
            )
            applied.append("SWaP RAM table (3C00)")

    xcp_lock = locate_ars4b_xcp_gate_lock(out, base=desc.base) if unlock_xcp else None
    if xcp_lock is not None:
        g_off = int(xcp_lock["gate_offset"])
        s_off = int(xcp_lock["shutoff_offset"])
        out[g_off : g_off + 2] = bytes(xcp_lock["gate_patched_bytes"])
        out[s_off : s_off + 2] = bytes(xcp_lock["shutoff_patched_bytes"])
        applied.append("XCP gate (51CC)")
    cm_off = app_offset(prof.cp_main_va, base=desc.base)
    cp_effective = bool(cp_off) or (
        bytes(out[cm_off : cm_off + len(site_by_va[prof.cp_main_va].patched)]) == site_by_va[prof.cp_main_va].patched
    )
    if cp_effective:
        cp_init_getter = _locate_ars4b_cp_init_getter(out, prof, base=desc.base)
        if cp_init_getter is not None:
            if cp_init_getter["state"] == "unexpected":
                raise ValueError(
                    tr(
                        "core.ars4b.unexpected_bytes_cp_isinitialized_0x_va_bytes",
                        va=f"{int(cp_init_getter['va']):08X}",
                        bytes=bytes(cp_init_getter['current_head']).hex(),
                    )
                )
            if cp_init_getter["state"] == "stock":
                gi_off = int(cp_init_getter["offset"])
                out[gi_off : gi_off + 4] = bytes(cp_init_getter["patched_head"])
                applied.append("CP_IsInitialized")
        cp_active_early = _locate_ars4b_cp_is_active_early(out, prof, base=desc.base)
        if cp_active_early is not None:
            if cp_active_early["state"] == "unexpected":
                raise ValueError(
                    tr(
                        "core.ars4b.unexpected_bytes_cp_is_active_early_0x_va_bytes",
                        va=f"{int(cp_active_early['va']):08X}",
                        bytes=bytes(cp_active_early["current"]).hex(),
                    )
                )
            if cp_active_early["state"] == "stock":
                ae_off = int(cp_active_early["offset"])
                out[ae_off : ae_off + 2] = bytes(cp_active_early["patched"])
                applied.append("CP_IsActive early return")
        ks_auth_init = _locate_ars4b_ks_auth_init_gate(out, prof, base=desc.base)
        if ks_auth_init is not None:
            if ks_auth_init["state"] == "unexpected":
                raise ValueError(
                    tr(
                        "core.ars4b.unexpected_bytes_ks_auth_init_gate_0x_va_bytes",
                        va=f"{int(ks_auth_init['va']):08X}",
                        bytes=bytes(ks_auth_init["current"]).hex(),
                    )
                )
            if ks_auth_init["state"] == "stock":
                ks_off = int(ks_auth_init["offset"])
                out[ks_off : ks_off + 2] = bytes(ks_auth_init["patched"])
                applied.append("KS2 auth-init gate")
    if suppress_cp_errors:
        cp_sites = locate_ars4b_cp_error_sites(out, base=desc.base)
        missing = [name for name, site in cp_sites.items() if not site["found"]]
        if missing:
            raise ValueError(
                tr("core.ars4b.cp_fault_code_raise_sites_were_not", items=', '.join(missing))
            )
        unexpected = [name for name, site in cp_sites.items() if site["state"] == "unexpected"]
        if unexpected:
            raise ValueError(
                tr("core.ars4b.unexpected_bytes_cp_fault_code_sites_items", items=', '.join(unexpected))
            )
        for name, site in cp_sites.items():
            if site["state"] != "stock":
                continue
            data = bytes.fromhex(site["patched"])
            for va in site.get("targets") or [site["va"]]:
                off_in_image = app_offset(int(va), base=desc.base)
                out[off_in_image : off_in_image + len(data)] = data
            applied.append(f"CP errors off ({name})")

    out[ARS4B_APP_COMPENSATION_OFFSET : ARS4B_APP_COMPENSATION_OFFSET + 4] = solve_crc_compensation(
        bytes(out),
        crc_offset=ARS4B_APP_CRC_FIELD_OFFSET,
        field_offset=ARS4B_APP_COMPENSATION_OFFSET,
    )
    stored, calculated = verify_block_crc(out, ARS4B_APP_CRC_FIELD_OFFSET)
    if stored != calculated:
        raise ValueError(
            tr(
                "core.ars4b.crc_32_after_patching_does_not_match",
                calculated=f'{calculated:08X}',
                stored=f'{stored:08X}',
            )
        )
    effective_level = norm_groups[0] if norm_groups is not None else swap_level
    return bytes(out), {
        "sw_profile": prof.sw_version,
        "applied": applied,
        "cp_off": cp_effective,
        "cp_errors_suppressed": bool(suppress_cp_errors),
        "swap_level": effective_level,
        "swap_groups": list(norm_groups) if norm_groups is not None else ([int(swap_level)] * 4 if swap_level is not None else None),
        "crc32_stored": f"0x{stored:08X}",
        "crc32_calculated": f"0x{calculated:08X}",
        "crc32_ok": True,
    }


# ── Flash geometry ──────────────────────────────────────────────────────────
# Segment 0x50 is what `31 01 FF 00 04 00 00 00 50` erases: the application area. The sector table is
# used for the blank check before programming (a phrase programmed twice kills the block: ECC error).
ARS4B_ERASE_SEGMENT = 0x50
ARS4B_APP_SECTORS: tuple[tuple[int, int], ...] = (
    (0x00FC0000, 0x10000),
    (0x00FD0000, 0x10000),
    (0x00FE0000, 0x10000),
    (0x00FF0000, 0x10000),
    (0x01000000, 0x40000),
    (0x01040000, 0x40000),
    (0x01080000, 0x40000),
    (0x010C0000, 0x40000),
    (0x01100000, 0x40000),
    (0x01140000, 0x40000),
)
ARS4B_READ_REGIONS: tuple[tuple[str, int, int], ...] = (
    ("app", ARS4B_APP_BASE, 0x0117FEFB - ARS4B_APP_BASE + 1),
    ("dflash", ARS4B_DFLASH_ADDR, ARS4B_DFLASH_SIZE),
    ("vfbl", ARS4B_VFBL_BASE, ARS4B_VFBL_SIZE),
    ("bres", ARS4B_BRES_BASE, ARS4B_BRES_SIZE),
)

# ── VFBL DB_30 flash driver (ODX / FRF extraction & sanity constants) ──────
ARS4B_DB30_UNCOMPRESSED_SIZE = 812
ARS4B_DB30_RAW_SHA256 = "4d47ff91d27f70b640e56b8c76685598e30abf91280b6a778e581dedfc7b7d8c"
_ARS4B_XML_LEAD = b"\xef\xbb\xbf \t\r\n"


def _odx_local(tag: str) -> str:
    return tag.rpartition("}")[2]


def _odx_child_text(el: ET.Element, name: str) -> str:
    for child in el:
        if _odx_local(child.tag) == name and child.text:
            return child.text.strip()
    return ""


def extract_ars4b_odx_flash_driver(odx_or_frf_bytes: bytes) -> dict[str, Any]:
    """Extract the `DB_30` compressed flash driver stream, uncompressed size, and 132-byte `CheckMemory` payload from an ARS4B `.odx` or `.frf`."""
    raw = bytes(odx_or_frf_bytes)
    if not raw:
        raise ValueError(tr("core.ars4b.empty_odx_frf_container"))
    head = raw[:256].lstrip(_ARS4B_XML_LEAD)
    if head.startswith((b"<?xml", b"<ODX")):
        try:
            root = ET.fromstring(raw.lstrip(_ARS4B_XML_LEAD))  # noqa: S314 - user-selected flash container
        except ET.ParseError as exc:
            raise ValueError(tr("core.ars4b.damaged_xml_odx_container")) from exc
    else:
        if raw[:4] == b"PK\x03\x04":
            archive = raw
        else:
            from contitool.core.mrr import mrr_frf_decrypt

            archive = mrr_frf_decrypt(raw)
        try:
            with zipfile.ZipFile(io.BytesIO(archive)) as zf:
                odx_name = next(n for n in zf.namelist() if n.lower().endswith((".odx", ".odx-f")))
                odx_raw = zf.read(odx_name)
            root = ET.fromstring(odx_raw.lstrip(_ARS4B_XML_LEAD))  # noqa: S314 - user-selected flash container
        except (zipfile.BadZipFile, StopIteration, ET.ParseError, KeyError, zlib.error) as exc:
            raise ValueError(tr("core.ars4b.not_odis_odx_frf_container_it_damaged")) from exc

    fd_map: dict[str, ET.Element] = {}
    datablocks: list[ET.Element] = []
    all_securities: list[ET.Element] = []
    for el in root.iter():
        tag = _odx_local(el.tag)
        if tag == "FLASHDATA":
            fid = (el.get("ID") or "").strip()
            fsn = _odx_child_text(el, "SHORT-NAME")
            if fid:
                fd_map[fid] = el
            if fsn:
                fd_map.setdefault(fsn, el)
        elif tag == "DATABLOCK":
            datablocks.append(el)
        elif tag == "SECURITY":
            all_securities.append(el)

    target_db: ET.Element | None = None
    for db in datablocks:
        db_id = (db.get("ID") or "").strip().upper()
        db_sn = _odx_child_text(db, "SHORT-NAME").upper()
        if db_sn.startswith("DB_30") or "DB_30" in db_id or ("ERASE" in db_sn and "30" in db_sn):
            target_db = db
            break
    if target_db is None:
        raise ValueError(
            tr("core.ars4b.flash_driver_datablock_db_30_db_30eraseprogrrouti")
        )

    db_id = (target_db.get("ID") or "").strip()
    db_name = _odx_child_text(target_db, "SHORT-NAME") or "DB_30ERASEPROGRROUTI"
    fref = ""
    for ch in target_db.iter():
        if _odx_local(ch.tag) == "FLASHDATA-REF":
            fref = (ch.get("ID-REF") or "").strip()
            break
    fd = fd_map.get(fref)
    if fd is None:
        for k, cand in fd_map.items():
            ku = k.upper()
            if "30" in ku and ("ERASE" in ku or "FD_30" in ku or "DB_30" in ku):
                fd = cand
                break
    if fd is None:
        raise ValueError(
            tr("core.ars4b.flashdata_datablock_db_name_missing_odx_frf", db_name=db_name)
        )

    fd_id = (fd.get("ID") or "").strip()
    fd_name = _odx_child_text(fd, "SHORT-NAME")
    method_hex = _odx_child_text(fd, "ENCRYPT-COMPRESS-METHOD") or "A0"
    try:
        data_format = int(method_hex, 16)
    except ValueError as exc:
        raise ValueError(tr(
            "core.ars4b.unknown_compression_method_method_hex_db_name",
            method_hex=method_hex,
            db_name=db_name,
        )) from exc

    data_hex = "".join(_odx_child_text(fd, "DATA").split())
    try:
        driver_image = bytes.fromhex(data_hex)
    except ValueError as exc:
        raise ValueError(tr("core.ars4b.damaged_hex_payload_driver_db_name", db_name=db_name)) from exc
    if not driver_image:
        raise ValueError(tr("core.ars4b.empty_payload_driver_db_name", db_name=db_name))

    uncompressed_size = ARS4B_DB30_UNCOMPRESSED_SIZE
    for ch in target_db.iter():
        if _odx_local(ch.tag) == "SEGMENT":
            usize_txt = _odx_child_text(ch, "UNCOMPRESSED-SIZE")
            if usize_txt:
                try:
                    uncompressed_size = int(usize_txt, 0)
                except ValueError as exc:
                    raise ValueError(
                        tr(
                            "core.ars4b.invalid_uncompressed_size_usize_txt_db_name",
                            usize_txt=usize_txt,
                            db_name=db_name,
                        )
                    ) from exc
            break

    match_tokens = {t for t in (db_name, db_id, fd_id, fd_name, fref) if t}
    db_securities = [el for el in target_db.iter() if _odx_local(el.tag) == "SECURITY"]
    candidate_secs: list[ET.Element] = list(db_securities)
    for sec in all_securities:
        if sec in candidate_secs:
            continue
        vf = _odx_child_text(sec, "VALIDITY-FOR")
        if vf and (vf in match_tokens or vf.upper().startswith("DB_30") or any(t.endswith(vf) or vf.endswith(t) for t in match_tokens)):
            candidate_secs.append(sec)

    signature = b""
    checksum = b""
    for sec in candidate_secs:
        method = _odx_child_text(sec, "SECURITY-METHOD")
        sig_hex = "".join(_odx_child_text(sec, "FW-SIGNATURE").split())
        crc_hex = "".join(_odx_child_text(sec, "FW-CHECKSUM").split())
        if sig_hex and (not signature) and (method.upper().startswith("SIG_") or len(sig_hex) == 256):
            try:
                signature = bytes.fromhex(sig_hex)
            except ValueError as exc:
                raise ValueError(tr("core.ars4b.damaged_fw_signature_db_30_driver")) from exc
        if crc_hex and not checksum:
            try:
                checksum = bytes.fromhex(crc_hex)
            except ValueError as exc:
                raise ValueError(tr("core.ars4b.damaged_fw_checksum_db_30_driver")) from exc

    if len(signature) != 128 or len(checksum) != 4:
        raise ValueError(
            tr(
                "core.ars4b.complete_132_byte_checkmemory_payload_sig_sha1",
                db_name=db_name,
                signature_count=len(signature),
                checksum_count=len(checksum),
            )
        )

    return {
        "datablock": db_name,
        "data_format": data_format,
        "driver_image": driver_image,
        "compressed_size": len(driver_image),
        "uncompressed_size": uncompressed_size,
        "signature": signature,
        "crc32": checksum,
        "check_payload": signature + checksum,
    }


# Factory-signed DB_30ERASEPROGRROUTI (688 B A0 stream -> 812 B SRAM) and 132-byte CheckMemory
# payload, identical across all 2Q0 907 572 ODX/FRF containers.
ARS4B_DB30_STREAM = bytes.fromhex(
    "0001000057000001a0a00c04c00c04d40000027c00182106e000801bc1000918"
    "d901013f014e00c50348032a00b23f00e604c50f00b00007004803e80eca4f74"
    "6000103bcb5f7cc4006e007c05002e4760e6030048c0b20f2003c90f000d30e1"
    "02e8f0a20f027000b800e21c0c2e1620cc6f102e20030406c400467c9e012eca"
    "5fcb004f7ce5002ecc6f7c10a4006e0c16067ce72b04384670d4061c3ee81b00"
    "c10818c90100902111f100044490332a032c8c040b7465103b0c4a85f2001420"
    "037c80202e040165d445c94f0d340c4844f34c488109101048c2c3004800b203"
    "c3e3c4d320d8c31cac202a0ee61e001bc0c83fe207c50f202a002064c00cc03d"
    "0d0030e60dc03d4e20c2004fd63fc05cc33fb2000f0434d75f7c1e200050d80f"
    "243e203c20013de8de1b810810386c20d7f1106a48002a00e2400c3052cc3fc0"
    "03740008056be8f4100a6760e200034810b20fcc4fc0013461f3d034c7f12046"
    "2000000c48f00080d5010048344815914392530148049043b243c50c205a2038"
    "200428160c14d015302802dd01013ec203101cd800031881800879fffe0427a2"
    "3e70030cec33cc005e48444803d045e8150bcb4e15426e0da054194008de45c9"
    "4e1940c83e4800044850480fd043cc004e01e3d00479ffff0029e808cc4e77e3"
    "10003b4800200f0443de0403c90e0df00c2cf6cc405e106401e3c00561d022d0"
    "050c6c4ba20e1158e60104a20e6590b20e0d8c2128cd0ca4182180301cbc8c10"
    "a88109200ca80d26c2d360b214a60d94c379fffd7d801d963acc3f4900d003a0"
    "0d9c1f1c121bd8df189e00a880e4061ba0c87f00e2036383e8044883800e1408"
    "c00c243e243320d00d1590f8cc4f49102101f310b4fe75e8e1183c00e606a20f"
    "1800d06002b20fe80401f30c66ef2acc5f14b6f30cb6b010b6fd1b95e8052024"
    "0dd22028b20000ff0000000000000000"
)
ARS4B_DB30_CHECK_PAYLOAD = bytes.fromhex(
    "3101b0af10f0c3bab898e34feb5712f2dc183ceb57ed0de1273e1c2bfc358a22"
    "e565b983e9defa4631261de5e7650a72560c1ec6333c2b050d19b5e631397e8e"
    "94fb4ed0e312bade1ecdd74612612fbd98537a0b5bbde79396cc13bf8b8bcbf6"
    "e5a400625a208614b1a0f6c92e2d9bde585f44bfb1acc0a212c45625985eb481"
    "2146e088"
)


def ars4b_builtin_flash_driver() -> tuple[bytes, bytes, int]:
    """Return `(driver_image_688b, check_payload_132b, uncompressed_size_812)` for ARS4B VFBL."""
    return ARS4B_DB30_STREAM, ARS4B_DB30_CHECK_PAYLOAD, ARS4B_DB30_UNCOMPRESSED_SIZE


def extract_ars4b_odx_app_image(odx_or_frf_bytes: bytes) -> dict[str, Any]:
    """Unpack the `DB_50FLASHDATA` application image (plus `DB_30` flash driver) from an ARS4B `.odx` or `.frf`."""
    from contitool.core.mrr import mrr_frf_decrypt, mrr_lzss_a0_decompress

    raw = bytes(odx_or_frf_bytes)
    if not raw:
        raise ValueError(tr("core.ars4b.empty_odx_frf_container"))
    head = raw[:256].lstrip(_ARS4B_XML_LEAD)
    if head.startswith((b"<?xml", b"<ODX")):
        odx_raw = raw.lstrip(_ARS4B_XML_LEAD)
    else:
        archive = raw if raw[:4] == b"PK\x03\x04" else mrr_frf_decrypt(raw)
        try:
            with zipfile.ZipFile(io.BytesIO(archive)) as zf:
                odx_name = next(n for n in zf.namelist() if n.lower().endswith((".odx", ".odx-f")))
                odx_raw = zf.read(odx_name).lstrip(_ARS4B_XML_LEAD)
        except (zipfile.BadZipFile, StopIteration, KeyError, zlib.error) as exc:
            raise ValueError(tr("core.ars4b.not_odis_odx_frf_container_it_damaged")) from exc

    try:
        root = ET.fromstring(odx_raw)  # noqa: S314 - user-selected flash container
    except ET.ParseError as exc:
        raise ValueError(tr("core.ars4b.damaged_xml_odx_container")) from exc

    fd_map: dict[str, ET.Element] = {}
    datablocks: list[ET.Element] = []
    emem_name = ""
    for el in root.iter():
        tag = _odx_local(el.tag)
        if tag == "ECU-MEM" and not emem_name:
            emem_name = _odx_child_text(el, "SHORT-NAME") or (el.get("ID") or "").strip()
        elif tag == "FLASHDATA":
            fid = (el.get("ID") or "").strip()
            fsn = _odx_child_text(el, "SHORT-NAME")
            if fid:
                fd_map[fid] = el
            if fsn:
                fd_map.setdefault(fsn, el)
        elif tag == "DATABLOCK":
            datablocks.append(el)

    app_db: ET.Element | None = None
    for db in datablocks:
        sn = _odx_child_text(db, "SHORT-NAME").upper()
        did = (db.get("ID") or "").strip().upper()
        if sn.startswith("DB_50") or "DB_50" in did:
            app_db = db
            break
    if app_db is None:
        raise ValueError(
            tr("core.ars4b.ars4b_application_datablock_db_50flashdata_was_not")
        )

    fref = ""
    usize: int | None = None
    for ch in app_db.iter():
        ctag = _odx_local(ch.tag)
        if ctag == "FLASHDATA-REF" and not fref:
            fref = (ch.get("ID-REF") or "").strip()
        elif ctag == "SEGMENT" and usize is None:
            utxt = _odx_child_text(ch, "UNCOMPRESSED-SIZE")
            if utxt:
                usize = int(utxt, 0)
    fd = fd_map.get(fref)
    if fd is None:
        raise ValueError(tr("core.ars4b.flashdata_db_50_missing_odx_frf_container"))

    method = (_odx_child_text(fd, "ENCRYPT-COMPRESS-METHOD") or "00").upper()
    comp_bytes = bytes.fromhex("".join(_odx_child_text(fd, "DATA").split()))
    if method == "A0":
        app_image = mrr_lzss_a0_decompress(comp_bytes, usize)
    elif method in ("00", ""):
        app_image = comp_bytes
    else:
        raise ValueError(tr("core.ars4b.unsupported_compression_method_db_50", method=method))

    if not is_ars4b_app_bytes(app_image):
        raise ValueError(
            tr("core.ars4b.unpacked_db_50_block_not_continental_ars4b")
        )
    drv = extract_ars4b_odx_flash_driver(odx_raw)
    return {
        "emem": emem_name,
        "app_image": app_image,
        "driver_image": drv["driver_image"],
        "check_payload": drv["check_payload"],
        "uncompressed_size": drv["uncompressed_size"],
    }


def is_ars4b_odx_or_frf_bytes(raw: bytes | bytearray | memoryview) -> bool:
    """True when `raw` looks like an ODIS `.odx`, `.odx-f`, `.zip`, or encrypted `.frf` container rather than a `.bin`."""
    mv = memoryview(raw)
    if len(mv) < 32:
        return False
    head = bytes(mv[:256]).lstrip(_ARS4B_XML_LEAD)
    if head.startswith((b"<?xml", b"<ODX")):
        return True
    if bytes(mv[:4]) == b"PK\x03\x04":
        return True
    # Encrypted FRF containers are never valid raw ARS4B app binaries (`GRMSTRM\0` at +0x40010).
    if is_ars4b_app_bytes(mv) or is_ars4b_dflash_bytes(mv):
        return False
    try:
        from contitool.core.mrr import mrr_frf_decrypt

        dec = mrr_frf_decrypt(bytes(mv[:64]))
        return dec[:4] == b"PK\x03\x04"
    except Exception:  # noqa: BLE001
        return False


def extract_ars4b_odx_container(odx_or_frf_bytes: bytes) -> dict[str, Any]:
    """Extract the full signed VAG ODX / FRF container (`DB_30` driver + `DB_50` + optional `DB_51` blocks with RSA-1024 `CheckMemory`)."""
    from contitool.core.mrr import mrr_frf_decrypt

    raw = bytes(odx_or_frf_bytes)
    if not raw:
        raise ValueError(tr("core.ars4b.empty_odx_frf_container"))
    head = raw[:256].lstrip(_ARS4B_XML_LEAD)
    if head.startswith((b"<?xml", b"<ODX")):
        odx_raw = raw.lstrip(_ARS4B_XML_LEAD)
    else:
        archive = raw if raw[:4] == b"PK\x03\x04" else mrr_frf_decrypt(raw)
        try:
            with zipfile.ZipFile(io.BytesIO(archive)) as zf:
                odx_name = next(n for n in zf.namelist() if n.lower().endswith((".odx", ".odx-f")))
                odx_raw = zf.read(odx_name).lstrip(_ARS4B_XML_LEAD)
        except (zipfile.BadZipFile, StopIteration, KeyError, zlib.error) as exc:
            raise ValueError(
                tr("core.ars4b.not_odis_odx_frf_container_it_damaged")
            ) from exc

    try:
        root = ET.fromstring(odx_raw)  # noqa: S314 - user-selected flash container
    except ET.ParseError as exc:
        raise ValueError(tr("core.ars4b.damaged_xml_odx_container")) from exc

    fd_map: dict[str, ET.Element] = {}
    datablocks: list[ET.Element] = []
    all_securities: list[ET.Element] = []
    emem_name = ""
    part_number = ""
    revision = ""
    erase_alfid_len = 1
    download_alfid = 0x41

    for el in root.iter():
        tag = _odx_local(el.tag)
        if tag == "ECU-MEM" and not emem_name:
            emem_name = _odx_child_text(el, "SHORT-NAME") or (el.get("ID") or "").strip()
        elif tag == "PARTNUMBER" and el.text and not part_number:
            part_number = el.text.strip()
        elif tag == "REVISION-LABEL" and el.text and not revision:
            revision = el.text.strip()
        elif tag == "FLASHDATA":
            fid = (el.get("ID") or "").strip()
            fsn = _odx_child_text(el, "SHORT-NAME")
            if fid:
                fd_map[fid] = el
            if fsn:
                fd_map.setdefault(fsn, el)
        elif tag == "DATABLOCK":
            datablocks.append(el)
        elif tag == "SECURITY":
            all_securities.append(el)
            method = _odx_child_text(el, "SECURITY-METHOD").upper()
            if method == "ALFID":
                alf_hex = "".join(_odx_child_text(el, "FW-SIGNATURE").split())
                if len(alf_hex) == 4:
                    with contextlib.suppress(ValueError):
                        erase_alfid_len = max(1, int(alf_hex[:2], 16) & 0x0F)
                        download_alfid = int(alf_hex[2:4], 16)

    driver_info = extract_ars4b_odx_flash_driver(odx_raw)

    data_blocks: list[dict[str, Any]] = []
    for db in datablocks:
        db_type = (db.get("TYPE") or "").strip().upper()
        db_id = (db.get("ID") or "").strip()
        db_name = _odx_child_text(db, "SHORT-NAME") or db_id
        if db_type == "ERASE_PROGRAMMING_ROUTINE" or db_name.upper().startswith("DB_30"):
            continue
        fref = ""
        usize = 0
        src_addr_txt = ""
        lbi_txt = ""
        for ch in db.iter():
            ctag = _odx_local(ch.tag)
            if ctag == "FLASHDATA-REF" and not fref:
                fref = (ch.get("ID-REF") or "").strip()
            elif ctag == "SEGMENT":
                if not src_addr_txt:
                    src_addr_txt = _odx_child_text(ch, "SOURCE-START-ADDRESS")
                if not usize:
                    utxt = _odx_child_text(ch, "UNCOMPRESSED-SIZE")
                    if utxt:
                        usize = int(utxt, 0)
            elif ctag == "SD" and (ch.get("SI") or "").strip().upper() == "LOGICAL-BLOCK-INDEX" and ch.text:
                lbi_txt = ch.text.strip()

        block_hex = lbi_txt or src_addr_txt
        if not block_hex:
            m_idx = re.search(r"DB_([0-9A-Fa-f]{2})", db_name)
            block_hex = m_idx.group(1) if m_idx else ""
        if not block_hex:
            raise ValueError(tr("core.ars4b.missing_logical_block_index_db_name", db_name=db_name))
        block_id = int(block_hex, 16)

        fd = fd_map.get(fref)
        if fd is None:
            raise ValueError(tr("core.ars4b.missing_flashdata_db_name", db_name=db_name))
        fd_id = (fd.get("ID") or "").strip()
        fd_name = _odx_child_text(fd, "SHORT-NAME")
        method_hex = (_odx_child_text(fd, "ENCRYPT-COMPRESS-METHOD") or "00").strip()
        data_format = int(method_hex, 16)
        stream = bytes.fromhex("".join(_odx_child_text(fd, "DATA").split()))
        if not stream:
            raise ValueError(tr("core.ars4b.empty_data_stream_db_name", db_name=db_name))
        if not usize:
            usize = len(stream)

        match_tokens = {t for t in (db_name, db_id, fd_id, fd_name, fref) if t}
        signature = b""
        checksum = b""
        for sec in all_securities:
            vf = _odx_child_text(sec, "VALIDITY-FOR").strip()
            if not vf or not (vf in match_tokens or any(t.endswith("." + vf) for t in match_tokens)):
                continue
            sig_hex = "".join(_odx_child_text(sec, "FW-SIGNATURE").split())
            crc_hex = "".join(_odx_child_text(sec, "FW-CHECKSUM").split())
            if len(sig_hex) == 256 and not signature:
                signature = bytes.fromhex(sig_hex)
            if len(crc_hex) == 8 and not checksum:
                checksum = bytes.fromhex(crc_hex)
        if len(signature) != 128 or len(checksum) != 4:
            raise ValueError(
                tr("core.ars4b.132_byte_checkmemory_signature_not_found_odx", db_name=db_name)
            )
        data_blocks.append(
            {
                "name": db_name,
                "block_id": block_id,
                "data_format": data_format,
                "stream": stream,
                "compressed_size": len(stream),
                "uncompressed_size": usize,
                "signature": signature,
                "crc32": checksum,
                "check_payload": signature + checksum,
            }
        )

    if not data_blocks:
        raise ValueError(
            tr("core.ars4b.no_flash_data_datablocks_found_odx_frf")
        )
    if not part_number and emem_name:
        m_pn = re.search(r"(2Q0907572[A-Z0-9]{0,3})", emem_name.upper())
        if m_pn:
            part_number = m_pn.group(1)
    if not revision and emem_name:
        m_sw = re.search(r"_(X\d{3}|P\d{3}|\d{4})(?:_|$)", emem_name.upper())
        if m_sw:
            revision = m_sw.group(1)

    return {
        "emem": emem_name,
        "part_number": part_number,
        "sw_version": revision,
        "erase_alfid_len": erase_alfid_len,
        "download_alfid": download_alfid,
        "driver": driver_info,
        "data_blocks": data_blocks,
    }


def extract_ars4b_odx_db51_block(odx_or_frf_bytes: bytes) -> dict[str, Any] | None:
    """Extract the factory-signed `DB_51FLASHDATA` (`0x51`, DataFlash `0x00800000`) block from an `.odx` / `.frf`."""
    pkg = extract_ars4b_odx_container(odx_or_frf_bytes)
    for blk in pkg["data_blocks"]:
        if int(blk["block_id"]) == 0x51:
            out = dict(blk)
            out["emem"] = pkg.get("emem", "")
            out["part_number"] = pkg.get("part_number", "")
            out["sw_version"] = pkg.get("sw_version", "")
            return out
    return None


def serialize_ars4b_db51_sidecar(db51_block: dict[str, Any]) -> dict[str, Any]:
    """Serialize a signed `DB_51` block dictionary to JSON-safe fields for `*.bin.db51.json`."""
    stream = bytes(db51_block["stream"])
    chk = bytes(db51_block["check_payload"])
    return {
        "schema": "contitool.ars4b.db51.v1",
        "name": str(db51_block.get("name") or "DB_51FLASHDATA"),
        "block_id": int(db51_block.get("block_id", 0x51)),
        "data_format": int(db51_block.get("data_format", 0xA0)),
        "uncompressed_size": int(db51_block.get("uncompressed_size") or len(stream)),
        "emem": str(db51_block.get("emem") or ""),
        "part_number": str(db51_block.get("part_number") or ""),
        "sw_version": str(db51_block.get("sw_version") or ""),
        "stream_hex": stream.hex(),
        "check_payload_hex": chk.hex(),
    }


def deserialize_ars4b_db51_sidecar(payload: dict[str, Any]) -> dict[str, Any]:
    """Reconstruct a `db51_block` dictionary from `serialize_ars4b_db51_sidecar()` JSON."""
    if not isinstance(payload, dict):
        raise ValueError("Invalid ARS4B DB_51 sidecar JSON")
    stream = bytes.fromhex("".join(str(payload.get("stream_hex") or "").split()))
    chk = bytes.fromhex("".join(str(payload.get("check_payload_hex") or "").split()))
    if not stream or len(chk) != 132:
        raise ValueError("Corrupted ARS4B DB_51 sidecar stream or 132-byte CheckMemory payload")
    return {
        "name": str(payload.get("name") or "DB_51FLASHDATA"),
        "block_id": int(payload.get("block_id", 0x51)),
        "data_format": int(payload.get("data_format", 0xA0)),
        "stream": stream,
        "compressed_size": len(stream),
        "uncompressed_size": int(payload.get("uncompressed_size") or len(stream)),
        "signature": chk[:128],
        "crc32": chk[128:],
        "check_payload": chk,
        "emem": str(payload.get("emem") or ""),
        "part_number": str(payload.get("part_number") or ""),
        "sw_version": str(payload.get("sw_version") or ""),
    }


def resolve_companion_db51_for_app_file(app_path: Path, app_image: bytes | None = None) -> dict[str, Any] | None:
    """Locate the matching signed `DB_51` DataFlash block for a patched `.bin` (from sidecar or sibling `.odx`/`.frf`)."""
    for sidecar in (
        app_path.with_name(app_path.name + ".db51.json"),
        app_path.with_suffix(".db51.json"),
    ):
        if sidecar.is_file():
            with contextlib.suppress(OSError, ValueError, KeyError, json.JSONDecodeError):
                return deserialize_ars4b_db51_sidecar(json.loads(sidecar.read_text(encoding="utf-8")))

    try:
        img = bytes(app_image) if app_image is not None else app_path.read_bytes()
    except OSError:
        return None
    if len(img) < 0x40090 or img[0x40010:0x40018] != b"GRMSTRM\x00":
        return None
    target_ident = img[0x40010:0x40090]

    parent = app_path.parent
    if not parent.is_dir():
        return None
    stem_lower = app_path.stem.lower()
    candidates: list[Path] = []
    with contextlib.suppress(OSError):
        for entry in sorted(parent.iterdir()):
            if entry.is_file() and entry.suffix.lower() in (".odx", ".odx-f", ".frf"):
                candidates.append(entry)
    candidates.sort(key=lambda p: (0 if stem_lower.startswith(p.stem.lower()) else 1, p.name))

    for cand in candidates:
        with contextlib.suppress(OSError, ValueError):
            raw = cand.read_bytes()
            unpacked = extract_ars4b_odx_app_image(raw)
            cand_app = unpacked["app_image"]
            if len(cand_app) >= 0x40090 and cand_app[0x40010:0x40090] == target_ident:
                blk = extract_ars4b_odx_db51_block(raw)
                if blk is not None:
                    blk["source_container"] = cand.name
                    return blk
    return None


def is_ars4b_engineering_x_sw(sw_version: str | None) -> bool:
    """True for factory engineering `X`-firmwares (`X371`, `X381`, `X390`, etc.) where `2E 51CC` is unlocked."""
    cleaned = (sw_version or "").strip().upper()
    return len(cleaned) >= 2 and cleaned[0] == "X" and cleaned[1].isdigit()


def find_sibling_engineering_x_odx(reference_path: Path | None) -> Path | None:
    """Find an engineering `X`-firmware `.odx` / `.frf` (preferring `X390`) in the same folder as `reference_path`."""
    if reference_path is None:
        return None
    folder = reference_path if reference_path.is_dir() else reference_path.parent
    if not folder.is_dir():
        return None
    matches: list[tuple[int, str, Path]] = []
    with contextlib.suppress(OSError):
        for entry in sorted(folder.iterdir()):
            if not entry.is_file() or entry.suffix.lower() not in (".odx", ".odx-f", ".frf"):
                continue
            if "_X" not in entry.name.upper() and "X3" not in entry.name.upper():
                continue
            with contextlib.suppress(OSError, ValueError):
                pkg = extract_ars4b_odx_container(entry.read_bytes())
                sw = str(pkg.get("sw_version") or "").strip().upper()
                if is_ars4b_engineering_x_sw(sw):
                    prio = 0 if sw == "X390" else 1
                    matches.append((prio, sw, entry))
    if not matches:
        return None
    matches.sort(key=lambda item: (item[0], item[1], item[2].name))
    return matches[0][2]


def ars4b_crc16_nvm(data: bytes | bytearray | memoryview) -> int:
    """AUTOSAR NvM CRC-16-CCITT (`poly=0x1021, init=0xFFFF, xorout=0x0000`) used on FEE blocks `0x0023..0x0026`."""
    crc = 0xFFFF
    for b in memoryview(data):
        crc ^= int(b) << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) & 0xFFFF if (crc & 0x8000) else ((crc << 1) & 0xFFFF)
    return crc


def parse_ars4b_vfbl_nvm_keys(
    hw_dataset: bytes | bytearray | memoryview,
    fee_clusters: list[bytes] | tuple[bytes, ...],
    *,
    sw_version: str | None = None,
) -> dict[str, Any]:
    """Decrypt `IKA` (`0x0024`), `GFA` (`0x0023`), and `KS_META` (`0x0026`) directly from VFBL CFlash + FEE DataFlash.

    - `hw_dataset`: >= 101 bytes read from `0x00F9D3B8` (`K_NVM` at `+0x25..+0x35`, factory defaults at `+0x35..+0x65`).
    - `fee_clusters`: 1 or 2 AUTOSAR FEE 32 KiB clusters (`0x00808000..0x0080FFFF`, `0x00810000..0x00817FFF`).
    """
    from contitool.core.bcm import bcm_aes128_ecb_decrypt, bcm_aes128_ecb_encrypt

    hw_raw = bytes(hw_dataset)
    if len(hw_raw) < 0x65:
        raise ValueError(
            tr("core.ars4b.cflash_production_dataset_0x00f9d3b8_too_short")
        )
    k_nvm = hw_raw[0x25:0x35]
    has_k_nvm = k_nvm not in (b"\x00" * 16, b"\xff" * 16)

    # Collect active FEE clusters and sort by erase counter (`cl[0]`) so records in the newest active cluster win.
    active_clusters: list[tuple[int, int, bytes]] = []
    for idx, raw_cl in enumerate(fee_clusters):
        cl = bytes(raw_cl)
        if len(cl) < 36:
            continue
        if cl[:4] == b"\xff\xff\xff\xff" or cl[4:8] in (b"\xff\xff\xff\xff", b"\x00\x00\x00\x00"):
            continue
        active_clusters.append((cl[0], idx, cl))
    active_clusters.sort(key=lambda item: (item[0], item[1]))

    # Track `(cluster_order, version_byte, offset) -> 16B_ciphertext` for blocks 0x0023 (GFA), 0x0024 (IKA), 0x0026 (KS_META).
    best: dict[int, tuple[tuple[int, int, int], bytes]] = {}
    target_blocks = (ARS4B_FEE_BLOCK_GFA, ARS4B_FEE_BLOCK_IKA, ARS4B_FEE_BLOCK_KS_META)
    for cl_rank, (_erase_cnt, _cl_idx, cl) in enumerate(active_clusters):
        limit = len(cl) - 36
        for off in range(8, limit + 1, 8):
            bnum = int.from_bytes(cl[off : off + 2], "big")
            if bnum not in target_blocks:
                continue
            ver_word = int.from_bytes(cl[off + 2 : off + 4], "big")
            blen = int.from_bytes(cl[off + 4 : off + 6], "big")
            pad0 = int.from_bytes(cl[off + 6 : off + 8], "big")
            if blen != 0x0012 or pad0 != 0:
                continue
            # Invalidated FEE instances clear `off + 8 .. off + 16` from 0xFF..FF.
            if cl[off + 8 : off + 16] != b"\xff" * 8:
                continue
            rec_off = off + 16
            if cl[rec_off] != 0x0A or cl[rec_off + 19] != 0x0A:
                continue
            ct = cl[rec_off + 1 : rec_off + 17]
            stored_crc = int.from_bytes(cl[rec_off + 17 : rec_off + 19], "big")
            if ars4b_crc16_nvm(ct) != stored_crc:
                continue
            ver_lo = ver_word & 0xFF
            rank = (cl_rank, ver_lo, off)
            prev = best.get(bnum)
            if prev is None or rank >= prev[0]:
                best[bnum] = (rank, ct)

    def _decrypt_slot(bnum: int, default_off: int, *, virgin_fallback: bytes) -> tuple[bytes, str]:
        hit = best.get(bnum)
        if hit is not None and hit[1] != b"\xff" * 16:
            if not has_k_nvm:
                raise ValueError(
                    tr("core.ars4b.missing_k_nvm_key_cflash_0x00f9d3dd_required")
                )
            return bcm_aes128_ecb_decrypt(k_nvm, hit[1]), "fee"
        def_ct = hw_raw[default_off : default_off + 16]
        if has_k_nvm and def_ct != b"\xff" * 16:
            return bcm_aes128_ecb_decrypt(k_nvm, def_ct), "hw_default"
        return virgin_fallback, "virgin_default"

    ika, ika_src = _decrypt_slot(ARS4B_FEE_BLOCK_IKA, 0x35, virgin_fallback=ARS4B_VIRGIN_IKA)
    gfa, gfa_src = _decrypt_slot(ARS4B_FEE_BLOCK_GFA, 0x55, virgin_fallback=b"\xff" * 16)
    ks_meta, meta_src = _decrypt_slot(
        ARS4B_FEE_BLOCK_KS_META,
        0x45,
        virgin_fallback=bytes.fromhex("aabbccdd555555555555550000000000"),
    )
    ika_inv = bytes(b ^ 0xFF for b in ika)
    ika_aux = bcm_aes128_ecb_encrypt(ika, ARS4B_IKA_CHECK_PLAINTEXT)
    prof = resolve_ars4b_sw_profile(sw_version) or ARS4B_DEFAULT_SW_PROFILE
    return {
        "state_source": "vfbl_nvm",
        "sw_profile": prof.sw_version if sw_version else "vfbl_nvm",
        "ika_hex": ika.hex(),
        "ika_inv_hex": ika_inv.hex(),
        "ika_aux_hex": ika_aux.hex(),
        "ika_inv_ok": True,
        "ika_aux_ok": True,
        "ika_verified": True,
        "ram_layout_valid": True,
        "nvm_crc16_ok": True,
        "ika_slot_source": ika_src,
        "gfa_slot_source": gfa_src,
        "ks_meta_slot_source": meta_src,
        "gfa_hex": gfa.hex(),
        "ks_meta_hex": ks_meta.hex(),
        "cp_source_counter": cp_source_counter(ks_meta),
        "cp_counter": None,
        "cp_active": None,
        "swap_table": [],
    }
