"""Comprehensive tests for VAG MQB 2B ELV / J764 (Marquardt 3Q0 905 861) across core, CAN, CLI, and GUI."""

from __future__ import annotations

from collections import deque
import json
import os
from pathlib import Path
import struct
from typing import Any

import can
import pytest

from contitool.can.ecus import can_scan_bus
from contitool.can.elv import (
    can_elv_adapt,
    can_elv_adapt_from_cluster,
    can_elv_check_bootloader,
    can_elv_clear_dtc,
    can_elv_read_dflash,
    can_elv_read_idp,
    can_elv_reset_idac,
    can_elv_status,
    can_elv_virginize,
)
from contitool.can.workflows import can_identify
from contitool.cli.main import main as cli_main
from contitool.core.constants import T4_ELV_BENCH_PINS
from contitool.core.dtc import describe_elv
from contitool.core.dtc_elv import ELV_DTC_ORDER, ELV_DTCS, ELV_SPC_DTC_ORDER
from contitool.core.elv import (
    ELV_02E1_CONST10,
    ELV_02F9_CONST12,
    ELV_DEV_MEM_RX_ID,
    ELV_DEV_MEM_TX_ID,
    ELV_DFLASH_BASE_ADDR,
    ELV_DFLASH_COMPACT_SIZE,
    ELV_DFLASH_POOL_SIZE,
    ELV_DFLASH_RAW64K_SIZE,
    ELV_EEELIB_ACTIVE_MARKER,
    ELV_GATEWAY_71_CAN_ID,
    ELV_KL_STATUS_CAN_ID,
    ELV_KL_STATUS_KENNUNG,
    ELV_PFLASH_SEED_OFFSET,
    ELV_PFLASH_SEED_SIZE,
    ELV_PFLASH_SIZE,
    ELV_UDS_RX_ID,
    ELV_UDS_TX_ID,
    ELV_WFS5_CASC,
    ELV_WFS5_SUFFIX_01A_TYPE2,
    ELV_WFS5_SUFFIX_01A_TYPE3,
    ELV_WFS5_SUFFIX_01B_CASC,
    ELV_WFS5_SUFFIX_01B_REPLY,
    ELV_WFS_ELV_CAN_ID,
    ELV_WFS_KOMBI_CAN_ID,
    elv_adapt_dflash,
    elv_aes128_ecb_decrypt,
    elv_aes128_ecb_encrypt,
    elv_bootloader_seed_to_key,
    elv_build_02e1_payload,
    elv_build_02e2_adapt_payload,
    elv_build_02e2_virgin_payload,
    elv_build_3c0_frame,
    elv_build_dev_mem_read_frame,
    elv_build_eeh_payload,
    elv_build_wfs5_01b_casc_request,
    elv_build_wfs5_01b_response,
    elv_compact32k_to_raw64k,
    elv_compute_02f9_mac,
    elv_crc16_ccitt,
    elv_crc32,
    elv_crc8_autosar,
    elv_decrypt_eeh_payload,
    elv_derive_eeprom_key,
    elv_detect_folder_files,
    elv_extract_cluster_material,
    elv_extract_seed10_from_pflash,
    elv_is_dflash_bytes,
    elv_is_pflash_bytes,
    elv_parse_dflash,
    elv_verify_02f9,
    elv_verify_wfs5_01a_reply,
    elv_virginize_dflash,
    elv_wfs5_mac,
)

# ────────────────────────────── Synthetic 47-record EEELib Fixture Builder ──────────────────────────────

# Exact 47-entry directory (vaddr, vlen, flags) matching 3Q0 905 861 SW 0032
_SYNTH_DIR_SPEC: tuple[tuple[int, int, int], ...] = (
    (0x0001, 0x68, 0x09), (0x0069, 0x68, 0x09), (0x00D1, 0x68, 0x09),  # ID 0..2: Block 0 Identity
    (0x0139, 0x48, 0x01),                                               # ID 3: Block 1 Bootloader flags
    (0x0181, 0x18, 0x0B), (0x0199, 0x18, 0x0B), (0x01B1, 0x18, 0x0B),  # ID 4..6: Block 2 Counters
    (0x01C9, 0x38, 0x01),                                               # ID 7: Block 3
    (0x0201, 0x18, 0x0B), (0x0219, 0x18, 0x0B), (0x0231, 0x18, 0x0B),  # ID 8..10: Block 4 IDp/IDac
    (0x0249, 0x18, 0x03),                                               # ID 11: Block 5 PRNG
    (0x0261, 0x18, 0x01),                                               # ID 12: Block 6 02FF
    (0x0279, 0x38, 0x09), (0x02B1, 0x38, 0x09), (0x02E9, 0x38, 0x09),  # ID 13..15: Block 7 Serial
    (0x0321, 0x48, 0x09), (0x0369, 0x48, 0x09), (0x03B1, 0x48, 0x09),  # ID 16..18: Block 8 Coding
    *tuple((0x03F9 + i * 0x28, 0x28, 0x01) for i in range(20)),         # ID 19..38: Blocks 9..28 DTCs
    (0x0719, 0x28, 0x01),                                               # ID 39: Block 29
    (0x0741, 0x18, 0x01),                                               # ID 40: Block 30
    (0x0759, 0x18, 0x01),                                               # ID 41: Block 31 Bolt/Cycles
    (0x0771, 0x18, 0x01),                                               # ID 42: Block 32 DEM
    (0x0789, 0x48, 0x01),                                               # ID 43: Block 33 Profiler
    (0x07D1, 0x38, 0x0B), (0x0809, 0x38, 0x0B), (0x0841, 0x38, 0x0B),  # ID 44..46: Block 34 WFS5
)
assert len(_SYNTH_DIR_SPEC) == 47


def make_synth_elv_dflash(
    *,
    active_pool: int = 1,
    format_64k: bool = False,
    vin: str = "WVWZZZAUZJW000001",
    k5_hex: str = "102132435465768798A9BACBDCEDFE0F",
    power_class: int = 0x6F,
    cfg: int = 0x80,
    brand: int = 0x01,
    mode: int = 0x02,
    idp_hex: str = "A956",
    idac_hex: str = "6BAB",
    idac_state: int = 0xAA,
    bolt_state: int = 0xC3,
    cycles: int = 6365,
    fazit: str = "TST-ELV01.01.0000000001",
    seed10: bytes = b"\x17" * 10,
    header_only_64k_markers: bool = False,
) -> bytes:
    """Build a valid 47-record EEELib Marquardt 3Q0 905 861 Data Flash image (32 KiB or 64 KiB)."""
    compact = bytearray(b"\xff" * ELV_DFLASH_COMPACT_SIZE)
    markers = [0xFFFFFFFF] * (ELV_DFLASH_COMPACT_SIZE // 4)

    # Inactive pool counter (erased) + active pool marker/counter
    other_pool = 1 - active_pool
    struct.pack_into("<HH", compact, other_pool * ELV_DFLASH_POOL_SIZE + 0x3FFC, 0x002D, 0xFFD2)
    base = active_pool * ELV_DFLASH_POOL_SIZE
    struct.pack_into("<I", compact, base + 0x3FF8, ELV_EEELIB_ACTIVE_MARKER)
    struct.pack_into("<HH", compact, base + 0x3FFC, 0x002C, 0xFFD3)

    # Write 47 directory entries
    for idx, (va, vl, _fl) in enumerate(_SYNTH_DIR_SPEC):
        struct.pack_into("<HH", compact, base + idx * 4, va, vl)

    # Prepare decrypted payloads per block
    b0 = bytearray(b"\xff" * (0x68 - 8))
    b0[0:11] = b"3Q0905861  "
    b0[25:36] = b"3Q0905861  "
    b0[36:39] = b"H05"
    b0[39:55] = b"EV_ELVMarquMQBB\x00"
    b0[55:61] = b"001007"
    b0[66:89] = fazit.encode("ascii")[:23].ljust(23, b" ")

    b1 = bytearray(b"\xff" * (0x48 - 8))
    b1[1] = 0x00
    b1[2] = 0xD1
    b1[10:14] = b"0032"

    b2 = bytes([0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF]) + b"\xff" * 8

    b4 = bytearray(16)
    b4[1:3] = bytes.fromhex(idp_hex)
    b4[3:5] = bytes.fromhex(idac_hex)
    b4[5] = idac_state
    b4[6:10] = bytes.fromhex("EF796D76")

    b7 = bytearray(b"\xff" * (0x38 - 8))
    b7[16:30] = b"17000379886018"

    b8 = bytearray(b"\xff" * (0x48 - 8))
    b8[0:8] = bytes.fromhex("0800000000000000")
    b8[8:11] = bytes.fromhex("170605")
    b8[11:17] = bytes.fromhex("000210E614BF")
    b8[17:28] = b"-" * 11

    b31 = bytearray(b"\xff" * (0x18 - 8))
    b31[0] = 0x06
    b31[1] = bolt_state
    b31[2] = 0xF9
    b31[3] = (~bolt_state) & 0xFF
    struct.pack_into(">H", b31, 4, cycles)

    b34 = vin.encode("ascii")[:17].ljust(17, b"-") + bytes.fromhex(k5_hex) + bytes([power_class, cfg, brand, mode]) + bytes(11)

    dtc_slot0 = bytearray(b"\xff" * (0x28 - 8))
    dtc_slot0[0] = 9  # 0x100100
    dtc_slot0[1] = 0x00
    dtc_slot0[2] = 0x89

    data_by_vaddr: dict[int, bytes] = {
        0x0001: bytes(b0), 0x0069: bytes(b0), 0x00D1: bytes(b0),
        0x0139: bytes(b1),
        0x0181: b2, 0x0199: b2, 0x01B1: b2,
        0x0201: bytes(b4), 0x0219: bytes(b4), 0x0231: bytes(b4),
        0x0279: bytes(b7), 0x02B1: bytes(b7), 0x02E9: bytes(b7),
        0x0321: bytes(b8), 0x0369: bytes(b8), 0x03B1: bytes(b8),
        0x03F9: bytes(dtc_slot0),
        0x0759: bytes(b31),
        0x07D1: b34, 0x0809: b34, 0x0841: b34,
    }

    # Lay out records downward from end-16 (just like EEELib)
    cursor = base + ELV_DFLASH_POOL_SIZE - 16
    for va, vl, fl in _SYNTH_DIR_SPEC:
        dec = data_by_vaddr.get(va, b"\xff" * (vl - 8))
        payload = elv_build_eeh_payload(va, dec, fl, seed10=seed10)
        rec_size = vl + 8
        cursor -= rec_size
        struct.pack_into("<HH", compact, cursor, va, vl)
        compact[cursor + 4 : cursor + 4 + vl] = payload
        struct.pack_into("<HH", compact, cursor + 4 + vl, va, vl)
        if format_64k and header_only_64k_markers:
            markers[cursor // 4] = 0x00000000
        else:
            for s in range(cursor // 4, (cursor + rec_size) // 4):
                markers[s] = 0x00000000

    if format_64k:
        return elv_compact32k_to_raw64k(compact, markers)
    return bytes(compact)


# ────────────────────────────── Synthetic CAN ECU Simulator (FakeElvBus) ──────────────────────────────


class FakeElvBus:
    """Firmware-faithful in-memory simulator of Marquardt 3Q0 905 861 SW 0032 on CAN."""

    def __init__(self, dflash_32k: bytes, *, seed10: bytes | None = None) -> None:
        self.dflash = bytearray(dflash_32k)
        self.seed10 = seed10
        self.parsed = elv_parse_dflash(bytes(self.dflash), seed10=seed10)
        self.rx_queue: deque[can.Message] = deque()
        self.sent_frames: list[can.Message] = []
        self.session: int = 0x01
        self.in_bootloader: bool = False
        self.engine_stopped_seen: bool = False
        self.kl15_on: bool = False
        self.wfs5_authorized: bool = False
        self.wfs5_type1_authed: bool = False
        self._pending_p_chal: bytes | None = None
        self._awaiting_31_01_02_03: bool = False
        self.c_diag: bytes = bytes.fromhex("11223344")
        self.bl_seed: int = 0x12345678
        self.bl_unlocked: bool = False
        self.dtcs: list[tuple[int, int]] = [(0x100100, 0x09), (0xC14000, 0x08)]
        self.reset_idac_count: int = 0
        self._last_r_chal: bytes = b"\x00\x00\x00\x00"
        # ISO-TP reassembly state
        self._rx_buf = bytearray()
        self._rx_expected = 0
        self._rx_sn = 1

    def shutdown(self) -> None:
        pass

    def _enqueue(self, arb_id: int, data: bytes) -> None:
        self.rx_queue.append(
            can.Message(arbitration_id=arb_id, data=data, is_extended_id=bool(arb_id > 0x7FF))
        )

    def _send_isotp(self, payload: bytes) -> None:
        n = len(payload)
        if n <= 7:
            self._enqueue(ELV_UDS_RX_ID, (bytes([n]) + payload).ljust(8, b"\x55"))
            return
        ff = bytes([0x10 | ((n >> 8) & 0x0F), n & 0xFF]) + payload[:6]
        self._enqueue(ELV_UDS_RX_ID, ff)
        pos = 6
        sn = 1
        while pos < n:
            chunk = payload[pos : pos + 7]
            self._enqueue(ELV_UDS_RX_ID, (bytes([0x20 | sn]) + chunk).ljust(8, b"\x55"))
            pos += 7
            sn = (sn + 1) & 0x0F

    def _current_02ed(self) -> bytes:
        b34 = self.parsed["block34"]
        return bytes([b34["mode"], b34["brand"], 0x03, b34["power_class"], 0, 0, 0, 0, 0, 0])

    def _current_02ee(self) -> bytes:
        b34 = self.parsed["block34"]
        b04 = self.parsed["block04"]
        b1 = (b34["config"] & 0x80) | (0x40 if b04["idac_state"] == 0xAA else 0x00)
        return bytes([0x00, b1, 0, 0, 0, 0, 0, 0, 0, 0])

    def _b4ed_allowed(self) -> bool:
        """Exact `DAT_ram_ffffb4ed` rule from `FUN_ram_000274de`."""
        if self.parsed["block34"]["mode"] != 2:
            return True
        return self.kl15_on and self.wfs5_type1_authed

    def _handle_uds(self, req: bytes) -> None:
        if not req:
            return
        sid = req[0]
        if sid == 0x10 and len(req) >= 2:
            sub = req[1]
            if self.in_bootloader:
                if sub == 0x03:
                    self._send_isotp(b"\x7f\x10\x7e")
                    return
                if sub == 0x01:
                    self.in_bootloader = False
                    self.session = 0x01
                    self._send_isotp(b"\x50\x01\x00\x32\x01\xf4")
                    return
                self._send_isotp(bytes([0x50, sub, 0x00, 0x32, 0x01, 0xF4]))
                return
            if sub == 0x02:
                if not self._b4ed_allowed():
                    self._send_isotp(b"\x7f\x10\x22")
                    return
                self._send_isotp(b"\x7f\x10\x78")
                self.in_bootloader = True
                self.session = 0x02
            else:
                self.session = sub
            self._send_isotp(bytes([0x50, sub, 0x00, 0x32, 0x01, 0xF4]))
            return
        if sid == 0x11 and len(req) >= 2:
            if self.in_bootloader and req[1] != 0x01:
                # Bootloader `FUN_ram_00008502` ONLY accepts HardReset (0x01); 0x02 returns NRC 0x12.
                self._send_isotp(b"\x7f\x11\x12")
                return
            self.in_bootloader = False
            self.session = 0x01
            self.kl15_on = False
            self.wfs5_type1_authed = False
            self._send_isotp(bytes([0x51, req[1]]))
            return
        if sid == 0x3E:
            self._send_isotp(bytes([0x7E, req[1] if len(req) > 1 else 0x00]))
            return
        if sid == 0x27 and len(req) >= 2:
            if not self.in_bootloader:
                self._send_isotp(bytes([0x7F, 0x27, 0x11]))
                return
            sub = req[1]
            if sub == 0x11:
                self._send_isotp(b"\x67\x11" + struct.pack(">I", self.bl_seed))
            elif sub == 0x12 and len(req) >= 6:
                got = struct.unpack_from(">I", req, 2)[0]
                if got == elv_bootloader_seed_to_key(self.bl_seed):
                    self.bl_unlocked = True
                    self._send_isotp(b"\x67\x12")
                else:
                    self._send_isotp(b"\x7f\x27\x35")
            return
        if sid == 0x31 and req[:4] == b"\x31\x01\x02\x03":
            if self._b4ed_allowed():
                self._send_isotp(b"\x71\x01\x02\x03")
                return
            if self.parsed["block34"]["mode"] == 2 and self.kl15_on:
                # Matches `FUN_ram_0002052e` -> `FUN_ram_000205b4` -> `FUN_ram_00026dc0`:
                # returns 7F 31 78 ResponsePending and issues 0x01A Type 1 challenge P.
                self._pending_p_chal = bytes.fromhex("A1B2C3D4")
                self._awaiting_31_01_02_03 = True
                self._send_isotp(b"\x7f\x31\x78")
                self._enqueue(ELV_WFS_ELV_CAN_ID, b"\x01" + self._pending_p_chal + b"\x00\x00\x00")
                return
            self._send_isotp(b"\x71\x01\x02\x03\x02")
            return
        if sid == 0x14 and len(req) >= 4:
            self.dtcs.clear()
            self._send_isotp(b"\x54")
            return
        if sid == 0x19 and len(req) >= 3 and req[1] == 0x02:
            body = bytearray(b"\x59\x02\xff")
            for code, st in self.dtcs:
                body.extend([(code >> 16) & 0xFF, (code >> 8) & 0xFF, code & 0xFF, st])
            self._send_isotp(bytes(body))
            return
        if sid == 0x22 and len(req) >= 3:
            did = (req[1] << 8) | req[2]
            ident = self.parsed["identity"]
            b34 = self.parsed["block34"]
            b02 = self.parsed["block02"]
            b31 = self.parsed["block31"]
            did_map: dict[int, bytes] = {
                0xF187: ident["part_number"].encode("ascii").ljust(11, b" "),
                0xF189: (ident["sw_version"] or "0032").encode("ascii"),
                0xF191: ident["hw_part_number"].encode("ascii").ljust(11, b" "),
                0xF1A3: ident["hw_version"].encode("ascii"),
                0xF17C: ident["fazit"].encode("ascii").ljust(23, b" "),
                0xF18C: ident["serial"].encode("ascii"),
                0xF197: b"ELV-MQBB",
                0xF19E: ident["asam_odx"].encode("ascii"),
                0xF1A2: ident["asam_version"].encode("ascii"),
                0xF190: b34["vin"].encode("ascii").ljust(17, b"-"),
                0x0600: bytes.fromhex(ident["coding_hex"]),
                0xF1DF: bytes([0x44 if self.in_bootloader else 0x40]),
                0x1105: bytes([b34["mode"]]),
                0x02ED: self._current_02ed(),
                0x02EE: self._current_02ee(),
                0x02EF: bytes(6),
                0x02E0: self.c_diag,
                0x2C8B: struct.pack(">H", b31["lock_cycles"]),
                0x1109: struct.pack(">HH", 24, 28),
            }
            if b02.get("virgin_opens_left") is not None:
                did_map[0x1108] = struct.pack(">H", int(b02["virgin_opens_left"]))
            if did == 0x02F9:
                reply_02f9 = elv_compute_02f9_mac(
                    b34["slot_a_hex"],
                    fazit=ident["fazit"],
                    vin=b34["vin"],
                    did_02ed=self._current_02ed(),
                    did_02ee=self._current_02ee(),
                    c_diag=self.c_diag,
                )
                self._send_isotp(b"\x62\x02\xf9" + reply_02f9)
                return
            if did in did_map:
                self._send_isotp(bytes([0x62, req[1], req[2]]) + did_map[did])
            else:
                self._send_isotp(bytes([0x7F, 0x22, 0x31]))
            return
        if sid == 0x2E and len(req) >= 3:
            did = (req[1] << 8) | req[2]
            payload = req[3:]
            b34 = self.parsed["block34"]
            cur_k5 = bytes.fromhex(b34["slot_a_hex"])
            if did == 0x02E1 and len(payload) == 4:
                cmd, arg = payload[2], payload[3]
                if (cmd, arg) != (0x04, 0x80) or b34["mode"] != 2:
                    self._send_isotp(b"\x7f\x2e\x22")
                    return
                expected = elv_build_02e1_payload(cur_k5, self.c_diag, cmd=cmd, arg=arg)
                if payload != expected:
                    self._send_isotp(b"\x7f\x2e\x31")
                    return
                # Reset IDac state 0xAA -> 0x00 in internal DFLASH
                self.dflash = bytearray(
                    elv_adapt_dflash(
                        bytes(self.dflash),
                        vin=b34["vin"],
                        k5=cur_k5,
                        power_class=b34["power_class"],
                        idac=None,
                        config_byte=b34["config"],
                        brand_byte=b34["brand"],
                        seed10=self.seed10,
                    )
                )
                self.parsed = elv_parse_dflash(bytes(self.dflash), seed10=self.seed10)
                self.reset_idac_count += 1
                self._last_r_chal = b"\x00\x00\x00\x00"
                self._send_isotp(b"\x6e\x02\xe1")
                return
            if did == 0x02E2 and len(payload) == 52:
                if not self.engine_stopped_seen:
                    self._send_isotp(b"\x7f\x2e\x22")
                    return
                pt = elv_aes128_ecb_decrypt(cur_k5, payload[:48])
                crc_got = struct.unpack_from(">I", payload, 48)[0]
                if elv_crc32(pt) != crc_got:
                    self._send_isotp(b"\x7f\x2e\x31")
                    return
                # Check FUN_ram_00027ad0 Virgin Reset branch
                if pt[:17] == b"\xff" * 17 and pt[33:37] == bytes([0x00, 0xFF, 0xFF, 0x03]):
                    vk5 = pt[17:33]
                    self.dflash = bytearray(
                        elv_virginize_dflash(bytes(self.dflash), virgin_k5=vk5, seed10=self.seed10)
                    )
                else:
                    new_vin = pt[:17].decode("ascii")
                    new_k5 = pt[17:33]
                    new_pc, new_cfg, new_brand = pt[33], pt[34], pt[35]
                    self.dflash = bytearray(
                        elv_adapt_dflash(
                            bytes(self.dflash),
                            vin=new_vin,
                            k5=new_k5,
                            power_class=new_pc,
                            idac=None,
                            config_byte=new_cfg,
                            brand_byte=new_brand,
                            seed10=self.seed10,
                        )
                    )
                self.parsed = elv_parse_dflash(bytes(self.dflash), seed10=self.seed10)
                self._last_r_chal = b"\x00\x00\x00\x00"
                self._send_isotp(b"\x6e\x02\xe2")
                return
            self._send_isotp(b"\x7f\x2e\x31")

    def send(self, msg: can.Message, timeout: float | None = None) -> None:
        self.sent_frames.append(msg)
        aid = msg.arbitration_id
        data = bytes(msg.data)

        if aid == ELV_GATEWAY_71_CAN_ID and len(data) >= 6 and (data[0] & 0x01) == 1:
            self.engine_stopped_seen = True
            return

        if aid == ELV_KL_STATUS_CAN_ID and len(data) >= 4:
            if data[0] == elv_crc8_autosar(data[1:4] + bytes([ELV_KL_STATUS_KENNUNG])):
                new_kl15 = bool(data[2] & 0x02)
                if self.kl15_on and not new_kl15:
                    # Matches `FUN_ram_0002818c` -> `FUN_ram_0002776e(0)`: turning KL15 off clears `bfdc & 0x10`!
                    self.wfs5_type1_authed = False
                self.kl15_on = new_kl15
            return

        if aid == ELV_WFS_KOMBI_CAN_ID and len(data) == 8:
            b34 = self.parsed["block34"]
            b04 = self.parsed["block04"]
            r_chal = data[4:8]
            if self._pending_p_chal is not None:
                p_chal = self._pending_p_chal
                mac_in = elv_wfs5_mac(b34["slot_a_hex"], b34["power_class"], p_chal, r_chal, ELV_WFS5_SUFFIX_01B_REPLY)
                if data[0] == mac_in[0] and data[1] == mac_in[1]:
                    cand_idac = bytes([data[2] ^ mac_in[2], data[3] ^ mac_in[3]])
                    if cand_idac.hex().upper() == b04["idac_hex"]:
                        self.wfs5_type1_authed = True
                        self.wfs5_authorized = True
                        self._pending_p_chal = None
                        if self._awaiting_31_01_02_03:
                            self._awaiting_31_01_02_03 = False
                            self._send_isotp(b"\x71\x01\x02\x03")
                        return
                # Wrong 0x01B key/IDac -> 31 01 02 03 finishes with failure byte 0x02
                self._pending_p_chal = None
                if self._awaiting_31_01_02_03:
                    self._awaiting_31_01_02_03 = False
                    self._send_isotp(b"\x71\x01\x02\x03\x02")
                return
            # Autonomous 0x01B 'casc' -> 0x01A Type 3 (FUN_ram_000272aa + FUN_ram_00026eb2)
            if b34["mode"] != 2:
                return
            b31 = self.parsed["block31"]
            if b31.get("bolt_state") != 0x5A:
                # Unlocked bolt (0xC3): firmware skips auth and emits state_byte == 0x00 without writing Block 4
                self._enqueue(ELV_WFS_ELV_CAN_ID, b"\x03\x00\x00\x00\x00\x00\x00\x00")
                return
            mac_in = elv_wfs5_mac(b34["slot_a_hex"], b34["power_class"], ELV_WFS5_CASC, r_chal, ELV_WFS5_SUFFIX_01B_CASC)
            if data[0] != mac_in[0] or data[1] != mac_in[1]:
                self._enqueue(ELV_WFS_ELV_CAN_ID, b"\x03\x00\x00\x00\x00\x00\x00\x00")
                return
            cand_idac = bytes([data[2] ^ mac_in[2], data[3] ^ mac_in[3]])
            cand_idac_hex = cand_idac.hex().upper()
            idac_state = b04.get("idac_state")
            auth_ok = False
            if idac_state == 0xAA:
                auth_ok = cand_idac_hex == b04["idac_hex"]
            elif idac_state == 0x00:
                # Step 1 learning: 0x00 -> 0x55 (stores candidate IDac & R1; returns state_byte 0x04)
                b04["idac_hex"] = cand_idac_hex
                b04["idac_state"] = 0x55
                b04["idac_state_hex"] = "0x55"
                self._last_r_chal = r_chal
                auth_ok = False
            elif idac_state == 0x55:
                # Step 2 learning: 0x55 -> 0xAA requires matching IDac and fresh R2 != R1
                if cand_idac_hex == b04["idac_hex"] and r_chal != self._last_r_chal:
                    self.dflash = bytearray(
                        elv_adapt_dflash(
                            bytes(self.dflash),
                            vin=b34["vin"],
                            k5=b34["slot_a_hex"],
                            power_class=b34["power_class"],
                            idac=cand_idac,
                            config_byte=b34["config"],
                            brand_byte=b34["brand"],
                            seed10=self.seed10,
                        )
                    )
                    self.parsed = elv_parse_dflash(bytes(self.dflash), seed10=self.seed10)
                    b04 = self.parsed["block04"]
                    self._last_r_chal = r_chal
                    auth_ok = True
            if auth_ok:
                # Autonomous 'casc' sets bfdc bit 0 only — NOT bit 0x10 (so it does NOT unlock `10 02`).
                self.wfs5_authorized = True
                mac_out = elv_wfs5_mac(
                    b34["slot_a_hex"], b34["power_class"], r_chal, ELV_WFS5_CASC, ELV_WFS5_SUFFIX_01A_TYPE3
                )
                idp = bytes.fromhex(b04["idp_hex"])
                rep = bytes([
                    0x03,
                    mac_out[0],
                    mac_out[1],
                    mac_out[2] ^ idp[0],
                    mac_out[3] ^ idp[1],
                    0x00,
                    0x00,
                    0x07,
                ])
                self._enqueue(ELV_WFS_ELV_CAN_ID, rep)
            else:
                self._enqueue(ELV_WFS_ELV_CAN_ID, b"\x03\xde\xad\xbe\xef\x00\x00\x04")
            return

        if aid == ELV_DEV_MEM_TX_ID and len(data) == 8 and data[5:8] == b"42B":
            addr = struct.unpack_from("<I", data, 0)[0]
            length = data[4]
            if 1 <= length <= 8 and ELV_DFLASH_BASE_ADDR <= addr < ELV_DFLASH_BASE_ADDR + ELV_DFLASH_COMPACT_SIZE:
                off = addr - ELV_DFLASH_BASE_ADDR
                chunk = bytes(self.dflash[off : off + length]).ljust(8, b"\x00")
                self._enqueue(ELV_DEV_MEM_RX_ID, chunk)
            return

        if aid == ELV_UDS_TX_ID and data:
            pci = data[0] >> 4
            if pci == 0:
                ln = data[0] & 0x0F
                self._handle_uds(data[1 : 1 + ln])
            elif pci == 1:
                self._rx_expected = ((data[0] & 0x0F) << 8) | data[1]
                self._rx_buf = bytearray(data[2:8])
                self._rx_sn = 1
                self._enqueue(ELV_UDS_RX_ID, b"\x30\x00\x00\x55\x55\x55\x55\x55")
            elif pci == 2 and self._rx_expected > 0:
                if (data[0] & 0x0F) == self._rx_sn:
                    self._rx_buf.extend(data[1:8])
                    self._rx_sn = (self._rx_sn + 1) & 0x0F
                    if len(self._rx_buf) >= self._rx_expected:
                        full = bytes(self._rx_buf[: self._rx_expected])
                        self._rx_expected = 0
                        self._rx_buf.clear()
                        self._handle_uds(full)

    def recv(self, timeout: float | None = None) -> can.Message | None:
        if self.rx_queue:
            return self.rx_queue.popleft()
        return None


# ────────────────────────────── 1. Core Crypto & Protocol Tests ──────────────────────────────


def test_elv_aes_crc_and_key_derivation_vectors() -> None:
    # FIPS-197 Appendix B standard AES-128 test vector
    key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
    pt = bytes.fromhex("3243f6a8885a308d313198a2e0370734")
    ct = bytes.fromhex("3925841d02dc09fbdc118597196a0b32")
    assert elv_aes128_ecb_encrypt(key, pt) == ct
    assert elv_aes128_ecb_decrypt(key, ct) == pt

    # IEEE 802.3 CRC-32 & CRC-16/CCITT-FALSE
    assert elv_crc32(b"123456789") == 0xCBF43926
    assert elv_crc16_ccitt(b"123456789") == 0x29B1

    # AUTOSAR E2E Profile 2 CRC-8 (poly 0x2F) & 0x3C0 Klemmen_Status_01
    frame = elv_build_3c0_frame(bz=5, kl_s=True, kl_15=True, kl_50=False)
    assert len(frame) == 4
    assert frame[1] == 5 and frame[2] == 0x03 and frame[3] == 0x00
    assert frame[0] == elv_crc8_autosar(frame[1:4] + bytes([ELV_KL_STATUS_KENNUNG]))

    # Exact Marquardt EEH LFSR derived keys verified against 47/47 CRCs on real 3Q0 905 861 dumps
    assert elv_derive_eeprom_key(0x0181).hex() == "17170264444001044018000000000000"
    assert elv_derive_eeprom_key(0x0201).hex() == "17178000000000000000000000000000"
    assert elv_derive_eeprom_key(0x07D1).hex() == "1717104401628f8a180061e06fac6014"
    assert elv_derive_eeprom_key(0x0809).hex() == "17170207220281180000000000000000"
    assert elv_derive_eeprom_key(0x0841).hex() == "1717000210051e9000c8019088402820"

    # Bootloader SecurityAccess 27 11/12 deterministic check (exact verified constants)
    assert elv_bootloader_seed_to_key(0x00000000) == 0xCC12F1D7
    assert elv_bootloader_seed_to_key(0x12345678) == 0xD82DBEFF

    # Developer read frame format
    req = elv_build_dev_mem_read_frame(0xFCFF8000, 8)
    assert req == bytes.fromhex("0080fffc08343242")


def test_elv_02f9_02e1_02e2_and_wfs5_mac_roundtrips() -> None:
    k5 = bytes.fromhex("102132435465768798A9BACBDCEDFE0F")
    fazit = "TST-ELV01.01.0000000001"
    vin = "WVWZZZAUZJW000001"
    did_02ed = bytes.fromhex("0201036f000000000000")
    did_02ee = bytes.fromhex("00c00000000000000000")
    c_diag = bytes.fromhex("a1b2c3d4")

    # 22 02F9 round-trip
    resp_02f9 = elv_compute_02f9_mac(k5, fazit=fazit, vin=vin, did_02ed=did_02ed, did_02ee=did_02ee, c_diag=c_diag)
    assert len(resp_02f9) == 5 and resp_02f9[0] == 0x82
    ver = elv_verify_02f9(k5, resp_02f9, fazit=fazit, vin=vin, did_02ed=did_02ed, did_02ee=did_02ee, c_diag=c_diag)
    assert ver["match"] is True
    bad = elv_verify_02f9(b"\x00" * 16, resp_02f9, fazit=fazit, vin=vin, did_02ed=did_02ed, did_02ee=did_02ee, c_diag=c_diag)
    assert bad["match"] is False

    # 2E 02E1 exact FUN_ram_00027dd6 verification
    p_02e1 = elv_build_02e1_payload(k5, c_diag, cmd=0x04, arg=0x80)
    assert len(p_02e1) == 4 and p_02e1[2:] == b"\x04\x80"
    ct_e1 = elv_aes128_ecb_encrypt(k5, bytes([0x04, 0x80]) + c_diag + ELV_02E1_CONST10)
    assert struct.unpack(">H", p_02e1[:2])[0] == elv_crc16_ccitt(ct_e1)
    with pytest.raises(ValueError):
        elv_build_02e1_payload(k5, b"\x00\x00\x00\x00", cmd=0x04, arg=0x80)
    with pytest.raises(ValueError):
        elv_build_02e1_payload(k5, c_diag, cmd=0x05, arg=0x00)

    # 2E 02E2 adapt & virgin payloads match FUN_ram_00027bc2 / FUN_ram_00027ad0
    new_k5 = bytes.fromhex("00112233445566778899AABBCCDDEEFF")
    p_adapt = elv_build_02e2_adapt_payload(k5, new_vin="WVWZZZAUZJW000002", new_k5=new_k5, new_power_class=0x76)
    assert len(p_adapt) == 52
    pt_adapt = elv_aes128_ecb_decrypt(k5, p_adapt[:48])
    assert struct.unpack(">I", p_adapt[48:52])[0] == elv_crc32(pt_adapt)
    assert pt_adapt[:17] == b"WVWZZZAUZJW000002"
    assert pt_adapt[17:33] == new_k5
    assert pt_adapt[33:37] == bytes([0x76, 0x80, 0x01, 0x02])

    p_vir = elv_build_02e2_virgin_payload(k5, virgin_k5=new_k5)
    assert len(p_vir) == 52
    pt_vir = elv_aes128_ecb_decrypt(k5, p_vir[:48])
    assert struct.unpack(">I", p_vir[48:52])[0] == elv_crc32(pt_vir)
    assert pt_vir[:17] == b"\xff" * 17
    assert pt_vir[17:33] == new_k5
    assert pt_vir[33:37] == bytes([0x00, 0xFF, 0xFF, 0x03])

    # WFS5 CAN 0x01A <-> 0x01B Little-Endian MAC round-trip
    p_chal = bytes.fromhex("01020304")
    r_chal = bytes.fromhex("05060708")
    idac = bytes.fromhex("6BAB")
    idp = bytes.fromhex("A956")
    f_01b = elv_build_wfs5_01b_response(k5, 0x6F, p_chal, r_chal, idac)
    assert len(f_01b) == 8 and f_01b[4:8] == r_chal
    mac_rep = elv_wfs5_mac(k5, 0x6F, r_chal, p_chal, ELV_WFS5_SUFFIX_01A_TYPE2)
    f_01a = bytes([0x02, mac_rep[0], mac_rep[1], mac_rep[2] ^ idp[0], mac_rep[3] ^ idp[1], 0, 0, 0x07])
    res_01a = elv_verify_wfs5_01a_reply(k5, 0x6F, f_01a, r_challenge=r_chal, p_challenge=p_chal, expected_idp=idp)
    assert res_01a["ok"] is True and res_01a["recovered_idp_hex"] == "A956"


def test_elv_dtc_table_complete() -> None:
    assert len(ELV_DTCS) == 74
    assert len(ELV_DTC_ORDER) == 71
    assert len(ELV_SPC_DTC_ORDER) == 61
    assert ELV_DTC_ORDER[0] == 0x000006
    assert ELV_DTC_ORDER[9] == 0x100100
    assert ELV_DTC_ORDER[-1] == 0xD0170F
    assert ELV_SPC_DTC_ORDER[40] == 0xC14613
    assert ELV_SPC_DTC_ORDER[-1] == 0xD01711
    disp, desc = describe_elv(0x100100)
    assert disp == "B11F713" and len(desc) > 5
    disp_spc, desc_spc = describe_elv(0xC14613)
    assert disp_spc == "U014613" and len(desc_spc) > 5


# ────────────────────────────── 2. 32K & 64K DFLASH Offline Parsing / Patching ──────────────────────────────


@pytest.mark.parametrize("active_pool,format_64k", [(0, True), (1, False), (0, False), (1, True)])
def test_elv_dflash_parse_virginize_and_adapt_roundtrip(active_pool: int, format_64k: bool) -> None:
    raw = make_synth_elv_dflash(active_pool=active_pool, format_64k=format_64k)
    assert len(raw) == (ELV_DFLASH_RAW64K_SIZE if format_64k else ELV_DFLASH_COMPACT_SIZE)
    assert elv_is_dflash_bytes(raw) is True

    info = elv_parse_dflash(raw)
    assert info["active_pool"] == active_pool
    assert info["all_crc_ok"] is True and info["crc_valid_count"] == 47
    assert info["triple_copy_ok"] is True
    assert info["block34"]["vin"] == "WVWZZZAUZJW000001"
    assert info["block34"]["slot_a_hex"] == "102132435465768798A9BACBDCEDFE0F"
    assert info["block04"]["idp_hex"] == "A956"
    assert info["block04"]["idac_hex"] == "6BAB"
    assert info["block31"]["lock_cycles"] == 6365
    assert len(info["stored_dtcs"]) == 1 and info["stored_dtcs"][0]["code"] == 0x100100

    # Virginize preserves size, format, IDp, and 47/47 CRCs
    vir_raw = elv_virginize_dflash(raw)
    assert len(vir_raw) == len(raw)
    vir_info = elv_parse_dflash(vir_raw)
    assert vir_info["all_crc_ok"] is True and vir_info["triple_copy_ok"] is True
    assert vir_info["block34"]["mode"] == 1
    assert vir_info["block34"]["vin"] == "-" * 17
    assert vir_info["block34"]["power_class"] == 0x00
    assert vir_info["block04"]["idp_hex"] == "A956"
    assert vir_info["block04"]["idac_state"] == 0x00

    # Adapt (auto-learn IDac)
    ad_auto = elv_adapt_dflash(
        raw,
        vin="WVWZZZAUZJW000002",
        k5="AABBCCDDEEFF00112233445566778899",
        power_class=0x76,
    )
    assert len(ad_auto) == len(raw)
    ai = elv_parse_dflash(ad_auto)
    assert ai["all_crc_ok"] is True and ai["triple_copy_ok"] is True
    assert ai["block34"]["mode"] == 2
    assert ai["block34"]["vin"] == "WVWZZZAUZJW000002"
    assert ai["block34"]["slot_a_hex"] == "AABBCCDDEEFF00112233445566778899"
    assert ai["block34"]["power_class"] == 0x76
    assert ai["block04"]["idac_state"] == 0x00 and ai["block04"]["idac_hex"] == "0000"

    # Adapt (explicit locked IDac)
    ad_lock = elv_adapt_dflash(
        raw,
        vin="WVWZZZAUZJW000002",
        k5="AABBCCDDEEFF00112233445566778899",
        power_class=0x76,
        idac="B2B8",
    )
    li = elv_parse_dflash(ad_lock)
    assert li["all_crc_ok"] is True and li["block04"]["idac_hex"] == "B2B8" and li["block04"]["idac_state"] == 0xAA


# ────────────────────────────── 3. Live CAN Workflows via FakeElvBus ──────────────────────────────


def test_elv_can_end_to_end_workflows(tmp_path: Path) -> None:
    dflash = make_synth_elv_dflash(active_pool=1, format_64k=False)
    bus = FakeElvBus(dflash)

    # 1. Bus scan & identify
    scan = can_scan_bus("fake", target_kind="elv", bus=bus)
    assert scan.topology == "direct" and len(scan.ecus) == 1
    assert scan.ecus[0].kind == "elv" and scan.ecus[0].diag_addr == "2B"
    ident = can_identify("fake", target="elv", bus=bus)
    assert ident["ecu_kind"] == "elv" and ident["responding"] is True

    # 2. Status + DTC read/clear
    st = can_elv_status("fake", bus=bus)
    assert st["passport"]["part_number"] == "3Q0905861"
    assert st["status"]["mode"] == 0x02
    assert len(st["dtcs"]) == 2
    clr = can_elv_clear_dtc("fake", bus=bus)
    assert clr["cleared"] is True and clr["remaining_count"] == 0

    # 3. Full 32 KB Data Flash read + 47/47 CRC + live 22 02F9 verification + backup save
    out_dir = tmp_path / "elv_read"
    rd = can_elv_read_dflash("fake", out_dir=out_dir, bus=bus)
    assert rd["dflash_bytes"] == dflash
    assert rd["dflash_parsed"]["all_crc_ok"] is True
    assert rd["verify_02f9"]["verified"] is True and rd["verify_02f9"]["match"] is True
    assert (out_dir / "elv_dflash_32k.bin").is_file()
    assert (out_dir / "elv_report.json").is_file()

    # 4. Reset IDac via 2E 02E1 (auto-reads current_k5 from DFLASH)
    rid = can_elv_reset_idac("fake", backup_dir=tmp_path / "b_idac", bus=bus)
    assert rid["ok"] is True
    assert rid["post_status"]["idac_locked"] is False

    # 5. Adapt to new vehicle via 2E 02E2 (sends 0x3DC precondition, writes new VIN/K_5/PC, verifies new 02F9)
    new_k5 = "00112233445566778899AABBCCDDEEFF"
    ad = can_elv_adapt(
        "fake",
        new_vin="WVWZZZAUZJW000002",
        new_k5=new_k5,
        new_power_class=0x76,
        backup_dir=tmp_path / "b_adapt",
        bus=bus,
    )
    assert ad["ok"] is True
    assert ad["post_passport"]["vin"] == "WVWZZZAUZJW000002"
    assert ad["post_status"]["mode"] == 0x02
    assert ad["post_status"]["power_class"] == 0x76
    assert ad["verify_02f9"]["match"] is True

    # 6. Virginize via 2E 02E2 (Mode 2 -> Mode 1)
    vir = can_elv_virginize("fake", backup_dir=tmp_path / "b_vir", bus=bus)
    assert vir["ok"] is True
    assert vir["post_status"]["mode"] == 0x01
    assert vir["post_passport"]["vin"] == "-" * 17
    assert vir["verify_02f9"]["match"] is True

    # 7a. Bootloader preconditions-only without credentials -> returns failure code 0x02
    bus2 = FakeElvBus(dflash)
    pre_only = can_elv_check_bootloader("fake", enter_programming=False, bus=bus2)
    assert pre_only["preconditions_ok"] is False
    assert pre_only["preconditions_raw_hex"] == "02"
    assert len(pre_only["preconditions_reasons"]) == 1

    # 7b. Bootloader entry (Mode 2, explicit credentials): 0x3C0 KL15=1 + 31 01 02 03 -> 0x01A Type1/0x01B -> 10 02 -> 27 11/12 -> 11 01
    bl = can_elv_check_bootloader(
        "fake",
        current_k5="102132435465768798A9BACBDCEDFE0F",
        power_class=0x6F,
        idac="6BAB",
        enter_programming=True,
        bus=bus2,
    )
    assert bl["preconditions_ok"] is True
    assert bl["wfs5_handshake_ok"] is True
    assert bl["programming_session_ok"] is True
    assert bl["security_access_ok"] is True
    assert bl["returned_to_app"] is True
    assert bus2.bl_unlocked is True and bus2.in_bootloader is False

    # 7c. Bootloader entry (Mode 2, NO credentials passed): auto-reads DFLASH, runs WFS5 Type 1, unlocks & resets via 11 01
    bus3 = FakeElvBus(dflash)
    bl_auto = can_elv_check_bootloader("fake", enter_programming=True, bus=bus3)
    assert bl_auto["preconditions_ok"] is True
    assert bl_auto["wfs5_handshake_ok"] is True
    assert bl_auto["programming_session_ok"] is True
    assert bl_auto["security_access_ok"] is True
    assert bl_auto["returned_to_app"] is True
    assert bus3.bl_unlocked is True and bus3.in_bootloader is False

    # 7d. Bootloader entry (Mode 2, wrong K_5): fails cleanly at 31 01 02 03 precondition check
    bus4 = FakeElvBus(dflash)
    with pytest.raises(RuntimeError, match="0x02"):
        can_elv_check_bootloader(
            "fake",
            current_k5="00" * 16,
            power_class=0x6F,
            idac="6BAB",
            enter_programming=True,
            bus=bus4,
        )
    assert bus4.in_bootloader is False

    # 7e. Bootloader entry (Mode 1 Virgin): DAT_ram_ffffb4ed == 1 without WFS5
    bus_vir = FakeElvBus(elv_virginize_dflash(dflash))
    bl_vir = can_elv_check_bootloader("fake", enter_programming=True, bus=bus_vir)
    assert bl_vir["preconditions_ok"] is True
    assert bl_vir["programming_session_ok"] is True
    assert bl_vir["security_access_ok"] is True
    assert bl_vir["returned_to_app"] is True
    assert bus_vir.bl_unlocked is True and bus_vir.in_bootloader is False


# ────────────────────────────── 4. CLI Tests ──────────────────────────────


def test_elv_cli_offline_commands(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    in_bin = tmp_path / "elv_in.bin"
    in_bin.write_bytes(make_synth_elv_dflash(active_pool=1, format_64k=False))

    # inspect
    rc = cli_main(["elv", "inspect", "--dflash", str(in_bin)])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["all_crc_ok"] is True and out["block34"]["vin"] == "WVWZZZAUZJW000001"

    # virginize-dflash
    vir_bin = tmp_path / "elv_vir.bin"
    rc = cli_main(["elv", "virginize-dflash", "--dflash", str(in_bin), "-o", str(vir_bin)])
    assert rc == 0
    v_out = json.loads(capsys.readouterr().out)
    assert v_out["block34"]["mode"] == 1 and vir_bin.stat().st_size == ELV_DFLASH_COMPACT_SIZE

    # adapt-dflash
    ad_bin = tmp_path / "elv_ad.bin"
    rc = cli_main([
        "elv", "adapt-dflash",
        "--dflash", str(in_bin),
        "-o", str(ad_bin),
        "--vin", "WVWZZZAUZJW000002",
        "--k5", "11223344556677889900AABBCCDDEEFF",
        "--power-class", "76",
    ])
    assert rc == 0
    a_out = json.loads(capsys.readouterr().out)
    assert a_out["block34"]["vin"] == "WVWZZZAUZJW000002" and a_out["block34"]["power_class"] == 0x76

    # Mutating online command requires --yes
    rc = cli_main(["elv", "virginize", "--port", "fake"])
    assert rc == 1


# ────────────────────────────── 5. Headless GUI Smoke Tests ──────────────────────────────


def test_elv_gui_smoke(tmp_path: Path) -> None:
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from PySide6.QtCore import QSettings

    from contitool.gui.app import create_window
    from contitool.gui.dialogs.guide import GuideDialog
    from contitool.gui.widgets.pinout_card import ElvPinoutCard
    from contitool.i18n import set_lang

    pin_map = {pin: sig for pin, sig, _, _ in T4_ELV_BENCH_PINS}
    assert set(pin_map.keys()) == {1, 2, 3, 4}
    assert pin_map[1] == "CAN-H" and pin_map[2] == "CAN-L"

    QSettings().clear()
    set_lang("ru")
    app, win = create_window()
    win.show()

    # Load ELV dump folder via MainWindow.open_folder
    folder = tmp_path / "3Q0905861_elv"
    folder.mkdir()
    (folder / "elv_dflash_32k.bin").write_bytes(make_synth_elv_dflash(active_pool=1, format_64k=False))
    win.open_folder(str(folder))
    app.processEvents()

    assert win.elv_screen.is_open
    assert win.stack.currentWidget() is win.elv_screen
    assert win.elv_screen.current_idp_hex == "A956"
    assert win.elv_screen.current_k5_hex == "102132435465768798A9BACBDCEDFE0F"

    # Visit all 4 sidebar tabs & switch RU <-> EN
    for tab_key in ("immo", "adapt", "status", "dtc"):
        item = win.elv_screen._nav_items[tab_key]
        win.elv_screen.nav.setCurrentItem(item)
        app.processEvents()
    set_lang("en")
    app.processEvents()
    set_lang("ru")
    app.processEvents()

    # Verify terminal target & T4 pinout card in GuideDialog
    win.terminal.set_target_ecu("elv")
    assert win.terminal.ed_tx.text() == "731" and win.terminal.ed_rx.text() == "79B"

    card = ElvPinoutCard()
    assert not card.grab().isNull()
    dlg = GuideDialog(win)
    assert dlg.pinout_stack.currentIndex() == 2  # T4 ELV tab auto-selected
    dlg.close()

    win.close_ecu()
    app.processEvents()
    assert not win.elv_screen.is_open
    assert win.stack.currentWidget() is win.start_screen
    win.close()


def test_elv_adapt_from_fpke_cluster(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    from test_fpke import build_synthetic_fpke_dflash
    from contitool.core.fpke import apply_fpke_dflash_edits, fpke_s0_s1_from_slots

    target_slot_a = bytes.fromhex("A1B2C3D4E5F60718293A4B5C6D7E8F90")
    target_slot_b = bytes.fromhex("0F1E2D3C4B5A69788796A5B4C3D2E1F0")
    s0, s1 = fpke_s0_s1_from_slots(target_slot_a, target_slot_b)
    fpke_df = apply_fpke_dflash_edits(
        build_synthetic_fpke_dflash(),
        slot_s0_hex=s0.hex(),
        slot_s1_hex=s1.hex(),
        crc_a_hex=struct.pack("<I", elv_crc32(target_slot_a)).hex(),
        crc_b_hex=struct.pack("<I", elv_crc32(target_slot_b)).hex(),
    )
    mat = elv_extract_cluster_material(fpke_df)
    assert len(mat["vin"]) == 17
    assert mat["slot_a_hex"] == target_slot_a.hex().upper()
    assert mat["slot_a_crc_ok"] is True
    assert mat["power_class"] is not None

    # Live CAN adaptation directly from FPK_E dump
    elv_df = make_synth_elv_dflash(active_pool=1, format_64k=False)
    bus = FakeElvBus(elv_df)
    res = can_elv_adapt_from_cluster("fake", fpke_df, backup_dir=tmp_path / "b_cl", bus=bus)
    assert res["ok"] is True
    assert res["post_passport"]["vin"] == mat["vin"]
    assert res["post_status"]["power_class"] == mat["power_class"]
    assert res["verify_02f9"]["match"] is True

    # Offline CLI adaptation directly from --cluster-dflash
    elv_in = tmp_path / "elv_in.bin"
    cl_in = tmp_path / "fpke_df.bin"
    elv_out = tmp_path / "elv_from_cl.bin"
    elv_in.write_bytes(elv_df)
    cl_in.write_bytes(fpke_df)
    rc = cli_main([
        "elv", "adapt-dflash",
        "--dflash", str(elv_in),
        "--cluster-dflash", str(cl_in),
        "--lock-cluster-idac",
        "-o", str(elv_out),
    ])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["all_crc_ok"] is True
    assert out["block34"]["vin"] == mat["vin"]
    assert out["block34"]["slot_a_hex"] == mat["slot_a_hex"]
    if mat["cluster_mac_id"]:
        assert out["block04"]["idac_hex"] == mat["cluster_mac_id"]
        assert out["block04"]["idac_state"] == 0xAA


# ────────────────────────────── 6. Code-Review & Design Regressions (C1–C6, H1–H11, M1–M6) ──────────────────────────────


def test_elv_c5_triple_copy_majority_voting_and_h11_validation() -> None:
    """C5: corrupted copy 0 of Block 4 / Block 34 must recover from intact copies 1 & 2, never re-sealing bad IDp."""
    raw = bytearray(make_synth_elv_dflash(active_pool=1, format_64k=False))
    # Corrupt copy 0 of Block 4 (vaddr 0x0201) and Block 34 (vaddr 0x07D1) in active pool 1
    info_orig = elv_parse_dflash(bytes(raw))
    for vaddr in (0x0201, 0x07D1):
        rec = next(r for r in info_orig["records"] if r["vaddr"] == vaddr)
        off = int(rec["compact_offset_hex"], 16)
        raw[off + 12] ^= 0xFF

    # Parser recovers intact IDp & K_5 from copies 1 & 2 via majority vote
    parsed = elv_parse_dflash(bytes(raw))
    assert parsed["block04"]["idp_hex"] == "A956"
    assert parsed["block34"]["slot_a_hex"] == "102132435465768798A9BACBDCEDFE0F"
    assert parsed["triple_copy_ok"] is False

    # Virginize & adapt must preserve intact factory IDp ("A956") from valid copies
    vir = elv_virginize_dflash(bytes(raw))
    v_info = elv_parse_dflash(vir)
    assert v_info["all_crc_ok"] is True
    assert v_info["block04"]["idp_hex"] == "A956"

    ad = elv_adapt_dflash(bytes(raw), vin="WVWZZZAUZJW000009", k5="22" * 16, power_class=0x6F)
    a_info = elv_parse_dflash(ad)
    assert a_info["all_crc_ok"] is True
    assert a_info["block04"]["idp_hex"] == "A956"
    assert a_info["block34"]["config"] == 0x80

    # H11: out-of-range u8 values and control chars in VIN must raise ValueError
    with pytest.raises(ValueError):
        elv_adapt_dflash(bytes(raw), vin="WVWZZZAUZJW000009", k5="22" * 16, power_class=0x1FF)
    with pytest.raises(ValueError):
        elv_adapt_dflash(bytes(raw), vin="WVWZZZ\x00UZJW000009", k5="22" * 16, power_class=0x6F)


def test_elv_c2_c3_c4_h1_h3_h8_can_safety_and_dpdu(tmp_path: Path) -> None:
    """C2 (02F9 fail-closed & cancel), C3 (PRIME_PAIRS), C4 (29-bit ext flag), H1 (gateway guard), H8 (11 01 finally)."""
    from contitool.can.dpdu import PRIME_PAIRS, SLAVE_UDS_PAIRS
    from contitool.can.elv import ElvCanLink
    from contitool.progress import OperationCancelledError

    # C3: (0x731, 0x79B) registered in D-PDU SLAVE_UDS_PAIRS & PRIME_PAIRS, and WFS5 (0x01B, 0x01A) in PRIME_PAIRS
    assert (0x731, 0x79B) in SLAVE_UDS_PAIRS
    assert PRIME_PAIRS[0x731] == (0x731, 0x79B)
    assert PRIME_PAIRS[0x01B] == (0x01B, 0x01A)

    # C4: 29-bit UDS ID sets is_extended_id=True on send_frame
    sent_msgs: list[can.Message] = []

    class RecordingBus:
        def send(self, msg: can.Message, timeout: float | None = None) -> None:
            sent_msgs.append(msg)

        def recv(self, timeout: float = 0.0) -> can.Message | None:
            return None

        def shutdown(self) -> None:
            pass

    with ElvCanLink("fake", bus=RecordingBus()) as lnk:
        lnk.send_frame(0x17FC0231, b"\x02\x10\x03")
        lnk.send_frame(0x731, b"\x02\x10\x03")
    assert sent_msgs[0].is_extended_id is True
    assert sent_msgs[1].is_extended_id is False

    # C2: unverified / mismatched 22 02F9 aborts write before 2E 02E2
    dflash = make_synth_elv_dflash(active_pool=1, format_64k=False)

    class Bad02F9Bus(FakeElvBus):
        def _handle_uds(self, req: bytes) -> None:
            if req == b"\x22\x02\xf9":
                self._enqueue(ELV_UDS_RX_ID, b"\x03\x7f\x22\x31\x55\x55\x55\x55")
                return
            super()._handle_uds(req)

    bus_bad = Bad02F9Bus(dflash)
    with pytest.raises(RuntimeError):
        can_elv_adapt(
            "fake",
            new_vin="WVWZZZAUZJW000009",
            new_k5="33" * 16,
            new_power_class=0x76,
            current_k5="102132435465768798A9BACBDCEDFE0F",
            bus=bus_bad,
        )

    # C2: user cancellation during pre-write backup must NEVER be swallowed
    class CancelReporter:
        def check_cancelled(self) -> None:
            raise OperationCancelledError("cancelled")

        def step(self, *a, **k) -> None:
            pass

        def info(self, *a, **k) -> None:
            pass

        def warning(self, *a, **k) -> None:
            pass

        def progress(self, *a, **k) -> None:
            pass

        def can_log(self, *a, **k) -> None:
            pass

    with pytest.raises(OperationCancelledError):
        can_elv_virginize(
            "fake",
            current_k5="102132435465768798A9BACBDCEDFE0F",
            backup_dir=tmp_path / "cancel_b",
            bus=FakeElvBus(dflash),
            reporter=CancelReporter(),  # type: ignore[arg-type]
        )

    # H1: via_gateway=True without gateway_bridge and without current_k5 raises clear bridge/known-K5 error
    with pytest.raises(RuntimeError, match="3Q0 907 530|K_5|RAM-мост|RAM bridge"):
        can_elv_virginize("fake", via_gateway=True, gateway_bridge=False, bus=FakeElvBus(dflash))

    # H8: bootloader check sends 11 01 HardReset in finally even if 27 12 fails after 10 02
    class Fail2712Bus(FakeElvBus):
        def _handle_uds(self, req: bytes) -> None:
            if req[:2] == b"\x27\x12":
                self._enqueue(ELV_UDS_RX_ID, b"\x03\x7f\x27\x35\x55\x55\x55\x55")
                return
            super()._handle_uds(req)

    from contitool.can.transport import UdsNegativeResponse

    bus_bl = Fail2712Bus(dflash)
    with pytest.raises(UdsNegativeResponse):
        can_elv_check_bootloader(
            "fake",
            current_k5="102132435465768798A9BACBDCEDFE0F",
            power_class=0x6F,
            idac="6BAB",
            enter_programming=True,
            bus=bus_bl,
        )
    # Must have executed 11 01 HardReset in finally: so ELV is NOT left trapped in bootloader!
    assert bus_bl.in_bootloader is False


def test_elv_c1_c6_h10_h11_gui_restore_report_and_cli_guards(tmp_path: Path) -> None:
    """C1 (RestoreDialog rejects 64K ELV), C6 (close_elv resets), H10 (UDS-only report open), H11 (--cfg 80 hex), StartScreen 3x2."""
    from PySide6.QtCore import QSettings

    from contitool.gui.app import create_window
    from contitool.gui.dialogs.restore import RestoreDialog
    from contitool.i18n import set_lang

    # H11: CLI --cfg 80 parses as hex 0x80 (not decimal 80 = 0x50), and check-bootloader --enter-programming requires --yes
    in_bin = tmp_path / "elv_in.bin"
    out_bin = tmp_path / "elv_out.bin"
    in_bin.write_bytes(make_synth_elv_dflash(active_pool=1, format_64k=False))
    rc_ad = cli_main([
        "elv", "adapt-dflash",
        "--dflash", str(in_bin),
        "-o", str(out_bin),
        "--vin", "WVWZZZAUZJW000005",
        "--k5", "44" * 16,
        "--power-class", "6F",
        "--cfg", "80",
        "--brand", "01",
    ])
    assert rc_ad == 0
    assert elv_parse_dflash(out_bin.read_bytes())["block34"]["config"] == 0x80

    rc_bl = cli_main(["elv", "check-bootloader", "--port", "fake", "--enter-programming"])
    assert rc_bl != 0

    QSettings().clear()
    set_lang("en")
    app, win = create_window()
    try:
        # C1: RestoreDialog must reject 64 KiB ELV programmer DFLASH dump
        elv64 = tmp_path / "Dflash.bin"
        elv64.write_bytes(make_synth_elv_dflash(active_pool=1, format_64k=True))
        dlg = RestoreDialog(win, str(tmp_path))
        try:
            rejected = dlg.add_files([elv64])
            assert rejected == ["Dflash.bin"]
            assert "dflash" not in dlg.files
        finally:
            dlg.close()

        # StartScreen 3x2 grid: 6 cards arranged in 2 rows x 3 cols without clipping
        assert len(win.start_screen._target_cards) == 6
        assert win.start_screen._target_cards["elv"].lbl_name.text() == "Steering Lock ELV"

        # H10: UDS-only elv_report.json folder opens cleanly in ElvScreen
        rep_dir = tmp_path / "3Q0905861_uds_only"
        rep_dir.mkdir()
        (rep_dir / "elv_report.json").write_text(
            json.dumps({
                "ecu_kind": "elv",
                "passport": {"part_number": "3Q0905861", "sw_version": "0032", "vin": "WVWZZZAUZJW000007"},
                "status": {"mode": 2, "power_class": 0x6F, "power_class_hex": "0x6F"},
                "dtcs": [],
            }),
            encoding="utf-8",
        )
        win.open_folder(str(rep_dir))
        app.processEvents()
        assert win.elv_screen.is_open is True
        assert win.stack.currentWidget() is win.elv_screen
        assert win.elv_screen.part_number == "3Q0905861"

        # C6: close_elv resets drafts, routing, and manual cluster state completely
        win.elv_screen._draft_cur_k5 = "AA" * 16
        win.elv_screen._draft_vin = "WVWZZZAUZJW999999"
        win.elv_screen._via_gateway = True
        win.elv_screen._cluster_source_manual = True
        win.elv_screen.close_elv()
        assert win.elv_screen._draft_cur_k5 == ""
        assert win.elv_screen._draft_vin == ""
        assert win.elv_screen._via_gateway is False
        assert win.elv_screen._cluster_source_manual is False
    finally:
        win.close()


def test_elv_unverified_pn_sw_allows_read_with_warning_and_banner(tmp_path: Path) -> None:
    from PySide6.QtWidgets import QApplication, QLabel

    from contitool.core.elv import elv_detect_profile
    from contitool.gui.main_window import MainWindow
    from contitool.i18n import set_lang
    from contitool.progress import OperationReporter

    set_lang("ru")
    # Verified Marquardt 3Q0 905 861 SW 0032 -> no warning
    assert elv_detect_profile({"part_number": "3Q0905861", "sw_version": "0032"})["warning"] is None

    # Unverified ELV (different PN or SW) -> warning with PN + SW, read NOT blocked
    prof = elv_detect_profile({"part_number": "5Q0905861A", "sw_version": "0040"})
    assert prof["verified"] is False
    assert prof["warning"] and "5Q0905861A" in prof["warning"] and "0040" in prof["warning"]
    assert "официально не поддерживается" in prof["warning"]

    bus = FakeElvBus(make_synth_elv_dflash(active_pool=1, format_64k=False))
    bus.parsed["identity"]["part_number"] = "5Q0905861A"
    bus.parsed["identity"]["sw_version"] = "0040"
    warns: list[str] = []

    class RecRep(OperationReporter):
        def warning(self, message: str) -> None:
            warns.append(message)

    st = can_elv_status("fake", bus=bus, reporter=RecRep())
    assert st["officially_supported"] is False
    assert st["support_warning"] and "5Q0905861A" in st["support_warning"] and "0040" in st["support_warning"]

    df_res = can_elv_read_dflash("fake", out_dir=tmp_path, bus=bus, reporter=RecRep())
    assert df_res["officially_supported"] is False
    assert len(df_res["dflash_bytes"]) == 0x8000
    assert any("5Q0905861A" in w and "0040" in w for w in warns)

    # ElvScreen displays warning banner for unverified ELV
    app = QApplication.instance() or QApplication([])
    win = MainWindow()
    try:
        win.elv_screen.open_from_read_result(df_res)
        app.processEvents()
        page_w = win.elv_screen.page_area.widget()
        texts = [lbl.text() for lbl in page_w.findChildren(QLabel)]
        assert any("5Q0905861A" in t and "0040" in t and "официально не поддерживается" in t for t in texts)
    finally:
        win.close()


def test_elv_review_bootloader_dflash_crc_and_unlearned_idac_restore() -> None:
    """C.1: check_bootloader validates auto-read DFLASH CRC and restores unlearned IDac=0000 back to 0x00 via 2E 02E1."""
    from contitool.i18n import set_lang

    set_lang("en")

    # 1. Corrupted auto-read DFLASH must raise RuntimeError before running WFS5
    bad_df = bytearray(make_synth_elv_dflash(active_pool=1, format_64k=False))
    info_b = elv_parse_dflash(bytes(bad_df))
    rec34 = next(r for r in info_b["records"] if r["vaddr"] == 0x07D1)
    bad_df[int(rec34["compact_offset_hex"], 16) + 12] ^= 0xFF
    bus_bad = FakeElvBus(bytes(bad_df))
    with pytest.raises(RuntimeError, match="DFLASH integrity check failed"):
        can_elv_check_bootloader("fake", enter_programming=True, bus=bus_bad)
    assert bus_bad.in_bootloader is False

    # 2. Unlearned Mode 2 ELV (idac_state=0x00, idac=0000): simulate real firmware locking idac_state=0xAA on 0x01B!
    class AutoLockIdacElvBus(FakeElvBus):
        def __init__(self, dflash_32k: bytes) -> None:
            super().__init__(dflash_32k)
            self.saw_02e1_reset = False

        def _handle_uds(self, req: bytes) -> None:
            if req[:3] == b"\x2e\x02\xe1":
                self.saw_02e1_reset = True
            super()._handle_uds(req)

        def send(self, msg: can.Message, timeout: float | None = None) -> None:
            super().send(msg, timeout=timeout)
            if msg.arbitration_id == ELV_WFS_KOMBI_CAN_ID and self.wfs5_type1_authed:
                b34 = self.parsed["block34"]
                if self.parsed["block04"]["idac_state"] == 0x00:
                    # Simulate real hardware auto-locking IDac=0000 during WFS5 handshake
                    self.dflash = bytearray(
                        elv_adapt_dflash(
                            bytes(self.dflash),
                            vin=b34["vin"],
                            k5=b34["slot_a_hex"],
                            power_class=b34["power_class"],
                            idac=b"\x00\x00",
                            config_byte=b34["config"],
                            brand_byte=b34["brand"],
                        )
                    )
                    self.parsed = elv_parse_dflash(bytes(self.dflash))

    unlearned_df = make_synth_elv_dflash(
        active_pool=1, format_64k=False, idac_hex="0000", idac_state=0x00
    )
    # 2a. Auto-read DFLASH path
    bus_auto = AutoLockIdacElvBus(unlearned_df)
    res_auto = can_elv_check_bootloader("fake", enter_programming=True, bus=bus_auto)
    assert res_auto["returned_to_app"] is True
    assert res_auto.get("idac_auto_restored") is True
    assert bus_auto.saw_02e1_reset is True
    assert bus_auto.parsed["block04"]["idac_state"] == 0x00

    # 2b. Explicit credentials path (DID 0x02EE idac_locked == False + idac="0000")
    bus_exp = AutoLockIdacElvBus(unlearned_df)
    res_exp = can_elv_check_bootloader(
        "fake",
        current_k5="102132435465768798A9BACBDCEDFE0F",
        power_class=0x6F,
        idac="0000",
        enter_programming=True,
        bus=bus_exp,
    )
    assert res_exp["returned_to_app"] is True
    assert res_exp.get("idac_auto_restored") is True
    assert bus_exp.saw_02e1_reset is True
    assert bus_exp.parsed["block04"]["idac_state"] == 0x00


def test_elv_review_31010203_multiframe_reassembly_and_pci_validation() -> None:
    """C.2: _request_31_01_02_03_with_wfs5 must not discard multi-frame ISO-TP replies and must validate SF/FF framing."""
    from contitool.can.elv import ElvCanLink, _request_31_01_02_03_with_wfs5

    dflash = make_synth_elv_dflash(active_pool=1, format_64k=False)

    class MultiFrame31Bus(FakeElvBus):
        def _handle_uds(self, req: bytes) -> None:
            if req[:4] == b"\x31\x01\x02\x03":
                # Inject malformed SF (len=0) and malformed FF (len=4 <= 6, short DLC) first, then a real 10-byte multi-frame reply
                self._enqueue(ELV_UDS_RX_ID, b"\x00\x71\x01\x02\x03\x55\x55\x55")
                self._enqueue(ELV_UDS_RX_ID, b"\x10\x04\x71\x01")
                self._enqueue(ELV_UDS_RX_ID, b"\x10\x0a\x71\x01\x02\x03\x01\x02")
                return
            super()._handle_uds(req)

        def send(self, msg: can.Message, timeout: float | None = None) -> None:
            if msg.arbitration_id == ELV_UDS_TX_ID and bytes(msg.data)[:1] == b"\x30":
                # FlowControl received -> emit ConsecutiveFrame completing the 10-byte PDU: 71 01 02 03 + 01 02 05 81 09 0A
                self._enqueue(ELV_UDS_RX_ID, b"\x21\x05\x81\x09\x0a\x55\x55\x55")
                return
            super().send(msg, timeout=timeout)

    bus = MultiFrame31Bus(dflash)
    with ElvCanLink("fake", bus=bus) as lnk:
        body, _bz, _wfs_ok, _wfs_info = _request_31_01_02_03_with_wfs5(
            lnk,
            k5=bytes.fromhex("102132435465768798A9BACBDCEDFE0F"),
            power_class=0x6F,
            idac=bytes.fromhex("6BAB"),
            timeout=1.5,
        )
    assert body == bytes([0x01, 0x02, 0x05, 0x81, 0x09, 0x0A])


def test_elv_review_request_uds_hw_gateway_backup_bridge_warning_and_adapt_ok(tmp_path: Path, monkeypatch) -> None:
    """C.3: ElvCanLink.request_uds() hw-UDS routing, gateway backup bridge engagement, _hw_uds guard, profile warning, adapt ok."""
    import contextlib
    from contitool.can.elv import ElvCanLink, _backup_and_resolve_current_k5
    from contitool.i18n import set_lang
    from contitool.progress import OperationReporter

    set_lang("en")
    dflash = make_synth_elv_dflash(active_pool=1, format_64k=False)
    inner = FakeElvBus(dflash)

    # 1. Direct ElvCanLink.request_uds() routes via uds_session(0x731, 0x79B) on uds_only/nonraw
    class FakeDpduElvBus:
        def __init__(self, *, uds_only: bool = True, allow_session: bool = True) -> None:
            self.uds_only = uds_only
            self.nonraw: dict[int, int] = {}
            self.allow_session = allow_session
            self.uds_refusal = "elv link refused"
            self.session_calls: list[tuple[int, int]] = []

        @contextlib.contextmanager
        def uds_session(self, tx_id: int = 0x710, rx_id: int = 0x77A):
            self.session_calls.append((tx_id, rx_id))
            yield self.allow_session

        def end_uds_session(self) -> None:
            pass

        def request_uds(self, req: bytes, *, timeout: float = 2.0, allow_pending: bool = True) -> bytes:
            inner.rx_queue.clear()
            inner._handle_uds(bytes(req))
            first = inner.rx_queue.popleft()
            raw0 = bytes(first.data)
            if (raw0[0] >> 4) == 0:
                return raw0[1 : 1 + (raw0[0] & 0x0F)]
            total = ((raw0[0] & 0x0F) << 8) | raw0[1]
            out = bytearray(raw0[2:])
            while len(out) < total:
                out.extend(bytes(inner.rx_queue.popleft().data)[1:])
            return bytes(out[:total])

        def send(self, msg: can.Message, timeout: float | None = None) -> None:
            raise AssertionError("Raw send must not be used when hw_uds is active")

        def recv(self, timeout: float | None = None) -> can.Message | None:
            return None

        def shutdown(self) -> None:
            pass

    dpdu_ok = FakeDpduElvBus(uds_only=True, allow_session=True)
    with ElvCanLink("fake", interface="dpdu", bus=dpdu_ok) as lnk:
        resp = lnk.request_uds(b"\x10\x03", 0x50)
        assert resp[0] == 0x50
    assert dpdu_ok.session_calls == [(ELV_UDS_TX_ID, ELV_UDS_RX_ID)]

    dpdu_refuse = FakeDpduElvBus(uds_only=True, allow_session=False)
    with ElvCanLink("fake", interface="dpdu", bus=dpdu_refuse) as lnk_r:
        with pytest.raises(TimeoutError, match="elv link refused"):
            lnk_r.request_uds(b"\x10\x03", 0x50)

    # 2. _backup_and_resolve_current_k5 must NOT attempt 29-bit read_dflash_32k when link._hw_uds is True
    with ElvCanLink("fake", interface="dpdu", bus=dpdu_ok) as lnk_hw:
        with lnk_hw.uds_session():
            assert lnk_hw._hw_uds is True
            monkeypatch.setattr(
                lnk_hw,
                "read_dflash_32k",
                lambda **_kw: (_ for _ in ()).throw(AssertionError("read_dflash_32k must be skipped on _hw_uds")),
            )
            cur_k5, parsed_hw, saved_hw = _backup_and_resolve_current_k5(
                lnk_hw,
                current_k5="102132435465768798A9BACBDCEDFE0F",
                backup_dir=tmp_path / "hw_uds_bkp",
                passport={"fazit": inner.parsed["identity"]["fazit"], "vin": inner.parsed["block34"]["vin"]},
                status={},
                raw_dids={},
                reporter=OperationReporter(),
            )
            assert cur_k5 == bytes.fromhex("102132435465768798A9BACBDCEDFE0F")
            assert parsed_hw is None and saved_hw == {}

    # 3. backup_dir + via_gateway=True + gateway_bridge=True engages j533_can_bridge even when current_k5 is provided!
    bridge_hits: list[str] = []
    bus_br = FakeElvBus(dflash)

    class _DummyBridge:
        def __init__(self, *a: Any, **kw: Any) -> None:
            self.bus = bus_br

        def __enter__(self) -> _DummyBridge:
            bridge_hits.append("enter")
            return self

        def __exit__(self, *a: Any) -> None:
            bridge_hits.append("exit")

    monkeypatch.setattr("contitool.can.bridge.j533_can_bridge", lambda *a, **kw: _DummyBridge(*a, **kw))
    r_idac = can_elv_reset_idac(
        "fake",
        current_k5="102132435465768798A9BACBDCEDFE0F",
        backup_dir=tmp_path / "gw_bkp_idac",
        via_gateway=True,
        gateway_bridge=True,
        bus=bus_br,
    )
    assert bridge_hits == ["enter", "exit"]
    assert r_idac["used_bridge"] is True
    assert (tmp_path / "gw_bkp_idac" / "elv_dflash_32k_backup.bin").is_file()

    bridge_hits.clear()
    r_ad = can_elv_adapt(
        "fake",
        new_vin="WVWZZZAUZJW000011",
        new_k5="11223344556677889900AABBCCDDEEFF",
        new_power_class=0x77,
        current_k5="102132435465768798A9BACBDCEDFE0F",
        backup_dir=tmp_path / "gw_bkp_ad",
        via_gateway=True,
        gateway_bridge=True,
        bus=bus_br,
    )
    assert bridge_hits == ["enter", "exit"]
    assert r_ad["used_bridge"] is True and r_ad["ok"] is True

    bridge_hits.clear()
    r_vir = can_elv_virginize(
        "fake",
        current_k5="11223344556677889900AABBCCDDEEFF",
        backup_dir=tmp_path / "gw_bkp_vir",
        via_gateway=True,
        gateway_bridge=True,
        bus=bus_br,
    )
    assert bridge_hits == ["enter", "exit"]
    assert r_vir["used_bridge"] is True and r_vir["ok"] is True
    monkeypatch.undo()

    # 4. Unverified ELV HW/SW emits warning in can_elv_adapt / can_elv_virginize / can_elv_reset_idac
    bus_unv = FakeElvBus(dflash)
    bus_unv.parsed["identity"]["part_number"] = "5Q0905861Z"
    bus_unv.parsed["identity"]["sw_version"] = "0099"
    warns: list[str] = []

    class RecRep(OperationReporter):
        def warning(self, message: str) -> None:
            warns.append(message)

    can_elv_reset_idac("fake", current_k5="102132435465768798A9BACBDCEDFE0F", bus=bus_unv, reporter=RecRep())
    assert any("5Q0905861Z" in w and "0099" in w for w in warns)

    # 5. can_elv_adapt 'ok' must be False if post VIN or post power_class doesn't match target (even when 02F9 matches)!
    class StaleVinBus(FakeElvBus):
        def _handle_uds(self, req: bytes) -> None:
            if req[:3] == b"\x2e\x02\xe2" and len(req) == 55:
                # Apply new K_5 & mode=2 so post 02F9 passes, but keep wrong VIN so post_passport['vin'] != norm_vin!
                b34 = self.parsed["block34"]
                cur_k5 = bytes.fromhex(b34["slot_a_hex"])
                pt = elv_aes128_ecb_decrypt(cur_k5, req[3:51])
                new_k5 = pt[17:33]
                new_pc, new_cfg, new_brand = pt[33], pt[34], pt[35]
                self.dflash = bytearray(
                    elv_adapt_dflash(
                        bytes(self.dflash),
                        vin="WVWZZZAUZJW999999",
                        k5=new_k5,
                        power_class=new_pc,
                        idac=None,
                        config_byte=new_cfg,
                        brand_byte=new_brand,
                    )
                )
                self.parsed = elv_parse_dflash(bytes(self.dflash))
                self._send_isotp(b"\x6e\x02\xe2")
                return
            super()._handle_uds(req)

    bus_stale = StaleVinBus(dflash)
    ad_stale = can_elv_adapt(
        "fake",
        new_vin="WVWZZZAUZJW000022",
        new_k5="22334455667788990011AABBCCDDEEFF",
        new_power_class=0x76,
        current_k5="102132435465768798A9BACBDCEDFE0F",
        bus=bus_stale,
    )
    assert ad_stale["verify_02f9"]["match"] is True
    assert ad_stale["post_status"]["mode"] == 0x02
    assert ad_stale["ok"] is False


def test_elv_review_core_64k_trailer_marker_crc_valid_flags_empty_idac_and_kombi() -> None:
    """C.4: 64K trailer marker check, CRC-valid sibling flags recovery, empty bytes idac auto-learn, Kombi dispatch."""
    from contitool.core.elv import elv_raw64k_to_compact32k, elv_update_dflash_records
    from contitool.core.kombi import EEL_KOMBI_0310_IDS, build_kombi_eel_dflash
    from test_kombi import _build_synthetic_kombi_records

    # 1. 64K dump: corrupting a record's trailer marker slot to 0xFFFFFFFF makes scanner skip that torn record
    raw64 = make_synth_elv_dflash(active_pool=1, format_64k=True)
    compact, markers = elv_raw64k_to_compact32k(raw64)
    info64 = elv_parse_dflash(raw64)
    rec04 = next(r for r in info64["records"] if r["vaddr"] == 0x0201)
    pos04 = int(rec04["compact_offset_hex"], 16)
    vl04 = int(rec04["vlen"])
    markers[(pos04 + 4 + vl04) // 4] = 0xFFFFFFFF
    torn64 = elv_compact32k_to_raw64k(compact, markers)
    parsed_torn = elv_parse_dflash(torn64)
    rec04_after = next(r for r in parsed_torn["records"] if r["vaddr"] == 0x0201)
    assert rec04_after["present"] is False
    # Sibling copies 0x0219 / 0x0231 still recover IDp cleanly!
    assert parsed_torn["block04"]["idp_hex"] == "A956"

    # 2. elv_update_dflash_records recovers valid flags from CRC-valid sibling copy when copy 0's flags byte is corrupted
    raw32 = bytearray(make_synth_elv_dflash(active_pool=1, format_64k=False))
    info32 = elv_parse_dflash(bytes(raw32))
    r04 = next(r for r in info32["records"] if r["vaddr"] == 0x0201)
    off04 = int(r04["compact_offset_hex"], 16)
    vl = int(r04["vlen"])
    # Corrupt the flags byte of copy 0 (0x0201) from 0x0B -> 0x00 (would disable AES if trusted!)
    raw32[off04 + 4 + (vl - 8)] = 0x00
    rebuilt = elv_adapt_dflash(
        bytes(raw32),
        vin="WVWZZZAUZJW000055",
        k5="55" * 16,
        power_class=0x6F,
    )
    parsed_reb = elv_parse_dflash(rebuilt)
    assert parsed_reb["all_crc_ok"] is True
    r04_reb = next(r for r in parsed_reb["records"] if r["vaddr"] == 0x0201)
    assert r04_reb["flags"] == 0x0B  # recovered from CRC-valid sibling copy 0x0219!

    # If ALL 3 copies of a block have corrupted CRC, elv_update_dflash_records must refuse instead of guessing flags
    all_bad = bytearray(make_synth_elv_dflash(active_pool=1, format_64k=False))
    for va in (0x0201, 0x0219, 0x0231):
        rr = next(r for r in info32["records"] if r["vaddr"] == va)
        all_bad[int(rr["compact_offset_hex"], 16) + 8] ^= 0xFF
    with pytest.raises(ValueError, match="CRC-32|EEH flags"):
        elv_update_dflash_records(bytes(all_bad), {0x0201: bytes(16)})

    # 3. elv_adapt_dflash treats empty bytes / bytearray / memoryview idac as auto-learn (idac_state = 0x00)
    clean32 = make_synth_elv_dflash(active_pool=1, format_64k=False)
    for empty_idac in (b"", bytearray(), memoryview(b"")):
        ad_empty = elv_adapt_dflash(
            clean32,
            vin="WVWZZZAUZJW000066",
            k5="66" * 16,
            power_class=0x6F,
            idac=empty_idac,
        )
        pe = elv_parse_dflash(ad_empty)
        assert pe["all_crc_ok"] is True
        assert pe["block04"]["idac_state"] == 0x00
        assert pe["block04"]["idac_hex"] == "0000"

    # 4. elv_extract_cluster_material dispatches V850E2 Kombi dumps (logical EEL & 64K) to analyze_kombi_dflash
    recs = _build_synthetic_kombi_records()
    logical_kombi = b"".join(recs[i] for i in sorted(EEL_KOMBI_0310_IDS))
    for kombi_blob in (logical_kombi, build_kombi_eel_dflash(recs)):
        mat = elv_extract_cluster_material(kombi_blob)
        assert mat["vin"] == "XW8ZZZ5NZJG235992"
        assert mat["power_class"] == 0x49
        assert mat["cluster_mac_id"] == "55BB"
        assert len(mat["slot_a_hex"]) == 32


# ────────────────────────────── 7. Issue #194: 0x3DC Keepalive & Wake Timing ──────────────────────────────


def test_elv_issue194_3dc_keepalive_during_slow_02e2_adapt_and_virginize(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """#194: 0x3DC Gateway_71 must be refreshed after FC and every >=25 ms during slow 2E 02E2 ISO-TP transfers."""
    import contitool.can.elv as elv_mod
    from contitool.can.elv import ElvCanLink
    from contitool.can.transport import UdsNegativeResponse

    clock = [100.0]
    monkeypatch.setattr(elv_mod.time, "monotonic", lambda: clock[0])

    class StrictFresh3dcSlowBus(FakeElvBus):
        """Simulates Marquardt 3Q0 905 861 SW 0032's 75 ms 0x3DC freshness timeout over a slow D-PDU link."""

        FRESHNESS_TIMEOUT_S = 0.075  # 15 ticks x 5 ms in firmware 0x0002827A

        def __init__(self, dflash_32k: bytes) -> None:
            super().__init__(dflash_32k)
            self.last_3dc_ts: float | None = None
            self.observed_3dc_ages_at_02e2: list[float] = []

        def send(self, msg: can.Message, timeout: float | None = None) -> None:
            aid = msg.arbitration_id
            data = bytes(msg.data)
            if aid == ELV_GATEWAY_71_CAN_ID and len(data) >= 6 and (data[0] & 0x01) == 1:
                self.last_3dc_ts = clock[0]
                super().send(msg, timeout=timeout)
                clock[0] += 0.004
                return
            if aid == ELV_UDS_TX_ID and data:
                pci = data[0] >> 4
                if pci == 1:
                    # Simulate ~38 ms FF->FC latency observed on VAS 6154 / D-PDU RawMode (#194)
                    clock[0] += 0.038
                    super().send(msg, timeout=timeout)
                    return
                if pci == 2:
                    # Simulate slow CF TX (~14 ms each -> 7 CFs = 98 ms > 75 ms even after FC alone)
                    clock[0] += 0.014
                    super().send(msg, timeout=timeout)
                    return
            super().send(msg, timeout=timeout)

        def _handle_uds(self, req: bytes) -> None:
            if len(req) == 55 and req[:3] == b"\x2e\x02\xe2":
                age = (clock[0] - self.last_3dc_ts) if self.last_3dc_ts is not None else float("inf")
                self.observed_3dc_ages_at_02e2.append(age)
                if age > self.FRESHNESS_TIMEOUT_S:
                    self._send_isotp(b"\x7f\x2e\x22")
                    return
            super()._handle_uds(req)

    def _assert_02e2_3dc_interleaving(frames: list[can.Message]) -> None:
        ff_indices = [
            i
            for i, m in enumerate(frames)
            if m.arbitration_id == ELV_UDS_TX_ID
            and len(m.data) >= 5
            and (m.data[0] >> 4) == 1
            and bytes(m.data[2:5]) == b"\x2e\x02\xe2"
        ]
        assert len(ff_indices) == 1
        ff_idx = ff_indices[0]
        cf_indices = [
            i
            for i in range(ff_idx + 1, len(frames))
            if frames[i].arbitration_id == ELV_UDS_TX_ID and (frames[i].data[0] >> 4) == 2
        ]
        assert len(cf_indices) == 7
        cf1_idx, cf7_idx = cf_indices[0], cf_indices[-1]

        ids_before_ff = [m.arbitration_id for m in frames[:ff_idx]]
        ids_between_ff_and_cf1 = [m.arbitration_id for m in frames[ff_idx + 1 : cf1_idx]]
        ids_between_cfs = [m.arbitration_id for m in frames[cf1_idx + 1 : cf7_idx]]
        ids_after_cf7 = [m.arbitration_id for m in frames[cf7_idx + 1 :]]

        assert ELV_GATEWAY_71_CAN_ID in ids_before_ff  # initial burst before FF
        assert ELV_GATEWAY_71_CAN_ID in ids_between_ff_and_cf1  # post-FC immediate refresh
        assert ELV_GATEWAY_71_CAN_ID in ids_between_cfs  # periodic >=25 ms refresh during slow CFs
        assert ELV_GATEWAY_71_CAN_ID not in ids_after_cf7  # keepalive cleanly disabled for step 4 reads

    dflash = make_synth_elv_dflash(active_pool=1, format_64k=False)
    orig_k5 = "102132435465768798A9BACBDCEDFE0F"
    new_k5 = "00112233445566778899AABBCCDDEEFF"

    # Negative control: without keep_engine_stopped_alive(), slow ISO-TP exceeds 75 ms and triggers 7F 2E 22
    bus_ctrl = StrictFresh3dcSlowBus(dflash)
    with ElvCanLink("fake", bus=bus_ctrl) as lnk:
        lnk.send_engine_stopped_burst()
        payload_52 = elv_build_02e2_virgin_payload(bytes.fromhex(orig_k5), virgin_k5=bytes.fromhex(orig_k5))
        with pytest.raises(UdsNegativeResponse) as exc_info:
            lnk.request_uds(b"\x2e\x02\xe2" + payload_52, 0x6E, timeout=5.0)
        assert exc_info.value.nrc == 0x22
    assert bus_ctrl.observed_3dc_ages_at_02e2[-1] > 0.075

    # 1. can_elv_adapt on direct CAN refreshes 0x3DC mid-transfer and succeeds against strict 75 ms timeout
    bus = StrictFresh3dcSlowBus(dflash)
    res_ad = can_elv_adapt(
        "fake",
        new_vin="WVWZZZAUZJW000194",
        new_k5=new_k5,
        new_power_class=0x76,
        current_k5=orig_k5,
        bus=bus,
    )
    assert res_ad["ok"] is True
    assert res_ad["post_passport"]["vin"] == "WVWZZZAUZJW000194"
    assert res_ad["verify_02f9"]["match"] is True
    assert bus.observed_3dc_ages_at_02e2[-1] <= 0.075
    _assert_02e2_3dc_interleaving(bus.sent_frames)

    # 2. can_elv_virginize on direct CAN also refreshes 0x3DC mid-transfer and disables keepalive before step 4
    bus.sent_frames.clear()
    res_vir = can_elv_virginize("fake", current_k5=new_k5, bus=bus)
    assert res_vir["ok"] is True
    assert res_vir["post_status"]["mode"] == 0x01
    assert res_vir["verify_02f9"]["match"] is True
    assert bus.observed_3dc_ages_at_02e2[-1] <= 0.075
    _assert_02e2_3dc_interleaving(bus.sent_frames)


def test_elv_issue194_keepalive_cleanup_on_exception_and_via_gateway_no_3dc(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """#194: keep_engine_stopped_alive() cleans up on error and never injects raw 0x3DC when via_gateway=True."""
    import contitool.can.elv as elv_mod
    from contitool.can.elv import ElvCanLink
    from contitool.can.transport import UdsNegativeResponse

    clock = [200.0]
    monkeypatch.setattr(elv_mod.time, "monotonic", lambda: clock[0])

    dflash = make_synth_elv_dflash(active_pool=1, format_64k=False)
    orig_k5 = "102132435465768798A9BACBDCEDFE0F"
    new_k5 = "11223344556677889900AABBCCDDEEFF"

    # 1. Exception during 2E 02E2 (bad payload -> NRC 0x31) still disables keepalive so subsequent reads emit no 0x3DC
    bus_err = FakeElvBus(dflash)
    with ElvCanLink("fake", bus=bus_err) as lnk:
        assert lnk._engine_stopped_keepalive is False
        with pytest.raises(UdsNegativeResponse) as exc_info:
            with lnk.keep_engine_stopped_alive():
                assert lnk._engine_stopped_keepalive is True
                lnk.request_uds(b"\x2e\x02\xe2" + bytes(52), 0x6E, timeout=2.0)
        assert exc_info.value.nrc == 0x31
        assert lnk._engine_stopped_keepalive is False

        bus_err.sent_frames.clear()
        clock[0] += 1.0  # well past 25 ms refresh threshold
        resp_e0 = lnk.request_uds(b"\x22\x02\xe0", 0x62, timeout=2.0)
        resp_f9 = lnk.request_uds(b"\x22\x02\xf9", 0x62, timeout=2.0)
        assert resp_e0[:3] == b"\x62\x02\xe0"
        assert resp_f9[:3] == b"\x62\x02\xf9"
        assert not any(m.arbitration_id == ELV_GATEWAY_71_CAN_ID for m in bus_err.sent_frames)

    # 2. via_gateway=True never injects raw 0x3DC during adapt, virginize, or keep_engine_stopped_alive()
    bus_gw = FakeElvBus(dflash)
    bus_gw.engine_stopped_seen = True  # Gateway J533 already transmits 0x3DC on Komfort CAN
    res_ad = can_elv_adapt(
        "fake",
        new_vin="WVWZZZAUZJW000195",
        new_k5=new_k5,
        new_power_class=0x76,
        current_k5=orig_k5,
        via_gateway=True,
        bus=bus_gw,
    )
    assert res_ad["ok"] is True
    assert not any(m.arbitration_id == ELV_GATEWAY_71_CAN_ID for m in bus_gw.sent_frames)

    bus_gw.sent_frames.clear()
    res_vir = can_elv_virginize("fake", current_k5=new_k5, via_gateway=True, bus=bus_gw)
    assert res_vir["ok"] is True
    assert not any(m.arbitration_id == ELV_GATEWAY_71_CAN_ID for m in bus_gw.sent_frames)

    bus_gw.sent_frames.clear()
    with ElvCanLink("fake", bus=bus_gw, via_gateway=True) as lnk_gw:
        with lnk_gw.keep_engine_stopped_alive():
            assert lnk_gw._engine_stopped_keepalive is False
            clock[0] += 1.0
            lnk_gw.request_uds(b"\x22\x02\xe0", 0x62, timeout=2.0)
    assert not any(m.arbitration_id == ELV_GATEWAY_71_CAN_ID for m in bus_gw.sent_frames)


def test_elv_send_wake_burst_live_bus_cold_wakeup_and_early_return(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Live-bus send_elv_wake_burst() polls for ELV traffic, returns early with 30 ms settle, or waits ~0.24 s."""
    import contitool.can.elv as elv_mod
    from contitool.can.elv import ElvCanLink
    from contitool.core.elv import ELV_KN_STATUS_ID, ELV_NM_OWN_ID, ELV_NM_WAKE_ID

    clock = [500.0]

    def fake_sleep(dt: float) -> None:
        clock[0] += max(0.0, float(dt))

    monkeypatch.setattr(elv_mod.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(elv_mod.time, "sleep", fake_sleep)

    class LiveWakeBus:
        """Minimal live-like bus (no rx_queue) with scheduled RX frames at virtual timestamps."""

        def __init__(self, scheduled_rx: list[tuple[float, int, bytes]]) -> None:
            self.scheduled_rx = list(scheduled_rx)
            self.sent: list[tuple[float, int, bytes]] = []

        def send(self, msg: can.Message, timeout: float | None = None) -> None:
            self.sent.append((clock[0], msg.arbitration_id, bytes(msg.data)))

        def recv(self, timeout: float | None = None) -> can.Message | None:
            wait = 0.0 if timeout is None else max(0.0, float(timeout))
            end_t = clock[0] + wait
            if self.scheduled_rx and self.scheduled_rx[0][0] <= end_t:
                ts, aid, payload = self.scheduled_rx.pop(0)
                if ts > clock[0]:
                    clock[0] = ts
                return can.Message(arbitration_id=aid, data=payload, is_extended_id=bool(aid > 0x7FF))
            clock[0] = end_t
            return None

        def shutdown(self) -> None:
            pass

    # 1. Cold-sleeping ELV: ignores wake echo (0x1B000010), wakes on 0x1B000031 at +110 ms, settles 30 ms -> +140 ms
    t0 = clock[0]
    bus_early = LiveWakeBus([
        (t0 + 0.020, ELV_NM_WAKE_ID, bytes(8)),       # echo of our own wake frame -> must NOT return early
        (t0 + 0.110, ELV_NM_OWN_ID, bytes(8)),        # ELV OSEK-NM alive frame at 110 ms
    ])
    with ElvCanLink("fake", bus=bus_early) as lnk:
        lnk.send_elv_wake_burst(count=3)
    elapsed_early = clock[0] - t0
    assert 0.135 <= elapsed_early <= 0.150
    assert len(bus_early.sent) == 3
    assert all(aid == ELV_NM_WAKE_ID for _, aid, _ in bus_early.sent)
    assert bus_early.sent[1][0] - bus_early.sent[0][0] == pytest.approx(0.035, abs=0.002)
    assert bus_early.sent[2][0] - bus_early.sent[1][0] == pytest.approx(0.035, abs=0.002)

    # 2. Late cold wake at +145 ms via 0x0656 / 0x17F00031 still detected and settled cleanly
    for live_id in (0x0656, ELV_KN_STATUS_ID):
        t0 = clock[0]
        bus_late = LiveWakeBus([(t0 + 0.145, live_id, bytes(8))])
        with ElvCanLink("fake", bus=bus_late) as lnk:
            lnk.send_elv_wake_burst(count=3)
        elapsed_late = clock[0] - t0
        assert 0.170 <= elapsed_late <= 0.185

    # 3. Silent bus (e.g. J533 bridge GAFL filter): sends all wake frames spaced ~35 ms and finishes after ~0.24 s
    t0 = clock[0]
    bus_silent = LiveWakeBus([])
    with ElvCanLink("fake", bus=bus_silent) as lnk:
        lnk.send_elv_wake_burst(count=3)
    elapsed_silent = clock[0] - t0
    assert 0.235 <= elapsed_silent <= 0.260
    assert len(bus_silent.sent) == 3

    # 4. In-memory FakeElvBus keeps instant zero-sleep wake behavior
    t0 = clock[0]
    bus_mem = FakeElvBus(make_synth_elv_dflash(active_pool=1, format_64k=False))
    with ElvCanLink("fake", bus=bus_mem) as lnk:
        lnk.send_elv_wake_burst(count=3)
    assert clock[0] == t0
    assert sum(1 for m in bus_mem.sent_frames if m.arbitration_id == ELV_NM_WAKE_ID) == 3


# ────────────────────────────── 8. Seed10 / 64K Programmer / RAM Recovery / Fail-Closed ──────────────────────────────


def test_elv_64k_header_only_markers_and_torn_trailer_regression() -> None:
    """64K Renesas V850 programmer dumps (header-only 0x00000000 markers) parse 47/47, roundtrip, and resist torn trailers."""
    from contitool.core.elv import elv_raw64k_to_compact32k

    raw = make_synth_elv_dflash(active_pool=0, format_64k=True, header_only_64k_markers=True)
    assert len(raw) == ELV_DFLASH_RAW64K_SIZE

    compact, markers = elv_raw64k_to_compact32k(raw)
    assert markers.count(0x00000000) == 47  # only the 47 record header slots are marked

    assert elv_is_dflash_bytes(raw) is True
    parsed = elv_parse_dflash(raw)
    assert parsed["format"] == "programmer_64k"
    assert parsed["size"] == ELV_DFLASH_RAW64K_SIZE
    assert parsed["active_pool"] == 0
    assert parsed["crc_valid_count"] == 47 and parsed["crc_total_count"] == 47
    assert parsed["all_crc_ok"] is True
    assert parsed["triple_copy_ok"] is True
    assert parsed["block34"]["vin"] == "WVWZZZAUZJW000001"
    assert parsed["block34"]["slot_a_hex"] == "102132435465768798A9BACBDCEDFE0F"
    assert parsed["block04"]["idp_hex"] == "A956"
    assert parsed["block04"]["idac_hex"] == "6BAB"

    # Every trailer marker slot in the raw 64K dump was genuinely 0xFFFFFFFF
    for rec in parsed["records"]:
        pos = int(rec["compact_offset"])
        vl = int(rec["vlen"])
        assert markers[pos // 4] == 0x00000000
        assert markers[(pos + 4 + vl) // 4] == 0xFFFFFFFF

    # Virginize & Adapt roundtrips preserve 64 KiB size, header-only format compatibility, and 47/47 CRCs
    vir = elv_virginize_dflash(raw)
    assert len(vir) == ELV_DFLASH_RAW64K_SIZE
    vir_parsed = elv_parse_dflash(vir)
    assert vir_parsed["crc_valid_count"] == 47 and vir_parsed["all_crc_ok"] is True
    assert vir_parsed["block34"]["mode"] == 1
    assert vir_parsed["block34"]["vin"] == "-" * 17
    assert vir_parsed["block04"]["idp_hex"] == "A956"

    ad = elv_adapt_dflash(
        raw,
        vin="WVWZZZAUZJW000088",
        k5="AABBCCDDEEFF00112233445566778899",
        power_class=0x76,
        idac="B2B8",
    )
    assert len(ad) == ELV_DFLASH_RAW64K_SIZE
    ad_parsed = elv_parse_dflash(ad)
    assert ad_parsed["crc_valid_count"] == 47 and ad_parsed["all_crc_ok"] is True
    assert ad_parsed["block34"]["vin"] == "WVWZZZAUZJW000088"
    assert ad_parsed["block34"]["slot_a_hex"] == "AABBCCDDEEFF00112233445566778899"
    assert ad_parsed["block34"]["power_class"] == 0x76
    assert ad_parsed["block04"]["idp_hex"] == "A956"
    assert ad_parsed["block04"]["idac_hex"] == "B2B8"

    # Torn newest copy at lower offset in header-only 64K dump must not shadow intact older copy
    min_pos = min(int(r["compact_offset"]) for r in parsed["records"])
    rec04 = next(r for r in parsed["records"] if r["vaddr"] == 0x0201)
    pos04 = int(rec04["compact_offset"])
    vl04 = int(rec04["vlen"])
    torn_newer_compact = bytearray(compact)
    torn_newer_markers = list(markers)
    newer_pos = min_pos - (vl04 + 8)
    assert newer_pos >= 0x00BC
    struct.pack_into("<HH", torn_newer_compact, newer_pos, 0x0201, vl04)
    torn_newer_compact[newer_pos + 4 : newer_pos + 4 + vl04] = b"\xaa" * vl04
    struct.pack_into("<HH", torn_newer_compact, newer_pos + 4 + vl04, 0x0201, vl04)
    torn_newer_markers[newer_pos // 4] = 0x00000000
    parsed_newer = elv_parse_dflash(elv_compact32k_to_raw64k(torn_newer_compact, torn_newer_markers))
    assert parsed_newer["crc_valid_count"] == 47 and parsed_newer["all_crc_ok"] is True
    assert parsed_newer["block04"]["idp_hex"] == "A956" and parsed_newer["block04"]["idac_hex"] == "6BAB"

    # Torn trailer data on copy 0 (0x0201) in header-only 64K dump skips torn record and votes copies 1 & 2
    torn_tr_compact = bytearray(compact)
    torn_tr_compact[pos04 + 4 + vl04 : pos04 + 8 + vl04] = b"\xff\xff\xff\xff"
    parsed_tr = elv_parse_dflash(elv_compact32k_to_raw64k(torn_tr_compact, markers))
    assert parsed_tr["crc_valid_count"] == 46
    assert next(r for r in parsed_tr["records"] if r["vaddr"] == 0x0201)["present"] is False
    assert parsed_tr["block04"]["idp_hex"] == "A956" and parsed_tr["block04"]["idac_hex"] == "6BAB"


def test_elv_uniform_seed10_autodetect_and_offline_roundtrip(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Non-default uniform seed10 (0xFF, 0x00, 0x42) auto-detects, votes corrupted copies, preserves seed, and runs CLI inspect."""
    from contitool.core.elv import elv_raw64k_to_compact32k

    for seed_byte in (0xFF, 0x00, 0x42):
        s10 = bytes([seed_byte] * 10)
        s10_hex = s10.hex().upper()
        for format_64k in (False, True):
            raw = make_synth_elv_dflash(active_pool=1, format_64k=format_64k, seed10=s10)
            assert elv_is_dflash_bytes(raw) is True

            parsed = elv_parse_dflash(raw)
            assert parsed["seed10_hex"] == s10_hex
            assert parsed["seed10_detected"] is True
            assert parsed["crc_valid_count"] == 47 and parsed["all_crc_ok"] is True
            assert parsed["encrypted_crc_ok"] is True
            assert parsed["block34"]["slot_a_hex"] == "102132435465768798A9BACBDCEDFE0F"
            assert parsed["block04"]["idp_hex"] == "A956"
            assert parsed["block04"]["idac_hex"] == "6BAB"
            assert parsed["block02"]["virgin_opens_left"] == 255

            # Offline adapt preserves non-default uniform seed10
            ad = elv_adapt_dflash(
                raw,
                vin="WVWZZZAUZJW000077",
                k5="99887766554433221100FFEEDDCCBBAA",
                power_class=0x76,
                idac="1234",
            )
            ad_auto = elv_parse_dflash(ad)
            assert ad_auto["seed10_hex"] == s10_hex
            assert ad_auto["seed10_detected"] is True
            ad_explicit = elv_parse_dflash(ad, seed10=s10)
            assert ad_explicit["crc_valid_count"] == 47 and ad_explicit["all_crc_ok"] is True
            assert ad_explicit["block34"]["slot_a_hex"] == "99887766554433221100FFEEDDCCBBAA"
            assert ad_explicit["block04"]["idac_hex"] == "1234"

            # Offline virginize preserves non-default uniform seed10
            vir = elv_virginize_dflash(raw)
            vir_auto = elv_parse_dflash(vir)
            assert vir_auto["seed10_hex"] == s10_hex
            assert vir_auto["seed10_detected"] is True
            vir_explicit = elv_parse_dflash(vir, seed10=s10)
            assert vir_explicit["crc_valid_count"] == 47 and vir_explicit["all_crc_ok"] is True
            assert vir_explicit["block34"]["mode"] == 1
            assert vir_explicit["block04"]["idp_hex"] == "A956"

    # Corrupt copy 0 (0x0201 + 0x07D1) on 0x42 * 10 dump -> alternate probes still auto-detect & vote copies 1 & 2
    s42 = b"\x42" * 10
    for format_64k in (False, True):
        raw42 = make_synth_elv_dflash(active_pool=1, format_64k=format_64k, seed10=s42)
        p42 = elv_parse_dflash(raw42)
        if format_64k:
            compact42, markers42 = elv_raw64k_to_compact32k(raw42)
        else:
            compact42, markers42 = bytearray(raw42), None
        for va in (0x0201, 0x07D1):
            rec = next(r for r in p42["records"] if r["vaddr"] == va)
            compact42[int(rec["compact_offset"]) + 8] ^= 0xFF
        corrupted = (
            elv_compact32k_to_raw64k(compact42, markers42)
            if markers42 is not None
            else bytes(compact42)
        )
        p42_cor = elv_parse_dflash(corrupted)
        assert p42_cor["seed10_hex"] == "42" * 10
        assert p42_cor["seed10_detected"] is True
        assert p42_cor["crc_valid_count"] == 45
        assert p42_cor["block04"]["idp_hex"] == "A956"
        assert p42_cor["block04"]["idac_hex"] == "6BAB"
        assert p42_cor["block34"]["slot_a_hex"] == "102132435465768798A9BACBDCEDFE0F"
        assert p42_cor["block34"]["vin"] == "WVWZZZAUZJW000001"

    # CLI `elv inspect` on 0xFF * 10 dump
    ff_bin = tmp_path / "elv_seed_ff.bin"
    ff_bin.write_bytes(make_synth_elv_dflash(active_pool=1, format_64k=False, seed10=b"\xff" * 10))
    capsys.readouterr()
    rc = cli_main(["elv", "inspect", "--dflash", str(ff_bin)])
    assert rc == 0
    cli_out = json.loads(capsys.readouterr().out)
    assert cli_out["all_crc_ok"] is True
    assert cli_out["seed10_detected"] is True
    assert cli_out["seed10_hex"] == "FF" * 10


def test_elv_non_uniform_seed10_fail_closed_core_can_ram_and_gui(tmp_path: Path) -> None:
    """Non-uniform custom seed10 fails closed across core/CAN/GUI and recovers K_5 passively via SW 0032 RAM scratch."""
    from PySide6.QtCore import QSettings
    from PySide6.QtWidgets import QLabel, QLineEdit

    from contitool.gui.app import create_window
    from contitool.i18n import set_lang
    from contitool.progress import OperationReporter

    custom_seed10 = bytes.fromhex("0102030405060708090A")
    vin = "LSVUZ60T1H2193289"
    k5_hex = "00112233445566778899AABBCCDDEEFF"
    pc = 0x5B
    brand = 0x01
    cfg = 0x80
    mode = 0x02
    idp_hex = "A956"
    idac_hex = "6BAB"

    raw = make_synth_elv_dflash(
        active_pool=1,
        format_64k=False,
        vin=vin,
        k5_hex=k5_hex,
        power_class=pc,
        cfg=cfg,
        brand=brand,
        mode=mode,
        idp_hex=idp_hex,
        idac_hex=idac_hex,
        seed10=custom_seed10,
    )

    # ── 1. Core fail-closed ──
    assert elv_is_dflash_bytes(raw) is True
    parsed = elv_parse_dflash(raw)
    assert parsed["crc_valid_count"] == 37
    assert parsed["crc_total_count"] == 47
    assert parsed["all_crc_ok"] is False
    assert parsed["encrypted_crc_valid_count"] == 0
    assert parsed["encrypted_crc_total_count"] == 10
    assert parsed["encrypted_crc_ok"] is False
    assert parsed["seed10_detected"] is False

    assert parsed["block34"]["crc_ok"] is False
    assert parsed["block34"]["slot_a_hex"] == ""
    assert parsed["block34"]["vin"] == ""
    assert parsed["block34"]["power_class"] is None
    assert parsed["block34"]["config"] is None
    assert parsed["block34"]["mode"] is None

    assert parsed["block04"]["crc_ok"] is False
    assert parsed["block04"]["idp_hex"] == ""
    assert parsed["block04"]["idac_hex"] == ""
    assert parsed["block04"]["idac_state"] is None

    assert parsed["block02"]["crc_ok"] is False
    assert parsed["block02"]["error_counters_hex"] == ""
    assert parsed["block02"]["virgin_opens_left"] is None

    parsed_true = elv_parse_dflash(raw, seed10=custom_seed10)
    assert parsed_true["crc_valid_count"] == 47
    assert parsed_true["all_crc_ok"] is True
    assert parsed_true["block34"]["vin"] == vin
    assert parsed_true["block34"]["slot_a_hex"] == k5_hex
    assert parsed_true["block34"]["power_class"] == pc
    assert parsed_true["block04"]["idp_hex"] == idp_hex
    assert parsed_true["block04"]["idac_hex"] == idac_hex

    # Compute garbled default-seed10 outputs for leakage assertions in GUI
    def _garbled_dec(vaddr: int) -> bytes:
        rec = next(r for r in parsed_true["records"] if r["vaddr"] == vaddr)
        pos = int(rec["compact_offset"])
        vl = int(rec["vlen"])
        dec_g, *_ = elv_decrypt_eeh_payload(vaddr, raw[pos + 4 : pos + 4 + vl])
        return dec_g

    garbled_k5 = _garbled_dec(0x07D1)[17:33].hex().upper()
    garbled_idp = _garbled_dec(0x0201)[1:3].hex().upper()
    garbled_idac = _garbled_dec(0x0201)[3:5].hex().upper()
    garbled_err_cnt = _garbled_dec(0x0181)[3:6].hex().upper()

    # ── 2. CAN fail-closed ──
    class CustomSeedFailClosedBus(FakeElvBus):
        """Serves true UDS DIDs (F190/02ED/02EE/02F9) and 32K DFLASH, with no RAM Block 34 in SRAM."""

        def __init__(self, dflash_32k: bytes, true_parsed: dict[str, Any]) -> None:
            super().__init__(dflash_32k)
            self.parsed = true_parsed

    warns: list[str] = []

    class RecRep(OperationReporter):
        def warning(self, message: str) -> None:
            warns.append(message)

    set_lang("en")
    bus_fail = CustomSeedFailClosedBus(raw, parsed_true)
    rd = can_elv_read_dflash("fake", out_dir=tmp_path / "fail_closed", bus=bus_fail, reporter=RecRep())
    assert rd["verify_02f9"]["verified"] is False
    assert rd["verify_02f9"]["skipped_reason"] == "block34_crc_failed"
    assert rd["dflash_parsed"]["block34"]["slot_a_hex"] == ""
    assert rd["dflash_parsed"]["crc_valid_count"] == 37
    assert rd["dflash_parsed"]["all_crc_ok"] is False
    assert (tmp_path / "fail_closed" / "elv_report.json").is_file()
    assert not any("02F9 MAC mismatch" in w for w in warns)

    with pytest.raises(RuntimeError, match=r"(?s)DFLASH integrity check failed.*seed10"):
        can_elv_adapt(
            "fake",
            new_vin="WVWZZZAUZJW000099",
            new_k5="AA" * 16,
            new_power_class=0x76,
            bus=bus_fail,
        )
    with pytest.raises(RuntimeError, match=r"(?s)DFLASH integrity check failed.*seed10"):
        can_elv_check_bootloader("fake", enter_programming=True, bus=bus_fail)
    assert bus_fail.in_bootloader is False

    # ── 3. CAN SW 0032 passive RAM Block 34 recovery ──
    dec34 = bytes.fromhex(next(r["data_hex"] for r in parsed_true["records"] if r["vaddr"] == 0x07D1))
    assert len(dec34) == 48
    valid_ram34 = dec34 + b"\x0b" + struct.pack(">I", elv_crc32(dec34 + b"\x0b")) + b"\xff\xff\xff"
    assert len(valid_ram34) == 56
    corrupt_ram34 = bytearray(valid_ram34)
    corrupt_ram34[20] ^= 0xFF
    corrupt_ram34_padded = bytes(corrupt_ram34).ljust(0x68, b"\xff")

    class CustomSeedRamRecoveryBus(CustomSeedFailClosedBus):
        """Maps SW 0032 Block 34 RAM buffers: copy 0 erased (0xFF), copy 1 corrupted, copy 2 intact at 0xFFFFD5A5."""

        def send(self, msg: can.Message, timeout: float | None = None) -> None:
            if msg.arbitration_id == ELV_DEV_MEM_TX_ID and len(msg.data) == 8 and bytes(msg.data[5:8]) == b"42B":
                addr = struct.unpack_from("<I", msg.data, 0)[0]
                length = msg.data[4]
                if 1 <= length <= 8:
                    if 0xFFFFD4D5 <= addr <= 0xFFFFD53C:
                        self.sent_frames.append(msg)
                        self._enqueue(ELV_DEV_MEM_RX_ID, b"\xff" * 8)
                        return
                    if 0xFFFFD53D <= addr <= 0xFFFFD5A4:
                        self.sent_frames.append(msg)
                        off = addr - 0xFFFFD53D
                        chunk = corrupt_ram34_padded[off : off + length].ljust(8, b"\xff")
                        self._enqueue(ELV_DEV_MEM_RX_ID, chunk)
                        return
                    if 0xFFFFD5A5 <= addr < 0xFFFFD5A5 + len(valid_ram34):
                        self.sent_frames.append(msg)
                        off = addr - 0xFFFFD5A5
                        chunk = valid_ram34[off : off + length].ljust(8, b"\xff")
                        self._enqueue(ELV_DEV_MEM_RX_ID, chunk)
                        return
            super().send(msg, timeout=timeout)

    bus_ram = CustomSeedRamRecoveryBus(raw, parsed_true)
    rd_ram = can_elv_read_dflash("fake", out_dir=tmp_path / "ram_ok", bus=bus_ram)
    assert rd_ram["verify_02f9"]["verified"] is True
    assert rd_ram["verify_02f9"]["match"] is True
    assert rd_ram["verify_02f9"]["ram_recovered"] is True
    assert rd_ram["dflash_parsed"]["ram_recovery"]["slot_a_hex"] == k5_hex
    assert rd_ram["dflash_parsed"]["block34"]["slot_a_hex"] == k5_hex
    assert rd_ram["dflash_parsed"]["crc_valid_count"] == 37
    assert rd_ram["dflash_parsed"]["all_crc_ok"] is False

    # ── 4. GUI fail-closed (offscreen Qt, EN & RU) ──
    QSettings().clear()
    set_lang("en")
    app, win = create_window()
    try:
        def _page_texts() -> tuple[list[str], list[str], list[str]]:
            page_w = win.elv_screen.page_area.widget()
            assert page_w is not None
            labels = [lbl.text() for lbl in page_w.findChildren(QLabel)]
            edits = [ed.text() for ed in page_w.findChildren(QLineEdit)]
            ledger = [lbl.text() for lbl in win.elv_screen.nav_dumps.findChildren(QLabel)]
            return labels, edits, ledger

        # 4a. Load fail-closed 37/47 read result -> verify EN and RU views
        win.elv_screen.open_from_read_result(rd)
        app.processEvents()
        for lang in ("en", "ru"):
            set_lang(lang)
            app.processEvents()
            assert win.elv_screen.current_k5_hex == ""
            assert win.elv_screen.current_idp_hex == ""
            assert win.elv_screen._draft_cur_k5 == ""

            labels, edits, ledger = _page_texts()
            if lang == "en":
                assert any("CRC error" in t for t in ledger)
                assert not any(t == "read" for t in ledger)
                assert any("02F9 MAC: skipped" in t for t in labels)
                assert "Locked to cluster (0xAA)" in edits
            else:
                assert any("ошибка CRC" in t for t in ledger)
                assert not any("считан" in t for t in ledger)
                assert any("02F9" in t and "пропущена" in t for t in labels)
                assert "Привязана к приборке (0xAA)" in edits

            assert vin in edits
            assert "0x5B / — / 0x01" in edits
            assert any("seed10" in t for t in labels)

            # Live UDS 22 1108 provides virgin_opens_left even when DFLASH Block 2 CRC failed
            assert rd["status"]["virgin_opens_left"] == 255
            assert rd["dflash_parsed"]["block02"]["virgin_opens_left"] is None

            # Withheld fields (config 0x80, K_5, IDp, IDac, Block 2 counters) and garbled hex must not leak
            for forbidden in (k5_hex, idp_hex, idac_hex, "0x80", garbled_k5, garbled_idp, garbled_idac, garbled_err_cnt):
                assert all(forbidden not in e for e in edits), f"leaked {forbidden!r} in edits: {edits}"
            for forbidden_lbl in (k5_hex, garbled_k5, "0x80"):
                assert all(forbidden_lbl not in t for t in labels), f"leaked {forbidden_lbl!r} in labels"

        # 4a-offline. Opening the raw 37/47 .bin offline (without live UDS 22 1108) must NOT leak "255"
        offline_df = tmp_path / "offline_37_47.bin"
        offline_df.write_bytes(raw)
        win.elv_screen.open_from_dflash_file(offline_df)
        app.processEvents()
        off_labels, off_edits, _ = _page_texts()
        assert all("255" not in t for t in off_labels)
        assert all(garbled_k5 not in e for e in off_edits)

        # 4b. Load legacy JSON report (all_crc_ok: False, failing records, garbled blocks) WITHOUT .bin
        legacy_dir = tmp_path / "legacy_json_only"
        legacy_dir.mkdir()
        legacy_report = legacy_dir / "elv_report.json"
        legacy_report.write_text(
            json.dumps({
                "ecu_kind": "elv",
                "passport": {"part_number": "3Q0905861", "sw_version": "0032", "vin": vin},
                "status": {
                    "mode": 2,
                    "power_class": pc,
                    "power_class_hex": f"0x{pc:02X}",
                    "brand": brand,
                    "brand_hex": f"0x{brand:02X}",
                    "idac_locked": True,
                },
                "dflash_size": ELV_DFLASH_COMPACT_SIZE,
                "active_pool": 1,
                "crc_valid_count": 37,
                "crc_total_count": 47,
                "all_crc_ok": False,
                "triple_copy_ok": False,
                "identity": {"part_number": "3Q0905861", "sw_version": "0032"},
                "block34": {
                    "vin": "GARBLEDVIN1234567",
                    "slot_a_hex": "DEADBEEFCAFEBABE0123456789ABCDEF",
                    "power_class": 0xAA,
                    "power_class_hex": "0xAA",
                    "config": 0x11,
                    "config_hex": "0x11",
                    "brand": 0x22,
                    "brand_hex": "0x22",
                    "mode": 0x63,
                    "mode_hex": "0x63",
                },
                "block04": {
                    "idp_hex": "BEEF",
                    "idac_hex": "DEAD",
                    "idac_state": 0x55,
                },
                "block02": {
                    "lockout_timers_hex": "ABCDEF",
                    "error_counters_hex": "998877",
                    "virgin_opens_left": 123,
                },
                "records": [
                    {"id": 0, "vaddr": 0x0001, "vaddr_hex": "0x0001", "vlen": 0x68, "present": True, "crc_ok": True},
                    {"id": 4, "vaddr": 0x0181, "vaddr_hex": "0x0181", "vlen": 0x18, "present": True, "crc_ok": False},
                    {"id": 5, "vaddr": 0x0199, "vaddr_hex": "0x0199", "vlen": 0x18, "present": True, "crc_ok": False},
                    {"id": 6, "vaddr": 0x01B1, "vaddr_hex": "0x01B1", "vlen": 0x18, "present": True, "crc_ok": False},
                    {"id": 8, "vaddr": 0x0201, "vaddr_hex": "0x0201", "vlen": 0x18, "present": True, "crc_ok": False},
                    {"id": 9, "vaddr": 0x0219, "vaddr_hex": "0x0219", "vlen": 0x18, "present": True, "crc_ok": False},
                    {"id": 10, "vaddr": 0x0231, "vaddr_hex": "0x0231", "vlen": 0x18, "present": True, "crc_ok": False},
                    {"id": 44, "vaddr": 0x07D1, "vaddr_hex": "0x07D1", "vlen": 0x38, "present": True, "crc_ok": False},
                    {"id": 45, "vaddr": 0x0809, "vaddr_hex": "0x0809", "vlen": 0x38, "present": True, "crc_ok": False},
                    {"id": 46, "vaddr": 0x0841, "vaddr_hex": "0x0841", "vlen": 0x38, "present": True, "crc_ok": False},
                ],
            }),
            encoding="utf-8",
        )
        win.elv_screen.open_from_report_file(legacy_report)
        app.processEvents()
        assert win.elv_screen.current_k5_hex == ""
        assert win.elv_screen.current_idp_hex == ""
        assert win.elv_screen._draft_cur_k5 == ""
        leg_labels, leg_edits, _ = _page_texts()
        for legacy_garbled in ("DEADBEEFCAFEBABE0123456789ABCDEF", "BEEF", "DEAD", "GARBLEDVIN1234567", "998877", "123"):
            assert all(legacy_garbled not in e for e in leg_edits)
            assert all(legacy_garbled not in t for t in leg_labels)

        # 4c. Load RAM-recovered result via open_from_report_file() AND open_from_read_result()
        ram_report_path = Path(rd_ram["saved_files"]["report"])
        for open_fn in (
            lambda: win.elv_screen.open_from_report_file(ram_report_path),
            lambda: (win.elv_screen.close_elv(), win.elv_screen.open_from_read_result(rd_ram)),
        ):
            open_fn()
            for lang in ("en", "ru"):
                set_lang(lang)
                app.processEvents()
                assert win.elv_screen.current_k5_hex == k5_hex
                assert win.elv_screen.current_idp_hex == ""
                labels, edits, ledger = _page_texts()
                assert k5_hex in edits
                assert any("RAM" in t for t in labels)
                if lang == "en":
                    assert any("02F9 MAC:" in t and "match" in t and "RAM" in t for t in labels)
                    assert any("RAM (02F9)" in t for t in ledger)
                else:
                    assert any("Подпись 02F9:" in t and "совпала" in t and "RAM" in t for t in labels)
                    assert any("из RAM (02F9)" in t for t in ledger)
    finally:
        win.close()
        set_lang("ru")


def test_elv_02e2_preconditions_interleaved_8byte_3dc_and_precond_03(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """PR #197: `2E 02E2` sends interleaved 0x3C0 (rolling BZ) + 8-byte 0x3DC with adaptive spacing, and decodes 0x03."""
    import contitool.can.elv as elv_mod
    from contitool.can.elv import ElvCanLink, _ELV_PRECONDITION_LABELS
    from contitool.core.elv import ELV_GATEWAY_71_ENGINE_STOPPED, ELV_KL_STATUS_CAN_ID, elv_build_3c0_frame

    assert len(ELV_GATEWAY_71_ENGINE_STOPPED) == 8
    assert ELV_GATEWAY_71_ENGINE_STOPPED == bytes.fromhex("0100000000000000")
    assert 0x03 in _ELV_PRECONDITION_LABELS

    expected_pre = [
        item
        for bz in range(4)
        for item in (
            (ELV_KL_STATUS_CAN_ID, elv_build_3c0_frame(bz=bz, kl_s=False, kl_15=False)),
            (ELV_GATEWAY_71_CAN_ID, ELV_GATEWAY_71_ENGINE_STOPPED),
        )
    ]

    dflash = make_synth_elv_dflash(active_pool=1, format_64k=False)
    for op in ("virginize", "adapt"):
        bus = FakeElvBus(dflash)
        if op == "virginize":
            res = can_elv_virginize("fake", backup_dir=tmp_path / "vir_8b", bus=bus)
        else:
            res = can_elv_adapt(
                "fake",
                new_vin="WVWZZZAUZJW000197",
                new_k5="11223344556677889900AABBCCDDEEFF",
                new_power_class=0x76,
                backup_dir=tmp_path / "ad_8b",
                bus=bus,
            )
        assert res["ok"] is True

        # Slice frames sent right before the 2E 02E2 ISO-TP First Frame (keep_engine_stopped_alive refreshes 0x3DC after FC)
        ff_idx = next(
            i
            for i, m in enumerate(bus.sent_frames)
            if m.arbitration_id == ELV_UDS_TX_ID and bytes(m.data[:5]) == b"\x10\x37\x2e\x02\xe2"
        )
        pre_window = [
            (m.arbitration_id, bytes(m.data))
            for m in bus.sent_frames[:ff_idx]
            if m.arbitration_id in (ELV_KL_STATUS_CAN_ID, ELV_GATEWAY_71_CAN_ID)
        ]
        assert pre_window[-8:] == expected_pre

    # Adaptive spacing on live buses: fast USB adapter sleeps ~20 ms between pairs (no trailing sleep); slow D-PDU sleeps 0 ms
    for per_frame_s, expect_sleeps in ((0.0005, 3), (0.015, 0)):
        clock = [100.0]
        sleeps: list[float] = []

        class TimedLiveBus:
            def __init__(self) -> None:
                self.sent: list[tuple[int, bytes]] = []

            def send(self, msg: can.Message, timeout: float | None = None) -> None:
                clock[0] += per_frame_s
                self.sent.append((msg.arbitration_id, bytes(msg.data)))

            def recv(self, timeout: float | None = None) -> can.Message | None:
                return None

            def shutdown(self) -> None:
                pass

        def _fake_sleep(dt: float) -> None:
            sleeps.append(dt)
            clock[0] += dt

        monkeypatch.setattr(elv_mod.time, "monotonic", lambda: clock[0])
        monkeypatch.setattr(elv_mod.time, "sleep", _fake_sleep)
        tbus = TimedLiveBus()
        with ElvCanLink("fake", bus=tbus) as lnk:
            lnk.send_02e2_preconditions(count=4, min_spacing=0.020)
        assert tbus.sent == expected_pre
        assert len(sleeps) == expect_sleeps
        if expect_sleeps:
            assert all(0.018 <= dt <= 0.020 for dt in sleeps)


def _make_synth_elv_pflash(sector_1k: bytes) -> bytes:
    """Build a valid 256 KiB synthetic Marquardt 3Q0 905 861 PFLASH with custom `0x3FC00..0x3FFFF` sector."""
    assert len(sector_1k) == ELV_PFLASH_SEED_SIZE
    pf = bytearray(b"\x17" * ELV_PFLASH_SIZE)
    pf[0x10887 : 0x10887 + 22] = b"3Q0905861A 3Q0905861  "
    pf[ELV_PFLASH_SEED_OFFSET : ELV_PFLASH_SEED_OFFSET + ELV_PFLASH_SEED_SIZE] = sector_1k
    return bytes(pf)


def test_elv_pflash_seed10_extraction_cli_and_gui(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """PFLASH `0x3FC00..0x3FFFF` seed10 extraction (`FUN_ram_00018304`) works across core, CLI, and GUI."""
    from PySide6.QtCore import QSettings
    from PySide6.QtWidgets import QLabel, QLineEdit

    from contitool.gui.app import create_window
    from contitool.i18n import set_lang

    # 1. Deterministic non-uniform 1 KiB sector with non-zero u = ((s[1] << 8) | s[0]) % 0x3E1
    sector = bytearray((i * 73 + 19) & 0xFF for i in range(ELV_PFLASH_SEED_SIZE))
    sector[0], sector[1] = 0x45, 0x12  # 0x1245 (4677) % 0x3E1 (993) = 0x2C1 (705), u + 31 = 736 < 1024
    u = ((sector[1] << 8) | sector[0]) % 0x3E1
    assert u == 0x2C1
    expected_seed10 = bytes([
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
    ])
    assert len(set(expected_seed10)) > 1

    pflash_256k = _make_synth_elv_pflash(bytes(sector))
    assert elv_is_pflash_bytes(pflash_256k) is True
    assert elv_is_pflash_bytes(b"\x00" * ELV_PFLASH_SIZE) is False
    assert elv_is_pflash_bytes(bytes(sector)) is False

    assert elv_extract_seed10_from_pflash(pflash_256k) == expected_seed10
    assert elv_extract_seed10_from_pflash(bytes(sector)) == expected_seed10
    with pytest.raises(ValueError):
        elv_extract_seed10_from_pflash(b"\x17" * 512)

    # Uniform 0x17 PFLASH (matching standard production 3Q0 905 861 SW 0032 units) yields 0x17 * 10
    pf_default = _make_synth_elv_pflash(b"\x17" * ELV_PFLASH_SEED_SIZE)
    assert elv_is_pflash_bytes(pf_default) is True
    assert elv_extract_seed10_from_pflash(pf_default) == b"\x17" * 10

    # 2. Full 32K & 64K offline round-trip with non-uniform PFLASH seed10
    vin = "WVWZZZAUZJW000001"
    k5_hex = "112233445566778899AABBCCDDEEFF00"
    for format_64k in (False, True):
        raw_df = make_synth_elv_dflash(
            active_pool=1,
            format_64k=format_64k,
            vin=vin,
            k5_hex=k5_hex,
            power_class=0x5B,
            idp_hex="A956",
            idac_hex="6BAB",
            seed10=expected_seed10,
        )
        assert elv_parse_dflash(raw_df)["crc_valid_count"] == 37
        p_ok = elv_parse_dflash(raw_df, seed10=expected_seed10)
        assert p_ok["all_crc_ok"] is True
        assert p_ok["block34"]["slot_a_hex"] == k5_hex
        assert p_ok["block04"]["idp_hex"] == "A956"

        ad_raw = elv_adapt_dflash(
            raw_df,
            vin="WVWZZZAUZJW000002",
            k5="FFEEDDCCBBAA99887766554433221100",
            power_class=0x76,
            seed10=expected_seed10,
        )
        p_ad = elv_parse_dflash(ad_raw, seed10=expected_seed10)
        assert p_ad["all_crc_ok"] is True and p_ad["block34"]["vin"] == "WVWZZZAUZJW000002"

        vir_raw = elv_virginize_dflash(raw_df, seed10=expected_seed10)
        p_vir = elv_parse_dflash(vir_raw, seed10=expected_seed10)
        assert p_vir["all_crc_ok"] is True and p_vir["block34"]["mode"] == 1

    # 3. CLI --pflash & --seed10 support
    df_path = tmp_path / "custom_dflash_32k.bin"
    pf_path = tmp_path / "custom_pflash_256k.bin"
    raw_df32 = make_synth_elv_dflash(
        active_pool=1,
        format_64k=False,
        vin=vin,
        k5_hex=k5_hex,
        power_class=0x5B,
        idp_hex="A956",
        idac_hex="6BAB",
        seed10=expected_seed10,
    )
    df_path.write_bytes(raw_df32)
    pf_path.write_bytes(pflash_256k)

    detected = elv_detect_folder_files(tmp_path)
    assert detected.get("dflash") == df_path
    assert detected.get("pflash") == pf_path

    capsys.readouterr()
    assert cli_main(["elv", "inspect", "--dflash", str(df_path), "--pflash", str(pf_path)]) == 0
    cli_pf = json.loads(capsys.readouterr().out)
    assert cli_pf["all_crc_ok"] is True and cli_pf["block34"]["slot_a_hex"] == k5_hex

    assert cli_main(["elv", "inspect", "--dflash", str(df_path), "--seed10", expected_seed10.hex()]) == 0
    cli_s10 = json.loads(capsys.readouterr().out)
    assert cli_s10["all_crc_ok"] is True and cli_s10["block34"]["slot_a_hex"] == k5_hex

    vir_out = tmp_path / "cli_vir.bin"
    assert cli_main(["elv", "virginize-dflash", "--dflash", str(df_path), "--pflash", str(pf_path), "-o", str(vir_out)]) == 0
    cli_vir = json.loads(capsys.readouterr().out)
    assert cli_vir["all_crc_ok"] is True and cli_vir["block34"]["mode"] == 1

    ad_out = tmp_path / "cli_ad.bin"
    assert cli_main([
        "elv", "adapt-dflash",
        "--dflash", str(df_path),
        "--pflash", str(pf_path),
        "-o", str(ad_out),
        "--vin", "WVWZZZAUZJW000002",
        "--k5", "AA" * 16,
        "--power-class", "76",
    ]) == 0
    cli_ad = json.loads(capsys.readouterr().out)
    assert cli_ad["all_crc_ok"] is True and cli_ad["block34"]["vin"] == "WVWZZZAUZJW000002"

    # Passing both --pflash and --seed10 fails cleanly
    assert cli_main(["elv", "inspect", "--dflash", str(df_path), "--pflash", str(pf_path), "--seed10", expected_seed10.hex()]) == 1
    capsys.readouterr()

    # 4. GUI: 37/47 standalone -> reject wrong PFLASH -> load matching PFLASH -> 47/47 + sibling auto-detect
    solo_dir = tmp_path / "solo"
    solo_dir.mkdir()
    solo_df = solo_dir / "elv_dflash_32k.bin"
    solo_df.write_bytes(raw_df32)
    wrong_pf = tmp_path / "wrong_pflash.bin"
    wrong_pf.write_bytes(_make_synth_elv_pflash(bytes([0x99] * ELV_PFLASH_SEED_SIZE)))

    QSettings().clear()
    set_lang("en")
    app, win = create_window()
    try:
        win.elv_screen.open_from_dflash_file(solo_df)
        app.processEvents()
        assert win.elv_screen.current_k5_hex == ""
        assert win.elv_screen._dflash_parsed["crc_valid_count"] == 37

        # Wrong PFLASH must return False and preserve fail-closed state
        assert win.elv_screen.load_pflash_file(wrong_pf) is False
        assert win.elv_screen.current_k5_hex == ""
        assert win.elv_screen._active_seed10 is None

        # Matching PFLASH decrypts all 47/47 and populates K_5 + IDp + seed10 PFLASH badge
        assert win.elv_screen.load_pflash_file(pf_path) is True
        app.processEvents()
        assert win.elv_screen.current_k5_hex == k5_hex
        assert win.elv_screen.current_idp_hex == "A956"
        assert win.elv_screen._dflash_parsed["all_crc_ok"] is True
        assert win.elv_screen._active_seed10 == expected_seed10
        page_w = win.elv_screen.page_area.widget()
        assert page_w is not None
        labels = [lbl.text() for lbl in page_w.findChildren(QLabel)]
        edits = [ed.text() for ed in page_w.findChildren(QLineEdit)]
        assert k5_hex in edits
        assert any(f"seed10 PFLASH: {expected_seed10.hex().upper()}" in t for t in labels)

        # Auto-detect sibling PFLASH when opening DFLASH from shared folder
        win.elv_screen.close_elv()
        win.elv_screen.open_from_dflash_file(df_path)
        app.processEvents()
        assert win.elv_screen.current_k5_hex == k5_hex
        assert win.elv_screen._dflash_parsed["all_crc_ok"] is True
        assert win.elv_screen._pflash_path == pf_path
    finally:
        win.close()
        set_lang("ru")


def test_elv_1102_boot_window_k5_recovery_and_backup_resolve_fixes(tmp_path: Path) -> None:
    """SW 0032 UDS 11 02 boot-window K_5 recovery works on fast & slow adapters, respects NRC, and fixes writes."""
    from PySide6.QtCore import QSettings
    from PySide6.QtWidgets import QLabel, QLineEdit

    from contitool.gui.app import create_window
    from contitool.i18n import set_lang

    custom_seed10 = bytes.fromhex("3A7F119C04E28B55D160")
    vin = "WVWZZZAUZJW000001"
    k5_hex = "0123456789ABCDEF1032547698BADCFE"
    pc = 0x5B
    brand = 0x01
    cfg = 0x80

    raw_df = make_synth_elv_dflash(
        active_pool=1,
        format_64k=False,
        vin=vin,
        k5_hex=k5_hex,
        power_class=pc,
        cfg=cfg,
        brand=brand,
        mode=0x02,
        idp_hex="A956",
        idac_hex="6BAB",
        seed10=custom_seed10,
    )
    parsed_true = elv_parse_dflash(raw_df, seed10=custom_seed10)
    assert parsed_true["all_crc_ok"] is True
    assert elv_parse_dflash(raw_df)["crc_valid_count"] == 37

    dec33 = bytes.fromhex(next(r["data_hex"] for r in parsed_true["records"] if r["vaddr"] == 0x0789))
    assert len(dec33) == 64

    class BootWindowElvBus(FakeElvBus):
        """Models real SW 0032 SRAM: resting 0xFFFFD4D5 holds Block 33; UDS 11 02 exposes Block 34 briefly."""

        def __init__(
            self,
            dflash_32k: bytes,
            *,
            seed10: bytes,
            window_reads: int = 4,
            silent_polls: int = 2,
            reject_1102_nrc: int | None = None,
            inject_dup_after_first: bool = False,
        ) -> None:
            super().__init__(dflash_32k, seed10=seed10)
            self.window_reads = window_reads
            self.silent_polls = silent_polls
            self.reject_1102_nrc = reject_1102_nrc
            self.inject_dup_after_first = inject_dup_after_first
            self._silent_left = 0
            self._window_left = 0
            self._dup_sent = False
            self.resets_1102 = 0

        def _current_block34_ram(self) -> bytes:
            dec34 = bytes.fromhex(next(r["data_hex"] for r in self.parsed["records"] if r["vaddr"] == 0x07D1))
            return (dec34 + b"\x0b" + struct.pack(">I", elv_crc32(dec34 + b"\x0b")) + b"\xff\xff\xff").ljust(0x68, b"\xff")

        def _handle_uds(self, req: bytes) -> None:
            if req[:2] == b"\x11\x02" and not self.in_bootloader:
                if self.reject_1102_nrc is not None:
                    self._send_isotp(bytes([0x7F, 0x11, self.reject_1102_nrc]))
                    return
                self.resets_1102 += 1
                self._silent_left = self.silent_polls
                self._window_left = self.window_reads
                self._dup_sent = False
            super()._handle_uds(req)

        def send(self, msg: can.Message, timeout: float | None = None) -> None:
            if msg.arbitration_id == ELV_DEV_MEM_TX_ID and len(msg.data) == 8 and bytes(msg.data[5:8]) == b"42B":
                addr = struct.unpack_from("<I", msg.data, 0)[0]
                length = msg.data[4]
                if 1 <= length <= 8 and 0xFFFFD4D5 <= addr < 0xFFFFD4D5 + 0x138:
                    self.sent_frames.append(msg)
                    if self._silent_left > 0:
                        self._silent_left -= 1
                        return
                    if self._window_left > 0 and 0xFFFFD4D5 <= addr < 0xFFFFD4D5 + 0x68:
                        self._window_left -= 1
                        off = addr - 0xFFFFD4D5
                        buf34 = self._current_block34_ram()
                        chunk = buf34[off : off + length].ljust(8, b"\xff")
                        self._enqueue(ELV_DEV_MEM_RX_ID, chunk)
                        if self.inject_dup_after_first and not self._dup_sent:
                            self._dup_sent = True
                            # Simulate a second in-flight poll reply arriving right before Chunk B
                            self._enqueue(ELV_DEV_MEM_RX_ID, chunk)
                        return
                    # Resting / post-window state: Copy 0 holds Block 33, Copies 1..2 erased (0xFF)
                    if 0xFFFFD4D5 <= addr < 0xFFFFD4D5 + len(dec33):
                        off = addr - 0xFFFFD4D5
                        chunk = dec33[off : off + length].ljust(8, b"\xff")
                    else:
                        chunk = b"\xff" * 8
                    self._enqueue(ELV_DEV_MEM_RX_ID, chunk)
                    return
            super().send(msg, timeout=timeout)

    # A. Fast adapter (window_reads=4): recovers all 3 chunks in 1 reset + live 22 1108 + 22 02F9 verified
    bus_fast = BootWindowElvBus(raw_df, seed10=custom_seed10, window_reads=4, silent_polls=2)
    rd_fast = can_elv_read_dflash("fake", out_dir=tmp_path / "fast", bus=bus_fast)
    assert bus_fast.resets_1102 == 1
    assert rd_fast["verify_02f9"]["verified"] is True and rd_fast["verify_02f9"]["match"] is True
    assert rd_fast["verify_02f9"]["ram_recovered"] is True
    assert rd_fast["dflash_parsed"]["block34"]["slot_a_hex"] == k5_hex
    assert rd_fast["dflash_parsed"]["ram_recovery"]["source"] == "ram_boot_window_1102"
    assert rd_fast["dflash_parsed"]["ram_recovery"]["resets_used"] == 1
    assert rd_fast["dflash_parsed"]["ram_recovery_diag"]["recovered"] is True
    assert rd_fast["status"]["virgin_opens_left"] == 255
    rep_fast = json.loads((tmp_path / "fast" / "elv_report.json").read_text(encoding="utf-8"))
    assert rep_fast["ram_recovery"]["source"] == "ram_boot_window_1102"
    assert rep_fast["ram_recovery_diag"]["resets_tried"] == 1

    # B. Slow VAS 6154 / J533 RAM-bridge (window_reads=1): captures A, B, C across 3 clean 11 02 resets
    bus_slow = BootWindowElvBus(raw_df, seed10=custom_seed10, window_reads=1, silent_polls=1)
    rd_slow = can_elv_read_dflash("fake", out_dir=tmp_path / "slow", bus=bus_slow)
    assert bus_slow.resets_1102 == 3
    assert rd_slow["verify_02f9"]["verified"] is True and rd_slow["verify_02f9"]["match"] is True
    assert rd_slow["dflash_parsed"]["block34"]["slot_a_hex"] == k5_hex
    assert rd_slow["dflash_parsed"]["ram_recovery"]["resets_used"] == 3

    # C. Late duplicate Chunk A reply before Chunk B is skipped cleanly
    bus_dup = BootWindowElvBus(raw_df, seed10=custom_seed10, window_reads=4, silent_polls=0, inject_dup_after_first=True)
    rd_dup = can_elv_read_dflash("fake", bus=bus_dup)
    assert bus_dup.resets_1102 == 1
    assert rd_dup["verify_02f9"]["match"] is True
    assert rd_dup["dflash_parsed"]["block34"]["slot_a_hex"] == k5_hex

    # D. UDS 11 02 rejected with NRC 0x81 (RPM > 0): fail-closed immediately without looping
    bus_nrc = BootWindowElvBus(raw_df, seed10=custom_seed10, reject_1102_nrc=0x81)
    rd_nrc = can_elv_read_dflash("fake", out_dir=tmp_path / "nrc", bus=bus_nrc)
    assert rd_nrc["verify_02f9"]["verified"] is False
    assert rd_nrc["verify_02f9"]["skipped_reason"] == "block34_crc_failed"
    assert rd_nrc["dflash_parsed"]["block34"]["slot_a_hex"] == ""
    assert rd_nrc["dflash_parsed"]["ram_recovery_diag"]["reset_nrc"] == "0x81"
    assert rd_nrc["dflash_parsed"]["ram_recovery_diag"]["resets_tried"] == 0

    # E1. Explicit current_k5 succeeds on 37/47 unit even when RAM boot window is closed (window_reads=0)
    bus_manual = BootWindowElvBus(raw_df, seed10=custom_seed10, window_reads=0)
    ad_manual = can_elv_adapt(
        "fake",
        new_vin="WVWZZZAUZJW000002",
        new_k5="AA" * 16,
        new_power_class=0x76,
        current_k5=k5_hex,
        backup_dir=tmp_path / "bkp_manual",
        bus=bus_manual,
    )
    assert ad_manual["ok"] is True
    assert ad_manual["post_passport"]["vin"] == "WVWZZZAUZJW000002"
    assert Path(ad_manual["saved_files"]["backup_dflash"]).is_file()
    assert bus_manual.resets_1102 == 0  # Did not even need a reset when explicit current_k5 was supplied

    # E2. Wrong explicit current_k5 aborts at live 22 02F9 check (fail-closed)
    bus_wrong_k5 = BootWindowElvBus(raw_df, seed10=custom_seed10, window_reads=0)
    with pytest.raises(RuntimeError, match="02F9"):
        can_elv_virginize("fake", current_k5="00" * 16, backup_dir=tmp_path / "bkp_badk5", bus=bus_wrong_k5)

    # E3. One-click adapt / reset-idac / virginize with current_k5=None auto-recovers K_5 via 11 02 boot window!
    bus_auto = BootWindowElvBus(raw_df, seed10=custom_seed10, window_reads=1, silent_polls=1)
    rid_auto = can_elv_reset_idac("fake", backup_dir=tmp_path / "bkp_rid", bus=bus_auto)
    assert rid_auto["ok"] is True and rid_auto["post_status"]["idac_locked"] is False
    ad_auto = can_elv_adapt(
        "fake",
        new_vin="WVWZZZAUZJW000002",
        new_k5="BB" * 16,
        new_power_class=0x76,
        backup_dir=tmp_path / "bkp_ad_auto",
        bus=bus_auto,
    )
    assert ad_auto["ok"] is True and ad_auto["post_passport"]["vin"] == "WVWZZZAUZJW000002"
    vir_auto = can_elv_virginize("fake", backup_dir=tmp_path / "bkp_vir_auto", bus=bus_auto)
    assert vir_auto["ok"] is True and vir_auto["post_status"]["mode"] == 0x01

    # E4. Genuine unencrypted corruption (Block 0) MUST still fail closed even when explicit current_k5 is given
    corrupt_df = bytearray(raw_df)
    rec0 = next(r for r in parsed_true["records"] if r["vaddr"] == 0x0001)
    corrupt_df[int(rec0["compact_offset"]) + 8] ^= 0xFF
    bus_corrupt = BootWindowElvBus(bytes(corrupt_df), seed10=custom_seed10, window_reads=0)
    with pytest.raises(RuntimeError, match=r"(DFLASH integrity check failed|Ошибка целостности считанного Data Flash).*36/47"):
        can_elv_virginize("fake", current_k5=k5_hex, backup_dir=tmp_path / "bkp_corrupt", bus=bus_corrupt)

    # F. GUI displays 11 02 boot-window badge + live 22 1108 virgin_opens_left cleanly
    QSettings().clear()
    set_lang("en")
    app, win = create_window()
    try:
        win.elv_screen.open_from_read_result(rd_fast)
        for lang in ("en", "ru"):
            set_lang(lang)
            app.processEvents()
            assert win.elv_screen.current_k5_hex == k5_hex
            page_w = win.elv_screen.page_area.widget()
            assert page_w is not None
            labels = [lbl.text() for lbl in page_w.findChildren(QLabel)]
            edits = [ed.text() for ed in page_w.findChildren(QLineEdit)]
            assert k5_hex in edits
            assert any("11 02" in t and "RAM" in t for t in labels)
            assert any(t == "255" for t in labels)
    finally:
        win.close()
        set_lang("ru")


def test_elv_wfs5_idp_recovery_can_cli_and_gui(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """WFS5 0x01B 'casc' -> 0x01A Type 3 IDp (ELV MAC) recovery works read-only, with 2E 02E1 reset+restore, in adapt/reset-idac, CLI, and GUI."""
    from PySide6.QtCore import QSettings
    from PySide6.QtWidgets import QLabel, QLineEdit

    from contitool.gui.app import create_window
    from contitool.gui.screens.elv import ElvReadIdpDialog
    from contitool.i18n import set_lang

    custom_seed10 = bytes.fromhex("5C21A904F3887E1B6D42")
    vin = "WVWZZZAUZJW000001"
    k5_hex = "0F1E2D3C4B5A69788796A5B4C3D2E1F0"
    pc = 0x5C
    idp_hex = "A956"
    idac_hex = "6BAB"

    raw_locked = make_synth_elv_dflash(
        active_pool=1,
        format_64k=False,
        vin=vin,
        k5_hex=k5_hex,
        power_class=pc,
        cfg=0x80,
        brand=0x01,
        mode=0x02,
        idp_hex=idp_hex,
        idac_hex=idac_hex,
        idac_state=0xAA,
        bolt_state=0x5A,
        seed10=custom_seed10,
    )
    raw_unlocked = make_synth_elv_dflash(
        active_pool=1,
        format_64k=False,
        vin=vin,
        k5_hex=k5_hex,
        power_class=pc,
        cfg=0x80,
        brand=0x01,
        mode=0x02,
        idp_hex=idp_hex,
        idac_hex=idac_hex,
        idac_state=0xAA,
        bolt_state=0xC3,
        seed10=custom_seed10,
    )
    parsed_true = elv_parse_dflash(raw_locked, seed10=custom_seed10)
    assert parsed_true["all_crc_ok"] is True
    assert elv_parse_dflash(raw_locked)["crc_valid_count"] == 37
    dec33 = bytes.fromhex(next(r["data_hex"] for r in parsed_true["records"] if r["vaddr"] == 0x0789))

    class Wfs5BootWindowBus(FakeElvBus):
        """37/47 custom-seed10 ELV with UDS 11 02 boot-window K_5 recovery + firmware-faithful 0x01B/0x01A Type 3."""

        def __init__(self, dflash_32k: bytes, *, seed10: bytes) -> None:
            super().__init__(dflash_32k, seed10=seed10)
            self._window_left = 0

        def _current_block34_ram(self) -> bytes:
            dec34 = bytes.fromhex(next(r["data_hex"] for r in self.parsed["records"] if r["vaddr"] == 0x07D1))
            return (dec34 + b"\x0b" + struct.pack(">I", elv_crc32(dec34 + b"\x0b")) + b"\xff\xff\xff").ljust(0x68, b"\xff")

        def _handle_uds(self, req: bytes) -> None:
            if req[:2] == b"\x11\x02" and not self.in_bootloader:
                self._window_left = 4
            super()._handle_uds(req)

        def send(self, msg: can.Message, timeout: float | None = None) -> None:
            if msg.arbitration_id == ELV_DEV_MEM_TX_ID and len(msg.data) == 8 and bytes(msg.data[5:8]) == b"42B":
                addr = struct.unpack_from("<I", msg.data, 0)[0]
                length = msg.data[4]
                if 1 <= length <= 8 and 0xFFFFD4D5 <= addr < 0xFFFFD4D5 + 0x138:
                    self.sent_frames.append(msg)
                    if self._window_left > 0 and 0xFFFFD4D5 <= addr < 0xFFFFD4D5 + 0x68:
                        self._window_left -= 1
                        off = addr - 0xFFFFD4D5
                        chunk = self._current_block34_ram()[off : off + length].ljust(8, b"\xff")
                        self._enqueue(ELV_DEV_MEM_RX_ID, chunk)
                        return
                    if 0xFFFFD4D5 <= addr < 0xFFFFD4D5 + len(dec33):
                        off = addr - 0xFFFFD4D5
                        chunk = dec33[off : off + length].ljust(8, b"\xff")
                    else:
                        chunk = b"\xff" * 8
                    self._enqueue(ELV_DEV_MEM_RX_ID, chunk)
                    return
            super().send(msg, timeout=timeout)

    # 1. Strictly read-only can_elv_read_dflash(cluster_idac=6BAB) recovers BOTH K_5 (11 02) AND IDp + IDac (0x01B/0x01A)
    bus_ro = Wfs5BootWindowBus(raw_locked, seed10=custom_seed10)
    rd_ro = can_elv_read_dflash("fake", out_dir=tmp_path / "ro_ok", cluster_idac=idac_hex, bus=bus_ro)
    assert bus_ro.reset_idac_count == 0
    assert rd_ro["verify_02f9"]["match"] is True
    assert rd_ro["dflash_parsed"]["block34"]["slot_a_hex"] == k5_hex
    assert rd_ro["dflash_parsed"]["block04"]["idp_hex"] == idp_hex
    assert rd_ro["dflash_parsed"]["block04"]["idac_hex"] == idac_hex
    assert rd_ro["dflash_parsed"]["block04"]["idac_state"] == 0xAA
    assert rd_ro["dflash_parsed"]["block04"]["wfs5_recovered"] is True
    assert rd_ro["dflash_parsed"]["wfs5_idp_recovery"]["source"] == "wfs5_01b_casc_readonly"
    assert rd_ro["dflash_parsed"]["wfs5_idp_recovery"]["mutated"] is False
    rep_ro = json.loads((tmp_path / "ro_ok" / "elv_report.json").read_text(encoding="utf-8"))
    assert rep_ro["wfs5_idp_recovery"]["idp_hex"] == idp_hex
    assert rep_ro["block04"]["idp_hex"] == idp_hex

    # 2. Wrong cluster_idac in can_elv_read_dflash stays fail-closed with zero writes
    bus_bad = Wfs5BootWindowBus(raw_locked, seed10=custom_seed10)
    rd_bad = can_elv_read_dflash("fake", out_dir=tmp_path / "ro_bad", cluster_idac="9999", bus=bus_bad)
    assert bus_bad.reset_idac_count == 0
    assert rd_bad["dflash_parsed"]["block34"]["slot_a_hex"] == k5_hex
    assert rd_bad["dflash_parsed"]["block04"]["idp_hex"] == ""
    assert rd_bad["dflash_parsed"]["wfs5_idp_recovery_diag"]["reason"] == "idac_mismatch"

    # 3. Direct can_elv_read_idp: read-only with matching IDac (0 writes) vs blocked without IDac/reset
    res_ro = can_elv_read_idp("fake", current_k5=k5_hex, cluster_idac=idac_hex, allow_reset_idac=False, bus=bus_ro)
    assert res_ro["ok"] is True and res_ro["idp_hex"] == idp_hex and res_ro["mutated"] is False
    assert bus_ro.reset_idac_count == 0
    with pytest.raises(RuntimeError, match="IDac"):
        can_elv_read_idp("fake", current_k5=k5_hex, allow_reset_idac=False, bus=bus_ro)
    assert bus_ro.reset_idac_count == 0

    # 4. Direct can_elv_read_idp with allow_reset_idac=True on unknown-IDac locked (0x5A) unit:
    #    preflight -> 2E 02E1 reset -> 2-step learn (0x00 -> 0x55 -> 0xAA) + R3 verify -> restore 0x00
    bus_rst = Wfs5BootWindowBus(raw_locked, seed10=custom_seed10)
    res_rst = can_elv_read_idp("fake", current_k5=k5_hex, allow_reset_idac=True, bus=bus_rst)
    assert res_rst["ok"] is True
    assert res_rst["idp_hex"] == idp_hex
    assert res_rst["source"] == "wfs5_01b_casc_learn_restore"
    assert res_rst["reset_idac_before"] is True
    assert res_rst["idac_restored_unlearned"] is True
    assert res_rst["restore_ok"] is True
    assert res_rst["status"]["idac_locked"] is False
    assert bus_rst.reset_idac_count == 2  # Once before probe + once to restore 0x00

    # 5. Unlocked bolt (0xC3) with allow_reset_idac=True MUST abort during read-only preflight BEFORE 2E 02E1!
    bus_unl = Wfs5BootWindowBus(raw_unlocked, seed10=custom_seed10)
    with pytest.raises(RuntimeError, match="0x00"):
        can_elv_read_idp("fake", current_k5=k5_hex, allow_reset_idac=True, bus=bus_unl)
    assert bus_unl.reset_idac_count == 0
    assert bus_unl.parsed["block04"]["idac_state"] == 0xAA  # Original pairing untouched

    # 6. can_elv_reset_idac & can_elv_adapt on 37/47 locked (0x5A) unit auto-recover IDp and keep IDac at 0x00
    bus_ops = Wfs5BootWindowBus(raw_locked, seed10=custom_seed10)
    rid = can_elv_reset_idac("fake", backup_dir=tmp_path / "ops_rid", bus=bus_ops)
    assert rid["ok"] is True
    assert rid["idp_hex"] == idp_hex
    assert rid["post_status"]["idac_locked"] is False

    ad = can_elv_adapt(
        "fake",
        new_vin="WVWZZZAUZJW000002",
        new_k5="AA" * 16,
        new_power_class=0x76,
        backup_dir=tmp_path / "ops_ad",
        bus=bus_ops,
    )
    assert ad["ok"] is True
    assert ad["idp_hex"] == idp_hex
    assert ad["post_status"]["idac_locked"] is False

    # 7. CLI `elv read-idp` gating & execution
    capsys.readouterr()
    assert cli_main(["elv", "read-idp", "--port", "COM9", "--reset-idac"]) == 1
    assert "--yes" in capsys.readouterr().err

    called_cli: dict[str, Any] = {}

    def _fake_cli_read_idp(port: str, **kwargs: Any) -> dict[str, Any]:
        called_cli["port"] = port
        called_cli.update(kwargs)
        return {"ok": True, "verified": True, "idp_hex": idp_hex, "mutated": False}

    import importlib

    cli_mod = importlib.import_module("contitool.cli.main")

    monkeypatch.setattr(cli_mod, "can_elv_read_idp", _fake_cli_read_idp)
    assert cli_main(["elv", "read-idp", "--port", "COM9", "--cluster-idac", idac_hex, "--current-k5", k5_hex]) == 0
    cli_out = json.loads(capsys.readouterr().out)
    assert cli_out["idp_hex"] == idp_hex
    assert called_cli["cluster_idac"] == idac_hex
    assert called_cli["allow_reset_idac"] is False

    # 8. Headless Qt GUI (EN & RU): open_from_read_result + open_from_report_file + ElvReadIdpDialog validation
    QSettings().clear()
    set_lang("en")
    app, win = create_window()
    try:
        ro_report_path = Path(rd_ro["saved_files"]["report"])
        for open_fn in (
            lambda: win.elv_screen.open_from_report_file(ro_report_path),
            lambda: (win.elv_screen.close_elv(), win.elv_screen.open_from_read_result(rd_ro)),
        ):
            open_fn()
            for lang in ("en", "ru"):
                set_lang(lang)
                app.processEvents()
                assert win.elv_screen.current_k5_hex == k5_hex
                assert win.elv_screen.current_idp_hex == idp_hex
                page_w = win.elv_screen.page_area.widget()
                assert page_w is not None
                labels = [lbl.text() for lbl in page_w.findChildren(QLabel)]
                edits = [ed.text() for ed in page_w.findChildren(QLineEdit)]
                ledger = [lbl.text() for lbl in win.elv_screen.nav_dumps.findChildren(QLabel)]
                assert k5_hex in edits
                assert idp_hex in edits
                assert any(idac_hex in e for e in edits)
                assert any("2 B · WFS5" in t for t in labels)
                assert any(f"IDp WFS5: {idp_hex}" in t for t in labels)
                assert any(f"{idp_hex} (WFS5)" in t for t in ledger)

        # Dialog validation checks
        dlg_locked = ElvReadIdpDialog(idac_locked=True, initial_idac="", has_k5=True, parent=win)
        assert dlg_locked.cb_reset_idac.isChecked() is True
        assert dlg_locked.btn_ok.isEnabled() is True
        dlg_locked.cb_reset_idac.setChecked(False)
        assert dlg_locked.btn_ok.isEnabled() is False
        dlg_locked.ed_idac.setText(idac_hex)
        assert dlg_locked.btn_ok.isEnabled() is True
        assert dlg_locked.selected_idac_hex == idac_hex
        assert dlg_locked.allow_reset_idac is False
        dlg_locked.close()

        dlg_unlearned = ElvReadIdpDialog(idac_locked=False, initial_idac="", has_k5=True, parent=win)
        assert dlg_unlearned.btn_ok.isEnabled() is True
        assert dlg_unlearned.allow_reset_idac is False
        dlg_unlearned.close()
    finally:
        win.close()
        set_lang("ru")


def test_elv_v850_sw0031_ram_recovery_shifted_sbss_and_dpdu_nm_keepalive(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify Renesas V850 3Q0 905 861 H05 SW 0031 support:
    1) Block 1 (`0x0139`) extracts `sw_version == "0031"` from `[0010][0031][0020]` at offset 42..54, and `elv_detect_profile` treats SW 0031 as verified.
    2) Custom-`seed10` SW 0031 recovers `K_5` from RAM (including unaligned shifted `.sbss` Copy 0 at `0xFFFFD4B7`) and completes Read, Read IDp, and Virginize.
    3) High-latency D-PDU RawMode (`VNCI 6154A`, ~30 ms/chunk) receives time-based `0x1B000010` NM keepalives every 2.0 s before `idx == 512` (preventing the 5.88 s ELV transceiver sleep at `0xFCFF8648`) and wakes ELV automatically on retry if it ever drops asleep.
    """
    import contitool.can.elv as can_elv_mod
    from contitool.core.elv import ELV_NM_WAKE_ID, elv_crc32, elv_detect_profile, elv_update_dflash_records

    custom_seed10 = bytes.fromhex("91A2B3C4D5E6F708192A")
    vin_31 = "WVWZZZ3CZGP018234"
    k5_31 = "55E0EC32DF906FAD08FD6FF5D1A693FD"
    pc_31 = 0xA3

    base_df = make_synth_elv_dflash(
        active_pool=1,
        format_64k=False,
        vin=vin_31,
        k5_hex=k5_31,
        power_class=pc_31,
        cfg=0x80,
        brand=0x01,
        mode=0x02,
        idp_hex="A956",
        idac_hex="6BAB",
        idac_state=0xAA,
        bolt_state=0x5A,
        seed10=custom_seed10,
    )
    # Put real V850 Block 1 layout (`0010` + `0031` + `0020` at offset 42..54, non-digits at 10..14)
    real_blk1 = bytes.fromhex(
        "FFF800D1FFFFFFFFFF000101000000000000FFFF000101000000000000FFFF000101000000000000FFFF"
        "303031303030333130303230FFFFFFFFFFFFFFFFFFFF"
    )
    df_sw0031 = elv_update_dflash_records(base_df, {0x0139: real_blk1}, seed10=custom_seed10)

    parsed_default = elv_parse_dflash(df_sw0031)
    assert parsed_default["identity"]["sw_version"] == "0031"
    assert parsed_default["crc_valid_count"] == 37
    assert parsed_default["encrypted_crc_valid_count"] == 0

    prof_31 = elv_detect_profile({"part_number": "3Q0905861", "sw_version": "0031", "asam_odx": "EV_ELVMarquMQBB"})
    assert prof_31["verified"] is True
    assert prof_31["warning"] is None

    parsed_seeded = elv_parse_dflash(df_sw0031, seed10=custom_seed10)
    rec33 = next(r for r in parsed_seeded["records"] if r["vaddr"] == 0x0789)
    b33_full = (
        bytes.fromhex(rec33["data_hex"])
        + bytes([int(rec33["flags"]) & 0xFF])
        + struct.pack(">I", int(rec33["stored_crc"]) & 0xFFFF_FFFF)
    )
    dec34 = bytes.fromhex(next(r["data_hex"] for r in parsed_seeded["records"] if r["vaddr"] == 0x07D1))

    shifted_base = 0xFFFF_D4B7  # Unaligned (-0x1E from SW 0032's 0xFFFFD4D5)!

    class _Sw0031ShiftedAndSleepingBus(FakeElvBus):
        def __init__(self, *, enable_sleep_cutoff: bool = False) -> None:
            super().__init__(df_sw0031, seed10=custom_seed10)
            self._window_left = 0
            self.resets_1102 = 0
            self.enable_sleep_cutoff = enable_sleep_cutoff
            self.sim_clock = 100.0
            self.last_keepalive_clock = 100.0
            self.nm_wakes_during_dflash = 0
            self.force_sleep_once_at: int | None = 0xFCFF_8648 if enable_sleep_cutoff else None

        def _b34_ram_slot(self) -> bytes:
            cur_34 = bytes.fromhex(next(r["data_hex"] for r in self.parsed["records"] if r["vaddr"] == 0x07D1))
            return (cur_34 + b"\x0b" + struct.pack(">I", elv_crc32(cur_34 + b"\x0b")) + b"\xff\xff\xff").ljust(0x68, b"\xff")

        def _handle_uds(self, req: bytes) -> None:
            self.last_keepalive_clock = self.sim_clock
            if req[:2] == b"\x11\x02" and not self.in_bootloader:
                self.resets_1102 += 1
                self._window_left = 4
            super()._handle_uds(req)

        def send(self, msg: can.Message, timeout: float | None = None) -> None:
            if msg.arbitration_id == ELV_NM_WAKE_ID:
                self.last_keepalive_clock = self.sim_clock
                self.nm_wakes_during_dflash += 1
                super().send(msg, timeout=timeout)
                return

            if msg.arbitration_id == ELV_DEV_MEM_TX_ID and len(msg.data) == 8 and bytes(msg.data[5:8]) == b"42B":
                addr = struct.unpack_from("<I", msg.data, 0)[0]
                length = msg.data[4]
                # Simulate slow VNCI 6154A D-PDU roundtrip (~30 ms per 42B read) and 5.88 s ELV NMH sleep cutoff
                if self.enable_sleep_cutoff and 0xFCFF_8000 <= addr < 0xFD00_0000:
                    self.sim_clock += 0.030
                    if self.force_sleep_once_at == addr:
                        self.force_sleep_once_at = None
                        self.last_keepalive_clock = self.sim_clock - 10.0
                        return
                    if (self.sim_clock - self.last_keepalive_clock) > 5.80:
                        # ELV transceiver asleep — drop frame without replying!
                        return
                # Serve SRAM `0xFFFFCC00..0xFFFFD840` with shifted unaligned Copy 0 at `0xFFFFD4B7`
                if 1 <= length <= 8 and 0xFFFF_CC00 <= addr <= 0xFFFF_D840:
                    self.sent_frames.append(msg)
                    sram = bytearray(0xFFFF_D850 - 0xFFFF_CC00)
                    c0_off = shifted_base - 0xFFFF_CC00
                    if self._window_left > 0 and shifted_base <= addr < shifted_base + 0x68:
                        self._window_left -= 1
                        b34_slot = self._b34_ram_slot()
                        sram[c0_off : c0_off + len(b34_slot)] = b34_slot
                    else:
                        sram[c0_off : c0_off + len(b33_full)] = b33_full
                    rel = addr - 0xFFFF_CC00
                    self._enqueue(ELV_DEV_MEM_RX_ID, bytes(sram[rel : rel + length]).ljust(8, b"\x00"))
                    return
            super().send(msg, timeout=timeout)

    sw31_bus = _Sw0031ShiftedAndSleepingBus()
    orig_monotonic = can_elv_mod.time.monotonic
    monkeypatch.setattr(can_elv_mod.time, "monotonic", lambda: orig_monotonic() + sw31_bus.sim_clock)

    rd_31 = can_elv_read_dflash(
        "FAKE0",
        out_dir=tmp_path / "sw0031_read",
        cluster_idac="6BAB",
        bus=sw31_bus,
    )
    assert rd_31["officially_supported"] is True
    assert rd_31["verify_02f9"]["verified"] is True and rd_31["verify_02f9"]["match"] is True
    assert rd_31["verify_02f9"]["ram_recovered"] is True
    assert rd_31["dflash_parsed"]["block34"]["slot_a_hex"] == k5_31
    assert rd_31["dflash_parsed"]["ram_recovery_diag"]["discovered_scratch_addr_hex"] == f"0x{shifted_base:08X}"
    assert rd_31["dflash_parsed"]["block04"]["idp_hex"] == "A956"
    assert len(dec34) == 48

    # Also verify non-in-memory slow D-PDU 32 KB read emits time-based NM wakes and wakes sleeping ELV at 0xFCFF8648
    sw31_dpdu_bus = _Sw0031ShiftedAndSleepingBus(enable_sleep_cutoff=True)
    orig_sleep = can_elv_mod.time.sleep

    def _fast_monotonic() -> float:
        sw31_dpdu_bus.sim_clock += 0.020
        return orig_monotonic() + sw31_dpdu_bus.sim_clock

    def _fast_sleep(sec: float) -> None:
        sw31_dpdu_bus.sim_clock += sec
        orig_sleep(min(sec, 0.0001))

    monkeypatch.setattr(can_elv_mod.time, "monotonic", _fast_monotonic)
    monkeypatch.setattr(can_elv_mod.time, "sleep", _fast_sleep)
    monkeypatch.setattr(can_elv_mod, "_is_in_memory_bus", lambda _lnk: False)
    with can_elv_mod.ElvCanLink("FAKE0", interface="dpdu", bus=sw31_dpdu_bus) as dpdu_link:
        dflash_dpdu = dpdu_link.read_dflash_32k(timeout=0.05)
    assert dflash_dpdu == df_sw0031
    assert sw31_dpdu_bus.nm_wakes_during_dflash >= 50





