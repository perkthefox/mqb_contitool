"""Regression tests for real-world 17 Kombi VDD (V850E2 / SL 7) GitHub issues (#120, #122, #125, #138, #150, #157, #192, #303)."""

from __future__ import annotations

import contextlib
from pathlib import Path
from types import SimpleNamespace
import struct
import time
from typing import Any
import zlib

import pytest

import contitool.can.kombi as can_kombi_mod
from contitool.can.kombi import (
    KOMBI_KNOWN_SL7_KEY_ADDRS,
    KOMBI_KNOWN_STAGING_ADDRS,
    _authenticate_fd11_from_saved_sessions,
    _get_link_kombi_profile,
    _is_locked_fd11_challenge,
    _scan_ram_for_sl7_key,
    _wait_fd11_timer_ready,
    can_kombi_write_dflash,
    kombi_authenticate_fd11,
    kombi_ensure_sl7,
    kombi_extract_sl7_key,
    kombi_nvm_reload_block,
    kombi_read_all_eel_in_session,
)
from contitool.can.transport import UdsNegativeResponse
from contitool.core.fpke import build_fd11_proof
from contitool.core.kombi import (
    EEL_KOMBI_0310_IDS,
    EEL_KOMBI_2220_IDS,
    KOMBI_2220_SA1_DELTA,
    KOMBI_2220_WR_PRIVILEGED_EEL_IDS,
    KOMBI_NVM_STAGED_EEL_MAP,
    KOMBI_SA1_DELTA,
    analyze_kombi_dflash,
    apply_kombi_dflash_edits,
    build_kombi_eel_dflash,
    get_kombi_sw_profile,
    is_kombi_dflash,
    kombi_crc16_ccitt,
)
from contitool.i18n import get_lang, set_lang, tr
from contitool.progress import OperationCancelledError, OperationReporter


def _pack_crc32(payload: bytes) -> bytes:
    return payload + struct.pack("<I", zlib.crc32(payload) & 0xFFFFFFFF)


def _build_records_for_table(
    eel_ids: dict[int, int],
    *,
    vin: str,
    part_number: str,
    sw_version: str,
    fd11_id: bytes,
    sl6_key: bytes,
    sl7_key: bytes,
    r66_payload: bytes | None = None,
    r68_header: bytes = b"\x05\x04\x14\x32",
    r68_kessy_byte: int | None = None,
    coding_crc16: bool = True,
) -> dict[int, bytes]:
    records: dict[int, bytes] = {}
    for eid, sz in sorted(eel_ids.items()):
        records[eid] = struct.pack("<H", sz) + (b"\xff" * (sz - 2))

    # 0x0030: coding (+ optional CRC-16 on 43 B records)
    sz30 = eel_ids[0x0030]
    r30 = bytearray(struct.pack("<H", sz30) + bytes.fromhex("14102300064016054d") + (b"\x00" * (sz30 - 11)))
    r30[11:31] = bytes.fromhex("27ad08187f80000e02886a031400000000000000")
    if sz30 == 43 and coding_crc16:
        struct.pack_into(">H", r30, 41, kombi_crc16_ccitt(bytes(r30[2:41])))
    records[0x0030] = bytes(r30)

    records[0x0035] = struct.pack("<HBB", 4, 0, 0)

    r45 = bytearray(records[0x0045])
    r45[2:6] = sw_version.encode("ascii")[:4].ljust(4, b" ")
    r45[12:32] = b"EV_DashBoardVDDMQBAB"
    r45[37:49] = part_number.encode("ascii")[:12].ljust(12, b" ")
    r45[64:76] = part_number.encode("ascii")[:12].ljust(12, b" ")
    records[0x0045] = bytes(r45)

    r60 = bytearray(struct.pack("<H", 16) + b"\xff\xff" + (b"\x00" * 12))
    struct.pack_into("<3I", r60, 4, 50000, 50000, 50000)
    records[0x0060] = bytes(r60)

    r63 = bytearray(struct.pack("<H", 126) + (b"\xff" * 124))
    r63[0x02:0x16] = _pack_crc32(fd11_id.ljust(16, b"\xff"))
    r63[0x16:0x2A] = _pack_crc32(sl6_key)
    r63[0x2A:0x3E] = _pack_crc32(sl7_key)
    r63[0x3E:0x52] = _pack_crc32(bytes(range(0x10, 0x20)))
    r63[0x52:0x76] = _pack_crc32(bytes.fromhex("1122334400010203") + (b"\xff" * 24))
    r63[0x76:0x7E] = _pack_crc32(bytes.fromhex("fc03fc03"))
    records[0x0063] = bytes(r63)

    sz64 = eel_ids[0x0064]
    r64 = bytearray(struct.pack("<H", sz64) + (b"\xff" * (sz64 - 2)))
    r64[0x02:0x16] = _pack_crc32(bytes(range(0x20, 0x30)))
    r64[0x16:0x2A] = _pack_crc32(b"\xff" * 16)
    records[0x0064] = bytes(r64)

    records[0x0065] = struct.pack("<H", 14) + bytes.fromhex("03ff00020102030405060708")

    sz66 = eel_ids[0x0066]
    if r66_payload is not None:
        assert len(r66_payload) == sz66 - 2
        records[0x0066] = struct.pack("<H", sz66) + r66_payload
    else:
        r66 = bytearray(struct.pack("<H", sz66) + (b"\xff" * (sz66 - 2)))
        r66[0x02:0x04] = bytes.fromhex("1122")
        r66[0x04:0x06] = bytes.fromhex("3344")
        r66[0x0C:0x0E] = bytes.fromhex("5566")
        r66[0x0E:0x10] = bytes.fromhex("7788")
        if sz66 >= 22:
            r66[0x10:0x16] = bytes.fromhex("dc1122334455")
        records[0x0066] = bytes(r66)

    r67 = bytearray(struct.pack("<H", 39) + (b"\xff" * 37))
    r67[2:6] = bytes.fromhex("10203040")
    r67[6:10] = bytes.fromhex("50607080")
    r67[0x22] = 2
    r67[0x23] = 2
    r67[0x24:0x27] = bytes([0, 0, 3])
    records[0x0067] = bytes(r67)

    r68 = bytearray(struct.pack("<H", 128) + (b"\xff" * 126))
    r68[0x02:0x06] = r68_header
    r68[0x06:0x16] = b"\x00" * 16
    r68[0x16] = 0x03
    r68[0x17:0x28] = vin.encode("ascii")
    r68[0x28:0x38] = bytes(range(0x30, 0x40))
    r68[0x38:0x40] = bytes(range(0x40, 0x48))
    r68[0x40] = 0x5E
    r68[0x41] = 0x23
    r68[0x42] = 0x03
    r68[0x43:0x4B] = b"\x00" * 8
    r68[0x4B] = 0x01
    r68[0x4C] = 0x01
    if r68_kessy_byte is not None:
        r68[0x4D] = r68_kessy_byte & 0xFF
    records[0x0068] = bytes(r68)

    records[0x0069] = struct.pack("<H", 34) + (b"\xff" * 32)
    records[0x006A] = struct.pack("<H", 121) + (b"\xaa" * 119)
    records[0x006B] = struct.pack("<H", 50) + (b"M" * 16) + bytes(range(0x50, 0x60)) + bytes(range(0x60, 0x70))
    records[0x006C] = struct.pack("<H", 18) + bytes(range(0x70, 0x80))
    records[0x006D] = struct.pack("<H", 18) + bytes.fromhex("00004d4d4d4d4d4d4d01000000000000")
    records[0x006E] = struct.pack("<H", 4) + b"\x00\x00"
    records[0x006F] = struct.pack("<H", 5) + b"\xff\x00\x00"
    return records


# ───────────────────────── Issues #157 (8V0920971Q SW 6423) & #125 (8V0920871F SW 4291) ─────────────────────────


@pytest.mark.parametrize(
    ("pn", "sw", "staging_addr", "sl7_key_hex", "expected_crc", "hdr_hex", "sa1_delta", "hole_range"),
    [
        (
            "8V0920971Q",
            "6423",
            0xFEDCE378,
            "a1b2c3d4e5f60718293a4b5c6d7e8f90",
            0x19A0ED09,
            "1900010000000000",
            KOMBI_SA1_DELTA,
            (0xFEDC8B60, 0xFEDC9860),
        ),
        (
            "8V0920871F",
            "4291",
            0xFEDCDA98,
            "102132435465768798a9bacbdcedfe0f",
            0x4A3A6AC1,
            "2b00000000000000",
            KOMBI_2220_SA1_DELTA,
            (0xFEDC9314, 0xFEDC9FA0),
        ),
    ],
)
def test_issues_157_125_audi_8v_fedc_ram_sl7_extraction_fast_and_full_scan(
    monkeypatch: pytest.MonkeyPatch,
    pn: str,
    sw: str,
    staging_addr: int,
    sl7_key_hex: str,
    expected_crc: int,
    hdr_hex: str,
    sa1_delta: int,
    hole_range: tuple[int, int],
) -> None:
    """Issues #157 & #125: Audi 8V V850E2 staging buffers in 0xFEDCxxxx with hdr[5]==0x00 and NvM 0x18 overwrite."""
    assert staging_addr in KOMBI_KNOWN_STAGING_ADDRS
    sl7_addr = staging_addr + 0x28
    sl7_key = bytes.fromhex(sl7_key_hex)
    assert (zlib.crc32(sl7_key) & 0xFFFFFFFF) == expected_crc
    sl7_rec = _pack_crc32(sl7_key)
    fd11_id = bytes.fromhex("100000000000000000000000000001")

    # Build exact RAM layout captured in real #157 / #125 logs:
    # -0x30..-0x28: hdr with hdr[5] == 0x00
    # -0x28..-0x0E: overwritten by NvM block (so fd11_id and L0..6 CRC are broken), with 01010100 @ -0x18
    # +0x00..+0x14: valid 20B SL 7 key + CRC32
    # +0x14..+0x20: Audi 8V trailer 2602080232280350500f0000
    ram_bytes: dict[int, int] = {}

    def _put(addr: int, data: bytes) -> None:
        for i, b in enumerate(data):
            ram_bytes[addr + i] = b

    _put(staging_addr - 8, bytes.fromhex(hdr_hex))
    _put(staging_addr, bytes.fromhex("01000003000000000001000000000100"))
    _put(staging_addr + 0x10, bytes.fromhex("01010100112233445566778899aabbcc"))
    _put(staging_addr + 0x20, bytes.fromhex("ddeeff0011223344"))
    _put(sl7_addr, sl7_rec)
    _put(sl7_addr + 20, bytes.fromhex("2602080232280350500f0000"))

    # Add a score==1 decoy in 0xFEDDxxxx surrounded by zeroes to ensure real Audi 8V hit wins in full scan!
    decoy_key = bytes(range(0x70, 0x80))
    _put(0xFEDD0400, _pack_crc32(decoy_key))

    class _Audi8VLink:
        def __init__(self) -> None:
            self.via_gateway = False
            self.level8_active = False
            self._last_ident_pn = pn
            self._last_ident_sw = sw
            self.sa_unlocked = False
            self.reads_23 = 0
            self.seed = 0x55F2767B

        def request_uds(self, req: bytes, expected_first_byte: int | None = None, *, timeout: float = 2.0) -> bytes:  # noqa: ARG002
            if req in (b"\x10\x60", b"\x10\x4f"):
                self.sa_unlocked = False
                return b"\x50" + req[1:2] + b"\x00\x32\x00\xc8"
            if req == b"\x2e\xfd\x11\x0e":
                return b"\x6e\xfd\x11\x00\x00\x00"
            if req[:4] == b"\x2e\xfd\x11\x03":
                return b"\x6e\xfd\x11" + bytes(range(8)) + fd11_id
            if req[:4] == b"\x2e\xfd\x11\x04":
                return b"\x6e\xfd\x11"
            if req == b"\x2e\xfd\x11\x08\x00":
                raise UdsNegativeResponse(0x2E, 0x33, b"\x7f\x2e\x33")
            if req == b"\x27\x03":
                return b"\x67\x03" + self.seed.to_bytes(4, "big")
            if req[:2] == b"\x27\x04":
                got = int.from_bytes(req[2:6], "big")
                if got != ((self.seed + sa1_delta) & 0xFFFFFFFF):
                    raise UdsNegativeResponse(0x27, 0x35, b"\x7f\x27\x35")
                self.sa_unlocked = True
                return b"\x67\x04"
            if req == b"\x3e\x00":
                return b"\x7e\x00"
            if req[:2] == b"\x23\x44":
                self.reads_23 += 1
                addr, sz = struct.unpack(">II", req[2:10])
                if not self.sa_unlocked:
                    raise UdsNegativeResponse(0x23, 0x33, b"\x7f\x23\x33")
                if addr < hole_range[1] and addr + sz > hole_range[0]:
                    raise UdsNegativeResponse(0x23, 0x33, b"\x7f\x23\x33")
                return b"\x63" + bytes(ram_bytes.get(addr + i, 0x00) for i in range(sz))
            raise UdsNegativeResponse(req[0], 0x11, b"\x7f")

    # 1) Fast path using KOMBI_KNOWN_STAGING_ADDRS
    fast_link = _Audi8VLink()
    k16, meta = kombi_extract_sl7_key(fast_link, s3_wait_s=0.0, ecu_reset_wait_s=0.0)  # type: ignore[arg-type]
    assert k16 == sl7_key
    assert meta["staging_addr"] == f"0x{sl7_addr:08X}"
    assert meta["nvm_staging_base_addr"] == f"0x{staging_addr:08X}"
    assert meta["crc32_le"] == f"0x{expected_crc:08X}"
    assert fast_link.reads_23 <= len(KOMBI_KNOWN_SL7_KEY_ADDRS) + 2

    # 2) Full RAM scan path with known addresses disabled (simulates an unseen Audi 8V cluster in 0xFEDCxxxx)
    monkeypatch.setattr(can_kombi_mod, "KOMBI_KNOWN_SL7_KEY_ADDRS", ())
    scan_link = _Audi8VLink()
    scan_link.sa_unlocked = True
    found = _scan_ram_for_sl7_key(
        scan_link,  # type: ignore[arg-type]
        fd11_id_15b=fd11_id,
        checked_addrs={0xFEDD5530, 0xFEDD2480, 0xFEDD6160},
    )
    assert found is not None
    found_key, found_crc, found_addr = found
    assert found_addr == sl7_addr
    assert found_key == sl7_key
    assert found_crc == expected_crc


def test_ram_scanner_best_fallback_includes_fedc_range() -> None:
    """Ensure lone CRC32-valid SL 7 record in 0xFEDCxxxx without header/trailer is still accepted via best_fallback."""
    sl7_key = bytes.fromhex("0123456789abcdef1032547698badcfe")
    sl7_addr = 0xFEDCA120
    sl7_rec = _pack_crc32(sl7_key)

    class _FallbackLink:
        def request_uds(self, req: bytes, expected_first_byte: int | None = None, *, timeout: float = 2.0) -> bytes:  # noqa: ARG002
            if req == b"\x3e\x00":
                return b"\x7e\x00"
            if req[:2] == b"\x23\x44":
                addr, sz = struct.unpack(">II", req[2:10])
                out = bytearray(sz)
                for i in range(sz):
                    cur = addr + i
                    if sl7_addr <= cur < sl7_addr + 20:
                        out[i] = sl7_rec[cur - sl7_addr]
                return b"\x63" + bytes(out)
            raise UdsNegativeResponse(req[0], 0x11, b"\x7f")

    found = _scan_ram_for_sl7_key(_FallbackLink())  # type: ignore[arg-type]
    assert found is not None
    assert found[0] == sl7_key
    assert found[2] == sl7_addr


# ───────────────────────── Issue #120 (5G1920658 SW 4270) ─────────────────────────


def test_issue_120_sw4270_130_blocks_22b_eel66_and_fde3_immo_writes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Issue #120: 5G1920658 SW 4270 falls into 0310 profile, protects 0x0065..0x006F for both 0x23 and 0x3D,
    and has a 22-byte EEL 0x0066 (20-byte payload) that must NOT be truncated to 15/17 bytes."""
    eel_ids_4270 = {k: v for k, v in EEL_KOMBI_0310_IDS.items() if k <= 130}
    eel_ids_4270[0x0066] = 22  # 20-byte payload (vs 17 B / 15 B payload on SW 2220)
    eel_ids_4270[0x0064] = 146
    eel_ids_4270[0x0068] = 128

    r66_full_payload = bytes.fromhex("11223344ffffffffffff55667788dc1122334455")  # 20 bytes!
    assert len(r66_full_payload) == 20
    sl6_key = bytes.fromhex("112233445566778899aabbccddeeff10")
    sl7_key = bytes.fromhex("2132435465768798a9bacbdcedfe0f10")
    fd11_id = bytes.fromhex("100000000000000000000000000002")
    recs_4270 = _build_records_for_table(
        eel_ids_4270,
        vin="WVWZZZAUZ00000001",
        part_number="5G1920658   ",
        sw_version="4270",
        fd11_id=fd11_id,
        sl6_key=sl6_key,
        sl7_key=sl7_key,
        r66_payload=r66_full_payload,
        r68_kessy_byte=0x80,  # KESSY key_over_can bit 7 at rec[0x4D] (76th payload byte!)
        coding_crc16=True,
    )
    staging_4270 = 0xFEDD46A8
    phys_tbl_4270 = 0xFEDC962C
    desc_tbl_addr = 0x00015320

    class _Fake4270Link:
        def __init__(self) -> None:
            self.records = {k: bytes(v) for k, v in recs_4270.items()}
            self.via_gateway = False
            self.level8_active = False
            self.session = 0x01
            self.sa_level = 0
            self.sl_level = 0
            self.ram_staging = bytearray(256)
            self.ram_immo_mode = 0x01
            self.last_seed = 0x7186143C
            self.last_t16 = b"\x00" * 16
            self.last_t8 = b"\x00" * 8
            self.last_req_level = 7
            self.last_challenge = b""
            self.fde3_calls = 0
            self.writes_3d: list[tuple[int, int]] = []
            # NvM sizes on SW 4270: 0x0066 = 20 B, 0x0068 = 76 B, others = eel_size - 2
            self.nvm_map: dict[int, tuple[int, int]] = {
                0x004A: (0x0065, 12),
                0x004B: (0x0066, 20),
                0x004C: (0x0067, 37),
                0x004D: (0x0068, 76),
                0x004E: (0x0069, 32),
                0x004F: (0x006A, 119),
                0x0050: (0x006B, 48),
                0x0051: (0x006C, 16),
                0x0052: (0x006D, 16),
                0x0053: (0x006E, 2),
                0x0054: (0x006F, 3),
            }

        def start_keepalive(self, _s: float = 0.0) -> None:
            return None

        def save_can_log(self, _p: Path) -> None:
            return None

        def request_uds(self, req: bytes, expected_first_byte: int | None = None, *, timeout: float = 2.0) -> bytes:  # noqa: ARG002
            if req == b"\x10\x60":
                self.session = 0x60
                self.sa_level = 0
                return b"\x50\x60\x00\x32\x00\xc8"
            if req == b"\x10\x4f":
                self.session = 0x4F
                self.sa_level = 0
                return b"\x50\x4f\x00\x32\x00\xc8"
            if req == b"\x22\xf1\x87":
                return b"\x62\xf1\x875G1920658   "
            if req == b"\x22\xf1\x89":
                return b"\x62\xf1\x894270"
            if req == b"\x22\xf1\x90":
                return b"\x62\xf1\x90WVWZZZAUZ00000001"
            if req == b"\x22\xfe\x30":
                return (
                    b"\x62\xfe\x30"
                    + desc_tbl_addr.to_bytes(4, "big")
                    + len(eel_ids_4270).to_bytes(2, "big")
                    + (0x02000000).to_bytes(4, "big")
                    + b"\x00\x03"
                    + phys_tbl_4270.to_bytes(4, "big")
                    + b"\x00\x0a"
                )
            if req == b"\x3e\x00":
                return b"\x7e\x00"
            if req == b"\x11\x02":
                self.sl_level = 0
                return b"\x51\x02"
            if req == b"\x2e\xfd\x11\x01":
                return bytes([0x6E, 0xFD, 0x11, self.sl_level])
            if req == b"\x2e\xfd\x11\x0e":
                return b"\x6e\xfd\x11\x00\x00\x00"
            if req == b"\x2e\xfd\x11\x08\x00":
                raise UdsNegativeResponse(0x2E, 0x33, b"\x7f\x2e\x33")
            if req[:4] == b"\x2e\xfd\x11\x03":
                self.last_t16 = req[4:20]
                self.last_t8 = req[20:28]
                self.last_req_level = req[28]
                self.last_challenge = b"\x6e\xfd\x11" + bytes(range(1, 9)) + self.records[0x0063][0x02:0x11]
                return self.last_challenge
            if req[:4] == b"\x2e\xfd\x11\x04":
                r63 = self.records[0x0063]
                self.ram_staging[0:60] = r63[0x02:0x3E]
                key = r63[0x2A:0x3A] if self.last_req_level == 7 else r63[0x16:0x26]
                exp = build_fd11_proof(self.last_challenge, key, t16=self.last_t16, t8=self.last_t8)
                if req[4:36] == exp:
                    self.sl_level = self.last_req_level
                return b"\x6e\xfd\x11"
            if req[:4] == b"\x2e\xfd\x11\x0a":
                idx = req[4]
                r63, r64 = self.records[0x0063], self.records[0x0064]
                sub = {1: r63[0x16:0x2A], 2: r63[0x2A:0x3E], 3: r63[0x3E:0x52], 4: r63[0x76:0x7E], 5: r64[0x02:0x16], 6: r64[0x16:0x2A]}[idx]
                self.ram_staging[: len(sub)] = sub
                return b"\x6e\xfd\x11"
            if req == b"\x2e\xfd\x11\x06":
                sub = self.records[0x0063][0x52:0x76]
                self.ram_staging[: len(sub)] = sub
                return b"\x6e\xfd\x11"
            if req == b"\x27\x03":
                return b"\x67\x03" + self.last_seed.to_bytes(4, "big")
            if req[:2] == b"\x27\x04":
                got = int.from_bytes(req[2:6], "big")
                if got != ((self.last_seed + KOMBI_2220_SA1_DELTA) & 0xFFFFFFFF):
                    raise UdsNegativeResponse(0x27, 0x35, b"\x7f\x27\x35")
                self.sa_level = 1
                self.ram_staging[0:20] = b"\x00" * 20
                return b"\x67\x04"
            if req == b"\x2e\xfd\xe3":
                if self.sl_level < 7:
                    raise UdsNegativeResponse(0x2E, 0x33, b"\x7f\x2e\x33")
                self.fde3_calls += 1
                r63 = bytearray(self.records[0x0063])
                r63[0x02:0x3E] = b"\xff" * 60
                r63[0x76:0x7E] = b"\xff" * 8
                self.records[0x0063] = bytes(r63)
                for eid, nlen in ((0x0065, 12), (0x0066, 20), (0x0067, 37), (0x0068, 76), (0x0069, 32), (0x006A, 119)):
                    rm = bytearray(self.records[eid])
                    rm[2 : 2 + nlen] = b"\x00" * nlen
                    self.records[eid] = bytes(rm)
                r6b = bytearray(self.records[0x006B])
                r6b[0x12:0x32] = b"\x00" * 32
                self.records[0x006B] = bytes(r6b)
                self.ram_immo_mode = 0x00
                return b"\x6e\xfd\xe3"
            if req[:3] == b"\x2e\xfd\x3a" and len(req) == 5:
                blk = int.from_bytes(req[3:5], "big")
                if blk in self.nvm_map:
                    eid, nlen = self.nvm_map[blk]
                    self.ram_staging[:nlen] = self.records[eid][2 : 2 + nlen]
                    if eid == 0x0068:
                        self.ram_immo_mode = self.records[0x0068][0x4B]
                return b"\x6e\xfd\x3a\x01"
            if req[:2] == b"\x23\x44":
                addr, sz = struct.unpack(">II", req[2:10])
                if desc_tbl_addr <= addr and addr + sz <= desc_tbl_addr + len(eel_ids_4270) * 4:
                    tbl = b"".join(struct.pack("<HH", eid, esz) for eid, esz in sorted(eel_ids_4270.items()))
                    off = addr - desc_tbl_addr
                    return b"\x63" + tbl[off : off + sz]
                if staging_4270 <= addr < staging_4270 + len(self.ram_staging):
                    off = addr - staging_4270
                    return b"\x63" + bytes(self.ram_staging[off : off + sz])
                if addr == phys_tbl_4270:
                    return b"\x63" + (b"\x20\x00" * (sz // 2))
                if addr == 0x02000000:
                    if self.ram_immo_mode != 0:
                        raise UdsNegativeResponse(0x23, 0x33, b"\x7f\x23\x33")
                    return b"\x63" + (b"\x00" * sz)
                if 0xFEDC0000 <= addr < 0xFEE00000:
                    # Derived ram_immo_mode_addr for phys_tbl=0xFEDC962C, n_blocks=130, eel66=22:
                    # secdata_base = 0xFEDC962C + 0x268 + 0x2C = 0xFEDC98C0, ram_immo = +0x1ED = 0xFEDC9AAD
                    if addr == 0xFEDC9AAD and sz == 1:
                        if self.ram_immo_mode != 0:
                            raise UdsNegativeResponse(0x23, 0x33, b"\x7f\x23\x33")
                        return bytes([0x63, self.ram_immo_mode])
                    return b"\x63" + (b"\x00" * sz)
                if (addr >> 16) == 0xEF00:
                    if 0xEF006300 <= addr <= 0xEF007001 and self.ram_immo_mode != 0:
                        raise UdsNegativeResponse(0x23, 0x33, b"\x7f\x23\x33")
                    blk = (addr >> 8) & 0xFF
                    off = addr & 0xFF
                    return b"\x63" + self.records[blk][off : off + sz]
            if req[:2] == b"\x3d\x44":
                addr, sz = struct.unpack(">II", req[2:10])
                payload = req[10 : 10 + sz]
                self.writes_3d.append((addr, sz))
                if (addr >> 16) == 0xEF00:
                    if 0xEF006000 <= addr <= 0xEF0070FF and self.ram_immo_mode != 0:
                        raise UdsNegativeResponse(0x3D, 0x33, b"\x7f\x3d\x33")
                    blk = (addr >> 8) & 0xFF
                    off = addr & 0xFF
                    rm = bytearray(self.records[blk])
                    rm[off : off + sz] = payload
                    self.records[blk] = bytes(rm)
                    return b"\x7d" + req[1:10]
                return b"\x7d" + req[1:10]
            raise UdsNegativeResponse(req[0], 0x11, b"\x7f")

    link = _Fake4270Link()
    ens = kombi_ensure_sl7(link, wake_seconds=0.0)  # type: ignore[arg-type]
    assert ens["supplier_level"] == 7
    assert ens["staging_addr"] == f"0x{staging_4270 + 0x28:08X}"

    df_read, logical_read, meta_read = kombi_read_all_eel_in_session(link)  # type: ignore[arg-type]
    assert meta_read["eel_blocks_read"] == 130
    assert len(logical_read) == sum(eel_ids_4270.values())
    # Must auto-promote wr_privileged_eel_ids because 0x0065..0x006F required 2E FD 3A!
    prof = _get_link_kombi_profile(link)  # type: ignore[arg-type]
    assert prof["wr_privileged_eel_ids"] == KOMBI_2220_WR_PRIVILEGED_EEL_IDS
    # EEL 0x0066 must preserve ALL 20 payload bytes (no 15-byte truncation!)
    from contitool.core.kombi import eel_read_record_any, kombi_eel_layout

    lay_read = kombi_eel_layout(df_read)
    r66_got, _ = eel_read_record_any(lay_read, df_read, 0x0066)
    assert len(r66_got) == 22
    assert r66_got[2:] == r66_full_payload
    # EEL 0x0068 must preserve the 76th payload byte (KESSY bit 7 @ rec[0x4D] == 0x80)
    r68_got, _ = eel_read_record_any(lay_read, df_read, 0x0068)
    assert r68_got[0x4D] == 0x80
    an_read = analyze_kombi_dflash(df_read)
    assert an_read["platform"] == "V850E2-KOMBI-0310"
    assert an_read["metadata"]["coding_crc16_valid"] is True
    assert an_read["immo_config"]["key_over_can"] is True

    # Now edit VIN (0x68), PowerClass (0x68), MAC (0x66), Keys (0x67), and IKA (0x6B) and write via can_kombi_write_dflash!
    new_vin = "WVWZZZAUZ00000002"
    new_ika = "11223344556677889900aabbccddeeff"
    edited_df = apply_kombi_dflash_edits(
        df_read,
        vin=new_vin,
        power_class=0x49,
        mac_dash_hex="ABCD",
        key_display_ids=["40302010", "11223344"],
        ika_key_hex=new_ika,
    )

    @contextlib.contextmanager
    def _fake_session(*_a: Any, **_kw: Any) -> Any:
        yield link

    monkeypatch.setattr(can_kombi_mod, "_managed_kombi_session", _fake_session)
    rep = can_kombi_write_dflash(
        "MOCK",
        edited_df,
        base_dflash=df_read,
        session_dir=tmp_path / "sw4270_write",
        wake_seconds=0.0,
        reset_after=False,
    )
    assert rep["ok"] is True
    assert rep["mode"] == "uds_0x3d_eel_sl7_mode0_unlock"
    assert link.fde3_calls == 1
    assert link.ram_immo_mode == 0x01
    # Verify ALL 20 payload bytes of EEL 0x0066 were written intact (including untouched tail dc1122334455)
    assert link.records[0x0066][2:4] == bytes.fromhex("abcd")
    assert link.records[0x0066][0x10:0x16] == bytes.fromhex("dc1122334455")
    assert rep["secrets"]["metadata"]["vin"] == new_vin
    assert rep["secrets"]["metadata"]["power_class_int"] == 0x49
    assert rep["secrets"]["immo_config"]["key_over_can"] is True

    # Also test belt-and-suspenders 0x3D NRC 0x33 escalation when needs_mode0 was initially False!
    # Reset prof back to a minimal wr_privileged_eel_ids that excludes 0x006B and reset unlock method
    link2 = _Fake4270Link()
    link2.sl_level = 7
    link2.session = 0x60
    # Suppose direct 0x23 works on 0x006B (so staged read didn't trigger), yet 0x3D on 0x006B still rejects with 7F 3D 33!
    orig_req = link2.request_uds

    def _direct23_only_6b(req: bytes, expected_first_byte: int | None = None, *, timeout: float = 2.0) -> bytes:
        if req[:2] == b"\x23\x44":
            addr, sz = struct.unpack(">II", req[2:10])
            if 0xEF006500 <= addr <= 0xEF006FFF:
                blk = (addr >> 8) & 0xFF
                off = addr & 0xFF
                return b"\x63" + link2.records[blk][off : off + sz]
        return orig_req(req, expected_first_byte, timeout=timeout)

    link2.request_uds = _direct23_only_6b  # type: ignore[method-assign]
    p2 = _get_link_kombi_profile(link2)  # type: ignore[arg-type]
    p2["ram_staging_addr"] = staging_4270
    p2["ram_sl7_key_addr"] = staging_4270 + 0x28

    @contextlib.contextmanager
    def _fake_session2(*_a: Any, **_kw: Any) -> Any:
        yield link2

    monkeypatch.setattr(can_kombi_mod, "_managed_kombi_session", _fake_session2)
    df2_before, _, _ = kombi_read_all_eel_in_session(link2)  # type: ignore[arg-type]
    assert 0x006B not in _get_link_kombi_profile(link2)["wr_privileged_eel_ids"]  # type: ignore[arg-type]
    df2_edited = apply_kombi_dflash_edits(df2_before, ika_key_hex="fedcba98765432100123456789abcdef")
    rep2 = can_kombi_write_dflash(
        "MOCK",
        df2_edited,
        base_dflash=df2_before,
        session_dir=tmp_path / "sw4270_escalate_write",
        wake_seconds=0.0,
        reset_after=False,
    )
    assert rep2["ok"] is True
    assert rep2["mode"] == "uds_0x3d_eel_sl7_mode0_unlock"
    assert link2.fde3_calls == 1
    assert link2.ram_immo_mode == 0x01


# ───────────────────────── Issue #122 (8V0920860 SW 0570, 112 EEL blocks, delta = -2) ─────────────────────────


def test_issue_122_sw0570_112_blocks_nvm_block_delta_autodiscovery_and_oob_guard(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Issue #122: 8V0920860 SW 0570 has 112 EEL blocks and NvM block shift delta=-2 (0x0068 -> 0x004B).
    Sending 2E FD 3A >= 0x0053 goes out of bounds (6E 00 00 01) and crashes/resets the cluster!"""
    eel_ids_0570 = {k: v for k, v in EEL_KOMBI_2220_IDS.items() if k <= 112}
    eel_ids_0570[0x0030] = 41  # 41 B on SW 0570 (no CRC-16)
    sl6_key = bytes.fromhex("31425364758697a8b9cadbecfd0e1f20")
    sl7_key = bytes.fromhex("415263748596a7b8c9daebfc0d1e2f30")
    fd11_id = bytes.fromhex("100000000000000000000000000003")
    vin_0570 = "WAUZZZ8V100000001"
    recs_0570 = _build_records_for_table(
        eel_ids_0570,
        vin=vin_0570,
        part_number="8V0920860   ",
        sw_version="0570",
        fd11_id=fd11_id,
        sl6_key=sl6_key,
        sl7_key=sl7_key,
        coding_crc16=False,
    )
    staging_0570 = 0xFEDD0E94
    phys_tbl_0570 = 0xFEDC7884
    desc_tbl_addr = 0x00015320
    nvm_delta = -2

    class _Fake0570Link:
        def __init__(self, *, expose_f190: bool = True) -> None:
            self.records = {k: bytes(v) for k, v in recs_0570.items()}
            self.via_gateway = False
            self.level8_active = True
            self.sl_level = 7
            self.session = 0x60
            self.expose_f190 = expose_f190
            self.ram_staging = bytearray(256)
            self.ram_immo_mode = 0x01
            self.crashed = False
            self.reloaded_blocks: list[int] = []
            self.fde3_calls = 0
            # Shifted NvM map: 0x0065..0x006F -> 0x0048..0x0052 (delta = -2)
            self.nvm_map = {
                base_blk + nvm_delta: (eid, plen) for eid, (base_blk, plen) in KOMBI_NVM_STAGED_EEL_MAP.items()
            }

        def start_keepalive(self, _s: float = 0.0) -> None:
            return None

        def save_can_log(self, _p: Path) -> None:
            return None

        def request_uds(self, req: bytes, expected_first_byte: int | None = None, *, timeout: float = 2.0) -> bytes:  # noqa: ARG002
            if self.crashed:
                raise TimeoutError("No CAN frame from 0x77E within 2.0s (cluster crashed after OOB 2E FD 3A)")
            if req == b"\x10\x60":
                return b"\x50\x60\x00\x32\x00\xc8"
            if req == b"\x22\xf1\x87":
                return b"\x62\xf1\x878V0920860   "
            if req == b"\x22\xf1\x89":
                return b"\x62\xf1\x890570"
            if req == b"\x22\xf1\x90":
                if not self.expose_f190:
                    raise UdsNegativeResponse(0x22, 0x31, b"\x7f\x22\x31")
                return b"\x62\xf1\x90" + vin_0570.encode("ascii")
            if req == b"\x22\xfe\x30":
                return (
                    b"\x62\xfe\x30"
                    + desc_tbl_addr.to_bytes(4, "big")
                    + len(eel_ids_0570).to_bytes(2, "big")
                    + (0x02000000).to_bytes(4, "big")
                    + b"\x00\x03"
                    + phys_tbl_0570.to_bytes(4, "big")
                    + b"\x00\x0a"
                )
            if req == b"\x3e\x00":
                return b"\x7e\x00"
            if req == b"\x2e\xfd\x11\x01":
                return bytes([0x6E, 0xFD, 0x11, self.sl_level])
            if req == b"\x2e\xfd\x11\x0e":
                return b"\x6e\xfd\x11\x00\x00\x00"
            if req == b"\x2e\xfd\x11\x08\x00":
                raise UdsNegativeResponse(0x2E, 0x33, b"\x7f\x2e\x33")
            if req[:4] == b"\x2e\xfd\x11\x03":
                self._t16, self._t8, self._lvl = req[4:20], req[20:28], req[28]
                self._ch = b"\x6e\xfd\x11" + bytes(range(8)) + self.records[0x0063][0x02:0x11]
                return self._ch
            if req[:4] == b"\x2e\xfd\x11\x04":
                self.sl_level = 7
                return b"\x6e\xfd\x11"
            if req == b"\x2e\xfd\x11\x01":
                return bytes([0x6E, 0xFD, 0x11, self.sl_level])
            if req[:4] == b"\x2e\xfd\x11\x0a":
                idx = req[4]
                r63, r64 = self.records[0x0063], self.records[0x0064]
                sub = {1: r63[0x16:0x2A], 2: r63[0x2A:0x3E], 3: r63[0x3E:0x52], 4: r63[0x76:0x7E], 5: r64[0x02:0x16], 6: r64[0x16:0x2A]}[idx]
                self.ram_staging[: len(sub)] = sub
                return b"\x6e\xfd\x11"
            if req == b"\x2e\xfd\x11\x06":
                sub = self.records[0x0063][0x52:0x76]
                self.ram_staging[: len(sub)] = sub
                return b"\x6e\xfd\x11"
            if req == b"\x2e\xfd\xe3":
                self.fde3_calls += 1
                r63 = bytearray(self.records[0x0063])
                r63[0x02:0x3E] = b"\xff" * 60
                r63[0x76:0x7E] = b"\xff" * 8
                self.records[0x0063] = bytes(r63)
                for eid in (0x0065, 0x0066, 0x0067, 0x0068, 0x0069, 0x006A):
                    nlen = KOMBI_NVM_STAGED_EEL_MAP[eid][1]
                    rm = bytearray(self.records[eid])
                    rm[2 : 2 + nlen] = b"\x00" * nlen
                    self.records[eid] = bytes(rm)
                r6b = bytearray(self.records[0x006B])
                r6b[0x12:0x32] = b"\x00" * 32
                self.records[0x006B] = bytes(r6b)
                self.ram_immo_mode = 0x00
                return b"\x6e\xfd\xe3"
            if req[:3] == b"\x2e\xfd\x3a" and len(req) == 5:
                blk = int.from_bytes(req[3:5], "big")
                self.reloaded_blocks.append(blk)
                if blk >= 0x0053:
                    # Exact real hardware failure on SW 0570: corrupted `6E 00 00 01` followed by cluster reset!
                    self.crashed = True
                    return b"\x6e\x00\x00\x01"
                if blk in self.nvm_map:
                    eid, nlen = self.nvm_map[blk]
                    # Faithful non-wiping staging buffer (leaves tail bytes from previous reloads intact!)
                    self.ram_staging[:nlen] = self.records[eid][2 : 2 + nlen]
                    if eid == 0x0068:
                        self.ram_immo_mode = self.records[0x0068][0x4B]
                return b"\x6e\xfd\x3a\x01"
            if req[:2] == b"\x23\x44":
                addr, sz = struct.unpack(">II", req[2:10])
                if desc_tbl_addr <= addr and addr + sz <= desc_tbl_addr + len(eel_ids_0570) * 4:
                    tbl = b"".join(struct.pack("<HH", eid, esz) for eid, esz in sorted(eel_ids_0570.items()))
                    off = addr - desc_tbl_addr
                    return b"\x63" + tbl[off : off + sz]
                if staging_0570 <= addr < staging_0570 + len(self.ram_staging):
                    off = addr - staging_0570
                    return b"\x63" + bytes(self.ram_staging[off : off + sz])
                if addr == phys_tbl_0570:
                    return b"\x63" + (b"\x20\x00" * (sz // 2))
                if addr == 0x02000000:
                    if self.ram_immo_mode != 0:
                        raise UdsNegativeResponse(0x23, 0x33, b"\x7f\x23\x33")
                    return b"\x63" + (b"\x00" * sz)
                if 0xFEDC0000 <= addr < 0xFEE00000:
                    # Derived ram_immo_mode_addr for phys_tbl=0xFEDC7884, eel66=17:
                    # secdata_base = 0xFEDC7884 + 0x268 + 0x2C = 0xFEDC7B18, ram_immo = +0x20F = 0xFEDC7D27
                    if addr == 0xFEDC7D27 and sz == 1:
                        return bytes([0x63, self.ram_immo_mode])
                    return b"\x63" + (b"\x00" * sz)
                if (addr >> 16) == 0xEF00:
                    if 0xEF006300 <= addr <= 0xEF007001 and self.ram_immo_mode != 0:
                        raise UdsNegativeResponse(0x23, 0x33, b"\x7f\x23\x33")
                    blk = (addr >> 8) & 0xFF
                    off = addr & 0xFF
                    return b"\x63" + self.records[blk][off : off + sz]
            if req[:2] == b"\x3d\x44":
                addr, sz = struct.unpack(">II", req[2:10])
                payload = req[10 : 10 + sz]
                if (addr >> 16) == 0xEF00:
                    if 0xEF006000 <= addr <= 0xEF0070FF and self.ram_immo_mode != 0:
                        raise UdsNegativeResponse(0x3D, 0x33, b"\x7f\x3d\x33")
                    blk = (addr >> 8) & 0xFF
                    off = addr & 0xFF
                    rm = bytearray(self.records[blk])
                    rm[off : off + sz] = payload
                    self.records[blk] = bytes(rm)
                    return b"\x7d" + req[1:10]
                return b"\x7d" + req[1:10]
            raise UdsNegativeResponse(req[0], 0x11, b"\x7f")

    # 1) Full read with F190 VIN available
    link = _Fake0570Link(expose_f190=True)
    prof = _get_link_kombi_profile(link)  # type: ignore[arg-type]
    prof["ram_staging_addr"] = staging_0570
    prof["ram_sl7_key_addr"] = staging_0570 + 0x28
    prof["auto_discovered_ram"] = True
    link._kombi_fd11_id_15b = fd11_id
    link._kombi_sl7_key = sl7_key

    df_0570, logical_0570, meta_0570 = kombi_read_all_eel_in_session(link)  # type: ignore[arg-type]
    assert link.crashed is False
    assert all(blk <= 0x0052 for blk in link.reloaded_blocks)
    assert meta_0570["eel_blocks_read"] == 112
    assert meta_0570["nvm_block_delta"] == -2
    assert prof["nvm_block_delta"] == -2
    assert prof["nvm_block_immo"] == 0x004B
    assert is_kombi_dflash(df_0570) is True
    assert is_kombi_dflash(logical_0570) is True
    an_0570 = analyze_kombi_dflash(df_0570)
    assert an_0570["metadata"]["vin"] == vin_0570
    assert an_0570["metadata"]["part_number"] == "8V0920860"
    assert an_0570["metadata"]["sw_version_eel"] == "0570"

    # 2) Full read WITHOUT F190 VIN (must still discover delta=-2 via structural signature 05041432 + plausible VIN)
    link_novin = _Fake0570Link(expose_f190=False)
    p_nv = _get_link_kombi_profile(link_novin)  # type: ignore[arg-type]
    p_nv["ram_staging_addr"] = staging_0570
    p_nv["ram_sl7_key_addr"] = staging_0570 + 0x28
    p_nv["auto_discovered_ram"] = True
    link_novin._kombi_fd11_id_15b = fd11_id
    link_novin._kombi_sl7_key = sl7_key
    df_nv, _, meta_nv = kombi_read_all_eel_in_session(link_novin)  # type: ignore[arg-type]
    assert link_novin.crashed is False
    assert meta_nv["nvm_block_delta"] == -2
    assert analyze_kombi_dflash(df_nv)["metadata"]["vin"] == vin_0570

    # 3) Write on SW 0570 must apply nvm_block_delta=-2 consistently to all 2E FD 3A reloads and NEVER hit >= 0x0053!
    edited_0570 = apply_kombi_dflash_edits(df_0570, vin="WAUZZZ8V100000002")

    @contextlib.contextmanager
    def _fake_session(*_a: Any, **_kw: Any) -> Any:
        yield link

    monkeypatch.setattr(can_kombi_mod, "_managed_kombi_session", _fake_session)
    w_rep = can_kombi_write_dflash(
        "MOCK",
        edited_0570,
        base_dflash=df_0570,
        session_dir=tmp_path / "sw0570_write",
        wake_seconds=0.0,
        reset_after=False,
    )
    assert w_rep["ok"] is True
    assert link.crashed is False
    assert all(blk <= 0x0052 for blk in link.reloaded_blocks)
    assert 0x004B in link.reloaded_blocks
    assert w_rep["secrets"]["metadata"]["vin"] == "WAUZZZ8V100000002"

    # 4) Regression: editing coding on a 41-byte SW 0570 EEL 0x0030 record with non-zero trailing bytes [39:41]
    #    must preserve those trailing data bytes (must NOT overwrite them with CRC-16!).
    from contitool.core.kombi import eel_read_record_any, kombi_eel_layout

    recs_0570_tail = {k: bytes(v) for k, v in recs_0570.items()}
    r30_tail = bytearray(recs_0570_tail[0x0030])
    assert len(r30_tail) == 41
    r30_tail[39:41] = bytes.fromhex("a55a")
    recs_0570_tail[0x0030] = bytes(r30_tail)
    df_0570_tail = build_kombi_eel_dflash(recs_0570_tail)
    new_coding_hex = "11223344556677889900aabbccddeeff00112233"
    df_0570_coded = apply_kombi_dflash_edits(df_0570_tail, coding_hex=new_coding_hex)
    r30_after, _ = eel_read_record_any(kombi_eel_layout(df_0570_coded), df_0570_coded, 0x0030)
    assert len(r30_after) == 41
    assert r30_after[11:31] == bytes.fromhex(new_coding_hex)
    assert r30_after[39:41] == bytes.fromhex("a55a")


def test_kombi_nvm_reload_block_aborts_without_retry_on_corrupted_6e_reply() -> None:
    """Guard against corrupted out-of-bounds `6E != 6E FD 3A` (e.g. `6E 00 00 01`): must NEVER retry."""

    class _Corrupt6ELink:
        def __init__(self) -> None:
            self.calls = 0

        def request_uds(self, req: bytes, expected_first_byte: int | None = None, *, timeout: float = 2.0) -> bytes:  # noqa: ARG002
            self.calls += 1
            return b"\x6e\x00\x00\x01"

    lnk1 = _Corrupt6ELink()
    assert kombi_nvm_reload_block(lnk1, 0x0053, retries=5, strict=False) is False  # type: ignore[arg-type]
    assert lnk1.calls == 1

    lnk2 = _Corrupt6ELink()
    with pytest.raises(RuntimeError, match="6E000001"):
        kombi_nvm_reload_block(lnk2, 0x0053, retries=5, strict=True)  # type: ignore[arg-type]
    assert lnk2.calls == 1


# ───────────────────────── Issues #150 (3V0920711C SW 2501) & #138 (565920740B SW 2501) ─────────────────────────


@pytest.mark.parametrize(
    ("pn", "sw", "lang", "expected_unit_sub", "expected_hint_sub"),
    [
        ("3V0920711C", "2501", "en", "3V0920711C (SW 2501)", "FRF"),
        ("565920740B", "2501", "ru", "565920740B (ПО 2501)", "FRF"),
    ],
)
def test_issues_150_138_sw2501_fail_fast_and_accurate_unit_label(
    pn: str,
    sw: str,
    lang: str,
    expected_unit_sub: str,
    expected_hint_sub: str,
) -> None:
    """Issues #150 & #138: SW 2501 rejects all UDS 0x23 RAM reads after SA1 with 7F 23 33.
    Scanner must fail fast (not ~1,300..3,000 requests) and report the ACTUAL connected cluster, not 5NA920740B."""
    prev_lang = get_lang()
    set_lang(lang)
    try:

        class _Sw2501Locked23Link:
            def __init__(self) -> None:
                self.via_gateway = False
                self.level8_active = False
                self.reads_23 = 0
                self.seed = 0xF9F9CF0F

            def request_uds(self, req: bytes, expected_first_byte: int | None = None, *, timeout: float = 2.0) -> bytes:  # noqa: ARG002
                if req == b"\x22\xf1\x87":
                    return b"\x62\xf1\x87" + pn.encode("ascii").ljust(12, b" ")
                if req == b"\x22\xf1\x89":
                    return b"\x62\xf1\x89" + sw.encode("ascii")
                if req in (b"\x10\x60", b"\x10\x4f"):
                    return b"\x50" + req[1:2] + b"\x00\x32\x00\xc8"
                if req == b"\x2e\xfd\x11\x0e":
                    return b"\x6e\xfd\x11\x00\x00\x00"
                if req[:4] == b"\x2e\xfd\x11\x03":
                    return b"\x6e\xfd\x11" + bytes(range(8)) + bytes.fromhex("100000000000000000000000000004")
                if req[:4] == b"\x2e\xfd\x11\x04":
                    return b"\x6e\xfd\x11"
                if req == b"\x2e\xfd\x11\x08\x00":
                    raise UdsNegativeResponse(0x2E, 0x33, b"\x7f\x2e\x33")
                if req == b"\x27\x03":
                    return b"\x67\x03" + self.seed.to_bytes(4, "big")
                if req[:2] == b"\x27\x04":
                    got = int.from_bytes(req[2:6], "big")
                    if got != ((self.seed + KOMBI_SA1_DELTA) & 0xFFFFFFFF):
                        raise UdsNegativeResponse(0x27, 0x35, b"\x7f\x27\x35")
                    return b"\x67\x04"
                if req[:1] == b"\x23":
                    self.reads_23 += 1
                    raise UdsNegativeResponse(0x23, 0x33, b"\x7f\x23\x33")
                raise UdsNegativeResponse(req[0], 0x11, b"\x7f")

        link = _Sw2501Locked23Link()
        with pytest.raises(RuntimeError) as exc_info:
            kombi_extract_sl7_key(link, s3_wait_s=0.0, ecu_reset_wait_s=0.0)  # type: ignore[arg-type]

        msg = str(exc_info.value)
        assert "NRC 0x33" in msg
        assert expected_unit_sub in msg
        assert "5NA920740B" not in msg
        assert "SW 0310" not in msg
        assert expected_hint_sub in msg
        assert "manually" not in msg.lower()
        assert "вручную" not in msg.lower()
        # Fail-fast: 1 initial + remaining known staging addrs + 8 sequential + 2 sanity = ~18 reads (far below 1300+)
        assert link.reads_23 <= len(KOMBI_KNOWN_SL7_KEY_ADDRS) + 12
    finally:
        set_lang(prev_lang)


def test_kombi_ensure_sl7_reused_session_checks_sl7_record_bool_not_tuple_truthiness() -> None:
    """Regression: `_is_valid_kombi_sl7_record` returns a 4-tuple, so callers must check `[0]`,
    otherwise an invalid staging address (e.g. 0xFEDD5508 holding zeros) stops probing KOMBI_KNOWN_STAGING_ADDRS."""
    real_stg = 0xFEDD46A8
    sl7_key = bytes.fromhex("2132435465768798a9bacbdcedfe0f10")
    fd11_id = bytes.fromhex("100000000000000000000000000002")
    sl7_rec = _pack_crc32(sl7_key)
    id_rec = _pack_crc32(fd11_id + b"\xff")

    class _ReusedSl7Link:
        def __init__(self) -> None:
            self.via_gateway = False
            self.level8_active = True
            self.staged = b"\x00" * 20

        def start_keepalive(self, _s: float = 0.0) -> None:
            return None

        def request_uds(self, req: bytes, expected_first_byte: int | None = None, *, timeout: float = 2.0) -> bytes:  # noqa: ARG002
            if req == b"\x10\x60":
                return b"\x50\x60\x00\x32\x00\xc8"
            if req == b"\x2e\xfd\x11\x01":
                return b"\x6e\xfd\x11\x07"
            if req == b"\x22\xf1\x87":
                return b"\x62\xf1\x875G1920658   "
            if req == b"\x22\xf1\x89":
                return b"\x62\xf1\x894270"
            if req == b"\x2e\xfd\x11\x0a\x02":
                self.staged = sl7_rec
                return b"\x6e\xfd\x11"
            if req == b"\x2e\xfd\x11\x08\x00":
                self.staged = id_rec
                return b"\x6e\xfd\x11"
            if req[:2] == b"\x23\x44":
                addr, sz = struct.unpack(">II", req[2:10])
                if addr == real_stg:
                    return b"\x63" + self.staged[:sz]
                return b"\x63" + (b"\x00" * sz)
            raise UdsNegativeResponse(req[0], 0x11, b"\x7f")

    link = _ReusedSl7Link()
    res = kombi_ensure_sl7(link, wake_seconds=0.0)  # type: ignore[arg-type]
    assert res["reused_session"] is True
    assert res["sl7_key_hex"] == sl7_key.hex()
    assert res["fd11_identifier"] == fd11_id.hex()
    assert _get_link_kombi_profile(link)["ram_staging_addr"] == real_stg  # type: ignore[arg-type]


# ───────────────────────── Issue #192 (5E0920951 SW 4270 / FD11 timer) ─────────────────────────


def test_issue_192_5e0920951_sw4270_default_sa1_delta_single_staging_and_stepped_fd11_timer(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Issue #192: 5E0920951 SW 4270 uses SA1 +0x4E87, NvM staging @ 0xFEDD46A8, default level 0x02,
    and stepped FD11 timer (10 s after 1 failed 04 -> 60 s after 2 failed 04, returning 6E FD 11 FF*23 while locked).
    Using +0x4E87 by default for SW 4270/4291 avoids the initial 7F 27 35 + S3 timeout and double staging."""
    assert get_kombi_sw_profile("4270")["sa1_delta"] == KOMBI_2220_SA1_DELTA
    assert get_kombi_sw_profile("4291")["sa1_delta"] == KOMBI_2220_SA1_DELTA
    assert get_kombi_sw_profile("0310")["sa1_delta"] == KOMBI_SA1_DELTA
    assert get_kombi_sw_profile("9999")["sa1_delta"] == KOMBI_SA1_DELTA

    monkeypatch.setattr(can_kombi_mod, "_sleep_cancelable", lambda _s, reporter=None: None)

    staging_addr = 0xFEDD46A8
    sl7_addr = staging_addr + 0x28
    fd11_id = bytes.fromhex("100e100606003f0000000000000192")
    sl6_key = bytes.fromhex("123456789abcdef0123456789abcdef0")
    sl7_key = bytes.fromhex("a2b3c4d5e6f708192a3b4c5d6e7f8091")
    staged_blob = _pack_crc32(fd11_id + b"\xff") + _pack_crc32(sl6_key) + _pack_crc32(sl7_key)

    class _Sw4270Issue192Link:
        def __init__(self) -> None:
            self.via_gateway = False
            self.level8_active = False
            self.sl_level = 2  # Default unauthenticated level observed in Issue #192 (6E FD 11 02)
            self.sa1_locked_timer = True  # Initial 7F 27 37 cleared directly via 27 04 000062EF
            self.sa1_unlocked = False
            self.seed = 0x5B2E66F5
            self.fd11_ticks = 0
            self.failed_fd11_04_count = 0
            self.sa1_wrong_key_attempts = 0
            self.locked_placeholder_challenges = 0
            self.last_ch = b""
            self.last_t16 = b""
            self.last_t8 = b""
            self.last_level = 7
            self.staged = False

        def start_keepalive(self, _s: float = 0.0) -> None:
            return None

        def request_uds(self, req: bytes, expected_first_byte: int | None = None, *, timeout: float = 2.0) -> bytes:  # noqa: ARG002
            if req == b"\x22\xf1\x87":
                return b"\x62\xf1\x875E0920951   "
            if req == b"\x22\xf1\x89":
                return b"\x62\xf1\x894270"
            if req in (b"\x10\x60", b"\x10\x4f", b"\x10\x03"):
                self.sa1_unlocked = False
                return bytes([0x50, req[1], 0x00, 0x32, 0x00, 0xC8])
            if req == b"\x3e\x00":
                return b"\x7e\x00"
            if req == b"\x2e\xfd\x11\x01":
                return bytes([0x6E, 0xFD, 0x11, self.sl_level])
            if req == b"\x2e\xfd\x11\x0e":
                if self.fd11_ticks > 0:
                    cur = self.fd11_ticks
                    self.fd11_ticks = max(0, self.fd11_ticks - 250)
                    return b"\x6e\xfd\x11\x01" + cur.to_bytes(2, "big")
                return b"\x6e\xfd\x11\x00\x00\x00"
            if req[:4] == b"\x2e\xfd\x11\x03" and len(req) == 29:
                if self.fd11_ticks > 0:
                    self.locked_placeholder_challenges += 1
                    return b"\x6e\xfd\x11" + (b"\xff" * 23)
                self.last_t16 = req[4:20]
                self.last_t8 = req[20:28]
                self.last_level = req[28]
                self.last_ch = b"\x6e\xfd\x11" + bytes(range(1, 9)) + fd11_id
                return self.last_ch
            if req[:4] == b"\x2e\xfd\x11\x04" and len(req) == 36:
                self.staged = True
                exp = (
                    build_fd11_proof(self.last_ch, sl7_key, t16=self.last_t16, t8=self.last_t8)
                    if len(self.last_ch) == 26
                    else b""
                )
                if req[4:36] == exp and self.fd11_ticks == 0:
                    self.sl_level = self.last_level
                else:
                    self.failed_fd11_04_count += 1
                    self.fd11_ticks = 1000 if self.failed_fd11_04_count == 1 else 6000
                return b"\x6e\xfd\x11"
            if req == b"\x2e\xfd\x11\x08\x00":
                return b"\x6e\xfd\x11"
            if req == b"\x27\x03":
                if self.sa1_locked_timer:
                    raise UdsNegativeResponse(0x27, 0x37, b"\x7f\x27\x37")
                return b"\x67\x03" + self.seed.to_bytes(4, "big")
            if req[:2] == b"\x27\x04" and len(req) == 6:
                got = int.from_bytes(req[2:6], "big")
                if self.sa1_locked_timer:
                    if got == 0x000062EF:
                        self.sa1_locked_timer = False
                        return b"\x67\x04"
                    raise UdsNegativeResponse(0x27, 0x24, b"\x7f\x27\x24")
                if got == ((self.seed + KOMBI_2220_SA1_DELTA) & 0xFFFFFFFF):
                    self.sa1_unlocked = True
                    return b"\x67\x04"
                self.sa1_wrong_key_attempts += 1
                self.sa1_locked_timer = True
                raise UdsNegativeResponse(0x27, 0x35, b"\x7f\x27\x35")
            if req[:2] == b"\x23\x44":
                addr, sz = struct.unpack(">II", req[2:10])
                if not self.sa1_unlocked:
                    raise UdsNegativeResponse(0x23, 0x33, b"\x7f\x23\x33")
                out = bytearray(sz)
                if self.staged:
                    for i in range(sz):
                        cur = addr + i
                        if staging_addr <= cur < staging_addr + len(staged_blob):
                            out[i] = staged_blob[cur - staging_addr]
                return b"\x63" + bytes(out)
            raise UdsNegativeResponse(req[0], 0x11, b"\x7f")

    link = _Sw4270Issue192Link()
    res = kombi_ensure_sl7(link, wake_seconds=0.0)  # type: ignore[arg-type]
    assert res["supplier_level"] == 7
    assert res["fd11_identifier"] == fd11_id.hex()
    assert res["key_hex"] == sl7_key.hex()
    assert res["staging_addr"] == f"0x{sl7_addr:08X}"
    assert link.sl_level == 7
    assert link.sa1_wrong_key_attempts == 0
    assert link.failed_fd11_04_count == 1
    assert link.locked_placeholder_challenges == 0


@pytest.mark.parametrize("wipe_ram_on_s3", [False, True])
def test_issue_192_s3_timeout_defers_restage_and_falls_back_if_ram_cleared(
    wipe_ram_on_s3: bool,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """When SA1 fallback triggers an S3 timeout (not 11 02 reset), check RAM before running a 2nd staging
    so we do not escalate the FD11 penalty timer from 10 s to 60 s; still restage once if RAM was cleared."""
    monkeypatch.setattr(can_kombi_mod, "_sleep_cancelable", lambda _s, reporter=None: None)

    staging_addr = 0xFEDD46A8
    sl7_addr = staging_addr + 0x28
    fd11_id = bytes.fromhex("100e100606003f0000000000000193")
    sl7_key = bytes.fromhex("112233445566778899aabbccddeeff22")
    sl7_rec = _pack_crc32(sl7_key)

    class _UnknownSwS3Link:
        def __init__(self) -> None:
            self.stage_04_count = 0
            self.staged = False
            self.sa1_unlocked = False
            self.sa1_locked_timer = False
            self.lockout_seed = 0
            self.seed = 0x12345678

        def request_uds(self, req: bytes, expected_first_byte: int | None = None, *, timeout: float = 2.0) -> bytes:  # noqa: ARG002
            if req == b"\x22\xf1\x87":
                return b"\x62\xf1\x875E0920999   "
            if req == b"\x22\xf1\x89":
                return b"\x62\xf1\x894299"  # Unlisted SW -> defaults to +0xB80B, actual cluster wants +0x4E87
            if req in (b"\x10\x60", b"\x10\x4f"):
                self.sa1_unlocked = False
                return bytes([0x50, req[1], 0x00, 0x32, 0x00, 0xC8])
            if req == b"\x3e\x00":
                return b"\x7e\x00"
            if req == b"\x2e\xfd\x11\x0e":
                return b"\x6e\xfd\x11\x00\x00\x00"
            if req[:4] == b"\x2e\xfd\x11\x03":
                return b"\x6e\xfd\x11" + bytes(range(8)) + fd11_id
            if req[:4] == b"\x2e\xfd\x11\x04":
                self.stage_04_count += 1
                self.staged = True
                return b"\x6e\xfd\x11"
            if req == b"\x2e\xfd\x11\x08\x00":
                return b"\x6e\xfd\x11"
            if req == b"\x27\x03":
                if self.sa1_locked_timer:
                    raise UdsNegativeResponse(0x27, 0x37, b"\x7f\x27\x37")
                return b"\x67\x03" + self.seed.to_bytes(4, "big")
            if req[:2] == b"\x27\x04" and len(req) == 6:
                got = int.from_bytes(req[2:6], "big")
                if self.sa1_locked_timer:
                    if got == ((self.lockout_seed + 0x62EF) & 0xFFFFFFFF):
                        self.sa1_locked_timer = False
                        return b"\x67\x04"
                    # First reset attempt fails with 7F 27 24; S3 timeout zeroes lockout_seed (and optionally wipes RAM)
                    self.lockout_seed = 0
                    if wipe_ram_on_s3:
                        self.staged = False
                    raise UdsNegativeResponse(0x27, 0x24, b"\x7f\x27\x24")
                if got == ((self.seed + KOMBI_2220_SA1_DELTA) & 0xFFFFFFFF):
                    self.sa1_unlocked = True
                    return b"\x67\x04"
                self.sa1_locked_timer = True
                self.lockout_seed = self.seed
                raise UdsNegativeResponse(0x27, 0x35, b"\x7f\x27\x35")
            if req[:2] == b"\x23\x44":
                addr, sz = struct.unpack(">II", req[2:10])
                if not self.sa1_unlocked:
                    raise UdsNegativeResponse(0x23, 0x33, b"\x7f\x23\x33")
                out = bytearray(sz)
                if self.staged:
                    for i in range(sz):
                        cur = addr + i
                        if sl7_addr <= cur < sl7_addr + len(sl7_rec):
                            out[i] = sl7_rec[cur - sl7_addr]
                return b"\x63" + bytes(out)
            raise UdsNegativeResponse(req[0], 0x11, b"\x7f")

    link = _UnknownSwS3Link()
    k16, meta = kombi_extract_sl7_key(link, s3_wait_s=0.0, ecu_reset_wait_s=0.0)  # type: ignore[arg-type]
    assert k16 == sl7_key
    assert meta["sa1_delay_timer_reset"]["stage"] == "s3_timeout"
    assert meta["sa1_delay_timer_reset"]["needs_restage"] is True
    assert link.stage_04_count == (2 if wipe_ram_on_s3 else 1)


def test_issue_192_preexisting_active_fd11_timer_reuses_staged_ram_without_duplicate_staging() -> None:
    """When `2E FD 11 0E` already reports an active FD11 timer (`st[3] != 0x00`), check RAM first so we
    reuse the already-staged SL 7 key without issuing another failed `2E FD 11 03/04` cycle."""
    sl7_addr = 0xFEDD46D0
    sl7_key = bytes.fromhex("33445566778899aabbccddeeff001122")
    sl7_rec = _pack_crc32(sl7_key)

    class _ActiveTimerLink:
        def __init__(self) -> None:
            self.fd11_03_count = 0
            self.fd11_04_count = 0
            self.sa1_unlocked = False
            self.seed = 0x22334455

        def request_uds(self, req: bytes, expected_first_byte: int | None = None, *, timeout: float = 2.0) -> bytes:  # noqa: ARG002
            if req == b"\x22\xf1\x87":
                return b"\x62\xf1\x875E0920951   "
            if req == b"\x22\xf1\x89":
                return b"\x62\xf1\x894270"
            if req in (b"\x10\x60", b"\x10\x4f"):
                self.sa1_unlocked = False
                return bytes([0x50, req[1], 0x00, 0x32, 0x00, 0xC8])
            if req == b"\x2e\xfd\x11\x0e":
                return b"\x6e\xfd\x11\x01\x17\x38"  # Active 59.44 s FD11 timer
            if req[:4] == b"\x2e\xfd\x11\x03":
                self.fd11_03_count += 1
                return b"\x6e\xfd\x11" + (b"\xff" * 23)
            if req[:4] == b"\x2e\xfd\x11\x04":
                self.fd11_04_count += 1
                return b"\x6e\xfd\x11"
            if req == b"\x27\x03":
                return b"\x67\x03" + self.seed.to_bytes(4, "big")
            if req[:2] == b"\x27\x04" and len(req) == 6:
                got = int.from_bytes(req[2:6], "big")
                if got == ((self.seed + KOMBI_2220_SA1_DELTA) & 0xFFFFFFFF):
                    self.sa1_unlocked = True
                    return b"\x67\x04"
                raise UdsNegativeResponse(0x27, 0x35, b"\x7f\x27\x35")
            if req[:2] == b"\x23\x44":
                addr, sz = struct.unpack(">II", req[2:10])
                if not self.sa1_unlocked:
                    raise UdsNegativeResponse(0x23, 0x33, b"\x7f\x23\x33")
                if addr == sl7_addr and sz == 20:
                    return b"\x63" + sl7_rec
                return b"\x63" + (b"\x00" * sz)
            raise UdsNegativeResponse(req[0], 0x11, b"\x7f")

    link = _ActiveTimerLink()
    k16, meta = kombi_extract_sl7_key(link, s3_wait_s=0.0, ecu_reset_wait_s=0.0)  # type: ignore[arg-type]
    assert k16 == sl7_key
    assert meta["staging_addr"] == f"0x{sl7_addr:08X}"
    assert link.fd11_03_count == 0
    assert link.fd11_04_count == 0


def test_issue_192_wait_fd11_timer_waits_past_35s_and_raises_on_timeout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """`_wait_fd11_timer_ready` must wait through a full 60 s stepped timer (past the old 35 s cap)
    and must raise a bilingual RuntimeError (never silently return) if `st[3] != 0x00` persists."""
    clock = {"t": 100.0}

    def _fake_sleep(seconds: float, reporter: Any = None) -> None:  # noqa: ARG001
        clock["t"] += float(seconds)

    monkeypatch.setattr(can_kombi_mod.time, "monotonic", lambda: clock["t"])
    monkeypatch.setattr(can_kombi_mod, "_sleep_cancelable", _fake_sleep)

    # Part A: 60 s stepped timer (6000 ticks @ 100 ticks/s) expires at t=60 s -> succeeds under default 180 s timeout
    class _SixtySecTimerLink:
        def __init__(self) -> None:
            self.start = clock["t"]
            self.polls = 0

        def request_uds(self, req: bytes, expected_first_byte: int | None = None, *, timeout: float = 2.0) -> bytes:  # noqa: ARG002
            assert req == b"\x2e\xfd\x11\x0e"
            self.polls += 1
            rem_s = max(0.0, 60.0 - (clock["t"] - self.start))
            ticks = int(round(rem_s * 100.0))
            if ticks <= 0:
                return b"\x6e\xfd\x11\x00\x00\x00"
            return b"\x6e\xfd\x11\x01" + ticks.to_bytes(2, "big")

    timer_link = _SixtySecTimerLink()
    _wait_fd11_timer_ready(timer_link, poll_interval_s=5.0)  # type: ignore[arg-type]
    assert clock["t"] - timer_link.start >= 60.0
    assert timer_link.polls >= 13

    # Part B: timer still active at deadline -> raises clear bilingual error (never falls through silently)
    class _StuckTimerLink:
        def request_uds(self, req: bytes, expected_first_byte: int | None = None, *, timeout: float = 2.0) -> bytes:  # noqa: ARG002
            assert req == b"\x2e\xfd\x11\x0e"
            return b"\x6e\xfd\x11\x01\x09\x9f"

    prev_lang = get_lang()
    try:
        for lang, expected_sub in (("ru", "Таймер блокировки FD11"), ("en", "FD11 delay timer")):
            set_lang(lang)
            with pytest.raises(RuntimeError) as exc_info:
                _wait_fd11_timer_ready(_StuckTimerLink(), max_wait_s=2.0, poll_interval_s=1.0)  # type: ignore[arg-type]
            msg = str(exc_info.value)
            assert expected_sub in msg
            assert "6EFD1101099F" in msg
    finally:
        set_lang(prev_lang)


def test_issue_192_authenticate_fd11_rejects_locked_ff23_placeholder(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """`kombi_authenticate_fd11` and `_authenticate_fd11_from_saved_sessions` must detect `6E FD 11 FF*23` / `00*23`
    locked placeholders, retry after waiting for the FD11 timer, and never send `2E FD 11 04` over `FF*23`."""
    assert _is_locked_fd11_challenge(b"\x6e\xfd\x11" + b"\xff" * 23) is True
    assert _is_locked_fd11_challenge(b"\x6e\xfd\x11" + b"\x00" * 23) is True
    assert _is_locked_fd11_challenge(b"\x6e\xfd\x11" + bytes(range(23))) is False

    monkeypatch.setattr(can_kombi_mod, "_sleep_cancelable", lambda _s, reporter=None: None)
    sl7_key = bytes.fromhex("5566778899aabbccddeeff0011223344")
    fd11_id = bytes.fromhex("100e100606003f0000000000000194")

    # Part A: 1st 2E FD 11 03 returns locked FF*23 placeholder, 2nd returns real challenge -> succeeds cleanly
    class _TransientLockedChallengeLink:
        def __init__(self) -> None:
            self.level8_active = False
            self.calls_03 = 0
            self.calls_04 = 0
            self.last_ch = b""
            self.last_t16 = b""
            self.last_t8 = b""
            self.sl_level = 2

        def request_uds(self, req: bytes, expected_first_byte: int | None = None, *, timeout: float = 2.0) -> bytes:  # noqa: ARG002
            if req == b"\x10\x60":
                return b"\x50\x60\x00\x32\x00\xc8"
            if req == b"\x2e\xfd\x11\x0e":
                return b"\x6e\xfd\x11\x00\x00\x00"
            if req[:4] == b"\x2e\xfd\x11\x03" and len(req) == 29:
                self.calls_03 += 1
                if self.calls_03 == 1:
                    return b"\x6e\xfd\x11" + (b"\xff" * 23)
                self.last_t16 = req[4:20]
                self.last_t8 = req[20:28]
                self.last_ch = b"\x6e\xfd\x11" + bytes(range(1, 9)) + fd11_id
                return self.last_ch
            if req[:4] == b"\x2e\xfd\x11\x04" and len(req) == 36:
                self.calls_04 += 1
                exp = build_fd11_proof(self.last_ch, sl7_key, t16=self.last_t16, t8=self.last_t8)
                if req[4:36] == exp:
                    self.sl_level = 7
                return b"\x6e\xfd\x11"
            if req == b"\x2e\xfd\x11\x01":
                return bytes([0x6E, 0xFD, 0x11, self.sl_level])
            if req == b"\x22\xf1\x87":
                return b"\x62\xf1\x875E0920951   "
            if req == b"\x22\xf1\x89":
                return b"\x62\xf1\x894270"
            raise UdsNegativeResponse(req[0], 0x11, b"\x7f")

    transient_link = _TransientLockedChallengeLink()
    ident = kombi_authenticate_fd11(transient_link, sl7_key, level=7)  # type: ignore[arg-type]
    assert ident == fd11_id.hex()
    assert transient_link.calls_03 == 2
    assert transient_link.calls_04 == 1

    # Part B: persistent FF*23 locked challenge -> raises clear error & NEVER sends 2E FD 11 04
    class _AlwaysLockedChallengeLink:
        def __init__(self) -> None:
            self.calls_04 = 0

        def request_uds(self, req: bytes, expected_first_byte: int | None = None, *, timeout: float = 2.0) -> bytes:  # noqa: ARG002
            if req == b"\x10\x60":
                return b"\x50\x60\x00\x32\x00\xc8"
            if req == b"\x2e\xfd\x11\x0e":
                return b"\x6e\xfd\x11\x00\x00\x00"
            if req[:4] == b"\x2e\xfd\x11\x03":
                return b"\x6e\xfd\x11" + (b"\xff" * 23)
            if req[:4] == b"\x2e\xfd\x11\x04":
                self.calls_04 += 1
                return b"\x6e\xfd\x11"
            raise UdsNegativeResponse(req[0], 0x11, b"\x7f")

    prev_lang = get_lang()
    try:
        for lang, expected_sub in (("ru", "Таймер блокировки FD11"), ("en", "FD11 delay timer")):
            set_lang(lang)
            locked_link = _AlwaysLockedChallengeLink()
            with pytest.raises(RuntimeError) as exc_info:
                kombi_authenticate_fd11(locked_link, sl7_key, level=7)  # type: ignore[arg-type]
            assert expected_sub in str(exc_info.value)
            assert "6EFD11" + ("FF" * 23) in str(exc_info.value)
            assert locked_link.calls_04 == 0
    finally:
        set_lang(prev_lang)

    saved_link = _AlwaysLockedChallengeLink()
    assert _authenticate_fd11_from_saved_sessions(saved_link) is None  # type: ignore[arg-type]
    assert saved_link.calls_04 == 0


# ───────────────────────── Issue #303 (5F0920861 SW 2210: KL15=OFF 2E FD E3 guard, fast-fail 7F 3D 10 & virgin 0x0063 recovery) ─────────────────────────


class _Issue303Kombi2210Link:
    """Firmware-faithful V850E2 5F0920861 SW 2210 (130 blocks, 8,321 B, nvm_block_delta=-1) + J533 0x710 mock."""

    def __init__(
        self,
        records: dict[int, bytes],
        *,
        via_gateway: bool = True,
        j533_1003_nrc: int | None = None,
        j533_u140500_status: int | None = None,
        eel_suspended_nrc10: bool = False,
    ) -> None:
        from contitool.core.kombi import (
            EEL_KOMBI_2210_IDS,
            KOMBI_2210_RAM_EEL_PHYS_TABLE_ADDR,
            KOMBI_2210_RAM_STAGING_ADDR,
            KOMBI_VIRGIN_ROM_FD11_ID,
            KOMBI_VIRGIN_ROM_SL6_KEY,
            KOMBI_VIRGIN_ROM_SL7_KEY,
            kombi_derive_secdata_addresses,
        )

        self.ecu_kind = "kombi"
        self.via_gateway = via_gateway
        self.level8_active = False
        self.records: dict[int, bytes] = dict(records)
        self.eel_ids = dict(EEL_KOMBI_2210_IDS)
        self.sec = kombi_derive_secdata_addresses(KOMBI_2210_RAM_EEL_PHYS_TABLE_ADDR, self.eel_ids)
        self.staging_addr = KOMBI_2210_RAM_STAGING_ADDR
        self.phys_table_addr = KOMBI_2210_RAM_EEL_PHYS_TABLE_ADDR
        self.ram_immo_addr = int(self.sec["ram_immo_mode_addr"])
        self.ram_fd11_state_addr = int(self.sec["ram_fd11_state_addr"])
        self.rom_virgin_id = KOMBI_VIRGIN_ROM_FD11_ID
        self.rom_virgin_sl6 = KOMBI_VIRGIN_ROM_SL6_KEY
        self.rom_virgin_sl7 = KOMBI_VIRGIN_ROM_SL7_KEY

        self.session = 0x01
        self.sl_level = 1
        self.sa1_unlocked = False
        self.seed = 0x1A2B3C4D
        self.ram_staging = bytearray(b"\xff" * 256)
        self.ram_immo_mode = self.records[0x0068][0x4B]
        # Boot FD11 state mirror (FUN_ram_00180e32): byte +4 == 0x5A ('Z') when personalized
        self.fd11_state_ram = bytearray(self.records[0x0065][2:14])
        self.last_ch = b""
        self.last_t16 = b""
        self.last_t8 = b""
        self.last_req_level = 7

        self.j533_1003_nrc = j533_1003_nrc
        self.j533_u140500_status = j533_u140500_status
        self.eel_suspended_nrc10 = eel_suspended_nrc10
        self.fde3_calls = 0
        self.writes_3d_ef00 = 0
        self.j533_queries: list[bytes] = []
        self.nvm_to_eel = {
            (nvm_id - 1): (eid, (self.eel_ids[eid] - 2) if eid != 0x0068 else 75)
            for eid, (nvm_id, _plen) in KOMBI_NVM_STAGED_EEL_MAP.items()
        }

    def save_can_log(self, _path: Path) -> None:
        return None

    def simulate_fde3_wipe(self, *, reboot_after: bool) -> None:
        """Apply exact V850E2 `2E FD E3` DataFlash wipe (`FUN_ram_000890ea` + stages 2..5) and optional reboot (`FUN_ram_00180e32`)."""
        r63 = bytearray(self.records[0x0063])
        r63[0x02:0x3E] = b"\xff" * 60
        r63[0x76:0x7E] = b"\xff" * 8
        self.records[0x0063] = bytes(r63)

        r65 = bytearray(self.records[0x0065])
        r65[2:7] = b"\xff" * 5  # FUN_ram_000890ea wipes first 5 payload bytes (including 'Z' @ +4), leaving tail intact
        self.records[0x0065] = bytes(r65)

        for eid in (0x0066, 0x0067, 0x0068, 0x0069, 0x006A):
            sz = self.eel_ids[eid]
            r_cur = bytearray(self.records[eid])
            plen = 75 if eid == 0x0068 else (sz - 2)
            r_cur[2 : 2 + plen] = b"\x00" * plen
            self.records[eid] = bytes(r_cur)

        r6b = bytearray(self.records[0x006B])
        r6b[0x12:0x32] = b"\x00" * 32
        self.records[0x006B] = bytes(r6b)

        self.ram_immo_mode = 0x00
        if reboot_after:
            self.session = 0x01
            self.sl_level = 1
            self.sa1_unlocked = False
            self.fd11_state_ram[:] = self.records[0x0065][2:14]

    def request_uds(self, req: bytes, expected_first_byte: int | None = None, *, timeout: float = 2.0) -> bytes:  # noqa: ARG002
        tx_id = getattr(self, "UDS_TX_ID", 0x714)
        if tx_id == 0x710:
            self.j533_queries.append(bytes(req))
            if req == b"\x10\x03":
                if self.j533_1003_nrc is not None:
                    raise UdsNegativeResponse(0x10, self.j533_1003_nrc, bytes([0x7F, 0x10, self.j533_1003_nrc]))
                return b"\x50\x03\x00\x32\x01\xf4"
            if req == b"\x19\x02\xff":
                body = bytearray(b"\x59\x02\xff")
                if self.j533_u140500_status is not None:
                    body.extend(bytes([0x00, 0x02, 0x01, self.j533_u140500_status & 0xFF]))
                return bytes(body)
            if req == b"\x3e\x00":
                return b"\x7e\x00"
            raise UdsNegativeResponse(req[0], 0x11, b"\x7f")

        resp = self._kombi_uds(req)
        if resp and resp[0] == 0x7F and len(resp) >= 3:
            raise UdsNegativeResponse(resp[1], resp[2], resp)
        if expected_first_byte is not None and (not resp or resp[0] != expected_first_byte):
            raise RuntimeError(f"Unexpected response: {resp.hex()}")
        return resp

    def _kombi_uds(self, req: bytes) -> bytes:
        if req == b"\x22\xf1\x87":
            return b"\x62\xf1\x875F0920861   "
        if req == b"\x22\xf1\x89":
            return b"\x62\xf1\x892210"
        if req == b"\x22\xf1\x90":
            return b"\x62\xf1\x90" + self.records[0x0068][0x17:0x28]
        if req == b"\x22\xfe\x30":
            # desc_table_addr=0x00015320, n_blocks=130, pad, phys_table_addr=0xFEDC8B0C
            return (
                b"\x62\xfe\x30"
                + (0x00015320).to_bytes(4, "big")
                + (130).to_bytes(2, "big")
                + (b"\x00" * 6)
                + self.phys_table_addr.to_bytes(4, "big")
                + b"\x00\x00"
            )
        if req == b"\x22\x22\x03":
            half_km = struct.unpack_from("<I", self.records[0x0060], 4)[0]
            return b"\x62\x22\x03" + int(half_km * 2).to_bytes(3, "big")
        if req == b"\x3e\x00":
            return b"\x7e\x00"
        if req == b"\x11\x02":
            self.session = 0x01
            self.sl_level = 1
            self.sa1_unlocked = False
            self.fd11_state_ram[:] = self.records[0x0065][2:14]
            self.ram_immo_mode = self.records[0x0068][0x4B]
            return b"\x51\x02"
        if req in (b"\x10\x01", b"\x10\x03", b"\x10\x4f", b"\x10\x60"):
            prev_sess = self.session
            self.session = req[1]
            self.sa1_unlocked = False
            if self.session != 0x60:
                self.sl_level = 1
            elif prev_sess != 0x60 and self.sl_level >= 7:
                self.sl_level = 1
            return bytes([0x50, req[1], 0x00, 0x32, 0x01, 0xF4])
        if req == b"\x27\x03":
            if self.session != 0x4F:
                return b"\x7f\x27\x7f"
            return b"\x67\x03" + self.seed.to_bytes(4, "big")
        if req[:2] == b"\x27\x04" and len(req) == 6:
            if self.session != 0x4F:
                return b"\x7f\x27\x7f"
            got = int.from_bytes(req[2:6], "big")
            if got != ((self.seed + KOMBI_2220_SA1_DELTA) & 0xFFFFFFFF):
                return b"\x7f\x27\x35"
            self.sa1_unlocked = True
            self.ram_staging[0:17] = b"\x00" * 17
            return b"\x67\x04"
        if req == b"\x2e\xfd\x11\x01":
            if self.session != 0x60:
                return b"\x7f\x2e\x7f"
            return bytes([0x6E, 0xFD, 0x11, self.sl_level])
        if req == b"\x2e\xfd\x11\x0e":
            if self.session != 0x60:
                return b"\x7f\x2e\x7f"
            return b"\x6e\xfd\x11\x00\x00\x00"
        if req[:4] == b"\x2e\xfd\x11\x03" and len(req) == 29:
            if self.session != 0x60:
                return b"\x7f\x2e\x7f"
            self.last_t16 = req[4:20]
            self.last_t8 = req[20:28]
            self.last_req_level = min(7, req[28])
            ch_8b = bytes.fromhex("1122334455667788")
            # Exact FUN_ram_00180f48 case 3: checks DAT_ram_fedc929d ('Z' @ fd11_state_ram[4])
            if self.fd11_state_ram[4] == ord("Z"):
                self.ram_staging[0:20] = self.records[0x0063][0x02:0x16]
                id_15b = self.records[0x0063][0x02:0x11]
            else:
                id_15b = self.rom_virgin_id
            self.last_ch = b"\x6e\xfd\x11" + ch_8b + id_15b
            return self.last_ch
        if req[:4] == b"\x2e\xfd\x11\x04" and len(req) == 36:
            if self.session != 0x60:
                return b"\x7f\x2e\x7f"
            # Exact FUN_ram_00180f48 case 4
            if self.fd11_state_ram[4] == ord("Z"):
                r63 = self.records[0x0063]
                self.ram_staging[0:60] = r63[0x02:0x3E]
                key_use = r63[0x2A:0x3A] if self.last_req_level == 7 else r63[0x16:0x26]
            else:
                key_use = self.rom_virgin_sl7 if self.last_req_level == 7 else self.rom_virgin_sl6
            exp = build_fd11_proof(self.last_ch, key_use, t16=self.last_t16, t8=self.last_t8)
            if req[4:36] == exp:
                self.sl_level = self.last_req_level
            return b"\x6e\xfd\x11"
        if req == b"\x2e\xfd\x11\x08\x00":
            return b"\x7f\x2e\x13"  # SW 2210/2220 case 8 expects 18 B write payload; case 10 idx 0 reads 0x0063+0x02
        if req[:4] == b"\x2e\xfd\x11\x0a" and len(req) == 5:
            if self.session != 0x60 or self.sl_level < 6:
                return b"\x7f\x2e\x33"
            idx = req[4]
            r63 = self.records[0x0063]
            r64 = self.records[0x0064]
            mapping = {
                0: r63[0x02:0x16],
                1: r63[0x16:0x2A],
                2: r63[0x2A:0x3E],
                3: r63[0x3E:0x52],
                4: r63[0x76:0x7E],
                5: r64[0x02:0x16],
                6: r64[0x16:0x2A],
            }
            sub = mapping[idx]
            self.ram_staging[: len(sub)] = sub
            crc_ok = 1 if (zlib.crc32(sub[:-4]) & 0xFFFFFFFF) == int.from_bytes(sub[-4:], "little") else 0
            if self.sl_level == 7:
                return bytes([0x6E, 0xFD, 0x11, crc_ok, len(sub) + 2]) + sub
            return bytes([0x6E, 0xFD, 0x11, crc_ok, 6]) + sub[-4:]
        if req == b"\x2e\xfd\x11\x06":
            if self.session != 0x60 or self.sl_level < 7:
                return b"\x7f\x2e\x33"
            sub = self.records[0x0063][0x52:0x76]
            self.ram_staging[: len(sub)] = sub
            return b"\x6e\xfd\x11" + sub
        if req == b"\x2e\xfd\xe3":
            if self.session != 0x60 or self.sl_level < 6:
                return b"\x7f\x2e\x33"
            self.fde3_calls += 1
            self.simulate_fde3_wipe(reboot_after=False)
            return b"\x6e\xfd\xe3"
        if req[:3] == b"\x2e\xfd\x3a" and len(req) == 5:
            if self.session != 0x60 or self.sl_level < 6:
                return b"\x7f\x2e\x33"
            nvm_blk = int.from_bytes(req[3:5], "big")
            if nvm_blk in self.nvm_to_eel:
                eid, plen = self.nvm_to_eel[nvm_blk]
                self.ram_staging[:plen] = self.records[eid][2 : 2 + plen]
                if eid == 0x0068:
                    self.ram_immo_mode = self.records[0x0068][0x4B]
            return b"\x6e\xfd\x3a\x01"
        if req[:2] == b"\x23\x44" and len(req) == 10:
            if self.session not in (0x4F, 0x60):
                return b"\x7f\x23\x7f"
            addr, sz = struct.unpack(">II", req[2:10])
            desc_tbl = b"".join(struct.pack("<HH", eid, esz) for eid, esz in sorted(self.eel_ids.items()))
            if 0x00015320 <= addr and addr + sz <= 0x00015320 + len(desc_tbl):
                off = addr - 0x00015320
                return b"\x63" + desc_tbl[off : off + sz]
            if addr == self.ram_immo_addr and sz == 1:
                if self.sl_level < 7:
                    return b"\x7f\x23\x33"
                return bytes([0x63, self.ram_immo_mode & 0xFF])
            if self.staging_addr <= addr < self.staging_addr + 256:
                if not self.sa1_unlocked and self.sl_level < 6:
                    return b"\x7f\x23\x33"
                off = addr - self.staging_addr
                return b"\x63" + bytes(self.ram_staging[off : off + sz])
            if addr == self.phys_table_addr:
                return b"\x63" + (b"\x20\x00" * (sz // 2))
            if (addr >> 16) == 0xEF00:
                if self.eel_suspended_nrc10:
                    self.session = 0x01
                    self.sl_level = 1
                    return b"\x7f\x23\x10"
                if 0xEF006300 <= addr <= 0xEF007001 and self.ram_immo_mode != 0 and self.sl_level < 8:
                    return b"\x7f\x23\x33"
                blk = (addr >> 8) & 0xFF
                off = addr & 0xFF
                return b"\x63" + bytes(self.records[blk][off : off + sz])
            return b"\x7f\x23\x31"
        if req[:2] == b"\x3d\x44" and len(req) > 10:
            if self.session != 0x60:
                return b"\x7f\x3d\x7f"
            addr, sz = struct.unpack(">II", req[2:10])
            payload = req[10:]
            if len(payload) != sz:
                return b"\x7f\x3d\x13"
            if (addr >> 16) == 0xEF00:
                self.writes_3d_ef00 += 1
                if self.eel_suspended_nrc10:
                    # Exact Vector Desc behavior after 13 x 0x78 (26 s): aborts with 7F 3D 10 and drops 10 60 -> 10 01
                    self.session = 0x01
                    self.sl_level = 1
                    return b"\x7f\x3d\x10"
                if self.ram_immo_mode != 0:
                    blk_chk = (addr >> 8) & 0xFF
                    if blk_chk in KOMBI_2220_WR_PRIVILEGED_EEL_IDS and self.sl_level < 8:
                        return b"\x7f\x3d\x33"
                if self.sl_level < 6:
                    return b"\x7f\x3d\x33"
                blk = (addr >> 8) & 0xFF
                off = addr & 0xFF
                rec_mut = bytearray(self.records[blk])
                rec_mut[off : off + sz] = payload
                self.records[blk] = bytes(rec_mut)
                return b"\x7d"
            if addr == self.ram_fd11_state_addr and sz == 12:
                if self.ram_immo_mode != 0 and self.sl_level < 8:
                    return b"\x7f\x3d\x33"
                self.fd11_state_ram[:] = payload
                return b"\x7d"
            if self.sl_level >= 6 and self.ram_immo_mode == 0:
                return b"\x7d"
            return b"\x7f\x3d\x33"
        return bytes([0x7F, req[0], 0x11])


def _build_issue_303_5f0920861_records() -> tuple[dict[int, bytes], bytes, bytes]:
    from contitool.core.kombi import EEL_KOMBI_2210_IDS

    fd11_id = bytes.fromhex("100e100606003f0019021402485541")
    sl6_key = bytes.fromhex("8268dcf2746cf6479f7e6fb4633f4ca0")
    sl7_key = bytes.fromhex("3b5d9a1c74e208f16a4c92d85e107b34")
    recs = _build_records_for_table(
        EEL_KOMBI_2210_IDS,
        vin="VSSZZZ5FZER012345",
        part_number="5F0920861   ",
        sw_version="2210",
        fd11_id=fd11_id,
        sl6_key=sl6_key,
        sl7_key=sl7_key,
        coding_crc16=False,
    )
    # Valid personalized EEL 0x0065: byte +4 in payload (rec[6]) == 'Z' (0x5A) + CRC32 over 8 B
    r65_body = bytes([0x01, 0x00, 0x00, 0x01, ord("Z"), 0x03, 0x00, 0x00])
    recs[0x0065] = struct.pack("<H", 14) + _pack_crc32(r65_body)
    return recs, fd11_id, sl7_key


def test_issue_303_5f0920861_verified_profile_and_pre_fde3_j533_kl15_guard(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Issue #303 prevention:
    1) 5F0920861 SW 2210 is officially verified (no unverified-unit warning).
    2) Behind J533 (`via_gateway=True`), active `U140500` (`0x000201` with `status & 0x01`) or `7F 10 22` stops
       `can_kombi_write_dflash` BEFORE `2E FD E3` erases EEL 0x0063..0x006B.
    3) Historical/stored `U140500` (`status = 0x08`, `status & 0x01 == 0`) does NOT block writes once KL15 is ON."""
    from contitool.core.kombi import kombi_support_info

    ident_303 = [
        {"did": "F187", "value": "5F0920861"},
        {"did": "F189", "value": "2210"},
        {"did": "F19E", "value": "EV_DashBoardVDDMQBAB"},
    ]
    sup = kombi_support_info(ident_303)
    assert sup["verified"] is True
    assert sup["warning"] is None
    prof = get_kombi_sw_profile(sw_version="2210", part_number="5F0920861")
    assert prof["platform"] == "V850E2-KOMBI-2210"
    assert "5F0920861" in prof["target_label"]

    recs, _fd11_id, _sl7_key = _build_issue_303_5f0920861_records()
    base_df = build_kombi_eel_dflash(recs, eel_ids=recs and get_kombi_sw_profile("2210", "5F0920861")["eel_ids"])
    cand_df = apply_kombi_dflash_edits(base_df, odometer_km=3464)

    # Case A: J533 has active U140500 (status=0x09 -> testFailed=1) -> must abort BEFORE 2E FD E3!
    link_u140500 = _Issue303Kombi2210Link(dict(recs), via_gateway=True, j533_u140500_status=0x09)

    @contextlib.contextmanager
    def _sess_a(*_a: Any, **_kw: Any) -> Any:
        yield link_u140500

    monkeypatch.setattr(can_kombi_mod, "_managed_kombi_session", _sess_a)
    with pytest.raises(RuntimeError) as exc_u140500:
        can_kombi_write_dflash(
            "MOCK",
            cand_df,
            base_dflash=base_df,
            session_dir=tmp_path / "kl15_off_u140500",
            wake_seconds=0.0,
            via_gateway=True,
            reset_after=False,
        )
    assert "U140500" in str(exc_u140500.value)
    assert "Pin 14" in str(exc_u140500.value)
    assert link_u140500.fde3_calls == 0
    assert link_u140500.records[0x0063] == recs[0x0063]

    # Case B: J533 rejects 10 03 with 7F 10 22 -> must abort BEFORE 2E FD E3!
    link_nrc22 = _Issue303Kombi2210Link(dict(recs), via_gateway=True, j533_1003_nrc=0x22)

    @contextlib.contextmanager
    def _sess_b(*_a: Any, **_kw: Any) -> Any:
        yield link_nrc22

    monkeypatch.setattr(can_kombi_mod, "_managed_kombi_session", _sess_b)
    with pytest.raises(RuntimeError) as exc_nrc22:
        can_kombi_write_dflash(
            "MOCK",
            cand_df,
            base_dflash=base_df,
            session_dir=tmp_path / "kl15_off_nrc22",
            wake_seconds=0.0,
            via_gateway=True,
            reset_after=False,
        )
    assert "0x22" in str(exc_nrc22.value)
    assert link_nrc22.fde3_calls == 0

    # Case C: Stored/passive U140500 (status=0x08 -> testFailed=0, KL15 now ON) -> succeeds cleanly!
    link_stored = _Issue303Kombi2210Link(dict(recs), via_gateway=True, j533_u140500_status=0x08)

    @contextlib.contextmanager
    def _sess_c(*_a: Any, **_kw: Any) -> Any:
        yield link_stored

    monkeypatch.setattr(can_kombi_mod, "_managed_kombi_session", _sess_c)
    rep_ok = can_kombi_write_dflash(
        "MOCK",
        cand_df,
        base_dflash=base_df,
        session_dir=tmp_path / "kl15_on_stored_u140500",
        wake_seconds=0.0,
        via_gateway=True,
        reset_after=True,
    )
    assert rep_ok["ok"] is True
    assert link_stored.fde3_calls == 1
    assert link_stored.records[0x0063] == recs[0x0063]
    assert link_stored.records[0x0068][0x4B] == 0x01
    assert rep_ok["secrets"]["metadata"]["odometer_km"] == 3464


def test_issue_303_fast_fail_on_7f3d10_and_0x3d_session_drop_reauth(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """1) If KL15 drops right as `2E FD E3` runs so `0x3D` returns `7F 3D 10`, fail fast (<= 2 `0x3D` attempts,
          never 25 x 26 s = 11 min) with explicit KL15 recovery instructions.
    2) If `10 60` drops (`7F 3D 7F`) on a personalized Kombi, `fpke_write_memory_0x3d` re-authenticates `SL 7`."""
    from contitool.can.fpke import fpke_write_memory_0x3d

    recs, _fd11_id, sl7_key = _build_issue_303_5f0920861_records()
    eel_ids = get_kombi_sw_profile("2210", "5F0920861")["eel_ids"]
    base_df = build_kombi_eel_dflash(recs, eel_ids=eel_ids)
    cand_df = apply_kombi_dflash_edits(base_df, odometer_km=5000)

    # 1) KL15 drops right at 2E FD E3 (J533 pre-check passed, then EEL suspends with 7F 3D 10)
    class _MidDropKl15Link(_Issue303Kombi2210Link):
        def _kombi_uds(self, req: bytes) -> bytes:
            resp = super()._kombi_uds(req)
            if req == b"\x2e\xfd\xe3" and resp == b"\x6e\xfd\xe3":
                self.eel_suspended_nrc10 = True
            return resp

    drop_link = _MidDropKl15Link(dict(recs), via_gateway=True)

    @contextlib.contextmanager
    def _sess_drop(*_a: Any, **_kw: Any) -> Any:
        yield drop_link

    monkeypatch.setattr(can_kombi_mod, "_managed_kombi_session", _sess_drop)
    with pytest.raises(RuntimeError) as exc_10:
        can_kombi_write_dflash(
            "MOCK",
            cand_df,
            base_dflash=base_df,
            session_dir=tmp_path / "mid_drop_kl15",
            wake_seconds=0.0,
            via_gateway=True,
            reset_after=False,
        )
    msg = str(exc_10.value)
    assert "7F 3D 10" in msg
    assert "KL15" in msg
    assert "Dflash_before.bin" in msg
    assert (tmp_path / "mid_drop_kl15" / "Dflash_before.bin").is_file()
    # Fast-fail: at most 2 0x3D attempts on 0xEF00xxxx instead of 25 attempts!
    assert drop_link.writes_3d_ef00 <= 2

    # 2) Personalized Kombi session drop (10 60 -> 10 01 -> 7F 3D 7F) auto-reauthenticates SL 7
    s3_link = _Issue303Kombi2210Link(dict(recs), via_gateway=False)
    kombi_authenticate_fd11(s3_link, sl7_key, level=7)  # type: ignore[arg-type]
    s3_link.ram_immo_mode = 0x00
    # Simulate S3 timeout dropping session to 10 01 and SL level to 1
    s3_link.session = 0x01
    s3_link.sl_level = 1
    new_odo_payload = struct.pack("<3I", 1234, 1234, 1234)
    fpke_write_memory_0x3d(s3_link, 0xEF006004, new_odo_payload)  # type: ignore[arg-type]
    assert s3_link.session == 0x60
    assert s3_link.sl_level == 7
    assert s3_link.records[0x0060][4:16] == new_odo_payload


@pytest.mark.parametrize("reboot_after_wipe", [False, True])
@pytest.mark.parametrize("use_base_dflash", [True, False])
def test_issue_303_full_recovery_of_wiped_eel_0063_cluster_before_and_after_reboot(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    reboot_after_wipe: bool,
    use_base_dflash: bool,
) -> None:
    """End-to-end recovery of `@aigortt`'s `5F0920861 SW 2210` cluster after `2E FD E3` wiped `EEL 0x0063` & `0x0065..0x006B`:
    - `reboot_after_wipe=False`: pre-reboot state (`fd11_state_ram[4] == 'Z'`, `2E FD 11 03` returns `FF*15`, key `FF*16`, `0xFEDD28A0` has `CRC32=0xFFFFFFFF`).
    - `reboot_after_wipe=True`: post-reboot state (`fd11_state_ram[4] == 0xFF`, `2E FD 11 03` returns ROM virgin ID `0300000007013f003110090008d004` + ROM virgin SL 7 key).
    - `use_base_dflash=True`: GUI “Write to ECU (SL 7)” with original read + 1 edited block (`0x0060` odometer = 3464 km).
    - `use_base_dflash=False`: GUI “Write backup…” (`base_dflash=None`)."""
    from contitool.can.kombi import can_kombi_full_read
    from contitool.core.kombi import KOMBI_2220_FDE3_AFFECTED_EEL_IDS

    orig_recs, orig_fd11_id, orig_sl7_key = _build_issue_303_5f0920861_records()
    eel_ids = get_kombi_sw_profile("2210", "5F0920861")["eel_ids"]
    orig_backup_df = build_kombi_eel_dflash(orig_recs, eel_ids=eel_ids)
    edited_cand_df = apply_kombi_dflash_edits(orig_backup_df, odometer_km=3464)

    wiped_link = _Issue303Kombi2210Link(dict(orig_recs), via_gateway=True)
    wiped_link.simulate_fde3_wipe(reboot_after=reboot_after_wipe)

    @contextlib.contextmanager
    def _sess_wiped(*_a: Any, **_kw: Any) -> Any:
        yield wiped_link

    monkeypatch.setattr(can_kombi_mod, "_managed_kombi_session", _sess_wiped)

    # 1) Diagnostic read on wiped cluster succeeds at SL 7 (instead of crashing with CRC32=0xFFFFFFFF) and flags wiped_eel_0063
    read_dir = tmp_path / f"wiped_read_{int(reboot_after_wipe)}_{int(use_base_dflash)}"
    rep_read = can_kombi_full_read(
        "MOCK",
        session_dir=read_dir,
        wake_seconds=0.0,
        via_gateway=True,
    )
    assert rep_read["wiped_eel_0063"] is True
    assert rep_read["support_warning"]

    # Attempting to write the wiped snapshot itself back onto the wiped cluster is blocked with clear instructions
    wiped_snapshot_df = (read_dir / "Dflash.bin").read_bytes()
    with pytest.raises(RuntimeError) as exc_blank_cand:
        can_kombi_write_dflash(
            "MOCK",
            wiped_snapshot_df,
            session_dir=tmp_path / f"reject_blank_{int(reboot_after_wipe)}_{int(use_base_dflash)}",
            wake_seconds=0.0,
            via_gateway=True,
            reset_after=False,
        )
    assert "0x0063" in str(exc_blank_cand.value) or "FD11" in str(exc_blank_cand.value)

    # 2) Writing the saved pre-wipe backup (either with base_dflash+edits or direct backup restore) restores ALL 8 FDE3 blocks!
    rec_dir = tmp_path / f"recover_{int(reboot_after_wipe)}_{int(use_base_dflash)}"
    rep_rec = can_kombi_write_dflash(
        "MOCK",
        edited_cand_df,
        base_dflash=orig_backup_df if use_base_dflash else None,
        session_dir=rec_dir,
        wake_seconds=0.0,
        via_gateway=True,
        reset_after=True,
    )
    assert rep_rec["ok"] is True
    assert wiped_link.fde3_calls == 0  # Live cluster was already immo_mode == 0; no redundant 2E FD E3!

    # Every single FDE3 security block (0x0063, 0x0065..0x006B) + edited 0x0060 is restored on the cluster
    for afeid in KOMBI_2220_FDE3_AFFECTED_EEL_IDS:
        if afeid == 0x0068:
            assert wiped_link.records[afeid][:2 + 75] == orig_recs[afeid][:2 + 75]
        else:
            assert wiped_link.records[afeid] == orig_recs[afeid]
    assert wiped_link.records[0x0068][0x4B] == 0x01
    assert wiped_link.ram_immo_mode == 0x01
    assert wiped_link.fd11_state_ram[4] == ord("Z")
    assert rep_rec["secrets"]["fd11_identifier"] == orig_fd11_id.hex()
    assert rep_rec["secrets"]["metadata"]["vin"] == "VSSZZZ5FZER012345"
    assert rep_rec["secrets"]["metadata"]["odometer_km"] == 3464

    # 3) After recovery + 11 02 reboot, normal personalized FD11 SL 7 authentication works with the original cluster key!
    auth_id = kombi_authenticate_fd11(wiped_link, orig_sl7_key, level=7)  # type: ignore[arg-type]
    assert auth_id == orig_fd11_id.hex()


def test_issue_337_port_layout_cache_isolated_by_cluster_identity(monkeypatch: pytest.MonkeyPatch) -> None:
    """Issue #337: swapping clusters on the same COM port must not leak cached _kombi_sl7_key or wrong RAM layout;
    two identical-firmware clusters (same PN+SW, different VIN via 22 F1 90) may share RAM layout but never secrets."""
    monkeypatch.setattr(can_kombi_mod, "_is_fake_test_bus", lambda _link: False)
    can_kombi_mod._DISCOVERED_KOMBI_LAYOUT_BY_PORT.clear()

    class _PortLink:
        def __init__(self, pn: str, sw: str, vin: str = "", *, uds_vin: str = "") -> None:
            self.port = "COM3"
            self.interface = "slcan"
            self._last_ident_pn = pn
            self._last_ident_sw = sw
            self._last_ident_vin = vin
            self._uds_vin = uds_vin
            self._kombi_fd11_id_15b: bytes | None = None
            self._kombi_sl7_key: bytes | None = None
            self._kombi_virgin_fd11 = False

        def request_uds(self, req: bytes, expected_first_byte: int | None = None, *, timeout: float = 2.0) -> bytes:  # noqa: ARG002
            if req == b"\x22\xf1\x90" and self._uds_vin:
                return b"\x62\xf1\x90" + self._uds_vin.encode("ascii")
            raise UdsNegativeResponse(req[0], 0x31, b"\x7f")

    try:
        link_a = _PortLink("5G1920958A", "6420", "WVWZZZAUZGW000001")
        link_a._kombi_fd11_id_15b = bytes.fromhex("100e100606003f0001101519295543")
        link_a._kombi_sl7_key = bytes.fromhex("112233445566778899aabbccddeeff00")
        prof_a = can_kombi_mod._get_link_kombi_profile(link_a)  # type: ignore[arg-type]
        prof_a["ram_staging_addr"] = 0xFEDD5708
        prof_a["ram_sl7_key_addr"] = 0xFEDD5730
        can_kombi_mod._save_discovered_kombi_layout(link_a, prof_a)  # type: ignore[arg-type]

        # Reconnecting the SAME cluster (queried via 22 F1 90 when _last_ident_vin is empty) restores SL7 key & layout
        link_a2 = _PortLink("5G1920958A", "6420", "", uds_vin="WVWZZZAUZGW000001")
        prof_a2 = can_kombi_mod._get_link_kombi_profile(link_a2)  # type: ignore[arg-type]
        assert prof_a2["ram_staging_addr"] == 0xFEDD5708
        assert link_a2._kombi_sl7_key == link_a._kombi_sl7_key

        # Swapping to a second unit with the SAME PN+SW but DIFFERENT VIN reuses firmware RAM layout, NOT secrets!
        link_same_sw_other_vin = _PortLink("5G1920958A", "6420", "", uds_vin="WVWZZZAUZGW000002")
        prof_other_vin = can_kombi_mod._get_link_kombi_profile(link_same_sw_other_vin)  # type: ignore[arg-type]
        assert prof_other_vin["ram_staging_addr"] == 0xFEDD5708
        assert link_same_sw_other_vin._kombi_sl7_key is None
        assert link_same_sw_other_vin._kombi_fd11_id_15b is None

        # Clearing SL7 key on the original cluster evicts the cached secret
        link_a2._kombi_sl7_key = None
        link_a2._kombi_fd11_id_15b = None
        can_kombi_mod._save_discovered_kombi_layout(link_a2, prof_a2)  # type: ignore[arg-type]
        link_a3 = _PortLink("5G1920958A", "6420", "WVWZZZAUZGW000001")
        can_kombi_mod._get_link_kombi_profile(link_a3)  # type: ignore[arg-type]
        assert link_a3._kombi_sl7_key is None

        # Swapping to a DIFFERENT firmware cluster (565920740B SW 2501) on COM3 evicts the stale cache entry
        link_b = _PortLink("565920740B", "2501", "WVWZZZAUZGW000002")
        prof_b = can_kombi_mod._get_link_kombi_profile(link_b)  # type: ignore[arg-type]
        assert link_b._kombi_sl7_key is None
        assert link_b._kombi_fd11_id_15b is None
        assert prof_b["ram_staging_addr"] != 0xFEDD5708
    finally:
        can_kombi_mod._DISCOVERED_KOMBI_LAYOUT_BY_PORT.clear()


def test_kombi_5na920850b_s0_s1_dealer_key_sync_immo_flags_offset_and_mode_exit() -> None:
    """V850E2 Kombi VDD (`5NA920850B` SW 0310):
    1) 32-byte Megamos AES dealer-key sync <-> (S0, S1) round-trip under K_c;
    2) `5NA920850*` RAM profile maps to `0xFEDD6138` / `0xFEDC84AC` / `0xFEDC88E8`;
    3) `immo_flags` is at `rec_68[0x44]` (`r68_payload[0x42]`, `0xFEDC892A`) and 6 timers at `rec_68[0x45:0x4B]`,
       and `kombi_prepare_additive_coil_learning` writes bit 0 = 1 to both EEL `0x0068+0x44` and RAM `0xFEDC892A`;
    4) `kombi_finish_coil_key_learning` clears `rec_68[0x44]` bit 0 and exits `Key mode 1-1` (`immo_mode = 1`)
       even when `2E 02E1 00 00 80 00` returns positive `0x6E` while leaving the cluster in mode 5;
    5) `ClusterLearningDialog(..., kombi_mode=True)` passes `ecu_kind='kombi'` to link callbacks and decodes
       a 64-hex `Dealer Sync` pasted into `ed_s0`."""
    from contitool.can.kombi import kombi_finish_coil_key_learning, kombi_prepare_additive_coil_learning
    from contitool.core.fpke import (
        aes128_ecb_encrypt,
        fpke_compute_dealer_key_sync,
        fpke_s0_s1_from_dealer_key_sync,
        fpke_slots_from_s0_s1,
        fpke_verify_s0_s1,
    )
    from contitool.gui.app import create_window
    from contitool.gui.cluster.services import ClusterServices
    from contitool.gui.dialogs.cluster_learning import ClusterLearningDialog

    # 1) Cryptographic round-trip of 32-byte dealer-key sync <-> (S0, S1)
    kc = bytes.fromhex("00112233445566778899aabbccddeeff")
    s0 = bytes.fromhex("102030405060708090a0b0c0d0e0f001")
    s1 = bytes.fromhex("a1b2c3d4e5f60718293a4b5c6d7e8f90")
    sync32 = fpke_compute_dealer_key_sync(kc, s0, s1)
    slot_a, slot_b = fpke_slots_from_s0_s1(s0, s1)
    ct_a = aes128_ecb_encrypt(kc, slot_a)
    ct_b = aes128_ecb_encrypt(kc, slot_b)
    exp_sync0 = b"".join(ct_a[i : i + 2] for i in range(14, -1, -2))
    exp_sync1 = b"".join(ct_b[i : i + 2] for i in range(14, -1, -2))
    assert sync32 == exp_sync0 + exp_sync1
    assert fpke_s0_s1_from_dealer_key_sync(kc, sync32) == (s0, s1)

    # 2) 5NA920850B SW 0310 RAM layout
    prof = get_kombi_sw_profile("0310", "5NA920850B")
    assert prof["ram_staging_addr"] == 0xFEDD6138
    assert prof["ram_eel_phys_table_addr"] == 0xFEDC84AC
    assert prof["ram_immo_mode_addr"] == 0xFEDC8931
    assert prof["ram_eel68_addr"] == 0xFEDC88E8

    # 3) Build 5NA920850B EEL records with rec_68[0x43]=0x03 (extra config byte), rec_68[0x44]=0x04 (cp_deferred),
    # and 6 non-zero lockout timers at rec_68[0x45:0x4B]
    sl6_key = bytes.fromhex("112233445566778899aabbccddeeff10")
    sl7_key = bytes.fromhex("2132435465768798a9bacbdcedfe0f10")
    fd11_id = bytes.fromhex("10000000000000000000000000005a")
    recs = _build_records_for_table(
        EEL_KOMBI_0310_IDS,
        vin="WVWZZZAUZGW000001",
        part_number="5NA920850B  ",
        sw_version="0310",
        fd11_id=fd11_id,
        sl6_key=sl6_key,
        sl7_key=sl7_key,
        r68_kessy_byte=0x80,
    )
    slot_a, slot_b = fpke_slots_from_s0_s1(s0, s1)
    crc_a_le = struct.pack("<I", zlib.crc32(slot_a) & 0xFFFFFFFF)
    crc_b_le = struct.pack("<I", zlib.crc32(slot_b) & 0xFFFFFFFF)
    r68_init = bytearray(recs[0x0068])
    r68_init[0x28:0x38] = kc  # Dash CS / K_c in EEL 0x0068+0x28..0x37
    r68_init[0x38:0x3C] = crc_a_le
    r68_init[0x3C:0x40] = crc_b_le
    r68_init[0x43] = 0x03  # r68_payload[0x41] config byte (preserved)
    r68_init[0x44] = 0x04  # r68_payload[0x42] immo_flags: bit 2 = cp_deferred, bit 0 = 0
    r68_init[0x45:0x4B] = bytes([6, 5, 4, 3, 2, 1])  # 6 lockout timers (DID 0x02EF)
    r68_init[0x4B] = 0x01  # immo_mode = 1
    recs[0x0068] = bytes(r68_init)

    df_init = build_kombi_eel_dflash(recs)
    parsed_init = analyze_kombi_dflash(df_init)
    assert parsed_init["immo_config"]["immo_flags"] == 0x04
    assert parsed_init["immo_config"]["s0_s1_stored_in_0x69"] is False
    assert parsed_init["immo_config"]["cp_deferred"] is True
    assert parsed_init["immo_config"]["lockout_counters"] == [6, 5, 4, 3, 2, 1]

    df_edited = apply_kombi_dflash_edits(
        df_init,
        slot_s0_hex=s0.hex(),
        slot_s1_hex=s1.hex(),
        clear_lockouts=True,
    )
    parsed_edited = analyze_kombi_dflash(df_edited)
    assert parsed_edited["immo_config"]["immo_flags"] == 0x05
    assert parsed_edited["immo_config"]["s0_s1_stored_in_0x69"] is True
    assert parsed_edited["immo_config"]["cp_deferred"] is True
    assert parsed_edited["immo_config"]["lockout_counters"] == [0, 0, 0, 0, 0, 0]

    # 4) Live coil learning on 5NA920850B SW 0310 fake link verifying RAM 0xFEDC892B (0xFEDC88E8 + 0x43) bit 0 = 1
    # and automatic exit from Key mode 1-1 when 2E 02E1 00 00 80 00 returns 0x6E without changing immo_mode!
    class _Fake5NA850Link:
        def __init__(self) -> None:
            self.records = {k: bytes(v) for k, v in recs.items()}
            self.via_gateway = False
            self.level8_active = False
            self._last_ident_pn = "5NA920850B"
            self._last_ident_sw = "0310"
            self._last_ident_vin = "WVWZZZAUZGW000001"
            self._kombi_sl7_key = sl7_key
            self._kombi_fd11_id_15b = fd11_id
            self.session = 0x01
            self.sl_level = 0
            self.ram_immo_mode = 0x01
            self.ram_r68 = bytearray(self.records[0x0068][2:78])
            self.ram_staging = bytearray(256)
            self.ram_writes: dict[int, bytes] = {}
            self.dealer_key_programmed = False
            self.nvm_to_eel = {nvm_id: (eid, plen) for eid, (nvm_id, plen) in KOMBI_NVM_STAGED_EEL_MAP.items()}

        def start_keepalive(self, _s: float = 0.0) -> None:
            return None

        def request_uds(self, req: bytes, expected_first_byte: int | None = None, *, timeout: float = 2.0) -> bytes:  # noqa: ARG002
            if req == b"\x10\x60":
                self.session = 0x60
                return b"\x50\x60\x00\x32\x00\xc8"
            if req == b"\x10\x03":
                self.session = 0x03
                return b"\x50\x03\x00\x32\x00\xc8"
            if req == b"\x22\xf1\x87":
                return b"\x62\xf1\x875NA920850B  "
            if req == b"\x22\xf1\x89":
                return b"\x62\xf1\x890310"
            if req == b"\x2e\xfd\x11\x0e":
                return b"\x6e\xfd\x11\x00\x00\x00"
            if req == b"\x2e\xfd\x11\x08\x00":
                sub = self.records[0x0063][0x02:0x16]
                self.ram_staging[: len(sub)] = sub
                return b"\x6e\xfd\x11"
            if req[:4] == b"\x2e\xfd\x11\x0a":
                idx = req[4]
                r63, r64 = self.records[0x0063], self.records[0x0064]
                sub = {
                    1: r63[0x16:0x2A],
                    2: r63[0x2A:0x3E],
                    3: r63[0x3E:0x52],
                    4: r63[0x76:0x7E],
                    5: r64[0x02:0x16],
                    6: r64[0x16:0x2A],
                }[idx]
                self.ram_staging[: len(sub)] = sub
                return b"\x6e\xfd\x11"
            if req == b"\x2e\xfd\x11\x06":
                sub = self.records[0x0063][0x52:0x76]
                self.ram_staging[: len(sub)] = sub
                return b"\x6e\xfd\x11"
            if req[:4] == b"\x2e\xfd\x11\x03":
                return b"\x6e\xfd\x11" + bytes(range(8)) + fd11_id
            if req[:4] == b"\x2e\xfd\x11\x04":
                self.sl_level = 7
                return b"\x6e\xfd\x11"
            if req == b"\x2e\xfd\x11\x01":
                return bytes([0x6E, 0xFD, 0x11, self.sl_level])
            if req == b"\x2e\xfd\xe3":
                self.ram_immo_mode = 0x00
                return b"\x6e\xfd\xe3"
            if req[:3] == b"\x2e\xfd\x3a" and len(req) == 5:
                nvm_blk = int.from_bytes(req[3:5], "big")
                if nvm_blk in self.nvm_to_eel:
                    eid, plen = self.nvm_to_eel[nvm_blk]
                    self.ram_staging[:plen] = self.records[eid][2 : 2 + plen]
                if nvm_blk == 0x004D:
                    # Mirrors real V850E2 behavior: 2E FD 3A updates immo_mode, while 0x000B002C reads RAM[0xFEDC88E8+0x43]
                    self.ram_immo_mode = self.records[0x0068][0x4B]
                    self.ram_r68[0x49] = self.ram_immo_mode
                return b"\x6e\xfd\x3a\x01"
            if req == b"\x22\x02\xe4":
                return b"\x62\x02\xe4\x99\x88\x77\x66"
            if req == b"\x22\x02\xed":
                r67_cur = self.records[0x0067]
                allowed = r67_cur[0x22] & 0x0F
                learned = r67_cur[0x23] & 0x0F
                rem = max(0, allowed - learned)
                life_st = 1 if self.ram_immo_mode == 0 else (2 if self.ram_immo_mode in (1, 2) else 3)
                return bytes([0x62, 0x02, 0xED, life_st, 1, 0, self.records[0x0068][0x40], learned, rem, rem, 0, 0, 0])
            if req == b"\x22\x02\xef":
                dealer_bits = 0x07 if self.dealer_key_programmed else 0x04
                return bytes([0x62, 0x02, 0xEF, 1, dealer_bits, 0, 0, 0, 0])
            if req == b"\x22\x02\xe0":
                return b"\x62\x02\xe0\x11\x22\x33\x44"
            if req == b"\x22\x02\xee":
                return b"\x62\x02\xee\x00\x00"
            if len(req) == 3 and req[0] == 0x22 and 0x02E5 <= int.from_bytes(req[1:3], "big") <= 0x02EC:
                k_idx = int.from_bytes(req[1:3], "big") - 0x02E5
                raw_id = self.records[0x0067][2 + k_idx * 4 : 6 + k_idx * 4]
                return req[:3].replace(b"\x22", b"\x62", 1) + raw_id[::-1]
            if req in (b"\x2e\x02\xe1\x00\x00\x40\x00", b"\x2e\x02\xe1\x00\x00\x40\x01"):
                # Firmware gate (`0x000CCA50` / `0x000A3AF6`): checks RAM[r68_base + 0x42] & 1!
                if self.ram_r68[0x42] & 0x01:
                    self.dealer_key_programmed = True
                return b"\x6e\x02\xe1"
            if req == b"\x2e\x02\xe1\x00\x00\x80\x00":
                # Simulates cluster returning positive 0x6E while still remaining in mode 5 ("Key mode 1-1")
                return b"\x6e\x02\xe1"
            if req[:2] == b"\x23\x44" and len(req) == 10:
                addr, sz = struct.unpack(">II", req[2:10])
                if 0xFEDD6138 <= addr and addr + sz <= 0xFEDD6138 + 256:
                    off = addr - 0xFEDD6138
                    return b"\x63" + bytes(self.ram_staging[off : off + sz])
                if addr == 0xFEDC8931 and sz == 1:
                    return bytes([0x63, self.ram_immo_mode])
                if (addr >> 16) == 0xEF00:
                    blk = (addr >> 8) & 0xFF
                    off = addr & 0xFF
                    return b"\x63" + self.records[blk][off : off + sz]
            if req[:2] == b"\x3d\x44" and len(req) > 10:
                addr, sz = struct.unpack(">II", req[2:10])
                payload = req[10 : 10 + sz]
                if self.sl_level < 7:
                    raise UdsNegativeResponse(0x3D, 0x33, b"\x7f\x3d\x33")
                if (addr >> 16) == 0xEF00:
                    blk = (addr >> 8) & 0xFF
                    off = addr & 0xFF
                    mut = bytearray(self.records[blk])
                    mut[off : off + sz] = payload
                    self.records[blk] = bytes(mut)
                    return b"\x7d"
                if 0xFEDC88E8 <= addr and addr + sz <= 0xFEDC88E8 + len(self.ram_r68):
                    if self.ram_immo_mode != 0:
                        raise UdsNegativeResponse(0x3D, 0x33, b"\x7f\x3d\x33")
                    off = addr - 0xFEDC88E8
                    self.ram_r68[off : off + sz] = payload
                    self.ram_writes[addr] = bytes(payload)
                    return b"\x7d"
                if (addr >> 16) in (0xFEDC, 0xFEDD):
                    if self.ram_immo_mode != 0:
                        raise UdsNegativeResponse(0x3D, 0x33, b"\x7f\x3d\x33")
                    self.ram_writes[addr] = bytes(payload)
                    return b"\x7d"
            raise UdsNegativeResponse(req[0], 0x31, b"\x7f")

    link_850 = _Fake5NA850Link()
    prep = kombi_prepare_additive_coil_learning(
        link_850,  # type: ignore[arg-type]
        s0_hex=s0.hex(),
        s1_hex=s1.hex(),
        allowed_keys=3,
        expected_crc_a_le=crc_a_le.hex(),
        expected_crc_b_le=crc_b_le.hex(),
        sl7_key=sl7_key,
        wake_seconds=0.0,
    )
    assert prep["ok"] is True
    assert link_850.records[0x0068][0x43] == 0x03  # preserved!
    assert (link_850.records[0x0068][0x44] & 0x01) == 0x01  # immo_flags bit 0 set!
    assert link_850.records[0x0068][0x45:0x4B] == b"\x00" * 6
    assert (link_850.ram_r68[0x42] & 0x01) == 0x01  # RAM 0xFEDC892A bit 0 set!
    assert link_850.records[0x0067][0x24:0x27] == bytes([0x00, 0x00, 0x80])  # UHF FFB queue reset
    assert link_850.records[0x006A][2:] == b"\x00" * 119

    # Trigger 2E 02E1 00 00 40 01 -> cluster writes Slot A/B + 0x9911 because RAM[0xFEDC892A] & 1 == 1
    link_850.request_uds(b"\x2e\x02\xe1\x00\x00\x40\x01")
    assert link_850.dealer_key_programmed is True

    fin = kombi_finish_coil_key_learning(link_850, sl7_key=sl7_key)  # type: ignore[arg-type]
    assert fin["ok"] is True
    assert link_850.ram_immo_mode == 0x01
    assert fin["poll"]["mode_family"] == 2
    assert (link_850.records[0x0068][0x44] & 0x01) == 0x00  # S0/S1 staging flag cleared on exit!
    assert link_850.records[0x0068][0x43] == 0x03  # extra byte still untouched!

    # 5) ClusterLearningDialog kombi_mode passes ecu_kind="kombi" and decodes 64-hex Dealer Sync paste
    app, win = create_window()
    try:
        seen_ecu_kinds: list[str] = []

        def _fake_active(*_a: Any, ecu_kind: str = "fpke") -> Any:
            seen_ecu_kinds.append(ecu_kind)
            return None

        def _fake_open(*_a: Any, ecu_kind: str = "fpke", **_kw: Any) -> Any:
            seen_ecu_kinds.append(ecu_kind)
            raise RuntimeError("no hardware")

        svc = ClusterServices(
            active_link=_fake_active,
            open_link=_fake_open,
            ensure_ready=lambda *_a, **_kw: False,
            run_dialog=lambda *_a, **_kw: 0,
            validate=fpke_verify_s0_s1,
            finish=lambda *_a, **_kw: None,
        )
        class _TestKombiLearnDlg(ClusterLearningDialog):
            services = staticmethod(lambda: svc)

        dlg = _TestKombiLearnDlg(
            win.conn,
            win.runner,
            dflash_info=parsed_init,
            part_number="5NA920850B",
            kombi_mode=True,
            parent=win,
        )
        dlg._prepare_link_params()
        assert seen_ecu_kinds == ["kombi"]

        # Paste 64-hex Dealer Sync into ed_s0 -> auto-populates S0 & S1 and renders Dealer Sync in preview!
        dlg.ed_s0.setText(sync32.hex().upper())
        app.processEvents()
        assert dlg.ed_s0.text() == s0.hex().upper()
        assert dlg.ed_s1.text() == s1.hex().upper()
        assert sync32.hex().upper() in dlg.lbl_slots_preview.text()
        dlg.close()
    finally:
        cleanup_deadline = time.monotonic() + 3.0
        while win.runner.is_busy and time.monotonic() < cleanup_deadline:
            app.processEvents()
            time.sleep(0.01)
        win.close()


@pytest.mark.parametrize("hw_uds_mode", [False, True])
def test_kombi_in_vehicle_40_percent_kl15_standstill_guard_and_post_fde3_reauth_resilience(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    hw_uds_mode: bool,
) -> None:
    """Prevents the in-vehicle 40% (Step 3/5) `can_kombi_write_dflash` negative-response DataFlash wipe:
    1) When KL15 is OFF in a car WITHOUT any `U140500` DTC in J533 (`10 03 -> 50 03`, `19 02 FF -> 59 02 FF`),
       including over hardware ISO-TP (`_hw_uds=True`, D-PDU / J2534), the pre-`2E FD E3` non-destructive
       `EEL 0x0001` readiness check detects `7F 3D 10` and aborts BEFORE `2E FD E3` runs (`fde3_calls == 0`).
    2) When engine RPM > 0 or vehicle speed > 0 (`2E FD 3A` returns `7F 2E 22`), aborts BEFORE `2E FD E3` runs.
    3) If `2E FD E3` ran while KL15 was ON and transient CAN/session drops (`7F 3D 7F`), EEL compaction busy
       (`7F 3D 21`), temporary `FF*16` virgin-fallback re-auth, a second session drop after `0x0063` restore,
       and `7F 2E 22` on post-restore `2E FD 3A` occur, `can_kombi_write_dflash` recovers every single block
       without losing `orig_sl7_key` or leaving DataFlash wiped."""
    from contitool.core.kombi import KOMBI_2220_FDE3_AFFECTED_EEL_IDS

    orig_recs, orig_fd11_id, orig_sl7_key = _build_issue_303_5f0920861_records()
    eel_ids = get_kombi_sw_profile("2210", "5F0920861")["eel_ids"]
    base_df = build_kombi_eel_dflash(orig_recs, eel_ids=eel_ids)
    cand_df = apply_kombi_dflash_edits(base_df, odometer_km=3464)

    # Case 1: KL15 is OFF in vehicle (J533 has NO U140500 and answers 50 03; 0x23 reads work, 0x3D EEL writes return 7F 3D 10)
    class _Kl15OffNoDtcVehicleLink(_Issue303Kombi2210Link):
        def __init__(self) -> None:
            super().__init__(dict(orig_recs), via_gateway=True)
            self._hw_uds = hw_uds_mode

        def _kombi_uds(self, req: bytes) -> bytes:
            if req[:2] == b"\x3d\x44" and len(req) > 10:
                addr, _sz = struct.unpack(">II", req[2:10])
                if (addr >> 16) == 0xEF00:
                    self.writes_3d_ef00 += 1
                    return b"\x7f\x3d\x10"
            return super()._kombi_uds(req)

    kl15_off_link = _Kl15OffNoDtcVehicleLink()

    @contextlib.contextmanager
    def _sess_kl15_off(*_a: Any, **_kw: Any) -> Any:
        yield kl15_off_link

    monkeypatch.setattr(can_kombi_mod, "_managed_kombi_session", _sess_kl15_off)
    with pytest.raises(RuntimeError) as exc_kl15:
        can_kombi_write_dflash(
            "MOCK",
            cand_df,
            base_dflash=base_df,
            session_dir=tmp_path / f"veh_kl15_off_{int(hw_uds_mode)}",
            wake_seconds=0.0,
            via_gateway=True,
            reset_after=False,
        )
    assert "7F 3D 10" in str(exc_kl15.value) or "KL15" in str(exc_kl15.value)
    assert kl15_off_link.fde3_calls == 0
    for afeid in KOMBI_2220_FDE3_AFFECTED_EEL_IDS:
        assert kl15_off_link.records[afeid] == orig_recs[afeid]

    # Case 2: Engine running / vehicle moving in vehicle (`2E FD 3A` rejects with `7F 2E 22` at Step 3 pre-check)
    class _EngineRunningVehicleLink(_Issue303Kombi2210Link):
        def __init__(self) -> None:
            super().__init__(dict(orig_recs), via_gateway=True)
            self._hw_uds = hw_uds_mode
            self.block_fd3a_with_nrc22 = False

        def _kombi_uds(self, req: bytes) -> bytes:
            if req[:3] == b"\x2e\xfd\x3a" and self.block_fd3a_with_nrc22:
                return b"\x7f\x2e\x22"
            resp = super()._kombi_uds(req)
            # Simulate user starting the engine near the end of Step 2 read (after EEL 0x006F was read)
            if req[:6] == b"\x23\x44\xef\x00\x72\x00":
                self.block_fd3a_with_nrc22 = True
            return resp

    rpm_link = _EngineRunningVehicleLink()

    @contextlib.contextmanager
    def _sess_rpm(*_a: Any, **_kw: Any) -> Any:
        yield rpm_link

    monkeypatch.setattr(can_kombi_mod, "_managed_kombi_session", _sess_rpm)
    with pytest.raises(RuntimeError) as exc_rpm:
        can_kombi_write_dflash(
            "MOCK",
            cand_df,
            base_dflash=base_df,
            session_dir=tmp_path / f"veh_rpm_on_{int(hw_uds_mode)}",
            wake_seconds=0.0,
            via_gateway=True,
            reset_after=False,
        )
    assert "0x22" in str(exc_rpm.value)
    assert rpm_link.fde3_calls == 0
    for afeid in KOMBI_2220_FDE3_AFFECTED_EEL_IDS:
        assert rpm_link.records[afeid] == orig_recs[afeid]

    # Case 3: Post-`2E FD E3` resilience against S3 session drops (both while 0x0063 is FF*126 and after 0x0063 is restored),
    #         transient `7F 3D 21` busy during EEL compaction, and `7F 2E 22` on post-restore `2E FD 3A`
    class _TurbulentPostFde3VehicleLink(_Issue303Kombi2210Link):
        def __init__(self) -> None:
            super().__init__(dict(orig_recs), via_gateway=True)
            self._hw_uds = hw_uds_mode
            self._injected_wiped_drop = False
            self._injected_busy_21 = False
            self._injected_post63_drop = False
            self._injected_reload_nrc22 = False

        def _kombi_uds(self, req: bytes) -> bytes:
            if self.fde3_calls >= 1 and req[:2] == b"\x3d\x44" and len(req) > 10:
                addr, _sz = struct.unpack(">II", req[2:10])
                if addr == 0xEF006302 and not self._injected_wiped_drop:
                    # 1st hazard: S3 timeout dropped session 10 60 -> 10 01 & SL 1 while 0x0063 is wiped (FF*126)!
                    self._injected_wiped_drop = True
                    self.session = 0x01
                    self.sl_level = 1
                    return b"\x7f\x3d\x7f"
                if addr == 0xEF006302 and not self._injected_busy_21:
                    # 2nd hazard: EEL compaction busy (7F 3D 21) right after virgin-fallback re-auth
                    self._injected_busy_21 = True
                    return b"\x7f\x3d\x21"
                if addr == 0xEF006502 and not self._injected_post63_drop:
                    # 3rd hazard: 2nd S3 drop AFTER 0x0063 is restored (requires real orig_sl7_key, NOT FF*16!)
                    self._injected_post63_drop = True
                    self.session = 0x01
                    self.sl_level = 1
                    return b"\x7f\x3d\x7f"
            if self.fde3_calls >= 1 and req[:3] == b"\x2e\xfd\x3a" and not self._injected_reload_nrc22:
                # 4th hazard: transient 7F 2E 22 on NvM RAM mirror reload after 0x0065 was written to DataFlash
                self._injected_reload_nrc22 = True
                return b"\x7f\x2e\x22"
            return super()._kombi_uds(req)

    turb_link = _TurbulentPostFde3VehicleLink()

    @contextlib.contextmanager
    def _sess_turb(*_a: Any, **_kw: Any) -> Any:
        yield turb_link

    monkeypatch.setattr(can_kombi_mod, "_managed_kombi_session", _sess_turb)
    rep_turb = can_kombi_write_dflash(
        "MOCK",
        cand_df,
        base_dflash=base_df,
        session_dir=tmp_path / f"veh_turbulent_ok_{int(hw_uds_mode)}",
        wake_seconds=0.0,
        via_gateway=True,
        reset_after=True,
    )
    assert rep_turb["ok"] is True
    assert turb_link.fde3_calls == 1
    assert getattr(turb_link, "_kombi_sl7_key", None) == orig_sl7_key
    for afeid in KOMBI_2220_FDE3_AFFECTED_EEL_IDS:
        assert turb_link.records[afeid] == orig_recs[afeid]
    assert rep_turb["secrets"]["fd11_identifier"] == orig_fd11_id.hex()
    assert rep_turb["secrets"]["metadata"]["odometer_km"] == 3464


def _kombi_0310_learning_case() -> SimpleNamespace:
    """Synthetic 5NA SW 0310. This does not model the 5JA SW 2318 RAM layout."""
    from contitool.core.bcm import bcm_derive_k_ffb, bcm_encrypt_ffb_key_record
    from contitool.core.fpke import aes128_ecb_decrypt, fpke_slots_from_s0_s1

    kc = bytes.fromhex("33445566778899aabbccddeeff001122")
    s0 = bytes.fromhex("11223344556677889900aabbccddeeff")
    s1 = bytes.fromhex("ffeeddccbbaa00998877665544332211")
    slot_a, slot_b = fpke_slots_from_s0_s1(s0, s1)
    crc_a_le = struct.pack("<I", zlib.crc32(slot_a) & 0xFFFFFFFF)
    crc_b_le = struct.pack("<I", zlib.crc32(slot_b) & 0xFFFFFFFF)
    sl6_key = bytes.fromhex("112233445566778899aabbccddeeff10")
    sl7_key = bytes.fromhex("2132435465768798a9bacbdcedfe0f10")
    fd11_id = bytes.fromhex("10000000000000000000000000005a")

    recs = _build_records_for_table(
        EEL_KOMBI_0310_IDS,
        vin="TMBJJ7NE9J0123456",
        part_number="5NA920740B  ",
        sw_version="0310",
        fd11_id=fd11_id,
        sl6_key=sl6_key,
        sl7_key=sl7_key,
        r68_kessy_byte=0x00,
    )
    r68 = bytearray(recs[0x0068])
    r68[0x28:0x38] = kc
    r68[0x38:0x3C] = crc_a_le
    r68[0x3C:0x40] = crc_b_le
    r68[0x40] = 0x37
    r68[0x41] = 0x61  # MSG_1 (0x01) + ELV (0x20) + OCU (0x40)
    r68[0x44] = 0x00  # immo_flags: S0/S1 erased in normal mode 1
    r68[0x45:0x4B] = b"\x00" * 6
    r68[0x4B] = 0x01  # immo_mode = 1
    recs[0x0068] = bytes(r68)

    # Start with 2 learned keys and stale 0xFF queue_count/mask in EEL 0x0067
    r67 = bytearray(struct.pack("<H", 39) + b"\xff" * 37)
    r67[0x02:0x06] = bytes.fromhex("1016BCF6")[::-1]
    r67[0x06:0x0A] = bytes.fromhex("1016BC26")[::-1]
    r67[0x22] = 0x02
    r67[0x23] = 0x02
    r67[0x24] = 0xFF  # stale uninitialized queue_count
    r67[0x25] = 0x04  # stale B128B00 mask
    r67[0x26] = 0x00
    recs[0x0067] = bytes(r67)

    class _TransponderChip:
        def __init__(self, uid_hex: str, uhf_serial_le: bytes, rolling_cnt: int, *, cs_locked: bool = False) -> None:
            self.uid_hex = uid_hex
            self.uhf_serial_le = uhf_serial_le
            self.rolling_cnt = rolling_cnt
            self.cs: bytes | None = kc if cs_locked else None
            self.cs_locked = cs_locked
            self.slot_a: bytes | None = None
            self.slot_b: bytes | None = None
            self.slots_locked = False

    class _FirmwareJob7KombiLink:
        ecu_kind = "kombi"

        def __init__(self) -> None:
            self.records = {k: bytes(v) for k, v in recs.items()}
            self.via_gateway = False
            self.level8_active = False
            self._last_ident_pn = "5NA920740B"
            self._last_ident_sw = "0310"
            self._last_ident_vin = "TMBJJ7NE9J0123456"
            self._kombi_sl7_key = sl7_key
            self._kombi_fd11_id_15b = fd11_id
            self.session = 0x01
            self.sl_level = 0
            self.ram_immo_mode = 0x01
            self.ram_r67 = bytearray(self.records[0x0067][2:39])
            self.ram_r68 = bytearray(self.records[0x0068][2:78])
            self.ram_r69 = bytearray(self.records[0x0069][2:34])
            self.ram_r6a = bytearray(self.records[0x006A][2:121])
            self.ram_staging = bytearray(256)
            self.write_count = 0
            self.fail_write: int | None = None
            self.chip: _TransponderChip | None = None
            self.reject_6bit_02f7_once = False
            self.last_02f7_plain: bytes = b""
            self.nvm_to_eel = {nvm_id: (eid, plen) for eid, (nvm_id, plen) in KOMBI_NVM_STAGED_EEL_MAP.items()}

        def start_keepalive(self, _s: float = 0.0) -> None:
            return None

        def request_uds(self, req: bytes, expected_first_byte: int | None = None, *, timeout: float = 2.0) -> bytes:  # noqa: ARG002
            if req == b"\x10\x60":
                self.session = 0x60
                return b"\x50\x60\x00\x32\x00\xc8"
            if req == b"\x10\x03":
                self.session = 0x03
                return b"\x50\x03\x00\x32\x00\xc8"
            if req == b"\x22\xf1\x87":
                return b"\x62\xf1\x87" + self._last_ident_pn.ljust(12).encode("ascii")
            if req == b"\x22\xf1\x89":
                return b"\x62\xf1\x89" + self._last_ident_sw.encode("ascii")
            if req == b"\x2e\xfd\x11\x0e":
                return b"\x6e\xfd\x11\x00\x00\x00"
            if req == b"\x2e\xfd\x11\x08\x00":
                sub = self.records[0x0063][0x02:0x16]
                self.ram_staging[: len(sub)] = sub
                return b"\x6e\xfd\x11"
            if req[:4] == b"\x2e\xfd\x11\x0a":
                idx = req[4]
                r63, r64 = self.records[0x0063], self.records[0x0064]
                sub = {
                    1: r63[0x16:0x2A],
                    2: r63[0x2A:0x3E],
                    3: r63[0x3E:0x52],
                    4: r63[0x76:0x7E],
                    5: r64[0x02:0x16],
                    6: r64[0x16:0x2A],
                }[idx]
                self.ram_staging[: len(sub)] = sub
                return b"\x6e\xfd\x11"
            if req == b"\x2e\xfd\x11\x06":
                sub = self.records[0x0063][0x52:0x76]
                self.ram_staging[: len(sub)] = sub
                return b"\x6e\xfd\x11"
            if req[:4] == b"\x2e\xfd\x11\x03":
                return b"\x6e\xfd\x11" + bytes(range(8)) + fd11_id
            if req[:4] == b"\x2e\xfd\x11\x04":
                self.sl_level = 7
                return b"\x6e\xfd\x11"
            if req == b"\x2e\xfd\x11\x01":
                return bytes([0x6E, 0xFD, 0x11, self.sl_level])
            if req[:3] == b"\x2e\xfd\x3a" and len(req) == 5:
                nvm_blk = int.from_bytes(req[3:5], "big")
                if nvm_blk in self.nvm_to_eel:
                    eid, plen = self.nvm_to_eel[nvm_blk]
                    self.ram_staging[:plen] = self.records[eid][2 : 2 + plen]
                if nvm_blk == 0x004D:
                    self.ram_immo_mode = self.records[0x0068][0x4B]
                    self.ram_r68[0x49] = self.ram_immo_mode
                return b"\x6e\xfd\x3a\x01"
            if req == b"\x22\x02\xe4":
                uid_b = bytes.fromhex(self.chip.uid_hex) if self.chip else b"\x00\x00\x00\x00"
                return b"\x62\x02\xe4" + uid_b
            if req == b"\x22\x02\xed":
                allowed = self.ram_r67[0x20] & 0x0F
                learned = self.ram_r67[0x21] & 0x0F
                rem = max(0, allowed - learned)
                life_st = 1 if self.ram_immo_mode == 0 else (2 if self.ram_immo_mode == 1 else 3)
                return bytes([0x62, 0x02, 0xED, life_st, 1, 3, self.ram_r68[0x3E], learned, rem, rem, 0, 0, 0])
            if req == b"\x22\x02\xef":
                return b"\x62\x02\xef" + bytes(self.ram_r68[0x43:0x49])
            if req == b"\x22\x02\xe0":
                return b"\x62\x02\xe0\xaa\xbb\xcc\xdd"
            if req == b"\x22\x02\xee":
                b0 = 0x00
                if self.chip is not None:
                    uid_le = bytes.fromhex(self.chip.uid_hex)[::-1]
                    learned = self.ram_r67[0x21] & 0x0F
                    in_list = any(self.ram_r67[i * 4 : (i + 1) * 4] == uid_le for i in range(learned))
                    b0 = 0x1C
                    if self.chip.cs == kc:
                        b0 |= 0x80
                    if self.chip.cs_locked:
                        b0 |= 0x20
                    if in_list:
                        b0 |= 0x40
                return bytes([0x62, 0x02, 0xEE, b0, 0x00, 0, 0, 0, 0, 0, 0, 0, 0])
            if len(req) == 3 and req[0] == 0x22 and 0x02E5 <= int.from_bytes(req[1:3], "big") <= 0x02EC:
                k_idx = int.from_bytes(req[1:3], "big") - 0x02E5
                raw_id = self.ram_r67[k_idx * 4 : (k_idx + 1) * 4]
                return req[:3].replace(b"\x22", b"\x62", 1) + raw_id[::-1]
            if req[:3] == b"\x2e\x02\xf7" and len(req) == 87:
                plain = aes128_ecb_decrypt(kc, req[3:83])
                if self.reject_6bit_02f7_once and plain[0x42] > 8:
                    self.reject_6bit_02f7_once = False
                    raise UdsNegativeResponse(0x2E, 0x31, b"\x7f\x2e\x31")
                self.last_02f7_plain = plain
                self.ram_immo_mode = 0x02
                self.ram_r68[0x42] |= 0x01
                self.ram_r68[0x49] = 0x02
                self.ram_r67[0x20] = plain[0x42] & 0x0F
                self.ram_r67[0x21] = 0x00
                self.ram_r67[0x22:0x25] = bytes([0x00, 0x00, 0x80])
                return b"\x6e\x02\xf7"
            if req == b"\x2e\x02\xe1\x00\x00\x40\x01":
                if self.chip is None or self.ram_immo_mode not in (2, 4, 5):
                    raise UdsNegativeResponse(0x2E, 0x22, b"\x7f\x2e\x22")
                # Exact Job 7 Stage 1 (s8..s12): if unlocked, write K_c and lock word 0x01F bit 1 BEFORE checking immo_flags!
                if not self.chip.cs_locked:
                    self.chip.cs = kc
                    self.chip.cs_locked = True
                elif self.chip.cs != kc:
                    raise UdsNegativeResponse(0x2E, 0x25, b"\x7f\x2e\x25")
                # Exact Job 7 Stage 2 (s17, 0x00199D0E -> 0x000CCA50): requires (ram_r68[0x42] & 1) == 1!
                if (self.ram_r68[0x42] & 0x01) == 0 or self.chip.slots_locked:
                    raise UdsNegativeResponse(0x2E, 0x25, b"\x7f\x2e\x25")
                sa_9, sb_9 = fpke_slots_from_s0_s1(bytes(self.ram_r69[:16]), bytes(self.ram_r69[16:32]))
                self.chip.slot_a = sa_9
                self.chip.slot_b = sb_9
                self.chip.slots_locked = True
                cur_lrn = self.ram_r67[0x21] & 0x0F
                self.ram_r67[cur_lrn * 4 : (cur_lrn + 1) * 4] = bytes.fromhex(self.chip.uid_hex)[::-1]
                new_lrn = cur_lrn + 1
                self.ram_r67[0x21] = (self.ram_r67[0x21] & 0xF0) | new_lrn
                # Exact Job 9 (0x00198C40): checks queue_count = ram_r67[0x22] < 7 and writes 17 B to EEL 0x006A
                q_cnt = self.ram_r67[0x22]
                if q_cnt < 7:
                    k_ffb = bcm_derive_k_ffb(kc)
                    c16 = bcm_encrypt_ffb_key_record(
                        k_ffb,
                        self.chip.uhf_serial_le,
                        rolling_counter=self.chip.rolling_cnt,
                        freq_code=0x03,
                    )
                    self.ram_r6a[q_cnt * 17 : (q_cnt + 1) * 17] = bytes([new_lrn]) + c16
                    self.ram_r67[0x22] = q_cnt + 1
                self.records[0x0067] = struct.pack("<H", 39) + bytes(self.ram_r67)
                self.records[0x006A] = struct.pack("<H", 121) + bytes(self.ram_r6a)
                return b"\x6e\x02\xe1"
            if req == b"\x2e\x02\xe1\x00\x00\x80\x00":
                lrn = self.ram_r67[0x21] & 0x0F
                self.ram_r67[0x20] = lrn
                self.ram_r68[0x42] &= ~0x01
                self.ram_r68[0x49] = 0x01
                self.ram_immo_mode = 0x01
                self.ram_r69[:] = b"\xaa" * 32
                self.records[0x0067] = struct.pack("<H", 39) + bytes(self.ram_r67)
                mut68 = bytearray(self.records[0x0068])
                mut68[2:78] = self.ram_r68
                self.records[0x0068] = bytes(mut68)
                self.records[0x0069] = struct.pack("<H", 34) + bytes(self.ram_r69)
                return b"\x6e\x02\xe1"
            if req[:2] == b"\x23\x44" and len(req) == 10:
                addr, sz = struct.unpack(">II", req[2:10])
                if 0xFEDD5508 <= addr and addr + sz <= 0xFEDD5508 + 256:
                    off = addr - 0xFEDD5508
                    return b"\x63" + bytes(self.ram_staging[off : off + sz])
                if addr == 0xFEDC8075 and sz == 1:
                    return bytes([0x63, self.ram_immo_mode])
                if (addr >> 16) == 0xEF00:
                    blk = (addr >> 8) & 0xFF
                    off = addr & 0xFF
                    return b"\x63" + self.records[blk][off : off + sz]
            if req[:2] == b"\x3d\x44" and len(req) > 10:
                self.write_count += 1
                if self.write_count == self.fail_write:
                    raise TimeoutError("simulated write timeout")
                addr, sz = struct.unpack(">II", req[2:10])
                payload = req[10 : 10 + sz]
                if (addr >> 16) == 0xEF00:
                    blk = (addr >> 8) & 0xFF
                    off = addr & 0xFF
                    mut = bytearray(self.records[blk])
                    mut[off : off + sz] = payload
                    self.records[blk] = bytes(mut)
                    return b"\x7d"
                if 0xFEDC802C <= addr and addr + sz <= 0xFEDC802C + 76:
                    off = addr - 0xFEDC802C
                    self.ram_r68[off : off + sz] = payload
                    return b"\x7d"
                if 0xFEDC807A <= addr and addr + sz <= 0xFEDC807A + 37:
                    off = addr - 0xFEDC807A
                    self.ram_r67[off : off + sz] = payload
                    return b"\x7d"
                if 0xFEDC7F90 <= addr and addr + sz <= 0xFEDC7F90 + 32:
                    off = addr - 0xFEDC7F90
                    self.ram_r69[off : off + sz] = payload
                    return b"\x7d"
                if 0xFEDC809F <= addr and addr + sz <= 0xFEDC809F + 119:
                    off = addr - 0xFEDC809F
                    self.ram_r6a[off : off + sz] = payload
                    return b"\x7d"
                if (addr >> 16) in (0xFEDC, 0xFEDD):
                    return b"\x7d"
            raise UdsNegativeResponse(req[0], 0x31, b"\x7f")

    return SimpleNamespace(
        link=_FirmwareJob7KombiLink(),
        chip=_TransponderChip,
        s0=s0,
        s1=s1,
        kc=kc,
        sl6_key=sl6_key,
        sl7_key=sl7_key,
        fd11_id=fd11_id,
        slot_a=slot_a,
        slot_b=slot_b,
        crc_a=crc_a_le,
        crc_b=crc_b_le,
        options=dict(
            s0_hex=s0.hex(),
            s1_hex=s1.hex(),
            kc_hex=kc.hex(),
            allowed_keys=4,
            expected_crc_a_le=crc_a_le.hex(),
            expected_crc_b_le=crc_b_le.hex(),
            sl7_key=sl7_key,
            wake_seconds=0.0,
        ),
    )


@pytest.mark.parametrize(
    ("fault", "message"),
    [
        ("active", "can.kombi.additive_already_active"),
        ("count", "can.coil.source_mismatch"),
        ("id", "can.coil.source_mismatch"),
        ("blank", "can.coil.source_mismatch"),
        ("crc_a", "can.kombi.additive_crc_unconfirmed"),
        ("crc_b", "can.kombi.additive_crc_unconfirmed"),
    ],
)
def test_kombi_additive_checks_before_any_write(fault: str, message: str) -> None:
    case = _kombi_0310_learning_case()
    link = case.link
    r67 = bytearray(link.records[0x67])
    r68 = bytearray(link.records[0x68])
    if fault == "active":
        r68[0x4B] = 5
    elif fault == "count":
        r67[0x23] = 1  # Two live IDs, stale persisted count.
    elif fault == "id":
        r67[2] ^= 1
    elif fault == "blank":
        r67[2:] = b"\xff" * 37
    elif fault == "crc_a":
        r68[0x38] ^= 1
    elif fault == "crc_b":
        r68[0x3C] ^= 1
    link.records[0x67], link.records[0x68] = bytes(r67), bytes(r68)
    before = dict(link.records)
    with pytest.raises(RuntimeError) as exc:
        can_kombi_mod.kombi_prepare_additive_coil_learning(link, **case.options)
    assert str(exc.value) == tr(message)
    assert not link.write_count and before == link.records
    assert getattr(link, "_coil_progress", None) is None


@pytest.mark.parametrize("failed_write", range(1, 15))
def test_kombi_additive_write_failure_never_commits_learning(failed_write: int) -> None:
    # One mode transition, three persisted records, nine RAM mirrors, then the mode commit.
    case = _kombi_0310_learning_case()
    link = case.link
    link.fail_write = failed_write
    old_ids = link.records[0x67][2:10]
    log = []
    with pytest.raises(TimeoutError, match="simulated write timeout"):
        can_kombi_mod.kombi_prepare_additive_coil_learning(
            link, reporter=OperationReporter(on_log=log.append), **case.options
        )
    assert link.ram_immo_mode == link.records[0x68][0x4B] == 1
    assert link.records[0x67][2:10] == old_ids
    assert link._active_coil_learn_mode is None and link._coil_progress is None
    assert log[-1].level == "warning"
    assert not any(entry.level == "success" for entry in log)


@pytest.mark.parametrize("after_write", [1, 2, 3, 4, 14])
def test_kombi_additive_false_reload_is_failure(monkeypatch: pytest.MonkeyPatch, after_write: int) -> None:
    case = _kombi_0310_learning_case()
    link = case.link
    original = can_kombi_mod.kombi_nvm_reload_block

    def reload(lnk: Any, *args: Any, **kwargs: Any) -> bool:
        return False if lnk.write_count == after_write else original(lnk, *args, **kwargs)

    monkeypatch.setattr(can_kombi_mod, "kombi_nvm_reload_block", reload)
    with pytest.raises(RuntimeError):
        can_kombi_mod.kombi_prepare_additive_coil_learning(link, **case.options)
    assert link._active_coil_learn_mode is None and link._coil_progress is None
    if after_write < 14:
        assert link.ram_immo_mode == link.records[0x68][0x4B] == 1
    else:
        # The final command has already been accepted. Do not retry or report readiness.
        assert link.write_count == 14 and link.ram_immo_mode != 5


@pytest.mark.parametrize("fail_mirror", [False, True])
def test_kombi_additive_aborted_before_commit_restores_pending_records(
    monkeypatch: pytest.MonkeyPatch, fail_mirror: bool
) -> None:
    records, _, fixture_key = _build_issue_303_5f0920861_records()
    link = _Issue303Kombi2210Link(dict(records), via_gateway=True)
    kombi_ensure_sl7(link, sl7_key=fixture_key, wake_seconds=0.0)  # type: ignore[arg-type]
    original = can_kombi_mod.fpke_write_memory_0x3d

    def write(lnk: Any, address: int, data: bytes, **kwargs: Any) -> None:
        if fail_mirror and address == link.ram_fd11_state_addr:
            raise TimeoutError("simulated mirror timeout")
        original(lnk, address, data, **kwargs)

    monkeypatch.setattr(can_kombi_mod, "fpke_write_memory_0x3d", write)
    with pytest.raises(RuntimeError if fail_mirror else TimeoutError) as exc:
        with can_kombi_mod.kombi_temporary_immo_mode0(
            link,  # type: ignore[arg-type]
            restore_mode=5,
            backup_dflash=build_kombi_eel_dflash(records, eel_ids=link.eel_ids),
            skip_restore_eids=frozenset({0x0067, 0x0068, 0x0069}),
            guard_learning=True,
        ):
            assert not fail_mirror
            raise TimeoutError("before changes")
    if fail_mirror:
        assert isinstance(exc.value.__cause__, TimeoutError)
    assert link.fde3_calls == 1
    assert link.ram_immo_mode == 1
    assert link.records == records


def test_kombi_additive_lost_ack_does_not_retry_or_claim_a_rollback(monkeypatch: pytest.MonkeyPatch) -> None:
    case = _kombi_0310_learning_case()
    link = case.link
    before = dict(link.records)
    log = []
    original = can_kombi_mod.fpke_write_memory_0x3d

    def lose_reply(*args: Any, **kwargs: Any) -> None:
        original(*args, **kwargs)
        raise TimeoutError("simulated lost reply")

    monkeypatch.setattr(can_kombi_mod, "fpke_write_memory_0x3d", lose_reply)
    with pytest.raises(TimeoutError, match="lost reply"):
        can_kombi_mod.kombi_prepare_additive_coil_learning(
            link, reporter=OperationReporter(on_log=log.append), **case.options
        )
    assert link.records != before and link.write_count == 1
    assert log[-1].message == tr("can.kombi.additive_state_uncertain", stage="1A")
    assert link._active_coil_learn_mode is None and link._coil_progress is None


def test_kombi_additive_cancellation_never_arms_the_next_step(monkeypatch: pytest.MonkeyPatch) -> None:
    case = _kombi_0310_learning_case()
    link = case.link
    log = []
    reporter = OperationReporter(on_log=log.append)
    original = can_kombi_mod.fpke_write_memory_0x3d

    def cancel_during_write(*args: Any, **kwargs: Any) -> None:
        original(*args, **kwargs)
        if link.write_count == 2:
            reporter.cancel()

    monkeypatch.setattr(can_kombi_mod, "fpke_write_memory_0x3d", cancel_during_write)
    with pytest.raises(OperationCancelledError):
        can_kombi_mod.kombi_prepare_additive_coil_learning(link, reporter=reporter, **case.options)
    # The request is deferred across the write. Local permission to proceed is withheld.
    assert link.write_count == 14
    assert not any(entry.level == "success" for entry in log)
    assert link._active_coil_learn_mode is None and link._coil_progress is None


def test_kombi_additive_repeat_preserves_original_flags() -> None:
    case = _kombi_0310_learning_case()
    link = case.link
    r68 = bytearray(link.records[0x68])
    r68[0x4D] = 0x80
    link.records[0x68] = bytes(r68)
    can_kombi_mod.kombi_prepare_additive_coil_learning(link, **case.options)
    original = link._saved_coil_key_flags
    baseline = link._coil_progress
    assert original and baseline and link.write_count == 14
    with pytest.raises(RuntimeError):
        can_kombi_mod.kombi_prepare_additive_coil_learning(link, **case.options)
    assert link._saved_coil_key_flags == original
    assert link._coil_progress == baseline and link.write_count == 14


@pytest.mark.parametrize("fault", ["cancel", "timeout", "wrong_family", "no_room", "incomplete"])
def test_kombi_additive_must_confirm_before_arming(monkeypatch: pytest.MonkeyPatch, fault: str) -> None:
    case = _kombi_0310_learning_case()
    link = case.link
    reporter = OperationReporter()
    original = can_kombi_mod.fpke_coil_poll_transponder

    def poll(lnk: Any, **kwargs: Any) -> dict[str, Any]:
        state = original(lnk, **kwargs)
        if lnk.write_count:
            assert getattr(lnk, "_active_coil_learn_mode", None) is None
            assert getattr(lnk, "_coil_progress", None) is None
            if fault == "cancel":
                reporter.cancel()
            elif fault == "timeout":
                raise TimeoutError("simulated poll timeout")
            elif fault == "wrong_family":
                state["mode_family"] = 2
            elif fault == "no_room":
                state["remaining_keys"] = 0
            elif fault == "incomplete":
                state["learned_key_ids"].pop()
        return state

    monkeypatch.setattr(can_kombi_mod, "fpke_coil_poll_transponder", poll)
    error = {"cancel": OperationCancelledError, "timeout": TimeoutError}.get(fault, RuntimeError)
    with pytest.raises(error):
        can_kombi_mod.kombi_prepare_additive_coil_learning(link, reporter=reporter, **case.options)
    assert link.write_count == 14
    assert link._active_coil_learn_mode is None and link._coil_progress is None


@pytest.mark.parametrize("mismatch", ["poll", "stored", "timeout", "ram", "reload"])
def test_kombi_finish_cannot_overwrite_divergent_lists_or_ignore_errors(monkeypatch, mismatch):
    case = _kombi_0310_learning_case()
    link = case.link
    can_kombi_mod.kombi_prepare_additive_coil_learning(link, **case.options)
    before = link.write_count
    confirmed = link._coil_progress
    original = link.request_uds

    def request(req, *args, **kwargs):
        if req[:3] == b"\x2e\x02\xe1":
            if mismatch == "timeout":
                raise TimeoutError("no response")
            return b"\x6e\x02\xe1"  # acknowledged without closing
        return original(req, *args, **kwargs)

    monkeypatch.setattr(link, "request_uds", request)
    if mismatch == "poll":
        link.ram_r67[0] ^= 1
    elif mismatch == "stored":
        old = bytearray(link.records[0x67])
        old[2] ^= 1
        link.records[0x67] = bytes(old)
    elif mismatch == "ram":
        link.fail_write = before + 4
    elif mismatch == "reload":
        reload_block = can_kombi_mod.kombi_nvm_reload_block

        def reload(lnk, *args, **kwargs):
            return False if lnk.write_count == before + 2 else reload_block(lnk, *args, **kwargs)

        monkeypatch.setattr(can_kombi_mod, "kombi_nvm_reload_block", reload)
    logs = []
    with pytest.raises((RuntimeError, TimeoutError)):
        can_kombi_mod.kombi_finish_coil_key_learning(
            link, sl7_key=case.sl7_key, reporter=OperationReporter(on_log=logs.append)
        )
    if mismatch in ("timeout", "poll", "stored"):
        assert link.write_count == before
    assert link._coil_progress == confirmed
    assert link._coil_attempt_uncertain
    assert not any(entry.level == "success" for entry in logs)


@pytest.mark.parametrize(("pn", "sw"), [("5JA920740B", "2318"), ("3G0920740C", "0310")])
def test_kombi_5ja_2318_and_3g0_0310_additive_learning_zeroes_slots_and_logs_job7_status(pn: str, sw: str) -> None:
    """SW 2318 & 3G0 0310 must NEVER be blocked in 1A/Finish; 1A must clear Slot A/B output buffers (not pre-fill),
    and NRC 0x25 RAM probing must log Job 7 status at ram_slot_a_addr + 0x30."""
    case = _kombi_0310_learning_case()
    link = case.link
    link._last_ident_pn, link._last_ident_sw = pn, sw
    prof = _get_link_kombi_profile(link)
    slot_a_addr = int(prof["ram_slot_a_addr"])
    slot_b_addr = int(prof["ram_slot_b_addr"])
    s0_addr = int(prof["ram_s0_addr"])
    r68_base = int(prof["ram_eel68_addr"])

    ram_written: dict[int, bytes] = {}
    orig_req = link.request_uds

    def _spy_req(req: bytes, expected_sid: int, timeout: float = 2.0) -> bytes:
        if req[:2] == b"\x3d\x44" and len(req) > 10:
            addr, sz = struct.unpack(">II", req[2:10])
            ram_written[addr] = req[10 : 10 + sz]
        if req[:2] == b"\x23\x44" and len(req) == 10:
            addr, sz = struct.unpack(">II", req[2:10])
            if addr == slot_a_addr and sz == 16:
                return b"\x63" + ram_written.get(slot_a_addr, b"\x00" * 16)
            if addr == slot_a_addr + 0x30 and sz == 4:
                return b"\x63\x00\x20\x10\x00"
            if addr == r68_base + 0x42 and sz == 1:
                return b"\x63" + bytes([link.ram_r68[0x42]])
            if addr == int(prof["ram_eel69_addr"]) and sz == 32:
                return b"\x63" + bytes(link.ram_r69)
        return orig_req(req, expected_sid, timeout=timeout)

    link.request_uds = _spy_req  # type: ignore[method-assign]
    # Even if an older backup dump had different key IDs, live 02E5.. + live EEL 0x67 + live CRC_A/B are authoritative.
    opts = {**case.options, "existing_key_display_ids": ["01010101"]}
    prep_logs: list[Any] = []
    prep = can_kombi_mod.kombi_prepare_additive_coil_learning(
        link,
        reporter=OperationReporter(on_log=prep_logs.append),
        **opts,
    )
    assert prep["ok"] is True
    assert ram_written[slot_a_addr] == b"\x00" * 16
    assert ram_written[slot_b_addr] == b"\x00" * 16
    assert ram_written[s0_addr] == b"\xaa" * 32
    assert bytes(link.ram_r69) == case.s0 + case.s1
    assert any("Kombi 1A RAM readback:" in e.message and "==S0||S1:True" in e.message for e in prep_logs)

    # Simulate NRC 0x25 probe reading Job 7 status at ram_slot_a_addr + 0x30 and immo_flags at r68_base + 0x42
    probe_logs: list[Any] = []
    assert (
        can_kombi_mod._kombi_probe_own_locked_key_missing_sync(
            link,
            sl7_key=case.sl7_key,
            reporter=OperationReporter(on_log=probe_logs.append),
        )
        is False
    )
    assert any("job7_status" in e.message and "00201000" in e.message for e in probe_logs)

    fin = can_kombi_mod.kombi_finish_coil_key_learning(link, restore_key_flags=0x80, sl7_key=case.sl7_key)
    assert fin["ok"] is True
    assert fin["poll"]["mode_family"] == 2


def test_kombi_blank_key_job7_job9_half_locked_recovery_02f7_ocu_and_kessy_2220(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Exercise simulated Job 7 + Job 9 blank-key learning, half-locked key completion, 2E 02F7 partner bits, and SW 2220 KESSY flags."""
    from PySide6.QtWidgets import QMessageBox
    from contitool.can.fpke import fpke_learn_next_key_on_coil, fpke_start_coil_key_learning
    from contitool.can.kombi import kombi_finish_coil_key_learning, kombi_prepare_additive_coil_learning
    from contitool.core.bcm import (
        bcm_extract_cluster_ffb_material,
        bcm_merge_cluster_and_bcm_ffb_keys,
    )
    from contitool.core.fpke import fpke_verify_s0_s1
    from contitool.gui.app import create_window
    from contitool.gui.cluster.services import ClusterServices
    from contitool.gui.dialogs.cluster_learning import ClusterLearningDialog

    case = _kombi_0310_learning_case()
    sim = case.link
    kc, s0, s1 = case.kc, case.s0, case.s1
    sl6_key, sl7_key, fd11_id = case.sl6_key, case.sl7_key, case.fd11_id
    slot_a, slot_b = case.slot_a, case.slot_b
    crc_a_le, crc_b_le = case.crc_a, case.crc_b

    # 1) Brand-new blank key (#3) learns cleanly in 1A (Mode 5) AND populates EEL 0x006A despite prior stale queue_count=0xFF!
    blank_chip = case.chip("55AA1122", bytes.fromhex("78563412"), 19, cs_locked=False)
    sim.chip = blank_chip
    prep = kombi_prepare_additive_coil_learning(sim, **case.options)
    assert prep["ok"] is True
    assert (sim.ram_r68[0x42] & 0x01) == 0x01
    assert sim.ram_r68[0x43:0x49] == b"\x00" * 6  # DID 0x02EF[0] Class-0 lockout timer is 0, NOT 1!

    res_k3 = fpke_learn_next_key_on_coil(sim, kc_hex=kc.hex(), sl7_key=sl7_key)  # type: ignore[arg-type]
    assert res_k3["learned_keys"] == 3
    assert res_k3["learned_key_ids"] == ["1016BCF6", "1016BC26", "55AA1122"]
    assert blank_chip.cs_locked is True and blank_chip.slots_locked is True
    assert blank_chip.slot_a == slot_a and blank_chip.slot_b == slot_b

    # 2) Half-locked key `90D59A27` (CS locked to this cluster's K_c by an interrupted attempt, Slot A/B still unlocked)
    # finishes programming Slot A/B + 0x9911 + EEL 0x0067 + EEL 0x006A cleanly on `40 01`!
    half_locked_90d5 = case.chip("90D59A27", bytes.fromhex("efcdab89"), 7, cs_locked=True)
    sim.chip = half_locked_90d5
    res_k4 = fpke_learn_next_key_on_coil(sim, kc_hex=kc.hex(), sl7_key=sl7_key)  # type: ignore[arg-type]
    assert res_k4["learned_keys"] == 4
    assert res_k4["learned_key_ids"] == ["1016BCF6", "1016BC26", "55AA1122", "90D59A27"]
    assert half_locked_90d5.slots_locked is True
    assert half_locked_90d5.slot_a == slot_a and half_locked_90d5.slot_b == slot_b

    fin = kombi_finish_coil_key_learning(sim, sync_channel3=False, kc_hex=kc.hex(), sl7_key=sl7_key)  # type: ignore[arg-type]
    assert fin["ok"] is True
    assert fin["learned_keys"] == 4

    # Verify EEL 0x006A holds slots #3 and #4, and `bcm_merge_cluster_and_bcm_ffb_keys` merges existing BCM slots #1 & #2 + new #3 & #4!
    df_after = build_kombi_eel_dflash(sim.records)
    mat = bcm_extract_cluster_ffb_material(df_after, freq_code=0x03)
    assert [k["slot_number"] for k in mat["valid_ffb_keys"]] == [3, 4]
    existing_bcm_slots = [
        {"slot": 1, "populated": True, "display_id": "A1000001", "serial_le_hex": "010000a1", "rolling_counter": 5400},
        {"slot": 2, "populated": True, "display_id": "A2000002", "serial_le_hex": "020000a2", "rolling_counter": 3100},
    ]
    merged, origin = bcm_merge_cluster_and_bcm_ffb_keys(mat, existing_bcm_slots, freq_code=0x03)
    assert origin == "cluster_6a_plus_bcm"
    assert [(m["slot_number"], m["display_id"]) for m in merged] == [
        (1, "A1000001"),
        (2, "A2000002"),
        (3, "12345678"),
        (4, "89ABCDEF"),
    ]

    # 3) 2E 02F7 (`1B`) preserves OCU (`0x40`, bit 7 of P[0x42]) on 8-partner Kombi, and retries with `& 0x3F` on 6-partner NRC 0x31!
    res_02f7_8p = fpke_start_coil_key_learning(
        sim,  # type: ignore[arg-type]
        vin="TMBJJ7NE9J0123456",
        s0_hex=s0.hex(),
        s1_hex=s1.hex(),
        kc_hex=kc.hex(),
        power_class=0x37,
        allowed_keys=2,
        partner_mask=0x61,
        expected_crc_a_le=crc_a_le.hex(),
        expected_crc_b_le=crc_b_le.hex(),
    )
    assert res_02f7_8p["ok"] is True
    assert sim.last_02f7_plain[0x42] == (0x80 | 2)  # OCU (0x40 -> P[0x42] bit 7) preserved!

    sim.reject_6bit_02f7_once = True
    res_02f7_6p = fpke_start_coil_key_learning(
        sim,  # type: ignore[arg-type]
        vin="TMBJJ7NE9J0123456",
        s0_hex=s0.hex(),
        s1_hex=s1.hex(),
        kc_hex=kc.hex(),
        power_class=0x37,
        allowed_keys=2,
        partner_mask=0x61,
        expected_crc_a_le=crc_a_le.hex(),
        expected_crc_b_le=crc_b_le.hex(),
    )
    assert res_02f7_6p["ok"] is True
    assert sim.last_02f7_plain[0x42] == 2  # automatic fallback to 6-partner mask succeeded!

    # 4) SW 2220 KESSY dump (`r68[0x41] = 0xA3`) preserves `_key_flags == 0x80` in ClusterLearningDialog,
    # and `1A` + `chk_sync_ch3` prompts and switches safely to `80 00` when user confirms `Yes`!
    recs_2220 = _build_records_for_table(
        EEL_KOMBI_2220_IDS,
        vin="WAUZZZ8V4FA123456",
        part_number="8V0920860E  ",
        sw_version="2220",
        fd11_id=fd11_id,
        sl6_key=sl6_key,
        sl7_key=sl7_key,
        r68_kessy_byte=0xA3,  # KESSY (0x80) + ELV (0x20) + GSG (0x02) + MSG_1 (0x01)
    )
    r68_2220 = bytearray(recs_2220[0x0068])
    r68_2220[0x28:0x38] = kc
    r68_2220[0x38:0x3C] = crc_a_le
    r68_2220[0x3C:0x40] = crc_b_le
    r68_2220[0x41] = 0xA3  # SW 2220 packs KESSY (0x80) + 6-bit partner mask (0x23) at rec_68[0x41]
    r68_2220[0x4D:] = b"\xff" * (len(r68_2220) - 0x4D)
    recs_2220[0x0068] = bytes(r68_2220)
    info_2220 = analyze_kombi_dflash(build_kombi_eel_dflash(recs_2220, eel_ids=EEL_KOMBI_2220_IDS))
    assert info_2220["immo_config"]["partners_mask"] == 0x23
    assert info_2220["immo_config"]["key_over_can"] is True
    assert info_2220["immo_config"]["key_transport_raw"] == 0x80

    app, win = create_window()
    try:
        finish_sync_args: list[bool] = []
        # A separate dialog on a different panel must not inherit the mode-2 link above.
        finish_link = SimpleNamespace(via_gateway=False, _active_coil_learn_mode=5)
        svc = ClusterServices(
            active_link=lambda *_a, **_kw: finish_link,
            open_link=lambda *_a, **_kw: finish_link,
            ensure_ready=lambda *_a, **_kw: True,
            run_dialog=lambda *_a, **_kw: 0,
            validate=fpke_verify_s0_s1,
            finish=lambda _lnk, *, sync_channel3=False, **_kw: (
                finish_sync_args.append(bool(sync_channel3)) or {
                    "ok": True, "learned_keys": 3, "learned_key_ids": ["ABCD0001", "ABCD0002", "ABCD0003"]
                }
            ),
        )

        class _Dlg2220(ClusterLearningDialog):
            services = staticmethod(lambda: svc)

        dlg = _Dlg2220(
            win.conn,
            win.runner,
            dflash_info=info_2220,
            part_number="8V0920860E",
            kombi_mode=False,
            parent=win,
        )
        assert dlg._key_flags == 0x80
        dlg._active_coil_learn_mode = 5
        dlg._additive_preserved_keys = 2
        dlg.chk_sync_ch3.setChecked(True)
        monkeypatch.setattr(
            QMessageBox,
            "question",
            lambda *_a, **_kw: QMessageBox.StandardButton.Yes,
        )
        dlg.run_finish_learning()
        deadline = time.monotonic() + 3.0
        while dlg.runner.is_busy and time.monotonic() < deadline:
            app.processEvents()
            time.sleep(0.01)
        app.processEvents()
        assert dlg.chk_sync_ch3.isChecked() is False
        assert finish_sync_args == [False]
        dlg.close()
    finally:
        cleanup_deadline = time.monotonic() + 3.0
        while win.runner.is_busy and time.monotonic() < cleanup_deadline:
            app.processEvents()
            time.sleep(0.01)
        win.close()


# ───────────────────────── Audi 8V0920856 (SW 2700, RH850 R7F701407, 180 EEL blocks) ─────────────────────────


def _build_8v0920856_sw2700_records(
    *,
    vin: str = "WAUB1GFF6KA000001",
    fd11_id: bytes = bytes.fromhex("100e100606003f0001101907015543"),
    sl6_key: bytes = bytes.fromhex("112233445566778899aabbccddeeff27"),
    sl7_key: bytes = bytes.fromhex("2132435465768798a9bacbdcedfe0f27"),
    ika_key: bytes = bytes.fromhex("a0a1a2a3a4a5a6a7a8a9aaabacadaeaf"),
    gfa_key: bytes = bytes.fromhex("b0b1b2b3b4b5b6b7b8b9babbbcbdbebf"),
) -> dict[int, bytes]:
    from contitool.core.kombi import EEL_KOMBI_2700_IDS

    recs: dict[int, bytes] = {}
    for eid, sz in sorted(EEL_KOMBI_2700_IDS.items()):
        recs[eid] = struct.pack("<H", sz) + (b"\xff" * (sz - 2))

    # Hardware-verified records from live 8V0920856 SW 2700 bench capture
    r01 = bytearray(b"\x58\x00\x43\x58\x01" + (b"." * 80) + b"\xff\xff\xff")
    recs[0x0001] = bytes(r01)

    r02 = bytearray(recs[0x0002])
    r02[2:11] = b"\xffAU370\x19\x22\xff"
    recs[0x0002] = bytes(r02)

    # Exact 44-byte EEL 0x0030 with big-endian CRC16 @ [41:43] = 0xEBCD and 0xFF pad @ [43]
    recs[0x0030] = bytes.fromhex(
        "2c0026121811111111111107ad091b2f8000080880ff01180000000000000000000000000000000000ebcdff"
    )
    recs[0x0035] = b"\x04\x00\x00\x00"

    # Non-CRC16 RH850 records 0x0038 (68 B), 0x003E (196 B), 0x0043 (16 B) — must NOT be overwritten by B2000 repair!
    r38 = bytearray(struct.pack("<H", 68) + (b"\x11" * 64) + b"\x12\x34")
    recs[0x0038] = bytes(r38)
    r3e = bytearray(struct.pack("<H", 196) + (b"\x22" * 192) + b"\x77\xe3")
    recs[0x003E] = bytes(r3e)
    r43 = bytearray(struct.pack("<H", 16) + bytes.fromhex("26121811111111111100ffffffff"))
    recs[0x0043] = bytes(r43)

    r45 = bytearray(recs[0x0045])
    r45[2:6] = b"2700"
    r45[6:12] = b"009068"
    r45[12:32] = b"EV_DashBoardVDDMQBAB"
    r45[37:49] = b"8V0920856   "
    r45[64:76] = b"8V0920856   "
    recs[0x0045] = bytes(r45)

    r46 = bytearray(recs[0x0046])
    r46[11:26] = b"8V0909525AD----"
    recs[0x0046] = bytes(r46)

    # 115,128 km = 57,564 * 2 (0x0000E0DC)
    r60 = bytearray(struct.pack("<H", 16) + b"\xff\xff" + (b"\x00" * 12))
    struct.pack_into("<3I", r60, 4, 0x0000E0DC, 0x0000E0DC, 0x0000E0DC)
    recs[0x0060] = bytes(r60)

    r63 = bytearray(struct.pack("<H", 128) + (b"\xff" * 126))
    r63[0x02:0x16] = _pack_crc32(fd11_id.ljust(16, b"\xff"))
    r63[0x16:0x2A] = _pack_crc32(sl6_key)
    r63[0x2A:0x3E] = _pack_crc32(sl7_key)
    r63[0x3E:0x52] = _pack_crc32(bytes(range(0x10, 0x20)))
    r63[0x52:0x76] = _pack_crc32(bytes.fromhex("1122334400010203") + (b"\xff" * 24))
    r63[0x76:0x7E] = _pack_crc32(bytes.fromhex("fc03fc03"))
    recs[0x0063] = bytes(r63)

    r64 = bytearray(struct.pack("<H", 148) + (b"\xff" * 146))
    r64[0x02:0x16] = _pack_crc32(bytes(range(0x20, 0x30)))
    r64[0x16:0x2A] = _pack_crc32(b"\xff" * 16)
    recs[0x0064] = bytes(r64)

    r66 = bytearray(struct.pack("<H", 24) + (b"\xff" * 22))
    r66[0x02:0x06] = bytes.fromhex("a1b2c3d4")
    r66[0x0C:0x10] = bytes.fromhex("e5f60718")
    recs[0x0066] = bytes(r66)

    r67 = bytearray(struct.pack("<H", 40) + (b"\xff" * 38))
    r67[2:6] = bytes.fromhex("10203040")
    r67[6:10] = bytes.fromhex("50607080")
    r67[0x22] = 2
    r67[0x23] = 0x22
    r67[0x24:0x27] = bytes([0, 0, 0])
    recs[0x0067] = bytes(r67)

    r68 = bytearray(struct.pack("<H", 128) + (b"\xff" * 126))
    r68[0x02:0x06] = b"\x05\x04\x14\x32"
    r68[0x16] = 0x03
    r68[0x17:0x28] = vin.encode("ascii")
    r68[0x28:0x38] = bytes(range(0x40, 0x50))
    r68[0x38:0x40] = bytes(range(0x50, 0x58))
    r68[0x40] = 0x4A
    r68[0x41] = 0x23
    r68[0x42] = 0x03
    r68[0x45:0x4B] = b"\x00" * 6
    r68[0x4B] = 0x01
    r68[0x4C] = 0x01
    r68[0x4D] = 0x80
    recs[0x0068] = bytes(r68)

    r69 = bytearray(struct.pack("<H", 36) + (b"\xff" * 34))
    recs[0x0069] = bytes(r69)

    r6a = bytearray(struct.pack("<H", 124) + (b"\xff" * 122))
    recs[0x006A] = bytes(r6a)

    # 84-byte RH850 EEL 0x006B: IKA @ +0x02..+0x11, GFA (bank 0) @ +0x12..+0x21
    r6b = bytearray(struct.pack("<H", 84) + (b"\xff" * 82))
    r6b[0x02:0x12] = ika_key
    r6b[0x12:0x22] = gfa_key
    recs[0x006B] = bytes(r6b)

    r6c = bytearray(struct.pack("<H", 20) + bytes(range(0x70, 0x80)) + b"\xff\xff")
    recs[0x006C] = bytes(r6c)

    r6d = bytearray(struct.pack("<H", 100) + bytes.fromhex("00004d4d4d4d57415501") + (b"\x00" * 88))
    recs[0x006D] = bytes(r6d)

    # 148-byte EEL 0x00AA with big-endian CRC-16 @ [146:148]
    raa = bytearray(struct.pack("<H", 148) + (b"\x33" * 144) + b"\x00\x00")
    struct.pack_into(">H", raa, 146, kombi_crc16_ccitt(bytes(raa[2:146])))
    recs[0x00AA] = bytes(raa)
    return recs


def test_8v0920856_sw2700_rh850_profile_layout_and_detection(tmp_path: Path) -> None:
    """Verify `8V0920856 (SW 2700/2800)` 180-record RH850 layout, programmer dump recognition (including `.FBL_RSAKEY`),
    5 MiB `Cflash.bin` detection, and strict non-regression on `FPK_E` (`83A` / `1703`)."""
    from contitool.core.fpke import (
        EEL_83A_IDS,
        EEL_1703_IDS,
        apply_fpke_dflash_fbl_rsa_key,
        detect_fpke_files,
        eel_append_records,
    )
    from contitool.core.kombi import (
        EEL_KOMBI_2700_IDS,
        KOMBI_2700_CFLASH_SIZE,
        KOMBI_EEL_2700_LOGICAL_SIZE,
        _build_empty_eel_t01_pool,
        detect_kombi_files,
        kombi_eel_layout,
    )

    prof = get_kombi_sw_profile("2700", "8V0920856")
    assert prof["sw_profile"] == "2700"
    assert prof["platform"] == "RH850-KOMBI-2700"
    assert prof["is_rh850"] is True
    assert prof["sa1_ram_locked"] is True
    assert prof["cflash_size"] == KOMBI_2700_CFLASH_SIZE == 0x500000
    assert prof["ram_eel_phys_table_addr"] == 0xFEDA0E70
    assert len(prof["eel_ids"]) == 180
    assert prof["eel_logical_size"] == KOMBI_EEL_2700_LOGICAL_SIZE == 13856
    assert all(sz % 4 == 0 for sz in EEL_KOMBI_2700_IDS.values())

    recs = _build_8v0920856_sw2700_records()
    logical_blob = b"".join(recs[eid] for eid in sorted(recs))
    assert len(logical_blob) == KOMBI_EEL_2700_LOGICAL_SIZE
    assert is_kombi_dflash(logical_blob) is True

    df_synth = build_kombi_eel_dflash(recs, eel_ids=EEL_KOMBI_2700_IDS)
    df_prog_with_rsa = apply_fpke_dflash_fbl_rsa_key(df_synth, restore_stock=True, populate_metadata=True)
    assert is_kombi_dflash(df_synth) is True
    assert is_kombi_dflash(df_prog_with_rsa) is True

    lay = kombi_eel_layout(df_prog_with_rsa)
    assert len(lay["ids"]) == 180
    assert lay["ids"][1] == 88
    assert lay["ids"][0x30] == 44
    assert lay["ids"][0x6B] == 84
    assert lay["ids"][180] == 12

    dump_dir = tmp_path / "8v0920856_prog"
    dump_dir.mkdir()
    (dump_dir / "Dflash.bin").write_bytes(df_prog_with_rsa)
    (dump_dir / "Cflash.bin").write_bytes(b"\xff" * KOMBI_2700_CFLASH_SIZE)
    assert detect_fpke_files([dump_dir]) == {}
    det_k = detect_kombi_files([dump_dir])
    assert det_k["dflash"] == dump_dir / "Dflash.bin"
    assert det_k["cflash"] == dump_dir / "Cflash.bin"

    # Genuine FPK_E pools (83A 235-ID and 1703 162-ID) must NEVER be misclassified as Kombi
    for fpke_ids, odx_bytes in ((EEL_83A_IDS, b"EV_DashBoardVDDMQBA0"), (EEL_1703_IDS, b"EV_DashBoardVDDMQBA0")):
        f_recs = {eid: struct.pack("<H", sz) + (b"\xaa" * (sz - 2)) for eid, sz in sorted(fpke_ids.items())}
        r45_f = bytearray(f_recs[0x45])
        r45_f[12:32] = odx_bytes
        f_recs[0x45] = bytes(r45_f)
        f_pool = eel_append_records(
            _build_empty_eel_t01_pool(f_recs[1]),
            f_recs,
            layout={"vb": 0x800, "n_vb": 28, "base": 0, "threshold": 8, "ids": fpke_ids},
        )
        assert is_kombi_dflash(f_pool) is False


def test_8v0920856_crc16_b2000_repair_and_donor_transfer_from_v850e2() -> None:
    """Verify 44-byte `EEL 0x0030` (`[41:43]` CRC-16) & `0x00AA` integrity, safe `B2000` repair preserving
    `0x0038`/`0x003E`/`0x0043`, and cross-generation donor transfer from V850E2 `8V0920873L` (`50 B` `0x6B`)
    to RH850 `8V0920856` (`84 B` `0x6B`)."""
    from contitool.core.kombi import (
        EEL_KOMBI_2700_IDS,
        analyze_kombi_b2000_dflash,
        eel_read_record_any,
        extract_kombi_immo_passport,
        kombi_eel_layout,
        repair_kombi_b2000_dflash,
        transfer_kombi_donor_to_target,
    )

    recs_b = _build_8v0920856_sw2700_records()
    # Latch permanent B200041 slot in 0x005D (matching live 8V0920856 observation) and corrupt 0x0030 CRC16
    recs_b[0x005D] = bytes.fromhex("0c000101ffffe003000000ff")
    df_b = build_kombi_eel_dflash(recs_b, eel_ids=EEL_KOMBI_2700_IDS)

    info_b = analyze_kombi_dflash(df_b)
    assert info_b["platform"] == "RH850-KOMBI-2700"
    assert info_b["mcu"] == "Renesas RH850/D1M1H (R7F701407)"
    assert info_b["metadata"]["part_number"] == "8V0920856"
    assert info_b["metadata"]["sw_version_eel"] == "2700"
    assert info_b["metadata"]["dataset_pn"] == "8V0909525AD"
    assert info_b["metadata"]["odometer_km"] == 115128
    assert info_b["metadata"]["coding_crc16_hex"] == "EBCD"
    assert info_b["metadata"]["coding_crc16_valid"] is True
    assert info_b["crc16_checks"]["0x30"]["valid"] is True
    assert info_b["crc16_checks"]["0xAA"]["valid"] is True
    assert "0x3E" not in info_b["crc16_checks"]

    # Corrupt r30[41:43] CRC16 and verify B2000 repair fixes r30[41:43] + clears 0x005D WITHOUT touching 0x38/0x3E/0x43
    bad_recs = dict(recs_b)
    r30_bad = bytearray(bad_recs[0x0030])
    r30_bad[41:43] = b"\x00\x00"
    bad_recs[0x0030] = bytes(r30_bad)
    df_bad = build_kombi_eel_dflash(bad_recs, eel_ids=EEL_KOMBI_2700_IDS)
    b2_before = analyze_kombi_b2000_dflash(df_bad)
    assert [s["eel_id"] for s in b2_before["b2000_slots"]] == [0x005D]
    assert [r["eel_id"] for r in b2_before["bad_crc16_records"]] == [0x0030]

    df_rep, rep_meta = repair_kombi_b2000_dflash(df_bad)
    assert rep_meta["repaired_crc16_ids"] == ["0x0030"]
    assert rep_meta["after"]["needs_repair"] is False
    lay_rep = kombi_eel_layout(df_rep)
    assert eel_read_record_any(lay_rep, df_rep, 0x0030)[0] == recs_b[0x0030]
    assert eel_read_record_any(lay_rep, df_rep, 0x0038)[0] == recs_b[0x0038]
    assert eel_read_record_any(lay_rep, df_rep, 0x003E)[0] == recs_b[0x003E]
    assert eel_read_record_any(lay_rep, df_rep, 0x0043)[0] == recs_b[0x0043]

    # Cross-generation Donor A (8V0920873L SW 0311 V850E2, 132 blocks, 50B 0x006B) -> Recipient B (8V0920856 RH850, 180 blocks, 84B 0x006B)
    donor_recs = _build_records_for_table(
        EEL_KOMBI_0310_IDS,
        vin="WAUZZZ8V0FA000002",
        part_number="8V0920873L  ",
        sw_version="0311",
        fd11_id=bytes.fromhex("100e100606003f0000000000000873"),
        sl6_key=bytes.fromhex("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
        sl7_key=bytes.fromhex("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
        r68_kessy_byte=0x80,
    )
    donor_df = build_kombi_eel_dflash(donor_recs, eel_ids=EEL_KOMBI_0310_IDS)
    donor_pass = extract_kombi_immo_passport(donor_df)

    merged_df, summary = transfer_kombi_donor_to_target(
        donor_df,
        df_rep,
        copy_immo=True,
        copy_keys=True,
        copy_odometer=True,
        copy_cp=True,
    )
    assert summary["donor_part_number"] == "8V0920873L"
    assert summary["target_part_number"] == "8V0920856"
    assert summary["vin"] == "WAUZZZ8V0FA000002"
    assert summary["odometer_km"] == 100000

    after_pass = extract_kombi_immo_passport(merged_df)
    assert after_pass["eel_total_ids"] == 180
    assert after_pass["immo"]["cs"] == donor_pass["immo"]["cs"]
    assert after_pass["immo"]["power_class_hex"] == donor_pass["immo"]["power_class_hex"]
    assert after_pass["immo"]["mac4"] == donor_pass["immo"]["mac4"]
    assert after_pass["immo"]["keys"] == donor_pass["immo"]["keys"]
    # Verify V850E2 50B EEL 0x006B (+0x22 IKA, +0x12 GFA) mapped accurately into RH850 84B EEL 0x006B (+0x02 IKA, +0x12 GFA)!
    assert after_pass["component_protection_separate"]["ika_cp3"] == donor_pass["component_protection_separate"]["ika_cp3"]
    assert after_pass["component_protection_separate"]["cp1_gfa"] == donor_pass["component_protection_separate"]["cp1_gfa"]
    # Recipient B's own FD11 SL 7 key, coding (+ CRC16), SW 2700, and dataset 8V0909525AD remain intact!
    after_info = analyze_kombi_dflash(merged_df)
    by_key = {it["key_id"]: it["hex"] for it in after_info["items"]}
    assert by_key["fd11_l7"] == "2132435465768798a9bacbdcedfe0f27"
    assert after_info["metadata"]["coding_crc16_valid"] is True
    assert after_info["metadata"]["dataset_pn"] == "8V0909525AD"


def test_8v0920856_fe30_discovery_lockfree_fastfail_known_sl7_and_sa1_read(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify live CAN behavior on `8V0920856 SW 2700`:
    1) Keyless `kombi_extract_sl7_key` fails fast without sending dummy `2E FD 11 04` (never arming the 600s FD11 timer);
    2) `can_kombi_sa1_read` captures all 129 readable EEL records + `22 FE 30` (180 blocks, `0xFEDA0E70`) + `02ED`;
    3) `can_kombi_full_read(..., dflash_for_sl7=...)` reuses the programmer dump's `SL 7` key and reads all 180 records."""
    from contitool.can.kombi import can_kombi_full_read, can_kombi_sa1_read
    from contitool.core.kombi import EEL_KOMBI_2700_IDS

    monkeypatch.setattr(can_kombi_mod, "_has_saved_kombi_reports", lambda: False)
    recs = _build_8v0920856_sw2700_records()
    sl7_key = bytes.fromhex("2132435465768798a9bacbdcedfe0f27")
    fd11_id = bytes.fromhex("100e100606003f0001101907015543")
    prog_df = build_kombi_eel_dflash(recs, eel_ids=EEL_KOMBI_2700_IDS)
    protected_set = {95, *range(99, 149)}

    class _Mock8V0920856Link:
        def __init__(self) -> None:
            self.via_gateway = False
            self.level8_active = False
            self.session = 0x01
            self.sa1_unlocked = False
            self.sl_level = 2
            self.fd11_04_calls = 0
            self.seed = 0x12345678
            self.last_ch = b""
            self.last_t16 = b""
            self.last_t8 = b""

        def start_keepalive(self, _s: float = 0.0) -> None:
            return None

        def save_can_log(self, path: Path) -> None:
            path.write_text("", encoding="utf-8")

        def request_uds(self, req: bytes, expected_first_byte: int | None = None, *, timeout: float = 2.0) -> bytes:  # noqa: ARG002
            if req in (b"\x10\x01", b"\x10\x03", b"\x10\x4f", b"\x10\x60"):
                self.session = req[1]
                self.sa1_unlocked = False
                if self.session == 0x01:
                    self.sl_level = 2
                return bytes([0x50, req[1], 0x00, 0x32, 0x00, 0xC8])
            if req == b"\x3e\x00":
                return b"\x7e\x00"
            if req == b"\x22\xf1\x87":
                return b"\x62\xf1\x878V0920856   "
            if req == b"\x22\xf1\x89":
                return b"\x62\xf1\x892700"
            if req == b"\x22\xf1\x9e":
                return b"\x62\xf1\x9eEV_DashBoardVDDMQBAB"
            if req == b"\x22\x06\x00":
                return b"\x62\x06\x00" + recs[0x0030][11:31]
            if req == b"\x22\x22\x03":
                return b"\x62\x22\x03\x01\xc1\xb8"
            if req == b"\x22\x02\xed":
                return bytes.fromhex("6202ed0201034a020000000100")
            if req == b"\x22\x02\xee":
                return bytes.fromhex("6202ee1c00c0000000c0c00000")
            if req == b"\x22\xfe\x30" and self.session == 0x60:
                return bytes.fromhex("62fe300003151000b4000000200008feda0e700010")
            if req == b"\x27\x03":
                return b"\x67\x03" + self.seed.to_bytes(4, "big")
            if req[:2] == b"\x27\x04":
                if int.from_bytes(req[2:6], "big") != ((self.seed + KOMBI_SA1_DELTA) & 0xFFFFFFFF):
                    raise UdsNegativeResponse(0x27, 0x35, b"\x7f\x27\x35")
                self.sa1_unlocked = True
                return b"\x67\x04"
            if req == b"\x2e\xfd\x11\x0e":
                return b"\x6e\xfd\x11\x00\x00\x00"
            if req == b"\x2e\xfd\x11\x01":
                return bytes([0x6E, 0xFD, 0x11, self.sl_level])
            if req[:4] == b"\x2e\xfd\x11\x03" and len(req) == 29:
                self.last_t16 = req[4:20]
                self.last_t8 = req[20:28]
                self.last_ch = b"\x6e\xfd\x11" + bytes(range(1, 9)) + fd11_id
                return self.last_ch
            if req[:4] == b"\x2e\xfd\x11\x04":
                self.fd11_04_calls += 1
                exp = build_fd11_proof(self.last_ch, sl7_key, t16=self.last_t16, t8=self.last_t8)
                if req[4:] == exp:
                    self.sl_level = 7
                    return b"\x6e\xfd\x11"
                raise UdsNegativeResponse(0x2E, 0x35, b"\x7f\x2e\x35")
            if req[:2] == b"\x23\x44" and len(req) == 10:
                addr, sz = struct.unpack(">II", req[2:10])
                # At SL 7 in 10 60: 0x00031510 EEL descriptor table and 0xFF200000 64K RH850 DataFlash are readable
                if self.session == 0x60 and self.sl_level == 7:
                    if 0x00031510 <= addr and addr + sz <= 0x00031510 + 180 * 4:
                        tbl_bytes = b"".join(struct.pack("<HH", k, v) for k, v in sorted(EEL_KOMBI_2700_IDS.items()))
                        off = addr - 0x00031510
                        return b"\x63" + tbl_bytes[off : off + sz]
                    if 0xFF200000 <= addr and addr + sz <= 0xFF200000 + len(prog_df):
                        off = addr - 0xFF200000
                        return b"\x63" + prog_df[off : off + sz]
                    if (addr & 0xFFFF0000) == 0xEF000000:
                        eid = (addr >> 8) & 0xFF
                        boff = addr & 0xFF
                        if eid in recs and boff + sz <= len(recs[eid]):
                            return b"\x63" + recs[eid][boff : boff + sz]
                # In 10 4F + SA1: unprotected logical EEL records are readable; protected EEL & native RAM return 7F 23 33
                if self.session == 0x4F and self.sa1_unlocked and (addr & 0xFFFF0000) == 0xEF000000:
                    eid = (addr >> 8) & 0xFF
                    boff = addr & 0xFF
                    if eid > 180 or eid == 0:
                        raise UdsNegativeResponse(0x23, 0x31, b"\x7f\x23\x31")
                    if eid in protected_set:
                        raise UdsNegativeResponse(0x23, 0x33, b"\x7f\x23\x33")
                    return b"\x63" + recs[eid][boff : boff + sz]
                raise UdsNegativeResponse(0x23, 0x33, b"\x7f\x23\x33")
            raise UdsNegativeResponse(req[0], 0x31, b"\x7f")

    mock_link = _Mock8V0920856Link()

    @contextlib.contextmanager
    def _mock_sess(*_a: Any, **_kw: Any) -> Any:
        yield mock_link

    monkeypatch.setattr(can_kombi_mod, "_managed_kombi_session", _mock_sess)

    # 1) Keyless full read fails fast and sends ZERO 2E FD 11 04 proofs (so FD11 timer stays un-armed!)
    with pytest.raises(RuntimeError) as exc_lock:
        can_kombi_full_read("MOCK", session_dir=tmp_path / "keyless_fail", wake_seconds=0.0)
    assert "8V0920856" in str(exc_lock.value)
    assert mock_link.fd11_04_calls == 0

    # 2) SA1 snapshot reads all 129 accessible EEL records + 22 FE 30 layout + 02ED state cleanly
    sa1_rep = can_kombi_sa1_read("MOCK", session_dir=tmp_path / "sa1_snap", wake_seconds=0.0)
    assert sa1_rep["partial_sa1_only"] is True
    assert sa1_rep["complete_backup"] is False
    assert sa1_rep["eel_total_ids"] == 180
    assert sa1_rep["readable_eel_count"] == 129
    assert sa1_rep["protected_eel_count"] == 51
    assert sa1_rep["fe30_layout"]["phys_table_addr"] == "0xFEDA0E70"
    assert sa1_rep["metadata"]["odometer_km"] == 115128
    assert sa1_rep["metadata"]["coding_crc16_valid"] is True
    assert sa1_rep["uds_state"]["immo_02ed"]["power_class_hex"] == "0x4A"
    assert mock_link.fd11_04_calls == 0

    # 3) Full read with dflash_for_sl7 reuses SL 7 key and reads all 180 EEL records end-to-end
    full_rep = can_kombi_full_read(
        "MOCK",
        session_dir=tmp_path / "sl7_full",
        dflash_for_sl7=prog_df,
        wake_seconds=0.0,
    )
    assert full_rep["dflash"]["eel_blocks_read"] == 180
    assert full_rep["secrets"]["platform"] == "RH850-KOMBI-2700"
    assert full_rep["secrets"]["metadata"]["vin"] == "WAUB1GFF6KA000001"
    assert full_rep["secrets"]["metadata"]["odometer_km"] == 115128






