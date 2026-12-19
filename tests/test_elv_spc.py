"""Tests for ST SPC560D 2B ELV (Marquardt EV_ELVMarqMQBA0) Data Flash readout support."""

from __future__ import annotations

import json
from pathlib import Path
import struct
import time

import pytest

import contitool.core as core_pkg
from contitool.can.elv import (
    ElvCanLink,
    _backup_and_resolve_current_k5,
    can_elv_adapt,
    can_elv_check_bootloader,
    can_elv_clear_dtc,
    can_elv_read_dflash_spc,
    can_elv_read_idp,
    can_elv_reset_b2000,
    can_elv_reset_idac,
    can_elv_virginize,
    can_elv_write_coding,
)
from contitool.cli.main import main as cli_main
from contitool.core.elv import (
    ELV_DEV_MEM_RX_ID,
    ELV_DEV_MEM_TX_ID,
    elv_adapt_dflash,
    elv_build_dev_mem_read_frame,
    elv_build_eeh_payload,
    elv_compute_02f9_mac,
    elv_detect_folder_files,
    elv_detect_profile,
    elv_extract_seed10_from_pflash,
    elv_parse_dflash,
    elv_virginize_dflash,
)
from contitool.core.elv_spc import (
    ELV_SPC_ASAM_ODX,
    ELV_SPC_BLK8_CODING_DIDS,
    ELV_SPC_BLK33_SAFETY_DID,
    ELV_SPC_CLEAN_BLK33_SAFETY_64B,
    ELV_SPC_DEFAULT_SEED10,
    ELV_SPC_DFLASH_BASE_ADDR,
    ELV_SPC_DFLASH_BLOCK_BASES,
    ELV_SPC_DFLASH_BLOCK_COUNT,
    ELV_SPC_DFLASH_BLOCK_SIZE,
    ELV_SPC_DFLASH_END_ADDR,
    ELV_SPC_DFLASH_SIZE,
    ELV_SPC_EEE_BLOCK_HEADER_SIZE,
    ELV_SPC_EEE_RECORD_DELETED,
    ELV_SPC_EEE_RECORD_STRIDE,
    ELV_SPC_EEE_RECORD_TRANS_DELETED,
    ELV_SPC_EEE_RECORD_TRANS_VALID,
    ELV_SPC_EEE_RECORD_VALID,
    ELV_SPC_NVM_RECORDS,
    ELV_SPC_PART_NUMBERS,
    ELV_SPC_PFLASH_RESET_WORD,
    ELV_SPC_PFLASH_SIZE,
    ELV_SPC_SHADOW_FLASH_SEED_SIZE,
    ELV_SPC_SYSTEM_NAME,
    ELV_V850_ASAM_ODX,
    ELV_VARIANT_SPC560D,
    ELV_VARIANT_V850,
    elv_is_spc_dflash_bytes,
    elv_is_spc_pflash_bytes,
    elv_spc_adapt_dflash,
    elv_spc_analyze_dflash,
    elv_spc_build_eeh_payload,
    elv_spc_detect_variant,
    elv_spc_eee_record_stride,
    elv_spc_extract_seed10,
    elv_spc_parse_dflash,
    elv_spc_refuse_foreign_variant,
    elv_spc_repair_b2000_dflash,
    elv_spc_require_variant,
    elv_spc_update_dflash_records,
    elv_spc_virginize_dflash,
)
from contitool.gui.workspace import Workspace, other_ecu_dflash_label
from contitool.i18n import set_lang
from contitool.progress import NULL_REPORTER


def _make_c90fl_eee_64k() -> bytes:
    """Build a realistic 64 KiB SPC560D `C90FL_EEE` container (1 active block with 2 variable-stride records + 3 alternative blocks)."""
    buf = bytearray([0xFF]) * ELV_SPC_DFLASH_SIZE
    # Block 0 (0x00800000): ACTIVE (w0=0x00000000, erase_cycles=7, w2=0x0000FFFF)
    struct.pack_into(">III", buf, 0x0000, 0x0000_0000, 7, 0x0000_FFFF)
    # Record 0 (+0x0C): deleted old version of ID 0x0004 (dataID=0x0004, dataSize=12 -> stride 20 B)
    slot0 = ELV_SPC_EEE_BLOCK_HEADER_SIZE
    struct.pack_into(">IHH", buf, slot0, ELV_SPC_EEE_RECORD_DELETED, 0x0004, 12)
    buf[slot0 + 8 : slot0 + 8 + 12] = b"3Q0905861C  "
    # Record 1 (+0x20): valid latest version of ID 0x0004 (dataID=0x0004, dataSize=12 -> stride 20 B)
    slot1 = slot0 + elv_spc_eee_record_stride(12)
    struct.pack_into(">IHH", buf, slot1, ELV_SPC_EEE_RECORD_VALID, 0x0004, 12)
    buf[slot1 + 8 : slot1 + 8 + 12] = b"3Q0905861C  "
    # Blocks 1..3: ALTERNATIVE / COPY_START (w0=0x0000FFFF, erase_cycles=6, w2=0x0000FFFF)
    for blk_idx in (1, 2, 3):
        struct.pack_into(">III", buf, blk_idx * ELV_SPC_DFLASH_BLOCK_SIZE, 0x0000_FFFF, 6, 0x0000_FFFF)
    return bytes(buf)


def _make_spc560d_full_nvm_64k(
    *,
    part_number: str = "2Q0905861B",
    hw_part_number: str = "2Q0905861B",
    hw_version: str = "H09",
    sw_version: str = "0040",
    fazit: str = "TST-SPC22.06.2100000001",
    serial: str = "21000000000001",
    vin: str = "WVWZZZAUZJW000001",
    k5_hex: str = "102132435465768798A9BACBDCEDFE0F",
    power_class: int = 0x80,
    cfg_byte: int = 0x80,
    brand_byte: int = 0x01,
    mode: int = 0x02,
    idp_hex: str = "A956",
    idac_hex: str = "6BAB",
    idac_state: int = 0xAA,
    bolt_state: int = 0x5A,
    lock_cycles: int = 4896,
    coding_hex: str = "0800000000000000",
    wsc_hex: str = "010203040506",
    seed10: bytes | None = None,
    block0_unencrypted: bool = False,
) -> bytes:
    """Build a firmware-accurate 64 KiB SPC560D `C90FL_EEE` image with all 46 encrypted/CRC EEH NvM records across a 2-block ring."""
    eff_seed = ELV_SPC_DEFAULT_SEED10 if seed10 is None else seed10
    b0 = bytearray(0x68 - 8)
    b0[0:11] = part_number.encode("ascii")[:11].ljust(11, b" ")
    b0[25:36] = hw_part_number.encode("ascii")[:11].ljust(11, b" ")
    b0[36:39] = hw_version.encode("ascii")[:3].ljust(3, b" ")
    b0[39:55] = ELV_SPC_ASAM_ODX.encode("ascii").ljust(16, b"\x00")
    b0[55:61] = b"002004"
    b0[66:89] = fazit.encode("ascii")[:23].ljust(23, b" ")

    b1 = bytearray(0x48 - 8)
    b1[0] = 0x00
    b1[3] = 0xD1
    b1[42:46] = b"0010"
    b1[46:50] = sw_version.encode("ascii")[:4].ljust(4, b"0")
    b1[50:54] = b"0003"

    b2 = bytes([0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF]) + bytes(8)
    b3 = (
        vin.encode("ascii")[:17].ljust(17, b"-")
        + bytes.fromhex(k5_hex)
        + bytes([power_class, cfg_byte, brand_byte, mode])
        + (b"\xff" * 11)
    )
    b4 = bytearray(0x18 - 8)
    b4[0] = 0x01
    b4[1:3] = bytes.fromhex(idp_hex)
    b4[3:5] = bytes.fromhex(idac_hex)
    b4[5] = idac_state
    b4[6:10] = bytes.fromhex("11223344")

    b7 = bytearray(0x38 - 8)
    b7[14:16] = b"MQ"
    b7[16:30] = serial.encode("ascii")[:14].ljust(14, b"0")

    b8 = bytearray(0x48 - 8)
    b8[0:8] = bytes.fromhex(coding_hex)
    b8[8:11] = bytes.fromhex("210622")
    b8[11:17] = bytes.fromhex(wsc_hex)
    b8[27:38] = part_number.encode("ascii")[:11].ljust(11, b" ")

    b31 = bytearray(0x18 - 8)
    b31[0] = 0x01
    b31[1] = bolt_state
    b31[2] = 0xF9
    b31[3] = (~bolt_state) & 0xFF
    struct.pack_into(">H", b31, 4, lock_cycles)

    b32 = bytearray(0x18 - 8)
    b32[0] = 3
    b32[1:9] = bytes.fromhex("0000000100000002")

    dtc0 = bytearray(b"\xff" * (0x28 - 8))
    dtc0[0] = 40  # ELV_SPC_DTC_ORDER[40] == 0xC14613 (U014613)
    dtc0[1] = 0x00
    dtc0[2] = 0x89
    dtc1 = bytearray(b"\xff" * (0x28 - 8))
    dtc1[0] = 60  # ELV_SPC_DTC_ORDER[60] == 0xD01711 (B201711)
    dtc1[1] = 0x00
    dtc1[2] = 0x08

    plain_by_did: dict[int, bytes] = {
        1: bytes(b0), 2: bytes(b0), 3: bytes(b0),
        4: bytes(b1),
        5: b2, 6: b2, 7: b2,
        8: b3, 9: b3, 10: b3,
        11: bytes(b4), 12: bytes(b4), 13: bytes(b4),
        16: bytes(b7), 17: bytes(b7), 18: bytes(b7),
        19: bytes(b8), 20: bytes(b8), 21: bytes(b8),
        22: bytes(dtc0),
        23: bytes(dtc1),
        44: bytes(b31),
        45: bytes(b32),
    }
    # matches real 2Q0/3Q0 dumps: blocks 2, 3, 4 are AES+CRC (0x03/0x0B); block 0 is 0x0F (unencrypted) on SW 0020
    aes_dids = {5, 6, 7, 8, 9, 10, 11, 12, 13} if block0_unencrypted else {1, 2, 3, 5, 6, 7, 8, 9, 10, 11, 12, 13}

    buf = bytearray([0xFF]) * ELV_SPC_DFLASH_SIZE
    # Blocks 0 & 3: BLANK (0xFFFFFFFF, erase_cycles=12, 0xFFFFFFFF)
    for blk_idx in (0, 3):
        struct.pack_into(">III", buf, blk_idx * ELV_SPC_DFLASH_BLOCK_SIZE, 0xFFFF_FFFF, 12, 0xFFFF_FFFF)
    # Blocks 1 & 2: ACTIVE ring [1 -> 2] with equal erase_cycles=12 (like real 2Q0 dumps)
    for blk_idx in (1, 2):
        struct.pack_into(">III", buf, blk_idx * ELV_SPC_DFLASH_BLOCK_SIZE, 0x0000_0000, 12, 0x0000_FFFF)

    pos1 = 1 * ELV_SPC_DFLASH_BLOCK_SIZE + ELV_SPC_EEE_BLOCK_HEADER_SIZE
    pos2 = 2 * ELV_SPC_DFLASH_BLOCK_SIZE + ELV_SPC_EEE_BLOCK_HEADER_SIZE
    # Write one deleted stale record in Block 1 to verify journal history skipping
    stale_pl = elv_spc_build_eeh_payload(
        0x01C9,
        (b"-" * 17) + (b"\x00" * 16) + bytes([0, 0x80, 0, 1]) + (b"\xff" * 11),
        0x0B,
        seed10=eff_seed,
    )
    stale_stride = elv_spc_eee_record_stride(len(stale_pl))
    struct.pack_into(">IHH", buf, pos1, ELV_SPC_EEE_RECORD_DELETED, 8, len(stale_pl))
    buf[pos1 + 8 : pos1 + 8 + len(stale_pl)] = stale_pl
    pos1 += stale_stride

    for did, _blk_id, _copy_idx, va, fsize, dfl, _roff, _rsize in ELV_SPC_NVM_RECORDS:
        plain = plain_by_did.get(did, b"\xff" * (fsize - 8))
        if did in aes_dids:
            flags = dfl  # (flags & 0x06) == 0x02 -> AES-128-ECB + CRC-32
        elif block0_unencrypted and did in (1, 2, 3):
            flags = 0x0F  # SW 0020 Block 0: bit 0x04 set -> unencrypted plaintext + CRC-32
        elif did == 4:
            flags = 0x07  # bit 0x04 set alongside 0x02 -> firmware treats (flags & 0x06) != 0x02 as unencrypted CRC-only!
        else:
            flags = (dfl & ~0x02) | 0x01
        pl = elv_spc_build_eeh_payload(va, plain, flags, seed10=eff_seed)
        stride = elv_spc_eee_record_stride(fsize)
        if did <= 23:
            struct.pack_into(">IHH", buf, pos1, ELV_SPC_EEE_RECORD_VALID, did, fsize)
            buf[pos1 + 8 : pos1 + 8 + fsize] = pl
            pos1 += stride
        else:
            struct.pack_into(">IHH", buf, pos2, ELV_SPC_EEE_RECORD_VALID, did, fsize)
            buf[pos2 + 8 : pos2 + 8 + fsize] = pl
            pos2 += stride
    return bytes(buf)


# ────────────────────────────── Memory map & exports ──────────────────────────────


def test_core_package_reexports_elv_spc_symbols() -> None:
    assert core_pkg.ELV_SPC_ASAM_ODX == ELV_SPC_ASAM_ODX
    assert core_pkg.elv_is_spc_dflash_bytes is elv_is_spc_dflash_bytes
    assert core_pkg.elv_spc_analyze_dflash is elv_spc_analyze_dflash


def test_dflash_map_matches_firmware_block_table() -> None:
    """Four 16 KiB blocks at 0x00800000 — the table at 0x0002968C of the CodeFlash dump."""
    assert ELV_SPC_DFLASH_BASE_ADDR == 0x0080_0000
    assert ELV_SPC_DFLASH_SIZE == 65_536
    assert ELV_SPC_DFLASH_BLOCK_SIZE == 0x4000
    assert ELV_SPC_DFLASH_BLOCK_COUNT == 4
    assert ELV_SPC_DFLASH_BLOCK_BASES == (0x0080_0000, 0x0080_4000, 0x0080_8000, 0x0080_C000)
    assert ELV_SPC_DFLASH_END_ADDR == 0x0081_0000


def test_dev_mem_frame_is_identical_to_v850_protocol() -> None:
    """`FUN_00023CA2` decodes addr little-endian, length < 9, magic bytes 5..7 = 34 32 42."""
    frame = elv_build_dev_mem_read_frame(ELV_SPC_DFLASH_BASE_ADDR, 8)
    assert frame == bytes.fromhex("0000800008" + "343242")
    assert struct.unpack_from("<I", frame, 0)[0] == ELV_SPC_DFLASH_BASE_ADDR
    assert frame[4] == 8
    assert frame[5:8] == b"42B"


# ────────────────────────────── Variant detection ──────────────────────────────


def test_detect_variant_confirms_spc_from_real_f197_f19e_layout() -> None:
    """Real units report F197='ELV-MQBB' and F19E='EV_ELVMarqMQBA0' (plus legacy F197 fallback)."""
    real_ident = [
        {"did": "F187", "value": "2Q0905861B"},
        {"did": "F189", "value": "0040"},
        {"did": "F197", "value": "ELV-MQBB"},
        {"did": "F19E", "value": ELV_SPC_ASAM_ODX},
    ]
    out = elv_spc_detect_variant(real_ident)
    assert out["variant"] == ELV_VARIANT_SPC560D
    assert out["confirmed"] is True

    legacy = elv_spc_detect_variant([{"did": "F197", "value": ELV_SPC_SYSTEM_NAME}])
    assert legacy["variant"] == ELV_VARIANT_SPC560D
    assert legacy["confirmed"] is True


def test_detect_variant_confirms_spc_from_part_numbers() -> None:
    assert ELV_SPC_PART_NUMBERS == ("3Q0905861B", "3Q0905861C", "2Q0905861B", "2Q0905861C")
    for pn in ("3Q0905861B", "3Q0905861C", "2Q0905861B", "2Q0905861C", "2Q0 905 861 B"):
        out = elv_spc_detect_variant({"part_number": pn})
        assert out["variant"] == ELV_VARIANT_SPC560D
        assert out["confirmed"] is True


def test_detect_variant_confirms_v850() -> None:
    out = elv_spc_detect_variant({"part_number": "3Q0905861", "sw_version": "0032"})
    assert out["variant"] == ELV_VARIANT_V850
    assert "SW 0032" in out["evidence"]


def test_detect_variant_never_guesses_on_ambiguous_or_conflicting_passport() -> None:
    """Bare 2Q0905861 (even with SW 0032) and conflicting ASAM/part-number pairs must stay unconfirmed."""
    for ident in (
        {"part_number": "2Q0905861"},
        {"part_number": "2Q0905861", "sw_version": "0032"},
        {"sw_version": "0032"},
        {"asam_odx": ELV_V850_ASAM_ODX, "part_number": "3Q0905861B"},
    ):
        out = elv_spc_detect_variant(ident)
        assert out["variant"] is None
        assert out["confirmed"] is False


def test_detect_variant_handles_missing_identification() -> None:
    assert elv_spc_detect_variant(None)["variant"] is None
    assert elv_spc_detect_variant([])["variant"] is None


def test_require_variant_refuses_unconfirmed_unit() -> None:
    with pytest.raises(RuntimeError):
        elv_spc_require_variant({"part_number": "2Q0905861"})
    with pytest.raises(RuntimeError):
        elv_spc_require_variant({"part_number": "3Q0905861", "sw_version": "0032"})


def test_require_variant_accepts_explicit_override() -> None:
    out = elv_spc_require_variant({"part_number": "2Q0905861"}, explicit=ELV_VARIANT_SPC560D)
    assert out["variant"] == ELV_VARIANT_SPC560D
    assert out["explicit"] is True


def test_require_variant_rejects_other_explicit_variant() -> None:
    with pytest.raises(ValueError):
        elv_spc_require_variant({}, explicit=ELV_VARIANT_V850)


def test_refuse_foreign_variant_guards_v850_workflows() -> None:
    for ident in (
        {"asam_odx": ELV_SPC_ASAM_ODX},
        {"part_number": "2Q0905861B"},
        {"part_number": "2Q0905861C"},
        {"part_number": "2Q0905861"},
        {"part_number": "2Q0 905 861", "sw_version": "0032"},
        {"part_number": "2Q0905861A", "sw_version": "0021"},
        {"asam_odx": ELV_V850_ASAM_ODX, "part_number": "3Q0905861B"},
        {"asam_odx": ELV_V850_ASAM_ODX, "part_number": "2Q0905861B"},
    ):
        for lang in ("ru", "en"):
            set_lang(lang)
            with pytest.raises(RuntimeError) as exc_info:
                elv_spc_refuse_foreign_variant(
                    ident,
                    action_ru="чтение отменено.",
                    action_en="read cancelled.",
                )
            assert "0xFCFF8000" in str(exc_info.value)

    # Confirmed V850 (including 2Q0905861A with V850 F19E) and empty passports must not be blocked.
    elv_spc_refuse_foreign_variant({"part_number": "3Q0905861"}, action_ru="x", action_en="x")
    elv_spc_refuse_foreign_variant(
        {"part_number": "2Q0905861A", "asam_odx": ELV_V850_ASAM_ODX},
        action_ru="x",
        action_en="x",
    )
    elv_spc_refuse_foreign_variant({}, action_ru="x", action_en="x")
    elv_spc_refuse_foreign_variant(None, action_ru="x", action_en="x")


# ────────────────────────────── Offline inspection & J533 safety ──────────────────────────────


def test_is_spc_pflash_bytes() -> None:
    buf = bytearray(ELV_SPC_PFLASH_SIZE)
    buf[0 : len(ELV_SPC_PFLASH_RESET_WORD)] = ELV_SPC_PFLASH_RESET_WORD
    assert elv_is_spc_pflash_bytes(bytes(buf)) is True

    named = bytearray(ELV_SPC_PFLASH_SIZE)
    named[0x100 : 0x100 + len(ELV_SPC_SYSTEM_NAME)] = ELV_SPC_SYSTEM_NAME.encode("ascii")
    assert elv_is_spc_pflash_bytes(bytes(named)) is True

    assert elv_is_spc_pflash_bytes(bytes(1024)) is False


def test_is_spc_pflash_bytes_rejects_v850_image() -> None:
    buf = bytearray(ELV_SPC_PFLASH_SIZE)
    buf[0 : len(ELV_SPC_PFLASH_RESET_WORD)] = ELV_SPC_PFLASH_RESET_WORD
    buf[0x10000:0x1000A] = b"3Q0905861"
    assert elv_is_spc_pflash_bytes(bytes(buf)) is False


def test_is_spc_dflash_bytes_structural_and_filename_safety() -> None:
    eee_img = _make_c90fl_eee_64k()
    assert elv_is_spc_dflash_bytes(eee_img) is True
    assert elv_is_spc_dflash_bytes(eee_img, filename="Dflash.bin") is True

    # Arbitrary 64 KiB zero/FF buffers are NOT matched without a canonical SPC filename (protects J533 Dflash.bin)
    assert elv_is_spc_dflash_bytes(bytes(ELV_SPC_DFLASH_SIZE)) is False
    assert elv_is_spc_dflash_bytes(bytes([0xFF]) * ELV_SPC_DFLASH_SIZE, filename="Dflash.bin") is False
    assert elv_is_spc_dflash_bytes(bytes([0xFF]) * ELV_SPC_DFLASH_SIZE, filename="elv_dflash_spc64k.bin") is True
    assert elv_is_spc_dflash_bytes(bytes(32_768), filename="elv_dflash_spc64k.bin") is False


def test_j533_workspace_rejects_spc560d_64k_dumps(tmp_path: Path) -> None:
    """64 KiB SPC560D ELV dumps must never be accepted into a 19 J533 Gateway DataFlash slot."""
    eee_img = _make_c90fl_eee_64k()
    renamed_j533 = tmp_path / "renamed" / "Dflash.bin"
    renamed_j533.parent.mkdir()
    renamed_j533.write_bytes(eee_img)
    assert other_ecu_dflash_label(eee_img, path=renamed_j533) == "2B ELV"

    ws = Workspace()
    rejected = ws.open_files([renamed_j533])
    assert rejected == ["Dflash.bin"]
    assert not ws.is_open

    # Even an all-0xFF erased SPC560D session folder (elv_dflash_spc64k.bin + elv_spc_report.json) must be rejected by J533 Workspace
    spc_dir = tmp_path / "elv_dflash_spc_session"
    spc_dir.mkdir()
    spc_bin = spc_dir / "elv_dflash_spc64k.bin"
    spc_bin.write_bytes(bytes([0xFF]) * ELV_SPC_DFLASH_SIZE)
    spc_rep = spc_dir / "elv_spc_report.json"
    spc_rep.write_text(json.dumps({"ecu_kind": "elv", "variant": "spc560d"}), encoding="utf-8")

    assert other_ecu_dflash_label(spc_bin.read_bytes(), path=spc_bin) == "2B ELV"
    found = elv_detect_folder_files(spc_dir)
    assert found.get("dflash") == spc_bin
    assert found.get("report") == spc_rep

    ws2 = Workspace()
    ws2.open_folder(spc_dir)
    assert "dflash" not in ws2.current


def test_analyze_dflash_rejects_wrong_size() -> None:
    with pytest.raises(ValueError):
        elv_spc_analyze_dflash(bytes(1024))


def test_analyze_dflash_classifies_blocks_and_c90fl_eee_records() -> None:
    buf = bytearray([0xFF]) * ELV_SPC_DFLASH_SIZE
    buf[0:10] = b"3Q0905861C"
    out = elv_spc_analyze_dflash(bytes(buf))
    assert [b["state"] for b in out["blocks"]] == ["used", "erased", "erased", "erased"]
    assert out["used_blocks"] == [0]
    assert out["all_erased"] is False
    assert out["eee_layout_detected"] is False
    assert out["record_format_decoded"] is False
    assert any("3Q0905861C" in s["text"] for s in out["ascii_strings"])
    assert out["blocks"][0]["base_addr_hex"] == "0x00800000"
    assert out["blocks"][3]["base_addr_hex"] == "0x0080C000"

    eee = elv_spc_analyze_dflash(_make_c90fl_eee_64k())
    assert eee["eee_layout_detected"] is True
    assert eee["eee_record_count"] == 2
    assert eee["blocks"][0]["eee_status"] == "active"
    assert eee["blocks"][0]["erase_cycles"] == 7
    assert eee["blocks"][0]["valid_records"] == 1
    assert eee["blocks"][0]["deleted_records"] == 1
    assert eee["blocks"][1]["eee_status"] == "alternative"


def test_analyze_dflash_detects_fully_erased_and_blank() -> None:
    erased = elv_spc_analyze_dflash(bytes([0xFF]) * ELV_SPC_DFLASH_SIZE)
    assert erased["all_erased"] is True
    assert erased["used_blocks"] == []

    blank = elv_spc_analyze_dflash(bytes(ELV_SPC_DFLASH_SIZE))
    assert blank["all_blank"] is True
    assert [b["state"] for b in blank["blocks"]] == ["blank"] * 4


def test_cli_elv_inspect_handles_spc560d_dump(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    spc_p = tmp_path / "elv_dflash_spc64k.bin"
    spc_p.write_bytes(_make_c90fl_eee_64k())
    rc = cli_main(["elv", "inspect", "--dflash", str(spc_p)])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["format"] == "spc560d_raw64k"
    assert payload["eee_layout_detected"] is True
    assert "eee_records" not in payload


# ────────────────────────────── CAN link & pre-write backup behaviour ──────────────────────────────


class _FakeSpcLink(ElvCanLink):
    """Minimal stand-in exercising the SPC560D read loop and UDS 02F9 check without a CAN bus."""

    _FAZIT = b"MD1-M0115.05.2000010099"
    _VIN = b"-" * 17
    _DID_02ED = bytes.fromhex("010105000000000000FF")
    _DID_02EE = bytes.fromhex("80010000000000000000")
    _C_DIAG = bytes.fromhex("11223344")

    def __init__(self, memory: bytes, *, k5: bytes = bytes.fromhex("00112233445566778899AABBCCDDEEFF")) -> None:
        self._memory = memory
        self._k5 = k5
        self.bus = object()
        self.via_gateway = False
        self._hw_uds = False
        self.wake_frames = 0

    def drain_rx(self, quick: bool = False) -> None:
        return None

    def send_raw_frame(self, identifier: int, data: bytes, **kwargs: object) -> None:
        self.wake_frames += 1

    def dev_read_memory(self, addr: int, length: int = 8, **kwargs: object) -> bytes:
        off = addr - ELV_SPC_DFLASH_BASE_ADDR
        assert 0 <= off <= len(self._memory) - length, f"out-of-range read at 0x{addr:08X}"
        return self._memory[off : off + length]

    def request_uds(self, req: bytes, expected_positive_sid: int | None = None, **kwargs: object) -> bytes:
        if req == b"\x22\xf1\x7c":
            return b"\x62\xf1\x7c" + self._FAZIT
        if req == b"\x22\xf1\x90":
            return b"\x62\xf1\x90" + self._VIN
        if req == b"\x22\x02\xed":
            return b"\x62\x02\xed" + self._DID_02ED
        if req == b"\x22\x02\xee":
            return b"\x62\x02\xee" + self._DID_02EE
        if req == b"\x22\x02\xe0":
            return b"\x62\x02\xe0" + self._C_DIAG
        if req == b"\x22\x02\xf9":
            mac = elv_compute_02f9_mac(
                self._k5,
                fazit=self._FAZIT,
                vin=self._VIN,
                did_02ed=self._DID_02ED,
                did_02ee=self._DID_02EE,
                c_diag=self._C_DIAG,
            )
            return b"\x62\x02\xf9" + mac
        raise AssertionError(f"unexpected UDS request: {req.hex()}")


def test_read_dflash_spc64k_reads_whole_64k() -> None:
    memory = bytes((i * 7 + 3) & 0xFF for i in range(ELV_SPC_DFLASH_SIZE))
    link = _FakeSpcLink(memory)
    out = link.read_dflash_spc64k(reporter=NULL_REPORTER)
    assert out == memory
    assert len(out) == ELV_SPC_DFLASH_SIZE


def test_read_dflash_spc64k_aborts_on_all_zero_probe() -> None:
    """An erased Data Flash reads back as 0xFF; 64 zero bytes mean a blocked or wrong unit."""
    link = _FakeSpcLink(bytes(ELV_SPC_DFLASH_SIZE))
    with pytest.raises(RuntimeError):
        link.read_dflash_spc64k(reporter=NULL_REPORTER)


def test_read_dflash_32k_refuses_spc560d_unit() -> None:
    """The V850 read must never run on an SPC560D unit: 0xFCFF8000 is unmapped there."""
    link = _FakeSpcLink(bytes(ELV_SPC_DFLASH_SIZE))
    with pytest.raises(RuntimeError):
        link.read_dflash_32k(reporter=NULL_REPORTER, passport={"asam_odx": ELV_SPC_ASAM_ODX})


def test_read_dflash_32k_not_blocked_for_v850_unit() -> None:
    """A confirmed V850 passport must pass the guard and reach the actual read."""
    link = _FakeSpcLink(bytes(ELV_SPC_DFLASH_SIZE))
    with pytest.raises(AssertionError):
        # The fake only serves SPC addresses, so reaching the read proves the guard let it through.
        link.read_dflash_32k(reporter=NULL_REPORTER, passport={"part_number": "3Q0905861", "sw_version": "0032"})


def test_prewrite_backup_supports_spc560d_with_explicit_k5(tmp_path: Path) -> None:
    """UDS adaptation/virginize/reset-idac on SPC560D must back up 64 KiB (not 32 KiB V850) when current_k5 is supplied."""
    k5 = bytes.fromhex("FFEEDDCCBBAA99887766554433221100")
    passport = {"part_number": "2Q0905861B", "sw_version": "0040", "system_name": "ELV-MQBB", "asam_odx": ELV_SPC_ASAM_ODX}

    # Without current_k5: clear actionable RuntimeError (never hits 0xFCFF8000)
    link_ok = _FakeSpcLink(_make_c90fl_eee_64k(), k5=k5)
    with pytest.raises(RuntimeError, match="--current-k5"):
        _backup_and_resolve_current_k5(
            link_ok,
            current_k5=None,
            backup_dir=tmp_path / "no_k5",
            passport=passport,
            status={"mode": 1},
            raw_dids={},
            reporter=NULL_REPORTER,
        )

    # With current_k5 and readable 64 KiB Data Flash: saves elv_dflash_spc64k_backup.bin + verifies 02F9
    resolved_k5, parsed, saved = _backup_and_resolve_current_k5(
        link_ok,
        current_k5=k5,
        backup_dir=tmp_path / "bkp_ok",
        passport=passport,
        status={"mode": 1},
        raw_dids={},
        reporter=NULL_REPORTER,
    )
    assert resolved_k5 == k5
    assert parsed is None
    assert Path(saved["backup_dflash"]).name == "elv_dflash_spc64k_backup.bin"
    assert Path(saved["backup_dflash"]).stat().st_size == ELV_SPC_DFLASH_SIZE
    rep_json = json.loads(Path(saved["backup_report"]).read_text(encoding="utf-8"))
    assert rep_json["ecu_kind"] == "elv"
    assert rep_json["variant"] == ELV_VARIANT_SPC560D

    # With current_k5 on a newer unit where 42B readout returns 0x00: degrades gracefully and still verifies 02F9
    link_blocked = _FakeSpcLink(bytes(ELV_SPC_DFLASH_SIZE), k5=k5)
    resolved_k5_2, _, saved_2 = _backup_and_resolve_current_k5(
        link_blocked,
        current_k5=k5,
        backup_dir=tmp_path / "bkp_blocked",
        passport=passport,
        status={"mode": 1},
        raw_dids={},
        reporter=NULL_REPORTER,
    )
    assert resolved_k5_2 == k5
    assert saved_2 == {}


# ────────────────────────────── Headless GUI integration ──────────────────────────────


def test_gui_restore_dialog_and_open_folder_handle_spc560d_safely(tmp_path: Path) -> None:
    import os

    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from contitool.gui.app import create_window
    from contitool.gui.dialogs.restore import RestoreDialog

    app, win = create_window()
    try:
        # 1. RestoreDialog must reject both C90FL_EEE 64 KiB dumps (even named Dflash.bin) and elv_dflash_spc64k.bin
        eee_img = _make_c90fl_eee_64k()
        f_renamed = tmp_path / "renamed" / "Dflash.bin"
        f_renamed.parent.mkdir()
        f_renamed.write_bytes(eee_img)

        spc_session = tmp_path / "spc_session"
        spc_session.mkdir()
        f_spc = spc_session / "elv_dflash_spc64k.bin"
        f_spc.write_bytes(eee_img)
        f_rep = spc_session / "elv_spc_report.json"
        f_rep.write_text(
            json.dumps(
                {
                    "ecu_kind": "elv",
                    "diag_addr": "2B",
                    "variant": ELV_VARIANT_SPC560D,
                    "passport": {
                        "part_number": "3Q0905861C",
                        "sw_version": "0020",
                        "system_name": "ELV-MQBB",
                        "asam_odx": ELV_SPC_ASAM_ODX,
                    },
                    "status": {"mode": 2, "mode_label": "Adapted"},
                    "dflash_analysis": elv_spc_analyze_dflash(eee_img),
                }
            ),
            encoding="utf-8",
        )

        dlg = RestoreDialog(win)
        rejected = dlg.add_files([f_renamed, f_spc])
        assert rejected == ["Dflash.bin", "elv_dflash_spc64k.bin"]
        assert "dflash" not in dlg.files
        dlg.close()

        # 2. Opening the SPC560D session folder must open ElvScreen (never 19 J533 Workspace)
        assert win._detect_elv_report_file([spc_session]) == f_rep
        win.open_folder(str(spc_session))
        app.processEvents()
        assert win._active_screen == "elv"
        assert not win.ws.is_open
        assert win.elv_screen.is_open
        assert win.elv_screen._spc_dflash_analysis is not None
        assert win.elv_screen._dflash_parsed is None
        assert win.elv_screen.part_number == "3Q0905861C"
    finally:
        end_wait = time.monotonic() + 3.0
        while win.runner.is_busy and time.monotonic() < end_wait:
            app.processEvents()
            time.sleep(0.01)
        win.close()
        app.processEvents()


def test_gui_bench_connect_routes_spc560d_and_falls_back_to_status(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import os

    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from PySide6.QtCore import QEventLoop, QTimer
    import contitool.gui.main_window as mw_mod
    from contitool.gui.app import create_window

    app, win = create_window()
    try:
        win.conn.port = "FAKE0"
        win.conn.interface = "slcan"
        monkeypatch.setattr(
            win,
            "_create_session_dir",
            lambda _unit, kind, *, dumps=True: tmp_path / f"sess_{kind}",
        )
        monkeypatch.setattr(
            mw_mod,
            "can_elv_read_dflash",
            lambda *_a, **_kw: (_ for _ in ()).throw(AssertionError("V850 can_elv_read_dflash must not run on SPC560D")),
        )

        eee_img = _make_c90fl_eee_64k()
        spc_ident = {
            "via_gateway": False,
            "ident": [
                {"did": "F187", "value": "2Q0905861B"},
                {"did": "F189", "value": "0040"},
                {"did": "F197", "value": "ELV-MQBB"},
                {"did": "F19E", "value": ELV_SPC_ASAM_ODX},
            ],
        }

        def _wait() -> None:
            loop = QEventLoop()
            win.runner.operation_finished.connect(lambda *_: loop.quit())
            QTimer.singleShot(5000, loop.quit)
            loop.exec()
            app.processEvents()

        # Case A: SPC560D 64 KiB Data Flash read succeeds -> opens ElvScreen with SPC560D dump
        monkeypatch.setattr(
            mw_mod,
            "can_elv_read_dflash_spc",
            lambda *_a, **_kw: {
                "ecu_kind": "elv",
                "variant": ELV_VARIANT_SPC560D,
                "passport": {"part_number": "2Q0905861B", "asam_odx": ELV_SPC_ASAM_ODX},
                "status": {"mode": 2},
                "dflash_bytes": eee_img,
                "dflash_analysis": elv_spc_analyze_dflash(eee_img),
                "dflash_parsed": None,
                "dtcs": [],
                "saved_files": {},
            },
        )
        win._read_elv_over_can(spc_ident)
        _wait()
        assert win._active_screen == "elv"
        assert win.elv_screen._spc_dflash_analysis is not None

        # Case B: Newer SPC560D unit blocks 42B readout (raises RuntimeError) -> falls back to can_elv_status and still opens ElvScreen
        win.elv_screen.close_elv()
        win._active_screen = "start"
        monkeypatch.setattr(
            mw_mod,
            "can_elv_read_dflash_spc",
            lambda *_a, **_kw: (_ for _ in ()).throw(RuntimeError("ELV returned all zeros (0x00)")),
        )
        monkeypatch.setattr(
            mw_mod,
            "can_elv_status",
            lambda *_a, **_kw: {
                "ecu_kind": "elv",
                "passport": {"part_number": "2Q0905861B", "sw_version": "0040", "asam_odx": ELV_SPC_ASAM_ODX},
                "status": {"mode": 2},
                "dtcs": [],
            },
        )
        win._read_elv_over_can(spc_ident)
        _wait()
        assert win._active_screen == "elv"
        assert win.elv_screen.is_open
        assert win.elv_screen.part_number == "2Q0905861B"
    finally:
        end_wait = time.monotonic() + 3.0
        while win.runner.is_busy and time.monotonic() < end_wait:
            app.processEvents()
            time.sleep(0.01)
        win.close()
        app.processEvents()


def test_c90fl_eee_erase_cycles_zero_transitional_and_brownout_resilience(tmp_path: Path) -> None:
    """`C90FL_EEE` accepts erase_cycles == 0 (with w0 == 0x00000000), blank blocks, transitional slots, and single-slot / single-block brownout."""
    # 1. erase_cycles == 0 across active + blank blocks
    eee_zero = bytearray(_make_c90fl_eee_64k())
    struct.pack_into(">III", eee_zero, 0x0000, 0x0000_0000, 0, 0x0000_FFFF)
    for blk_idx in (1, 2, 3):
        struct.pack_into(">III", eee_zero, blk_idx * ELV_SPC_DFLASH_BLOCK_SIZE, 0xFFFF_FFFF, 0, 0xFFFF_FFFF)
    assert elv_is_spc_dflash_bytes(bytes(eee_zero)) is True
    assert elv_is_spc_dflash_bytes(bytes(eee_zero), filename="Dflash.bin") is True
    an_zero = elv_spc_analyze_dflash(bytes(eee_zero))
    assert an_zero["eee_layout_detected"] is True
    assert an_zero["blocks"][0]["erase_cycles"] == 0
    assert an_zero["blocks"][1]["eee_status"] == "blank"
    assert an_zero["eee_record_count"] == 2

    # Blank all-zero and all-0xFF 64 KiB buffers (plus w0=0, erase_cycles=0, w2=0 with 0xFF tail) MUST stay rejected without canonical filename
    assert elv_is_spc_dflash_bytes(bytes(ELV_SPC_DFLASH_SIZE)) is False
    assert elv_is_spc_dflash_bytes(bytes([0xFF]) * ELV_SPC_DFLASH_SIZE) is False
    zero_hdr_ff_tail = bytearray([0xFF]) * ELV_SPC_DFLASH_SIZE
    for blk_idx in range(ELV_SPC_DFLASH_BLOCK_COUNT):
        struct.pack_into(">III", zero_hdr_ff_tail, blk_idx * ELV_SPC_DFLASH_BLOCK_SIZE, 0x0000_0000, 0, 0x0000_0000)
    assert elv_is_spc_dflash_bytes(bytes(zero_hdr_ff_tail)) is False

    # 2. Transitional record statuses (0x0000FFFF / 0xFF00FFFF) + interrupted brownout frontier slot after valid records
    eee_brownout_slot = bytearray(_make_c90fl_eee_64k())
    slot0 = ELV_SPC_EEE_BLOCK_HEADER_SIZE
    struct.pack_into(">IHH", eee_brownout_slot, slot0, ELV_SPC_EEE_RECORD_TRANS_DELETED, 0x0004, 12)
    slot1 = slot0 + elv_spc_eee_record_stride(12)
    slot2 = slot1 + elv_spc_eee_record_stride(12)
    struct.pack_into(">IHH", eee_brownout_slot, slot2, ELV_SPC_EEE_RECORD_TRANS_VALID, 0x0010, 8)
    eee_brownout_slot[slot2 + 8 : slot2 + 16] = b"ABCDEFGH"
    # Slot 3: interrupted mid-write brownout (unprogrammed id/size 0xFFFF, non-standard status 0xFE00FFFF)
    slot3 = slot2 + elv_spc_eee_record_stride(8)
    struct.pack_into(">IHH", eee_brownout_slot, slot3, 0xFE00_FFFF, 0xFFFF, 0xFFFF)
    assert elv_is_spc_dflash_bytes(bytes(eee_brownout_slot)) is True
    an_slot = elv_spc_analyze_dflash(bytes(eee_brownout_slot))
    assert an_slot["eee_layout_detected"] is True
    assert an_slot["blocks"][0]["valid_records"] == 1
    assert an_slot["eee_record_count"] == 3

    # Slot-0 brownout WITHOUT any prior valid/deleted record must NOT validate that block
    bad_slot0 = bytearray([0xFF]) * ELV_SPC_DFLASH_SIZE
    struct.pack_into(">III", bad_slot0, 0x0000, 0x0000_0000, 1, 0x0000_FFFF)
    struct.pack_into(">IHH", bad_slot0, slot0, 0xFE00_FFFF, 0xFFFF, 0xFFFF)
    assert elv_is_spc_dflash_bytes(bytes(bad_slot0)) is False

    # 3. Single-block brownout during block swap: Block 1 corrupted mid-erase, Blocks 0/2/3 intact
    eee_swap_brownout = bytearray(_make_c90fl_eee_64k())
    blk1_off = ELV_SPC_DFLASH_BLOCK_SIZE
    eee_swap_brownout[blk1_off : blk1_off + 256] = bytes(range(256))
    eee_swap_brownout[blk1_off + ELV_SPC_DFLASH_BLOCK_SIZE - 4 : blk1_off + ELV_SPC_DFLASH_BLOCK_SIZE] = b"\x00\x11\x22\x33"
    assert elv_is_spc_dflash_bytes(bytes(eee_swap_brownout)) is True
    assert elv_is_spc_dflash_bytes(bytes(eee_swap_brownout), filename="Dflash.bin") is True
    an_swap = elv_spc_analyze_dflash(bytes(eee_swap_brownout))
    assert an_swap["eee_layout_detected"] is True
    assert an_swap["blocks"][1]["eee_status"] == "raw"
    assert an_swap["eee_record_count"] == 2
    assert all(r["block"] == 0 for r in an_swap["eee_records"])

    # J533 Workspace must still reject a single-block-brownout SPC560D dump renamed to Dflash.bin
    p_renamed = tmp_path / "Dflash.bin"
    p_renamed.write_bytes(bytes(eee_swap_brownout))
    assert other_ecu_dflash_label(bytes(eee_swap_brownout), path=p_renamed) == "2B ELV"
    ws = Workspace()
    assert ws.open_files([p_renamed]) == ["Dflash.bin"]
    assert not ws.is_open


def test_ambiguous_2q0905861_guards_can_v850_read_and_backup(tmp_path: Path) -> None:
    """Ambiguous bare `2Q0905861` (no `F19E`) must never touch V850 `0xFCFF8000` in `read_dflash_32k` or pre-write backup."""
    k5 = bytes.fromhex("00112233445566778899AABBCCDDEEFF")
    ambig_passport = {"part_number": "2Q0905861", "sw_version": "0040", "system_name": "ELV-MQBB"}
    link = _FakeSpcLink(_make_c90fl_eee_64k(), k5=k5)

    with pytest.raises(RuntimeError, match="0xFCFF8000"):
        link.read_dflash_32k(reporter=NULL_REPORTER, passport=ambig_passport)

    # Without current_k5: refuses before touching 0xFCFF8000
    with pytest.raises(RuntimeError, match="--current-k5"):
        _backup_and_resolve_current_k5(
            link,
            current_k5=None,
            backup_dir=tmp_path / "ambig_no_k5",
            passport=ambig_passport,
            status={"mode": 2},
            raw_dids={},
            reporter=NULL_REPORTER,
        )

    # With explicit current_k5: skips unsafe 0xFCFF8000 read and verifies K_5 live via 22 02F9
    resolved, parsed, saved = _backup_and_resolve_current_k5(
        link,
        current_k5=k5,
        backup_dir=tmp_path / "ambig_with_k5",
        passport=ambig_passport,
        status={"mode": 2},
        raw_dids={},
        reporter=NULL_REPORTER,
    )
    assert resolved == k5
    assert parsed is None
    assert saved == {}


def test_elv_detect_profile_and_elv_screen_spc560d_ux() -> None:
    """`elv_detect_profile` reports accurate SPC560D guidance and `ElvScreen` gates 32K vs 64K buttons by variant."""
    import os

    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from PySide6.QtWidgets import QLabel
    from contitool.gui.app import create_window

    for lang in ("ru", "en"):
        set_lang(lang)
        for prof in (
            elv_detect_profile({"part_number": "2Q0905861B", "sw_version": "0040"}),
            elv_detect_profile({"asam_odx": ELV_SPC_ASAM_ODX}),
            elv_detect_profile(part_number="3Q0905861C", sw_version="0020"),
        ):
            assert prof["verified"] is True
            assert prof["variant"] == ELV_VARIANT_SPC560D
            assert prof["tone"] == "info"
            assert prof["warning"] is not None
            assert "SPC560D" in prof["warning"]
            assert ELV_SPC_ASAM_ODX in prof["warning"]
            assert "0x00800000" in prof["warning"]
            assert "read-dflash-spc" in prof["warning"]
            assert "0xFCFF8000" in prof["warning"]
            assert "You can still try UDS and 32 KB Data Flash reads" not in prof["warning"]
            assert "Можно попробовать чтение по UDS и чтение Data Flash" not in prof["warning"]

    set_lang("en")
    app, win = create_window()
    try:
        win.conn.port = "FAKE0"
        win.conn.interface = "slcan"

        # 1. Confirmed SPC560D: 32 KB disabled with SPC560D tooltip, 64 KB enabled & styled as PrimaryBtn
        win.elv_screen.open_from_read_result(
            {
                "ecu_kind": "elv",
                "passport": {"part_number": "2Q0905861B", "sw_version": "0040", "asam_odx": ELV_SPC_ASAM_ODX},
                "status": {"mode": 2},
                "dtcs": [],
            }
        )
        app.processEvents()
        assert win.elv_screen.btn_read_df is not None
        assert win.elv_screen.btn_read_df_spc is not None
        assert win.elv_screen.btn_read_df.isEnabled() is False
        assert "SPC560D" in win.elv_screen.btn_read_df.toolTip()
        assert "64 KB" in win.elv_screen.btn_read_df.toolTip()
        assert win.elv_screen.btn_read_df_spc.isEnabled() is True
        assert win.elv_screen.btn_read_df_spc.objectName() == "PrimaryBtn"
        assert win.elv_screen.btn_read_df.objectName() != "PrimaryBtn"
        page_w = win.elv_screen.page_area.widget()
        assert page_w is not None
        texts = [lbl.text() for lbl in page_w.findChildren(QLabel)]
        assert any("ST SPC560D ELV" in t and "read-dflash-spc" in t for t in texts)
        assert all("You can still try UDS and 32 KB Data Flash reads" not in t for t in texts)

        # 2. Confirmed V850: 64 KB SPC560D disabled with Renesas V850 tooltip, 32 KB enabled & PrimaryBtn
        win.elv_screen.close_elv()
        win.elv_screen.open_from_read_result(
            {
                "ecu_kind": "elv",
                "passport": {"part_number": "3Q0905861", "sw_version": "0032", "asam_odx": ELV_V850_ASAM_ODX},
                "status": {"mode": 2},
                "dtcs": [],
            }
        )
        app.processEvents()
        assert win.elv_screen.btn_read_df is not None
        assert win.elv_screen.btn_read_df_spc is not None
        assert win.elv_screen.btn_read_df.isEnabled() is True
        assert win.elv_screen.btn_read_df.objectName() == "PrimaryBtn"
        assert win.elv_screen.btn_read_df_spc.isEnabled() is False
        assert "Renesas V850" in win.elv_screen.btn_read_df_spc.toolTip()
        assert "32 KB" in win.elv_screen.btn_read_df_spc.toolTip()

        # 3. Undetermined variant (e.g. bare 2Q0905861 without F19E): both buttons stay enabled
        win.elv_screen.close_elv()
        win.elv_screen.open_from_read_result(
            {
                "ecu_kind": "elv",
                "passport": {"part_number": "2Q0905861", "sw_version": "0040"},
                "status": {"mode": 2},
                "dtcs": [],
            }
        )
        app.processEvents()
        assert win.elv_screen.btn_read_df is not None
        assert win.elv_screen.btn_read_df_spc is not None
        assert win.elv_screen.btn_read_df.isEnabled() is True
        assert win.elv_screen.btn_read_df_spc.isEnabled() is True
    finally:
        end_wait = time.monotonic() + 3.0
        while win.runner.is_busy and time.monotonic() < end_wait:
            app.processEvents()
            time.sleep(0.01)
        win.close()
        app.processEvents()
        set_lang("ru")


# ────────────────────────────── Full 2Q0 SPC560D NvM Crypto, Rebuild, CAN & GUI ──────────────────────────────


class _FakeSpcElvBus:
    """In-memory simulator of a 2Q0905861B ST SPC560D ELV on Komfort CAN (42B @ 0x00800000, WFS5 02E1/02E2/01A/01B, 0600 coding)."""

    def __init__(self, dflash_64k: bytes, *, seed10: bytes | None = None) -> None:
        import can
        from test_elv import FakeElvBus

        self._can = can
        self._inner = FakeElvBus(dflash_64k, seed10=seed10)
        self._inner.dtcs = [(0xC14613, 0x09), (0xD01711, 0x08)]
        self._wsc = bytes.fromhex(self._inner.parsed["identity"]["wsc_hex"] or "010203040506")
        self._coding_date = bytes.fromhex(self._inner.parsed["identity"]["coding_date"] or "210622")
        self._f198_written = False
        self.boot_window_reads_left = 0

        orig_handle_uds = self._inner._handle_uds

        def _spc_handle_uds(req: bytes) -> None:
            if len(req) == 2 and req[0] == 0x10 and req[1] == 0x4F and not self._inner.in_bootloader:
                self._inner.session = 0x4F
                self._inner._send_isotp(b"\x50\x4f\x00\x32\x01\xf4")
                return
            if len(req) == 4 and req[0] == 0x14 and req[1:4] == b"\xff\xff\xff" and not self._inner.in_bootloader:
                b33_cur = (self._inner.parsed.get("block33") or {})
                has_perm = any(
                    (0x000006 <= code <= 0x00000E) or (0x100000 <= code <= 0x100115)
                    for code, _st in self._inner.dtcs
                )
                if self._inner.session == 0x4F:
                    self._inner.dtcs = []
                    self._inner.dflash = bytearray(
                        elv_spc_repair_b2000_dflash(bytes(self._inner.dflash), seed10=self._inner.seed10)
                    )
                    self._inner.parsed = elv_parse_dflash(bytes(self._inner.dflash), seed10=self._inner.seed10)
                    self._inner._send_isotp(b"\x54")
                    return
                if has_perm or b33_cur.get("b2000_latched"):
                    # Exact 0x00014BC6 -> rc=0x18 -> 0x000118EE behavior: aborts clear pass, returns fake 0x54 OK
                    self._inner._send_isotp(b"\x54")
                    return
            if len(req) >= 2 and req[0] == 0x11 and not self._inner.in_bootloader:
                if req[1] != 0x02:
                    # Exact 0x00011892 behavior: SPC560D Application Mode only accepts 11 02 (KeyOffOnReset)
                    self._inner._send_isotp(b"\x7f\x11\x12")
                    return
                # Post-reset EEH_Init window: 0x40001A59 transiently holds decrypted Block 3 before Block 8 overwrites it
                self.boot_window_reads_left = 4
                b33_boot = (self._inner.parsed.get("block33") or {})
                if b33_boot.get("b2000_latched") and not any(c == 0x00000C for c, _s in self._inner.dtcs):
                    self._inner.dtcs.insert(0, (0x00000C, 0x89))
            if len(req) >= 3 and req[0] == 0x22:
                did = (req[1] << 8) | req[2]
                if did == 0xF198:
                    self._inner._send_isotp(b"\x62\xf1\x98" + self._wsc)
                    return
                if did == 0xF199:
                    self._inner._send_isotp(b"\x62\xf1\x99" + self._coding_date)
                    return
            if len(req) >= 3 and req[0] == 0x2E:
                did = (req[1] << 8) | req[2]
                pl = req[3:]
                if did == 0xF198 and len(pl) == 6:
                    if self._inner.session != 0x03:
                        self._inner._send_isotp(b"\x7f\x2e\x7f")
                        return
                    self._wsc = pl
                    self._f198_written = True
                    self._inner._send_isotp(b"\x6e\xf1\x98")
                    return
                if did == 0xF199 and len(pl) == 3:
                    self._coding_date = pl
                    self._inner._send_isotp(b"\x6e\xf1\x99")
                    return
                if did == 0x0600 and len(pl) == 8:
                    if self._inner.session != 0x03 or not self._f198_written:
                        self._inner._send_isotp(b"\x7f\x2e\x22")
                        return
                    if (pl[0] & 0x88) == 0x80:
                        self._inner._send_isotp(b"\x7f\x2e\x31")
                        return
                    b8 = bytearray(0x48 - 8)
                    b8[0:8] = pl
                    b8[8:11] = self._coding_date
                    b8[11:17] = self._wsc
                    pn = self._inner.parsed["identity"]["part_number"] or "2Q0905861B"
                    b8[27:38] = pn.encode("ascii")[:11].ljust(11, b" ")
                    self._inner.dflash = bytearray(
                        elv_spc_update_dflash_records(
                            bytes(self._inner.dflash),
                            {did8: bytes(b8) for did8 in ELV_SPC_BLK8_CODING_DIDS},
                            seed10=self._inner.seed10,
                        )
                    )
                    self._inner.parsed = elv_parse_dflash(bytes(self._inner.dflash), seed10=self._inner.seed10)
                    self._inner._send_isotp(b"\x6e\x06\x00")
                    return
            orig_handle_uds(req)

        self._inner._handle_uds = _spc_handle_uds  # type: ignore[method-assign]

    @property
    def dflash(self) -> bytearray:
        return self._inner.dflash

    @property
    def parsed(self) -> dict[str, object]:
        return self._inner.parsed

    @property
    def rx_queue(self) -> object:
        return self._inner.rx_queue

    def _current_eeh_scratch_1a59(self) -> bytes:
        from contitool.core.elv import elv_crc32

        b34 = self._inner.parsed["block34"]
        if self.boot_window_reads_left > 0:
            self.boot_window_reads_left -= 1
            pt = (
                b34["vin"].encode("ascii")[:17].ljust(17, b"-")
                + bytes.fromhex(b34["slot_a_hex"])
                + bytes([b34["power_class"], b34["config"], b34["brand"], b34["mode"]])
                + (b"\xff" * 11)
            )
            fl = 0x0B
            crc = elv_crc32(pt + bytes([fl]))
            return (pt + bytes([fl]) + struct.pack(">I", crc) + b"\xff\xff\xff").ljust(0x68, b"\xff")
        # At rest after EEH_Init completes, Copy 1 (0x40001A59) holds Block 8 (Coding, 72 B)
        b8 = bytearray(0x48 - 8)
        b8[0:8] = bytes.fromhex(self._inner.parsed["identity"]["coding_hex"] or "0800000000000000")
        b8[8:11] = self._coding_date
        b8[11:17] = self._wsc
        pn = self._inner.parsed["identity"]["part_number"] or "2Q0905861B"
        b8[27:38] = pn.encode("ascii")[:11].ljust(11, b" ")
        fl8 = 0x09
        crc8 = elv_crc32(bytes(b8) + bytes([fl8]))
        return (bytes(b8) + bytes([fl8]) + struct.pack(">I", crc8) + b"\xff\xff\xff").ljust(0x68, b"\xff")

    def shutdown(self) -> None:
        self._inner.shutdown()

    def recv(self, timeout: float | None = None) -> object:
        if self._inner.rx_queue:
            return self._inner.rx_queue.popleft()
        return None

    def send(self, msg: object, timeout: float | None = None) -> None:
        cmsg = msg  # can.Message
        aid = getattr(cmsg, "arbitration_id")
        data = bytes(getattr(cmsg, "data"))
        if aid == ELV_DEV_MEM_TX_ID and len(data) == 8 and data[5:8] == b"42B":
            addr = struct.unpack_from("<I", data, 0)[0]
            length = data[4]
            assert not (0xFCFF_8000 <= addr < 0xFD00_0000), f"V850 address 0x{addr:08X} must never be queried on SPC560D"
            if 1 <= length <= 8 and ELV_SPC_DFLASH_BASE_ADDR <= addr <= ELV_SPC_DFLASH_END_ADDR - length:
                off = addr - ELV_SPC_DFLASH_BASE_ADDR
                chunk = bytes(self._inner.dflash[off : off + length]).ljust(8, b"\x00")
                self._inner._enqueue(ELV_DEV_MEM_RX_ID, chunk)
                return
            if 1 <= length <= 8 and 0x4000_19F1 <= addr <= 0x4000_1B29 - length:
                # Unblocked EEH triple-copy SRAM scratch window (0x400019F1 / 0x40001A59 / 0x40001AC1)
                slot_off = (addr - 0x4000_19F1) % 0x68
                scratch = self._current_eeh_scratch_1a59()
                chunk = scratch[slot_off : slot_off + length].ljust(8, b"\x00")
                self._inner._enqueue(ELV_DEV_MEM_RX_ID, chunk)
                return
            if 1 <= length <= 8 and addr < ELV_SPC_DFLASH_BASE_ADDR:
                # FUN_0001E3FE blocks < 0x00800000 (including CodeFlash & Shadow Flash 0x00200000) -> zeroes
                self._inner._enqueue(ELV_DEV_MEM_RX_ID, bytes(8))
            return
        self._inner.send(cmsg, timeout=timeout)  # type: ignore[arg-type]


def test_spc560d_nvm_46_record_parse_seed10_and_majority_voting() -> None:
    """SPC560D NvM decoder decrypts all 46 records, handles Shadow Flash seed10, shifted offsets, and triple-copy voting."""
    shadow_1k = bytes((i * 13 + 0x5A) & 0xFF for i in range(ELV_SPC_SHADOW_FLASH_SEED_SIZE))
    custom_seed = elv_spc_extract_seed10(shadow_1k)
    assert len(custom_seed) == 10 and custom_seed != ELV_SPC_DEFAULT_SEED10
    assert elv_extract_seed10_from_pflash(shadow_1k) == custom_seed

    spc_cflash = bytearray(ELV_SPC_PFLASH_SIZE)
    spc_cflash[: len(ELV_SPC_PFLASH_RESET_WORD)] = ELV_SPC_PFLASH_RESET_WORD
    assert elv_extract_seed10_from_pflash(bytes(spc_cflash)) == ELV_SPC_DEFAULT_SEED10

    raw_default = _make_spc560d_full_nvm_64k()
    info = elv_parse_dflash(raw_default)
    assert info["format"] == "spc560d_raw64k"
    assert info["variant"] == ELV_VARIANT_SPC560D
    assert info["active_blocks"] == [1, 2]
    assert info["active_pool"] == 2
    assert info["crc_valid_count"] == 46 and info["crc_total_count"] == 46 and info["all_crc_ok"] is True
    assert info["encrypted_crc_valid_count"] == 12 and info["encrypted_crc_ok"] is True
    assert info["triple_copy_ok"] is True
    assert info["identity"]["part_number"] == "2Q0905861B"
    assert info["identity"]["hw_version"] == "H09"
    assert info["identity"]["sw_version"] == "0040"
    assert info["identity"]["asam_odx"] == ELV_SPC_ASAM_ODX
    assert info["identity"]["fazit"] == "TST-SPC22.06.2100000001"
    assert info["identity"]["serial"] == "21000000000001"
    assert info["identity"]["coding_hex"] == "0800000000000000"
    assert info["identity"]["dataset_pn"] == "2Q0905861B"
    assert info["block34"]["vin"] == "WVWZZZAUZJW000001"
    assert info["block34"]["slot_a_hex"] == "102132435465768798A9BACBDCEDFE0F"
    assert info["block34"]["power_class"] == 0x80
    assert info["block34"]["mode"] == 2
    assert info["block04"]["idp_hex"] == "A956"
    assert info["block04"]["idac_hex"] == "6BAB"
    assert info["block04"]["idac_state"] == 0xAA
    assert info["block31"]["bolt_state"] == 0x5A
    assert info["block31"]["lock_cycles"] == 4896
    assert [d["code"] for d in info["stored_dtcs"]] == [0xC14613, 0xD01711]
    assert info["stored_dtcs"][0]["display"] == "U014613"

    an = elv_spc_analyze_dflash(raw_default)
    assert an["record_format_decoded"] is True
    assert an["all_crc_ok"] is True

    # Custom Shadow Flash seed10 roundtrip + single-copy corruption majority voting on Block 3 (dataID 8)
    raw_custom = bytearray(_make_spc560d_full_nvm_64k(seed10=custom_seed))
    parsed_custom = elv_spc_parse_dflash(bytes(raw_custom), seed10=custom_seed)
    assert parsed_custom["all_crc_ok"] is True
    rec8 = next(r for r in parsed_custom["records"] if r["data_id"] == 8)
    raw_custom[rec8["compact_offset"] + 12] ^= 0xFF
    voted = elv_spc_parse_dflash(bytes(raw_custom), seed10=custom_seed)
    assert voted["crc_valid_count"] == 45
    assert voted["triple_copy_checks"]["block34_immo"] is False
    assert voted["block34"]["crc_ok"] is True
    assert voted["block34"]["slot_a_hex"] == "102132435465768798A9BACBDCEDFE0F"


def test_spc560d_offline_virginize_adapt_and_c90fl_ring_rotation() -> None:
    """Offline virginize & adapt rebuild valid variable-length C90FL_EEE records and rotate cleanly across all 4 16 KiB blocks."""
    raw = _make_spc560d_full_nvm_64k()

    # 1. Generic elv_virginize_dflash + fast-append / compact_clean elv_spc_virginize_dflash
    assert elv_parse_dflash(elv_virginize_dflash(raw))["block34"]["mode"] == 1
    for compact_clean in (False, True):
        vir = elv_spc_virginize_dflash(raw, compact_clean=compact_clean)
        assert len(vir) == ELV_SPC_DFLASH_SIZE
        v_info = elv_parse_dflash(vir)
        assert v_info["all_crc_ok"] is True and v_info["triple_copy_ok"] is True
        assert v_info["block34"]["mode"] == 1
        assert v_info["block34"]["vin"] == "-" * 17
        assert v_info["block34"]["slot_a_hex"] == "102132435465768798A9BACBDCEDFE0F"
        assert v_info["block04"]["idp_hex"] == "A956"
        assert v_info["block04"]["idac_hex"] == "0000"
        assert v_info["block04"]["idac_state"] == 0x00
        if compact_clean:
            assert len(v_info["active_blocks"]) == 1
            assert v_info["total_committed_instances"] == 46

    # 2. Direct offline adapt
    new_k5 = "F0E1D2C3B4A5968778695A4B3C2D1E0F"
    adp = elv_adapt_dflash(
        vir,
        vin="WVWZZZAUZJW000002",
        k5=new_k5,
        power_class=0x6F,
        idac="C3D4",
    )
    a_info = elv_parse_dflash(adp)
    assert a_info["all_crc_ok"] is True and a_info["triple_copy_ok"] is True
    assert a_info["block34"]["mode"] == 2
    assert a_info["block34"]["vin"] == "WVWZZZAUZJW000002"
    assert a_info["block34"]["slot_a_hex"] == new_k5
    assert a_info["block34"]["power_class"] == 0x6F
    assert a_info["block04"]["idp_hex"] == "A956"
    assert a_info["block04"]["idac_hex"] == "C3D4"
    assert a_info["block04"]["idac_state"] == 0xAA

    # 3. Force C90FL_EEE 2-block promotion and full 4-block circular ring rotation (0 -> 1 -> 2 -> 3 -> 0)
    cur = elv_spc_virginize_dflash(raw, compact_clean=True)
    seen_pools: set[int] = set()
    all_46_updates = {
        rec["data_id"]: bytes.fromhex(rec["data_hex"])
        for rec in elv_parse_dflash(cur)["records"]
    }
    for step_i in range(30):
        # Update all 46 records (~2.1 KiB per commit) so blocks fill and rotate around the 4-block ring multiple times
        b3_upd = (
            b"WVWZZZAUZJW000002"
            + bytes.fromhex(new_k5)
            + bytes([(0x30 + step_i) & 0xFF, 0x80, 0x01, 0x02])
            + (b"\xff" * 11)
        )
        for did3 in (8, 9, 10):
            all_46_updates[did3] = b3_upd
        cur = elv_spc_update_dflash_records(cur, all_46_updates)
        p_step = elv_parse_dflash(cur)
        assert p_step["all_crc_ok"] is True
        assert p_step["identity"]["fazit"] == "TST-SPC22.06.2100000001"
        assert p_step["block34"]["power_class"] == ((0x30 + step_i) & 0xFF)
        seen_pools.add(int(p_step["active_pool"]))
    assert seen_pools == {0, 1, 2, 3}


def test_spc560d_can_read_auto_k5_writes_coding_and_bootloader(tmp_path: Path) -> None:
    """Online CAN workflows on 2Q0 SPC560D auto-read 64 KiB Data Flash for K_5, adapt/virginize/reset-idac, write coding, and check bootloader."""
    raw = _make_spc560d_full_nvm_64k()
    bus = _FakeSpcElvBus(raw)

    # 1. can_elv_read_dflash_spc decodes NvM, verifies live 22 02F9 MAC, and saves decoded report
    out_read = can_elv_read_dflash_spc("FAKE0", out_dir=tmp_path / "read_spc", bus=bus, reporter=NULL_REPORTER)
    assert out_read["variant"] == ELV_VARIANT_SPC560D
    assert out_read["dflash_parsed"] is not None
    assert out_read["dflash_parsed"]["all_crc_ok"] is True
    assert out_read["dflash_parsed"]["block34"]["slot_a_hex"] == "102132435465768798A9BACBDCEDFE0F"
    assert out_read["verify_02f9"]["verified"] is True and out_read["verify_02f9"]["match"] is True
    assert len(out_read["dtcs"]) == 2
    rep_saved = json.loads(Path(out_read["saved_files"]["report"]).read_text(encoding="utf-8"))
    assert rep_saved["all_crc_ok"] is True
    assert rep_saved["block04"]["idp_hex"] == "A956"

    # 2. can_elv_read_idp without current_k5 resolves IDp directly from 64 KiB Data Flash Block 4
    out_idp = can_elv_read_idp("FAKE0", bus=bus, reporter=NULL_REPORTER)
    assert out_idp["ok"] is True and out_idp["idp_hex"] == "A956" and out_idp["source"] == "dflash_block04"

    # 3. can_elv_check_bootloader(enter_programming=True) on Adapted Mode 2 SPC560D auto-reads 64 KiB DFLASH for WFS5 0x01A/0x01B
    out_bl = can_elv_check_bootloader("FAKE0", enter_programming=True, bus=bus, reporter=NULL_REPORTER)
    assert out_bl["preconditions_ok"] is True
    assert out_bl["programming_session_ok"] is True
    assert out_bl["security_access_ok"] is True
    assert out_bl["returned_to_app"] is True

    # 4. can_elv_write_coding (10 03 -> 2E F198 -> 2E 0600 -> 22 0600) + invalid bit-7-without-bit-3 guard
    with pytest.raises(ValueError):
        can_elv_write_coding("FAKE0", coding="8000000000000000", bus=bus, reporter=NULL_REPORTER)
    out_cod = can_elv_write_coding(
        "FAKE0",
        coding="8800000000000000",
        wsc="0002A8E614BF",
        bus=bus,
        reporter=NULL_REPORTER,
    )
    assert out_cod["ok"] is True
    assert out_cod["coding_hex"] == "8800000000000000"

    # 5. can_elv_reset_idac without current_k5 auto-backs-up 64 KiB SPC560D Data Flash and clears IDac (0xAA -> 0x00)
    out_rst = can_elv_reset_idac("FAKE0", backup_dir=tmp_path / "bkp_rst", bus=bus, reporter=NULL_REPORTER)
    assert out_rst["ok"] is True
    assert out_rst["idp_hex"] == "A956"
    assert Path(out_rst["saved_files"]["backup_dflash"]).name == "elv_dflash_spc64k_backup.bin"

    # 6. can_elv_adapt without current_k5 adapts VIN / K_5 / PowerClass and verifies new 02F9 MAC
    target_k5 = "AABBCCDDEEFF00112233445566778899"
    out_adp = can_elv_adapt(
        "FAKE0",
        new_vin="WVWZZZAUZJW000002",
        new_k5=target_k5,
        new_power_class=0x55,
        backup_dir=tmp_path / "bkp_adp",
        bus=bus,
        reporter=NULL_REPORTER,
    )
    assert out_adp["ok"] is True
    assert out_adp["verify_02f9"]["match"] is True
    assert out_adp["idp_hex"] == "A956"

    # 7. can_elv_virginize without current_k5 switches Mode 2 -> Mode 1
    out_vir = can_elv_virginize("FAKE0", backup_dir=tmp_path / "bkp_vir", bus=bus, reporter=NULL_REPORTER)
    assert out_vir["ok"] is True
    assert out_vir["post_status"]["mode"] == 1
    assert out_vir["verify_02f9"]["match"] is True


def test_spc560d_cli_and_gui_keys_display_and_offline_patch(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """CLI and GUI display full keys/VIN/IDp/IDac/DTCs for 64 KiB 2Q0 SPC560D dumps and support offline patching + sync calc."""
    import os

    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from PySide6.QtWidgets import QFileDialog, QLabel, QLineEdit
    from contitool.gui.app import create_window
    from contitool.gui.dialogs.sync_calculator import ClusterSyncCalculatorDialog

    raw = _make_spc560d_full_nvm_64k()
    p_in = tmp_path / "elv_dflash_spc64k.bin"
    p_in.write_bytes(raw)
    p_vir = tmp_path / "elv_spc_virgin.bin"
    p_adp = tmp_path / "elv_spc_adapted.bin"

    # 1. CLI inspect / virginize-dflash / adapt-dflash on 64 KiB SPC560D dump
    assert cli_main(["elv", "inspect", "--dflash", str(p_in)]) == 0
    insp = json.loads(capsys.readouterr().out)
    assert insp["record_format_decoded"] is True
    assert insp["block34"]["slot_a_hex"] == "102132435465768798A9BACBDCEDFE0F"
    assert insp["block04"]["idp_hex"] == "A956"

    assert cli_main(["elv", "virginize-dflash", "--dflash", str(p_in), "-o", str(p_vir)]) == 0
    capsys.readouterr()
    assert elv_parse_dflash(p_vir.read_bytes())["block34"]["mode"] == 1

    new_k5 = "F0E1D2C3B4A5968778695A4B3C2D1E0F"
    assert (
        cli_main(
            [
                "elv",
                "adapt-dflash",
                "--dflash",
                str(p_vir),
                "-o",
                str(p_adp),
                "--vin",
                "WVWZZZAUZJW000002",
                "--k5",
                new_k5,
                "--power-class",
                "0x6F",
                "--idac",
                "C3D4",
            ]
        )
        == 0
    )
    capsys.readouterr()
    adp_parsed = elv_parse_dflash(p_adp.read_bytes())
    assert adp_parsed["block34"]["slot_a_hex"] == new_k5
    assert adp_parsed["block04"]["idac_hex"] == "C3D4"

    # 2. GUI ElvScreen displays keys, VIN, IDp, IDac, DTCs, and keeps both _dflash_parsed & _spc_dflash_analysis
    app, win = create_window()
    try:
        win._load_paths([p_in])
        app.processEvents()
        assert win._active_screen == "elv"
        assert win.elv_screen.is_open
        assert win.elv_screen._dflash_parsed is not None
        assert win.elv_screen._spc_dflash_analysis is not None
        assert win.elv_screen.current_k5_hex == "102132435465768798A9BACBDCEDFE0F"
        assert win.elv_screen.current_idp_hex == "A956"
        assert win.elv_screen.part_number == "2Q0905861B"

        page_w = win.elv_screen.page_area.widget()
        assert page_w is not None
        all_text = "\n".join(
            [*(lbl.text() for lbl in page_w.findChildren(QLabel)), *(ed.text() for ed in page_w.findChildren(QLineEdit))]
        )
        assert "102132435465768798A9BACBDCEDFE0F" in all_text
        assert "WVWZZZAUZJW000001" in all_text
        assert "A956" in all_text
        assert "6BAB" in all_text

        # ClusterSyncCalculatorDialog accepts 64 KiB SPC560D dump and populates ELV CS
        monkeypatch.setattr(QFileDialog, "getOpenFileName", lambda *_a, **_kw: (str(p_in), ""))
        sync_dlg = ClusterSyncCalculatorDialog(win)
        sync_dlg.pick_elv_dump_file()
        assert sync_dlg.ed_elv_cs.text() == "102132435465768798A9BACBDCEDFE0F"
        sync_dlg.close()
    finally:
        end_wait = time.monotonic() + 3.0
        while win.runner.is_busy and time.monotonic() < end_wait:
            app.processEvents()
            time.sleep(0.01)
        win.close()
        app.processEvents()


def test_spc560d_custom_shadow_seed10_auto_ram_recovery_over_can(tmp_path: Path) -> None:
    """If an SPC560D 2Q0 unit has a custom non-default Shadow Flash seed10, CAN read & adapt auto-recover K_5 from 0x40001A59 via UDS 11 02 + 22 02F9."""
    custom_seed = bytes.fromhex("A1B2C3D4E5F60718293A")
    raw_custom = _make_spc560d_full_nvm_64k(seed10=custom_seed)
    bus = _FakeSpcElvBus(raw_custom, seed10=custom_seed)

    # 1. Read without knowing custom_seed: unencrypted blocks pass (34/46), Block 3 is recovered from
    #    the 0x400019F1 staging slot during the UDS 11 02 boot window (honest DFLASH CRC stays 34/46 while
    #    ram_captured_blocks=[3]), K_5 is verified against live 22 02F9 MAC, and IDp is recovered read-only
    #    via WFS5 0x01B/0x01A when cluster_idac is supplied!
    out_read = can_elv_read_dflash_spc(
        "FAKE0",
        out_dir=tmp_path / "spc_ram_rec",
        cluster_idac="6BAB",
        bus=bus,
        reporter=NULL_REPORTER,
    )
    parsed = out_read["dflash_parsed"]
    assert parsed is not None
    assert parsed["crc_valid_count"] == 34 and parsed["all_crc_ok"] is False
    assert parsed["ram_captured_blocks"] == [3]
    assert parsed["ram_block_capture_diag"]["blocks_recovered"]["3"]["verified_data_id"] == 8
    assert parsed["block34"]["ram_recovered"] is True
    assert parsed["block34"]["slot_a_hex"] == "102132435465768798A9BACBDCEDFE0F"
    assert out_read["verify_02f9"]["verified"] is True and out_read["verify_02f9"]["match"] is True
    assert out_read["verify_02f9"]["ram_recovered"] is True
    assert parsed["block04"]["wfs5_recovered"] is True
    assert parsed["block04"]["idp_hex"] == "A956"

    # 2. Online adaptation without --current-k5 or --seed10 ALSO auto-recovers current K_5 from 0x40001A59 and adapts via 2E 02E2!
    new_k5 = "F0E1D2C3B4A5968778695A4B3C2D1E0F"
    out_adp = can_elv_adapt(
        "FAKE0",
        new_vin="WVWZZZAUZJW000002",
        new_k5=new_k5,
        new_power_class=0x6F,
        backup_dir=tmp_path / "spc_ram_bkp",
        bus=bus,
        reporter=NULL_REPORTER,
    )
    assert out_adp["ok"] is True
    assert out_adp["verify_02f9"]["match"] is True


def test_spc560d_b2000_block33_decode_offline_repair_can_10_4f_cli_and_gui(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Verify Block 33 ASIL-D latch decoding, offline 64 KiB Data Flash B2000 repair, live CAN 10 4F reset, CLI, and GUI."""
    import os

    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from PySide6.QtWidgets import QFileDialog, QLabel
    from contitool.gui.app import create_window
    from test_elv import make_synth_elv_dflash

    # Build a faulted 2Q0905861B 64 KiB dump matching real hardware failure (#7, #11, #12 saturated to 0xFF, LR=0x0001876C)
    base_64k = _make_spc560d_full_nvm_64k()
    faulted_b33 = bytearray(ELV_SPC_CLEAN_BLK33_SAFETY_64B)
    for fid in (7, 11, 12):
        faulted_b33[fid] = 0xFF
        faulted_b33[30 + fid] = 0x00
    struct.pack_into(">I", faulted_b33, 60, 0x0001_876C)

    b2000_slot = bytearray(b"\xff" * 32)
    b2000_slot[0:5] = bytes([0x04, 0x00, 0x89, 0xFF, 0x01])  # dtc_idx=4 -> 0x00000C (B200000)
    hall_slot = bytearray(b"\xff" * 32)
    hall_slot[0:5] = bytes([0x0A, 0x00, 0x89, 0xFF, 0x01])  # dtc_idx=10 -> 0x100110 (B11F711)
    faulted_b32 = bytes.fromhex("03FFCF0140000000000000FFFFFFFFFF")

    faulted_64k = elv_spc_update_dflash_records(
        base_64k,
        {
            23: bytes(b2000_slot),
            24: bytes(hall_slot),
            45: faulted_b32,
            ELV_SPC_BLK33_SAFETY_DID: bytes(faulted_b33),
        },
    )
    p_before = elv_spc_parse_dflash(faulted_64k)
    assert p_before["all_crc_ok"] is True
    assert p_before["block33"]["integrity_ok"] is True
    assert p_before["block33"]["b2000_latched"] is True
    assert p_before["block33"]["latched_monitor_ids"] == [7, 11, 12]
    assert p_before["block33"]["last_caller_lr_hex"] == "0x0001876C"
    assert any(d["display"] == "B200000" for d in p_before["stored_dtcs"])

    # Anti-tamper check: corrupted complement triggers integrity_ok=False & b2000_latched=True
    tampered_b33 = bytearray(faulted_b33)
    tampered_b33[0] = 0x05  # complement tampered_b33[30] left at 0xFF
    tampered_64k = elv_spc_update_dflash_records(base_64k, {ELV_SPC_BLK33_SAFETY_DID: bytes(tampered_b33)})
    p_tampered = elv_spc_parse_dflash(tampered_64k)
    assert p_tampered["block33"]["integrity_ok"] is False
    assert p_tampered["block33"]["b2000_latched"] is True

    # 1. Offline Data Flash repair (CLI + direct API): clears Block 33, Blocks 9..29 & Block 32 while preserving Immo & Bolt
    p_in = tmp_path / "elv_faulted_spc64k.bin"
    p_out = tmp_path / "elv_repaired_spc64k.bin"
    p_in.write_bytes(faulted_64k)
    assert cli_main(["elv", "repair-b2000-dflash", "--dflash", str(p_in), "-o", str(p_out)]) == 0
    capsys.readouterr()

    p_after = elv_spc_parse_dflash(p_out.read_bytes())
    assert p_after["all_crc_ok"] is True and p_after["crc_valid_count"] == 46
    assert p_after["block33"]["integrity_ok"] is True
    assert p_after["block33"]["b2000_latched"] is False
    assert p_after["block33"]["latched_monitor_ids"] == []
    assert p_after["block33"]["last_caller_lr"] == 0
    assert p_after["stored_dtcs"] == []
    assert p_after["block32"]["reset_counter"] == 3
    assert p_after["block32"]["dem_fault_mask_hex"] == "0000000000000000"
    assert p_after["block34"] == p_before["block34"]
    assert p_after["block04"] == p_before["block04"]
    assert p_after["block31"] == p_before["block31"]
    assert p_after["identity"] == p_before["identity"]

    # Rejects 32 KiB V850 EEELib dumps cleanly
    with pytest.raises(ValueError, match="64"):
        elv_spc_repair_b2000_dflash(make_synth_elv_dflash())

    # 2. Live CAN UDS: standard `can_elv_clear_dtc` receives fake 0x54 and leaves B200000 latched;
    #    `can_elv_reset_b2000` enters `10 4F`, clears DEM + Block 33, reboots (`11 01`), and leaves 0 DTCs!
    bus = _FakeSpcElvBus(faulted_64k)
    bus._inner.dtcs = [(0x00000C, 0x89), (0x100110, 0x89), (0x00000A, 0x89), (0xC14613, 0x09)]

    res_std = can_elv_clear_dtc("FAKE0", bus=bus, reporter=NULL_REPORTER)
    assert res_std["remaining_count"] == 4  # aborted by 0x08 permanent flag in Default Session

    res_4f = can_elv_reset_b2000("FAKE0", bus=bus, reporter=NULL_REPORTER)
    assert res_4f["b2000_reset"] is True
    assert res_4f["session_4f_accepted"] is True
    assert res_4f["hard_reset_performed"] is True
    assert res_4f["before_count"] == 4
    assert res_4f["remaining_count"] == 0
    assert res_4f["b2000_remaining"] is False
    assert elv_spc_parse_dflash(bytes(bus.dflash))["block33"]["b2000_latched"] is False

    # Firmware rejecting `10 4F` with NRC 0x12 surfaces a clean RuntimeError
    from test_elv import FakeElvBus

    v850_bus = FakeElvBus(make_synth_elv_dflash())
    orig_v850_uds = v850_bus._handle_uds

    def _reject_10_4f(req: bytes) -> None:
        if req == b"\x10\x4f":
            v850_bus._send_isotp(b"\x7f\x10\x12")
            return
        orig_v850_uds(req)

    v850_bus._handle_uds = _reject_10_4f  # type: ignore[method-assign]
    with pytest.raises(RuntimeError, match="10 4F"):
        can_elv_reset_b2000("FAKE0", bus=v850_bus, reporter=NULL_REPORTER)

    # 3. Headless GUI ElvScreen shows "B2000" nav pill + saturated monitors (#7, #11, #12) and saves repaired dump
    app, win = create_window()
    try:
        win._load_paths([p_in])
        app.processEvents()
        assert win._active_screen == "elv"
        assert win.elv_screen.nav_rows["dtc"].pill.text() == "B2000"
        win.elv_screen.select("dtc")
        app.processEvents()
        dtc_page = win.elv_screen.page_area.widget()
        assert dtc_page is not None
        dtc_texts = "\n".join(lbl.text() for lbl in dtc_page.findChildren(QLabel))
        assert "#7, #11, #12" in dtc_texts
        assert "0x0001876C" in dtc_texts

        gui_out = tmp_path / "gui_repaired_spc64k.bin"
        monkeypatch.setattr(QFileDialog, "getSaveFileName", lambda *_a, **_kw: (str(gui_out), ""))
        win.elv_screen.action_offline_repair_b2000()
        assert gui_out.is_file()
        assert elv_spc_parse_dflash(gui_out.read_bytes())["block33"]["b2000_latched"] is False

        # Live CAN reset in GUI clears stale in-memory Block 33 latch banner while preserving extracted K_5
        import time
        from PySide6.QtWidgets import QMessageBox
        import contitool.gui.screens.elv as elv_gui_mod

        win.elv_screen._offline_mode = False
        win.conn.interface, win.conn.port, win.conn.wiring_confirmed = "slcan", "FAKE0", True
        monkeypatch.setattr(QMessageBox, "question", lambda *_a, **_kw: QMessageBox.StandardButton.Ok)
        gui_bus = _FakeSpcElvBus(faulted_64k)
        gui_bus._inner.dtcs = [(0x00000C, 0x89), (0x100110, 0x89)]
        monkeypatch.setattr(
            elv_gui_mod,
            "can_elv_reset_b2000",
            lambda port, **kw: can_elv_reset_b2000(
                port,
                bus=gui_bus,
                reporter=kw.get("reporter", NULL_REPORTER),
            ),
        )
        win.elv_screen.action_can_reset_b2000()
        deadline = time.monotonic() + 5.0
        while win.runner.is_busy and time.monotonic() < deadline:
            app.processEvents()
            time.sleep(0.01)
        app.processEvents()
        assert not win.runner.is_busy
        assert win.elv_screen.nav_rows["dtc"].pill.text() != "B2000"
        assert win.elv_screen._dflash_parsed is not None
        assert win.elv_screen._dflash_parsed["block33"]["b2000_latched"] is False
        assert win.elv_screen.current_k5_hex == "102132435465768798A9BACBDCEDFE0F"
    finally:
        end_wait = time.monotonic() + 3.0
        while win.runner.is_busy and time.monotonic() < end_wait:
            app.processEvents()
            time.sleep(0.01)
        win.close()
        app.processEvents()


def test_spc560d_3q0905861b_file_identity_16k_shadow_flash_and_sealed_ram_diagnostics(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify 3Q0905861B/2Q0905861 file_identity, 16 KiB/272 KiB SPC560D Shadow Flash seed10 extraction, and sealed-RAM diagnostics."""
    import os
    from PySide6.QtWidgets import QLabel, QMessageBox
    from contitool.can.elv import can_elv_virginize
    from contitool.core.elv import elv_extract_seed10_from_pflash
    from contitool.core.elv_spc import (
        ELV_SPC_PFLASH_RESET_WORD,
        ELV_SPC_PFLASH_SIZE,
        ELV_SPC_SHADOW_FLASH_BLOCK_SIZE,
        ELV_SPC_SHADOW_FLASH_SEED_MODULO,
        ELV_SPC_SHADOW_FLASH_SEED_SIZE,
        elv_spc_extract_seed10,
    )
    from contitool.gui.app import create_window

    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

    # 1. Build deterministic 1 KiB Shadow Row -> 16 KiB full SFLASH (0x00200000..0x00203FFF) & 272 KiB CFLASH+SFLASH
    shadow_1k = bytes(((i * 37 + 0x5D) & 0xFF) for i in range(ELV_SPC_SHADOW_FLASH_SEED_SIZE))
    expected_seed10 = elv_spc_extract_seed10(shadow_1k)
    assert expected_seed10 != b"\xff" * 10
    assert (shadow_1k[0] | (shadow_1k[1] << 8)) % ELV_SPC_SHADOW_FLASH_SEED_MODULO >= 0

    shadow_16k = shadow_1k + (b"\xff" * (ELV_SPC_SHADOW_FLASH_BLOCK_SIZE - ELV_SPC_SHADOW_FLASH_SEED_SIZE))
    assert len(shadow_16k) == 16_384
    assert elv_spc_extract_seed10(shadow_16k) == expected_seed10
    assert elv_extract_seed10_from_pflash(shadow_16k) == expected_seed10

    spc_cflash_256k = (
        ELV_SPC_PFLASH_RESET_WORD
        + b"\xff" * 64
        + b"EV_ELVMarqMQBA0\x00"
        + b"\xff" * (ELV_SPC_PFLASH_SIZE - len(ELV_SPC_PFLASH_RESET_WORD) - 64 - 16)
    )
    combined_272k = spc_cflash_256k + shadow_16k
    assert len(combined_272k) == 278_528
    assert elv_spc_extract_seed10(combined_272k) == expected_seed10
    assert elv_extract_seed10_from_pflash(combined_272k) == expected_seed10

    # 2. _spc_file_identity recognizes 3Q0905861B & 3Q0905861C alongside 2Q0905861B/C when EV_ELVMarqMQBA0 is embedded
    raw_3q0 = _make_spc560d_full_nvm_64k(
        part_number="3Q0905861B",
        hw_part_number="3Q0905861B",
        hw_version="H05",
        sw_version="0020",
        seed10=expected_seed10,
        block0_unencrypted=True,
    )
    an_3q0 = elv_spc_analyze_dflash(raw_3q0)
    assert an_3q0["file_identity"] == {
        "part_number": "3Q0905861B",
        "hw_version": "H05",
        "asam_odx": "EV_ELVMarqMQBA0",
    }
    assert an_3q0["encrypted_crc_ok"] is False

    raw_3q0c = _make_spc560d_full_nvm_64k(
        part_number="3Q0905861C",
        hw_part_number="3Q0905861C",
        hw_version="H06",
        sw_version="0020",
        block0_unencrypted=True,
    )
    an_3q0c = elv_spc_analyze_dflash(raw_3q0c)
    assert an_3q0c["file_identity"] == {
        "part_number": "3Q0905861C",
        "hw_version": "H06",
        "asam_odx": "EV_ELVMarqMQBA0",
    }

    # 3. Simulate SW 0020 (EEH_StartupCyclic finishes before Can_Init, so 11 02 boot window never exposes Block 3 in RAM)
    bus = _FakeSpcElvBus(raw_3q0, seed10=expected_seed10)
    orig_spc_uds = bus._inner._handle_uds

    def _sealed_1102_uds(req: bytes) -> None:
        orig_spc_uds(req)
        if len(req) >= 2 and req[0] == 0x11 and req[1] == 0x02:
            bus.boot_window_reads_left = 0

    bus._inner._handle_uds = _sealed_1102_uds  # type: ignore[method-assign]

    # Without Shadow Flash seed10 or current_k5, virginize gives an explicit Shadow Flash 0x00200000 diagnostic
    with pytest.raises(RuntimeError, match="Shadow Flash") as exc_info:
        can_elv_virginize("FAKE0", bus=bus, reporter=NULL_REPORTER)
    assert "0x00200000" in str(exc_info.value)

    # Supplying seed10 derived from the 16 KiB Shadow Flash dump decrypts K_5 and virginizes cleanly over CAN!
    res_vir = can_elv_virginize(
        "FAKE0",
        seed10=elv_extract_seed10_from_pflash(shadow_16k),
        bus=bus,
        reporter=NULL_REPORTER,
    )
    assert res_vir["ok"] is True

    # 4. Headless GUI: opening 3Q0905861B dump shows SPC560D Shadow Flash callout, warns if 256 KB CFLASH (no SFLASH) is chosen,
    #    and decrypts all 46/46 records once the 16 KB Shadow Flash file is loaded (or auto-discovered as sibling)!
    df_dir = tmp_path / "donor_3q0"
    df_dir.mkdir()
    df_file = df_dir / "elv_dflash_spc64k.bin"
    df_file.write_bytes(raw_3q0)
    cflash_file = tmp_path / "CFLASH_256k.bin"
    cflash_file.write_bytes(spc_cflash_256k)
    sflash_file = tmp_path / "SFLASH_16k.bin"
    sflash_file.write_bytes(shadow_16k)

    app, win = create_window()
    try:
        win.elv_screen.open_from_dflash_file(df_file)
        app.processEvents()
        assert win.elv_screen.current_k5_hex == ""
        immo_page = win.elv_screen.page_area.widget()
        assert immo_page is not None
        page_txt = "\n".join(lbl.text() for lbl in immo_page.findChildren(QLabel))
        assert "0x00200000" in page_txt

        warned_msgs: list[str] = []
        monkeypatch.setattr(
            QMessageBox,
            "warning",
            lambda _p, _t, text, *_a: (warned_msgs.append(str(text)), QMessageBox.StandardButton.Ok)[1],
        )
        from PySide6.QtWidgets import QFileDialog

        monkeypatch.setattr(QFileDialog, "getOpenFileName", lambda *_a, **_kw: (str(cflash_file), ""))
        win.elv_screen.action_load_pflash_file()
        assert warned_msgs and "0x00200000" in warned_msgs[-1]
        assert win.elv_screen.current_k5_hex == ""

        monkeypatch.setattr(QFileDialog, "getOpenFileName", lambda *_a, **_kw: (str(sflash_file), ""))
        win.elv_screen.action_load_pflash_file()
        app.processEvents()
        assert win.elv_screen.current_k5_hex == "102132435465768798A9BACBDCEDFE0F"
        assert win.elv_screen._spc_dflash_analysis is not None
        assert win.elv_screen._spc_dflash_analysis["encrypted_crc_ok"] is True

        # Auto-discovery of sibling 16 KB SFLASH in the same folder on open_from_dflash_file
        (df_dir / "sflash_spc560d_16k.bin").write_bytes(shadow_16k)
        win.elv_screen.open_from_dflash_file(df_file)
        app.processEvents()
        assert win.elv_screen.current_k5_hex == "102132435465768798A9BACBDCEDFE0F"
    finally:
        end_wait = time.monotonic() + 3.0
        while win.runner.is_busy and time.monotonic() < end_wait:
            app.processEvents()
            time.sleep(0.01)
        win.close()
        app.processEvents()


def test_spc560d_sw0020_3q0905861b_early_boot_ram_k5_recovery_and_virginize(tmp_path: Path) -> None:
    """Verify SW 0020 (3Q0905861B) 2-chunk Copy 0 (0x400019F1) streaming K_5 recovery + Block 3 CRC-32 trailer check + Virgin."""
    import time
    import can
    from contitool.core.elv import ELV_DEV_MEM_RX_ID, ELV_DEV_MEM_TX_ID, elv_crc32

    custom_seed = bytes.fromhex("3C4D5E6F708192A3B4C5")
    raw_3q0 = _make_spc560d_full_nvm_64k(
        seed10=custom_seed,
        part_number="3Q0905861B",
        hw_part_number="3Q0905861B",
        hw_version="H05",
        sw_version="0020",
        block0_unencrypted=True,
    )
    parsed_true = elv_parse_dflash(raw_3q0, seed10=custom_seed)
    true_b34 = parsed_true["block34"]
    true_k5_hex = true_b34["slot_a_hex"]
    assert len(true_k5_hex) == 32

    # Build a second image whose Block 3 uses real ECU `0x00 * 11` padding (as produced by firmware EEH_Write)
    b3_zero_pad_pt = (
        true_b34["vin"].encode("ascii")[:17].ljust(17, b"-")
        + bytes.fromhex(true_k5_hex)
        + bytes([true_b34["power_class"], true_b34["config"], true_b34["brand"], true_b34["mode"]])
        + (b"\x00" * 11)
    )
    raw_3q0_zero_pad = elv_spc_update_dflash_records(
        raw_3q0,
        {8: b3_zero_pad_pt, 9: b3_zero_pad_pt, 10: b3_zero_pad_pt},
        seed10=custom_seed,
    )

    def _slot_104_from_plaintext(pt: bytes, flags: int) -> bytes:
        crc = elv_crc32(pt + bytes([flags]))
        return (pt + bytes([flags]) + struct.pack(">I", crc) + b"\xff\xff\xff").ljust(0x68, b"\xff")

    def _raw_onflash_slot_104(dflash_img: bytes, data_id: int) -> bytes:
        p_img = elv_parse_dflash(dflash_img, seed10=custom_seed)
        rec = next(r for r in p_img["records"] if r["data_id"] == data_id)
        roff = int(str(rec["raw64k_offset_hex"]), 16)
        vlen = int(rec["vlen"])
        return dflash_img[roff + 8 : roff + 8 + vlen].ljust(0x68, b"\xff")

    b0_slot = _raw_onflash_slot_104(raw_3q0_zero_pad, 1)
    b2_cipher_slot = _raw_onflash_slot_104(raw_3q0_zero_pad, 5)
    b3_cipher_slot = _raw_onflash_slot_104(raw_3q0_zero_pad, 8)
    b30_slot = _raw_onflash_slot_104(raw_3q0_zero_pad, 43)
    b32_slot = _raw_onflash_slot_104(raw_3q0_zero_pad, 45)
    noisy_transient_slot = (bytes.fromhex("A55A112233445566778899AABBCCDDEE") * 7)[:0x68]

    def _b3_plaintext_slot(bus_obj: _FakeSpcElvBus, *, pad_byte: int = 0xFF) -> bytes:
        b34 = bus_obj.parsed["block34"]
        pt = (
            b34["vin"].encode("ascii")[:17].ljust(17, b"-")
            + bytes.fromhex(b34["slot_a_hex"])
            + bytes([b34["power_class"], b34["config"], b34["brand"], b34["mode"]])
            + (bytes([pad_byte]) * 11)
        )
        return _slot_104_from_plaintext(pt, 0x0B)

    # 1. In-memory multi-reset test (`0x00 * 11` firmware Block 3 padding):
    #    Before Block 3 plaintext appears, Copy 0 (0x400019F1) exposes erased 0xFF, Block 0, Block 2 ciphertext,
    #    an unknown transient RAM sample, and Block 3 raw ciphertext; only ONE read per reset sees decrypted Block 3
    #    before Block 30 / Block 32 overwrite the scratch slots. Offline Block 3 CRC-32 trailer filtering rejects
    #    the transient sample without false 22 02F9 probes and completes recovery in 2 resets.
    class _SequentialSw0020SpcBus(_FakeSpcElvBus):
        def __init__(self) -> None:
            super().__init__(raw_3q0_zero_pad, seed10=custom_seed)
            self.stage_queue: list[bytes] = []
            self.reset_count = 0
            orig_uds = self._inner._handle_uds

            def _sw0020_uds(req: bytes) -> None:
                orig_uds(req)
                if len(req) >= 2 and req[0] == 0x11 and req[1] == 0x02:
                    self.reset_count += 1
                    self.boot_window_reads_left = 0
                    self.stage_queue = [
                        b"\xff" * 0x68,
                        b0_slot,
                        b2_cipher_slot,
                        noisy_transient_slot,
                        b3_cipher_slot,
                        _b3_plaintext_slot(self, pad_byte=0x00),  # single 8-byte read window per reset!
                        b30_slot,
                        b32_slot,
                    ]

            self._inner._handle_uds = _sw0020_uds  # type: ignore[method-assign]

        def _current_eeh_scratch_1a59(self) -> bytes:
            if self.stage_queue:
                return self.stage_queue.pop(0)
            return b32_slot if (self.reset_count % 2 == 0) else b30_slot

    seq_bus = _SequentialSw0020SpcBus()
    vir_seq = can_elv_virginize(
        "FAKE0",
        backup_dir=tmp_path / "sw0020_seq_bkp",
        bus=seq_bus,
        reporter=NULL_REPORTER,
    )
    assert vir_seq["ok"] is True
    assert vir_seq["post_status"]["mode"] == 0x01
    assert vir_seq["virgin_k5_hex"] == true_k5_hex
    # Full aligned Block 3 RAM staging capture runs first (3 aligned resets: offsets 0x10/0x18/0x20 -> 24 B + CRC-32)
    assert seq_bus.reset_count == 3
    bkp_rep = json.loads((tmp_path / "sw0020_seq_bkp" / "elv_spc_backup_report.json").read_text(encoding="utf-8"))
    assert bkp_rep["ram_captured_blocks"] == [3]
    assert bkp_rep["ram_block_capture_diag"]["blocks_recovered"]["3"]["verified_data_id"] == 8
    assert bkp_rep["ram_recovery"]["source"] == "ram_boot_window_1102"

    # 2. Wall-clock streaming test (`0xFF * 11` Block 3 padding, composition wrapper without `rx_queue`
    #    so `_is_in_memory_bus` is False): Block 3 plaintext is ONLY present 13..18.5 ms after `11 02`
    #    (vanishes long before the old 40 ms V850 sleep), with background 17 Kombi frames interleaved in RX.
    b3_cipher_ff = _raw_onflash_slot_104(raw_3q0, 8)
    b30_ff = _raw_onflash_slot_104(raw_3q0, 43)
    b32_ff = _raw_onflash_slot_104(raw_3q0, 45)

    class _TimedSw0020SpcBus:
        def __init__(self) -> None:
            self._spc = _FakeSpcElvBus(raw_3q0, seed10=custom_seed)
            self.last_reset_t: float | None = None
            self.polls_since_reset: int = 0
            orig_uds = self._spc._inner._handle_uds

            def _timed_uds(req: bytes) -> None:
                orig_uds(req)
                if len(req) >= 2 and req[0] == 0x11 and req[1] == 0x02:
                    self._spc.boot_window_reads_left = 0
                    self.last_reset_t = time.perf_counter()
                    self.polls_since_reset = 0

            self._spc._inner._handle_uds = _timed_uds  # type: ignore[method-assign]

        def shutdown(self) -> None:
            self._spc.shutdown()

        def recv(self, timeout: float | None = None) -> object:
            if self._spc._inner.rx_queue:
                return self._spc._inner.rx_queue.popleft()
            if timeout and timeout > 0:
                time.sleep(min(timeout, 0.0005))
            return None

        def send(self, msg: object, timeout: float | None = None) -> None:
            cmsg = msg
            aid = getattr(cmsg, "arbitration_id")
            data = bytes(getattr(cmsg, "data"))
            if (
                aid == ELV_DEV_MEM_TX_ID
                and len(data) == 8
                and data[5:8] == b"42B"
                and self.last_reset_t is not None
            ):
                addr = struct.unpack_from("<I", data, 0)[0]
                length = data[4]
                if 1 <= length <= 8 and 0x4000_19F1 <= addr <= 0x4000_1B29 - length:
                    dt = 0.0048 + self.polls_since_reset * 0.00075
                    self.polls_since_reset += 1
                    # 0..10.5 ms: SWT reset + bootloader silence (plus background 17 Kombi chatter)
                    if dt < 0.0105:
                        self._spc._inner.rx_queue.append(
                            can.Message(arbitration_id=0x585, data=b"\x00" * 8, is_extended_id=False)
                        )
                        return
                    slot_off = (addr - 0x4000_19F1) % 0x68
                    if dt < 0.0130:
                        slot = b3_cipher_ff
                    elif dt < 0.0185:
                        slot = _b3_plaintext_slot(self._spc, pad_byte=0xFF)
                    elif dt < 0.0260:
                        slot = b30_ff
                    else:
                        slot = b32_ff
                    # Interleave an unrelated Kombi frame ahead of the 42B reply
                    self._spc._inner.rx_queue.append(
                        can.Message(arbitration_id=0x3BE, data=b"\x11\x22\x33\x44", is_extended_id=False)
                    )
                    self._spc._inner._enqueue(ELV_DEV_MEM_RX_ID, slot[slot_off : slot_off + length].ljust(8, b"\x00"))
                    return
            self._spc.send(cmsg, timeout=timeout)

    timed_bus = _TimedSw0020SpcBus()
    from contitool.can.elv import ElvCanLink, _read_elv_passport_and_status, _try_recover_block34_from_ram

    unseeded_parsed = elv_parse_dflash(raw_3q0)
    with ElvCanLink("FAKE0", bus=timed_bus) as link:
        passport, _st, raw_dids, _ = _read_elv_passport_and_status(link, read_dtcs=False)
        ram_rec, chk, ram_diag = _try_recover_block34_from_ram(
            link,
            passport,
            raw_dids,
            parsed=unseeded_parsed,
            dflash_bytes=raw_3q0,
            reporter=NULL_REPORTER,
            allow_reset=True,
        )
    assert ram_rec is not None and chk is not None
    assert chk["verified"] is True and chk["match"] is True
    assert ram_rec["slot_a_hex"] == true_k5_hex
    assert ram_rec["addr_hex"] == "0x400019F1"
    assert ram_diag["recovered"] is True
    assert ram_diag["crc_trailer_verified"] is True


def test_spc560d_k5_filters_ignore_deleted_records_and_copy1_fallback_recovers_k5() -> None:
    """Verify `_build_spc_k5_filters(None, raw)` extracts active `VALID` (`0xFF000000`) Block 3 trailers (not `DELETED` `0x00000000`) and `Copy 1` (`0x40001A59`) fallback is reachable."""
    from contitool.can.elv import (
        ELV_SPC_RAM_BLOCK3_ADDRS,
        ElvCanLink,
        _build_spc_k5_filters,
        _read_elv_passport_and_status,
        _try_recover_block34_from_ram,
    )
    from contitool.core.elv import ELV_DEV_MEM_RX_ID, ELV_DEV_MEM_TX_ID, elv_crc32

    custom_seed = bytes.fromhex("5566778899AABBCCDDEE")
    raw_init = _make_spc560d_full_nvm_64k(
        seed10=custom_seed,
        part_number="3Q0905861B",
        hw_part_number="3Q0905861B",
        sw_version="0020",
        block0_unencrypted=True,
    )
    p_init = elv_parse_dflash(raw_init, seed10=custom_seed)
    old_b34 = p_init["block34"]

    # Append a new active Block 3 (`ELV_SPC_EEE_RECORD_VALID = 0xFF000000`) with a new K_5, marking the old record `DELETED` (`0x00000000`).
    new_k5 = bytes.fromhex("F1E2D3C4B5A69788796A5B4C3D2E1F00")
    new_b3_pt = (
        old_b34["vin"].encode("ascii")[:17].ljust(17, b"-")
        + new_k5
        + bytes([old_b34["power_class"], old_b34["config"], old_b34["brand"], old_b34["mode"]])
        + (b"\xff" * 11)
    )
    raw_updated = elv_spc_update_dflash_records(
        raw_init,
        {8: new_b3_pt, 9: new_b3_pt, 10: new_b3_pt},
        seed10=custom_seed,
    )

    # When `parsed=None`, `_build_spc_k5_filters` must read the `0xFF000000` active record trailer, NEVER the `0x00000000` deleted trailer!
    _known, _early, _post, b3_trailers = _build_spc_k5_filters(None, raw_updated)
    assert len(b3_trailers) >= 1
    expected_new_crc = elv_crc32(new_b3_pt + bytes([b3_trailers[0][0]]))
    assert any(scrc == expected_new_crc for _fl, scrc in b3_trailers)

    # Now simulate Copy 0 (`0x400019F1`) returning only stale bytes so recovery switches to Copy 1 (`0x40001A59`) after 6 resets!
    spc_bus = _FakeSpcElvBus(raw_updated, seed10=custom_seed)
    stale_copy0 = b"\x44" * 0x68
    b3_copy1_slot = (
        new_b3_pt + bytes([b3_trailers[0][0]]) + struct.pack(">I", expected_new_crc) + b"\xff\xff\xff"
    ).ljust(0x68, b"\xff")
    in_boot = {"active": False}
    orig_uds = spc_bus._inner._handle_uds

    def _wrapped_uds(payload: bytes) -> None:
        orig_uds(payload)
        if payload[:2] == b"\x11\x02":
            in_boot["active"] = True

    spc_bus._inner._handle_uds = _wrapped_uds  # type: ignore[method-assign]
    orig_send = spc_bus.send

    def _copy1_only_send(msg: object, timeout: float | None = None) -> None:
        aid = getattr(msg, "arbitration_id")
        data = bytes(getattr(msg, "data"))
        if aid == ELV_DEV_MEM_TX_ID and len(data) == 8 and data[5:8] == b"42B":
            addr = struct.unpack_from("<I", data, 0)[0]
            length = data[4]
            c0 = ELV_SPC_RAM_BLOCK3_ADDRS[0]
            c1 = ELV_SPC_RAM_BLOCK3_ADDRS[1]
            if c0 <= addr < c0 + 0x68:
                off = addr - c0
                spc_bus._inner._enqueue(ELV_DEV_MEM_RX_ID, stale_copy0[off : off + length].ljust(8, b"\x00"))
                return
            if c1 <= addr < c1 + 0x68:
                off = addr - c1
                src = b3_copy1_slot if in_boot["active"] else (b"\x77" * 0x68)
                in_boot["active"] = False
                spc_bus._inner._enqueue(ELV_DEV_MEM_RX_ID, src[off : off + length].ljust(8, b"\x00"))
                return
        orig_send(msg, timeout=timeout)

    spc_bus.send = _copy1_only_send  # type: ignore[method-assign]
    with ElvCanLink("FAKE0", bus=spc_bus) as link:
        passport, _st, raw_dids, _ = _read_elv_passport_and_status(link, read_dtcs=False)
        ram_rec, chk, ram_diag = _try_recover_block34_from_ram(
            link,
            passport,
            raw_dids,
            parsed=None,
            dflash_bytes=raw_updated,
            reporter=NULL_REPORTER,
            allow_reset=True,
        )
    assert ram_rec is not None and chk is not None
    assert chk["verified"] is True and chk["match"] is True
    assert ram_rec["slot_a_hex"] == new_k5.hex().upper()
    assert ram_rec["addr_hex"] == f"0x{ELV_SPC_RAM_BLOCK3_ADDRS[1]:08X}"
    assert ram_diag["recovered"] is True


def test_spc560d_sw0020_pre_reset_stale_b2_ff_tail_and_1ms_window_recovery(tmp_path: Path) -> None:
    """Regression test for live 3Q0905861B SW 0020 on Windows USB-CDC (`slcan`):
    - Pre-reset stale Block 33 + Block 32 (`xxxx FF FF FF FF`) arrive before 7.8 ms SWT reset fires,
    - Bootloader CRC + C90FL_EEE_Init keep FlexCAN silent until 62 ms (past old 24-probe / 60 ms caps),
    - Block 2 (24 B, `xxxx FF FF FF FF` at +0x11) loads immediately before Block 3 without falsely aborting polling,
    - Plaintext Block 3 (`K_5`) lives in `0x400019F1` for only 1.1 ms (`Tick 14 -> Tick 15`), while any blocking
      `bus.recv(timeout > 0)` during streaming would oversleep 2.4 ms on Windows `pyserial`.
    """
    import time
    from contitool.can.elv import can_elv_read_dflash_spc
    from contitool.core.elv import ELV_DEV_MEM_RX_ID, ELV_DEV_MEM_TX_ID, elv_crc32

    custom_seed = bytes.fromhex("7A8B9CADBECFD0E1F203")
    raw_3q0 = _make_spc560d_full_nvm_64k(
        seed10=custom_seed,
        part_number="3Q0905861B",
        hw_part_number="3Q0905861B",
        hw_version="H05",
        sw_version="0020",
        block0_unencrypted=True,
    )
    parsed_true = elv_parse_dflash(raw_3q0, seed10=custom_seed)
    true_k5_hex = parsed_true["block34"]["slot_a_hex"]

    def _raw_slot(did: int) -> bytes:
        rec = next(r for r in parsed_true["records"] if r["data_id"] == did)
        roff = int(str(rec["raw64k_offset_hex"]), 16)
        vlen = int(rec["vlen"])
        return raw_3q0[roff + 8 : roff + 8 + vlen].ljust(0x68, b"\xff")

    b0_slot = _raw_slot(1)
    b2_slot = _raw_slot(5)   # 24 B -> bytes 21..24 are FF FF FF FF!
    b3_cipher = _raw_slot(8)
    b4_slot = _raw_slot(11)  # 24 B
    b7_slot = _raw_slot(16)  # 56 B post-Block-3 unencrypted Serial record
    b32_slot = _raw_slot(45) # 24 B -> bytes 21..24 are FF FF FF FF!
    b33_slot = _raw_slot(46) # 72 B resting Block 33

    def _b3_plain(spc_obj: _FakeSpcElvBus) -> bytes:
        b34 = spc_obj.parsed["block34"]
        pt = (
            b34["vin"].encode("ascii")[:17].ljust(17, b"-")
            + bytes.fromhex(b34["slot_a_hex"])
            + bytes([b34["power_class"], b34["config"], b34["brand"], b34["mode"]])
            + (b"\x00" * 11)
        )
        return (pt + b"\x0b" + struct.pack(">I", elv_crc32(pt + b"\x0b")) + b"\xff\xff\xff").ljust(0x68, b"\xff")

    raw_3q0 = elv_spc_update_dflash_records(
        raw_3q0,
        {
            8: _b3_plain(_FakeSpcElvBus(raw_3q0, seed10=custom_seed))[:48],
            9: _b3_plain(_FakeSpcElvBus(raw_3q0, seed10=custom_seed))[:48],
            10: _b3_plain(_FakeSpcElvBus(raw_3q0, seed10=custom_seed))[:48],
        },
        seed10=custom_seed,
    )
    b3_cipher = _raw_slot(8)

    class _RealHwSw0020SpcBus:
        def __init__(self) -> None:
            self._spc = _FakeSpcElvBus(raw_3q0, seed10=custom_seed)
            self.reset_t0: float | None = None
            self.in_boot_stream = False

            orig_uds = self._spc._inner._handle_uds

            def _hw_uds(req: bytes) -> None:
                orig_uds(req)
                if len(req) >= 2 and req[0] == 0x11 and req[1] == 0x02:
                    self._spc.boot_window_reads_left = 0
                    self.reset_t0 = time.perf_counter()
                    self.in_boot_stream = True
                elif req[:1] == b"\x22":
                    self.in_boot_stream = False

            self._spc._inner._handle_uds = _hw_uds  # type: ignore[method-assign]

        def shutdown(self) -> None:
            self._spc.shutdown()

        def recv(self, timeout: float | None = None) -> object:
            if self._spc._inner.rx_queue:
                return self._spc._inner.rx_queue.popleft()
            if timeout and timeout > 0:
                # Emulate Windows pyserial ReadTotalTimeoutConstant >= 2.4 ms sleep when timeout > 0
                if self.in_boot_stream:
                    time.sleep(0.0024)
                else:
                    time.sleep(min(timeout, 0.0005))
            return None

        def send(self, msg: object, timeout: float | None = None) -> None:
            aid = getattr(msg, "arbitration_id")
            data = bytes(getattr(msg, "data"))
            if (
                aid == ELV_DEV_MEM_TX_ID
                and len(data) == 8
                and data[5:8] == b"42B"
                and self.reset_t0 is not None
                and self.in_boot_stream
            ):
                addr = struct.unpack_from("<I", data, 0)[0]
                length = data[4]
                if 1 <= length <= 8 and 0x4000_19F1 <= addr <= 0x4000_1B29 - length:
                    dt = time.perf_counter() - self.reset_t0
                    slot_off = (addr - 0x4000_19F1) % 0x68
                    if dt < 0.0062:
                        # Pre-reset session before SWT fires: still serving resting Block 33 / Block 32!
                        slot = b33_slot if dt < 0.0054 else b32_slot
                    elif dt < 0.0620:
                        # SWT reset + 64 KB Bootloader CRC + FlexCAN offline (no CAN reply for 56 ms!)
                        return
                    elif dt < 0.0645:
                        # entry0 zeroed SRAM while C90FL_EEE_Init scans Data Flash
                        slot = b"\x00" * 0x68
                    elif dt < 0.0675:
                        slot = b0_slot
                    elif dt < 0.0705:
                        # Block 2 (24 B -> bytes 21..24 are 0xFFFFFFFF right before Block 3!)
                        slot = b2_slot
                    elif dt < 0.0730:
                        slot = b3_cipher
                    elif dt < 0.0746:
                        # 1.6 ms Tick 14 plaintext Block 3 window (~68..74 ms after 51 02)
                        slot = _b3_plain(self._spc)
                    elif dt < 0.0775:
                        slot = b4_slot
                    elif dt < 0.0830:
                        slot = b7_slot
                    else:
                        slot = b33_slot
                    self._spc._inner._enqueue(ELV_DEV_MEM_RX_ID, slot[slot_off : slot_off + length].ljust(8, b"\x00"))
                    return
            self._spc.send(msg, timeout=timeout)

    hw_bus = _RealHwSw0020SpcBus()
    rd_res = can_elv_read_dflash_spc(
        "FAKE0",
        out_dir=tmp_path / "hw_read",
        bus=hw_bus,
        reporter=NULL_REPORTER,
    )
    assert rd_res["verify_02f9"]["verified"] is True
    assert rd_res["verify_02f9"]["match"] is True
    assert rd_res["verify_02f9"]["ram_recovered"] is True
    assert rd_res["dflash_parsed"]["block34"]["slot_a_hex"] == true_k5_hex

    vir_res = can_elv_virginize(
        "FAKE0",
        backup_dir=tmp_path / "hw_vir",
        bus=hw_bus,
        reporter=NULL_REPORTER,
    )
    assert vir_res["ok"] is True
    assert vir_res["post_status"]["mode"] == 0x01
    assert vir_res["virgin_k5_hex"] == true_k5_hex


def test_spc560d_locked_encrypted_blocks_ram_staging_capture(tmp_path: Path) -> None:
    """RAM staging-slot capture recovers AES-encrypted EEH blocks with an unknown Shadow Flash seed10.

    The 42B address filter blocks the RAM mirrors of the encrypted blocks (0x400010F5..0x4000115E) but
    not the three 0x68-byte staging slots where the NvM layer decrypts each record in place, so streaming
    one slot offset per 11 02 reset and assembling per-offset candidates against each copy's own CRC-32
    trailer recovers Blocks 2..4 without knowing seed10.
    """
    from contitool.can.elv import _spc_pending_encrypted_blocks, can_elv_read_dflash_spc

    custom_seed = bytes.fromhex("5A6B7C8D9EAFB0C1D2E3")  # unit seed10 the tool cannot derive
    raw_true = _make_spc560d_full_nvm_64k(
        part_number="3Q0905861B",
        hw_part_number="3Q0905861B",
        hw_version="H05",
        sw_version="0020",
    )
    parsed_true = elv_parse_dflash(raw_true, seed10=ELV_SPC_DEFAULT_SEED10)
    pt_by_did = {
        int(r["data_id"]): bytes.fromhex(str(r["data_hex"]))
        for r in parsed_true["records"]
        if r.get("present")
    }
    locked_dids = [5, 6, 7, 8, 9, 10, 11, 12, 13]  # Logical Blocks 2, 3, 4 (triple copy)
    raw = elv_spc_update_dflash_records(
        raw_true,
        {did: pt_by_did[did] for did in locked_dids},
        seed10=custom_seed,
    )

    parsed_locked = elv_parse_dflash(raw)
    assert sorted(_spc_pending_encrypted_blocks(parsed_locked)) == [2, 3, 4]

    def _slot_from(did: int) -> bytes:
        rec_l = next(r for r in parsed_locked["records"] if r["data_id"] == did)
        rec_t = next(r for r in parsed_true["records"] if r["data_id"] == did)
        roff = int(str(rec_l["raw64k_offset_hex"]), 16)
        vlen = int(rec_l["vlen"])
        on_flash = raw[roff + 8 : roff + 8 + vlen]
        pt = bytes.fromhex(str(rec_t["data_hex"]))
        return (pt + on_flash[len(pt) :]).ljust(0x68, b"\xff")

    stage_slots = [_slot_from(did) for did in (5, 8, 11)]  # copy 0 of Blocks 2, 3, 4
    resting = _slot_from(46)  # Block 33 rests in the slots after EEH_ReadAll

    class _LockedSpcBus(_FakeSpcElvBus):
        def __init__(self) -> None:
            # Consistent unit image for DID answers; the tool reads the locked Data Flash below.
            super().__init__(raw_true, seed10=ELV_SPC_DEFAULT_SEED10)
            self._inner.dflash = bytearray(raw)
            self.stage_queue: list[bytes] = []
            self.reset_count = 0
            orig_uds = self._inner._handle_uds

            def _locked_uds(req: bytes) -> None:
                orig_uds(req)
                if len(req) >= 2 and req[0] == 0x11 and req[1] == 0x02:
                    self.reset_count += 1
                    self.boot_window_reads_left = 0
                    self.stage_queue = list(stage_slots)

            self._inner._handle_uds = _locked_uds  # type: ignore[method-assign]

        def _current_eeh_scratch_1a59(self) -> bytes:
            if self.stage_queue:
                return self.stage_queue.pop(0)
            return resting

    bus = _LockedSpcBus()
    rd = can_elv_read_dflash_spc(
        "FAKE0",
        out_dir=tmp_path / "locked_read",
        bus=bus,
        reporter=NULL_REPORTER,
    )
    parsed = rd["dflash_parsed"]
    assert parsed["all_crc_ok"] is False
    assert parsed["encrypted_crc_ok"] is False
    assert parsed["crc_valid_count"] == 37
    assert parsed["ram_captured_blocks"] == [2, 3, 4]
    assert parsed["ram_captured_count"] == 9
    assert parsed["block34"]["ram_recovered"] is True
    assert parsed["block34"]["crc_ok"] is False
    assert parsed["block34"]["slot_a_hex"] == parsed_true["block34"]["slot_a_hex"]
    assert parsed["block04"]["ram_recovered"] is True
    assert parsed["block04"]["crc_ok"] is False
    assert parsed["block04"]["idp_hex"] == parsed_true["block04"]["idp_hex"]
    assert parsed["block04"]["idac_hex"] == parsed_true["block04"]["idac_hex"]
    assert parsed["block02"]["ram_recovered"] is True
    assert parsed["block02"]["crc_ok"] is False
    assert parsed["block02"]["virgin_opens_left"] == parsed_true["block02"]["virgin_opens_left"]
    assert rd["verify_02f9"]["verified"] is True
    assert rd["verify_02f9"]["match"] is True
    assert rd["verify_02f9"]["ram_recovered"] is True

    diag = parsed["ram_block_capture_diag"]
    assert sorted(diag["blocks_recovered"]) == ["2", "3", "4"]
    assert diag["resets_tried"] <= 6
    assert bus.reset_count == diag["resets_tried"]

    rep_path = tmp_path / "locked_read" / "elv_spc_report.json"
    rep = json.loads(rep_path.read_text(encoding="utf-8"))
    assert sorted(rep["ram_block_capture_diag"]["blocks_recovered"]) == ["2", "3", "4"]
    assert rep["ram_captured_blocks"] == [2, 3, 4]
    assert len(rep["ram_captured_plaintext"]) == 9
    assert rep["ram_recovery"]["k5_verified_02f9"] is True

    # GUI reload from elv_spc_report.json re-verifies RAM-captured plaintexts against sibling 64 KiB .bin
    # and preserves K_5, IDp, IDac, Block 2 counters, and the Shadow Flash callout!
    import os

    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from PySide6.QtWidgets import QLabel, QLineEdit
    from contitool.gui.app import create_window

    app, win = create_window()
    try:
        win._load_paths([rep_path])
        app.processEvents()
        assert win._active_screen == "elv"
        scr = win.elv_screen
        assert scr.current_k5_hex == parsed_true["block34"]["slot_a_hex"]
        assert scr.current_idp_hex == parsed_true["block04"]["idp_hex"]
        assert scr._dflash_parsed is not None
        assert scr._dflash_parsed["block04"]["idac_hex"] == parsed_true["block04"]["idac_hex"]
        assert scr._dflash_parsed["block02"]["virgin_opens_left"] == parsed_true["block02"]["virgin_opens_left"]
        assert scr._dflash_parsed["all_crc_ok"] is False
        page_w = scr.page_area.widget()
        assert page_w is not None
        texts = "\n".join(
            [*(lbl.text() for lbl in page_w.findChildren(QLabel)), *(ed.text() for ed in page_w.findChildren(QLineEdit))]
        )
        assert parsed_true["block34"]["slot_a_hex"] in texts
        assert parsed_true["block04"]["idp_hex"] in texts
        assert parsed_true["block04"]["idac_hex"] in texts
    finally:
        end_wait = time.monotonic() + 3.0
        while win.runner.is_busy and time.monotonic() < end_wait:
            app.processEvents()
            time.sleep(0.01)
        win.close()
        app.processEvents()


def test_spc560d_3q_letter_suffixes_f191_base_hw_pn_and_v850_3q0905861a() -> None:
    """Verify 3Q0905861/A (V850), 3Q0905861B/C/D/E/AA (SPC560D), F191=3Q0905861 non-conflict, and file_identity."""
    from contitool.core.elv import elv_detect_profile

    # 3Q0905861 and 3Q0905861A are Renesas V850 (confirmed from real SW 0032 firmware).
    for pn_v850 in ("3Q0905861", "3Q0905861A", "3Q0 905 861 A"):
        det = elv_spc_detect_variant({"part_number": pn_v850, "sw_version": "0032"})
        assert det["variant"] == ELV_VARIANT_V850
        assert det["confirmed"] is True
        elv_spc_refuse_foreign_variant({"part_number": pn_v850}, action_ru="x", action_en="x")

    # 3Q0905861B/C/D/E/AA and 2Q0905861B/C/D/E are ST SPC560D even when F19E is missing.
    for pn_spc in ("3Q0905861B", "3Q0905861C", "3Q0905861D", "3Q0905861E", "3Q0905861AA", "2Q0905861D", "2Q0905861E"):
        det = elv_spc_detect_variant({"part_number": pn_spc})
        assert det["variant"] == ELV_VARIANT_SPC560D
        assert det["confirmed"] is True
        with pytest.raises(RuntimeError):
            elv_spc_refuse_foreign_variant({"part_number": pn_spc}, action_ru="x", action_en="x")
        prof = elv_detect_profile({"part_number": pn_spc, "sw_version": "0040"})
        assert prof["variant"] == ELV_VARIANT_SPC560D
        assert prof["verified"] is True

    # Bare base hardware PN F191=3Q0905861 alongside suffixed F187=3Q0905861B/C/D/E (with or without F19E)
    # must resolve cleanly to SPC560D instead of creating a false V850 conflict.
    for ident in (
        {"F187": "3Q0905861B", "F191": "3Q0905861", "F19E": ELV_SPC_ASAM_ODX},
        {"F187": "3Q0905861D", "F191": "3Q0905861", "F19E": ELV_SPC_ASAM_ODX},
        {"F187": "3Q0905861E", "F191": "3Q0905861"},
    ):
        det = elv_spc_detect_variant(ident)
        assert det["variant"] == ELV_VARIANT_SPC560D
        assert det["confirmed"] is True
        assert not det.get("conflict")

    # Genuine conflicts must still fail closed.
    for conflict_ident in (
        {"F187": "3Q0905861", "F19E": ELV_SPC_ASAM_ODX},
        {"F187": "3Q0905861D", "F19E": ELV_V850_ASAM_ODX},
    ):
        det = elv_spc_detect_variant(conflict_ident)
        assert det["variant"] is None
        assert det.get("conflict")

    # Offline _spc_file_identity supports 3Q0905861D/E when EV_ELVMarqMQBA0 is embedded.
    for pn_file in ("3Q0905861D", "3Q0905861E"):
        raw_pn = _make_spc560d_full_nvm_64k(
            part_number=pn_file,
            hw_part_number=pn_file,
            hw_version="H09",
            sw_version="0040",
            block0_unencrypted=True,
        )
        an = elv_spc_analyze_dflash(raw_pn)
        assert an["file_identity"] == {
            "part_number": pn_file,
            "hw_version": "H09",
            "asam_odx": ELV_SPC_ASAM_ODX,
        }


def test_spc560d_ram_staging_collision_cipher_trailer_and_shifted_slot_auto_locator(tmp_path: Path) -> None:
    """Verify dynamic shifted SRAM slot locator, real-dump Block 2/33 collision recovery, ciphertext/trailer filtering, and non-throttled live pacing."""
    import time
    from contitool.can.elv import can_elv_read_dflash_spc, can_elv_virginize

    custom_seed = bytes.fromhex("778899AABBCCDDEEFF01")
    shifted_slot0 = 0x4000_1B31
    shifted_end = shifted_slot0 + 0x68 * 3  # Copy 0, Copy 1, Copy 2

    raw_base = _make_spc560d_full_nvm_64k(
        part_number="3Q0905861D",
        hw_part_number="3Q0905861",
        hw_version="H09",
        sw_version="0040",
    )
    parsed_base = elv_parse_dflash(raw_base, seed10=ELV_SPC_DEFAULT_SEED10)
    pt_by_did = {
        int(r["data_id"]): bytes.fromhex(str(r["data_hex"]))
        for r in parsed_base["records"]
        if r.get("present")
    }
    # Force exact real-dump collision: Block 2 +0x00 == Block 33 +0x00 == 00000000000000FF (virgin_opens_left=255)
    colliding_b2 = bytes.fromhex("00000000000000FF0000000000000000")
    colliding_b33 = bytearray(pt_by_did[46])
    colliding_b33[0:8] = colliding_b2[0:8]
    raw_true = elv_spc_update_dflash_records(
        raw_base,
        {5: colliding_b2, 6: colliding_b2, 7: colliding_b2, 46: bytes(colliding_b33)},
        seed10=ELV_SPC_DEFAULT_SEED10,
    )
    parsed_true = elv_parse_dflash(raw_true, seed10=ELV_SPC_DEFAULT_SEED10)
    assert parsed_true["block02"]["virgin_opens_left"] == 255

    locked_dids = [1, 2, 3, 5, 6, 7, 8, 9, 10, 11, 12, 13]  # Blocks 0, 2, 3, 4 encrypted with unknown custom_seed
    pt_true_by_did = {
        int(r["data_id"]): bytes.fromhex(str(r["data_hex"]))
        for r in parsed_true["records"]
        if r.get("present")
    }
    raw_locked = elv_spc_update_dflash_records(
        raw_true,
        {did: pt_true_by_did[did] for did in locked_dids},
        seed10=custom_seed,
    )
    parsed_locked = elv_parse_dflash(raw_locked)

    def _slot_plain(did: int) -> bytes:
        rec_l = next(r for r in parsed_locked["records"] if r["data_id"] == did)
        roff = int(str(rec_l["raw64k_offset_hex"]), 16)
        vlen = int(rec_l["vlen"])
        on_flash = raw_locked[roff + 8 : roff + 8 + vlen]
        pt = pt_true_by_did[did]
        return (pt + on_flash[len(pt) :]).ljust(0x68, b"\xff")

    def _slot_raw(did: int) -> bytes:
        rec_l = next(r for r in parsed_locked["records"] if r["data_id"] == did)
        roff = int(str(rec_l["raw64k_offset_hex"]), 16)
        vlen = int(rec_l["vlen"])
        return raw_locked[roff + 8 : roff + 8 + vlen].ljust(0x68, b"\xff")

    b33_slot = _slot_raw(46)
    b8_slot = _slot_raw(20)
    b7_slot = _slot_raw(16)
    b2_cipher = _slot_raw(5)
    b2_plain = _slot_plain(5)
    b3_cipher = _slot_raw(8)
    b3_plain = _slot_plain(8)
    b4_cipher = _slot_raw(11)
    b4_plain = _slot_plain(11)

    # Emulate real-hardware shifted SRAM (.bss at 0x40001B31), 56 ms FlexCAN silence, ciphertexts, and 1.6 ms windows.
    class _ShiftedHwSpcBus:
        def __init__(self) -> None:
            self._spc = _FakeSpcElvBus(raw_locked, seed10=custom_seed)
            self.reset_t0: float | None = None
            self.in_boot_stream = False
            self.post_wake_gaps: list[float] = []
            self._last_live_tx_t: float | None = None
            orig_uds = self._spc._inner._handle_uds

            def _hook_uds(req: bytes) -> None:
                orig_uds(req)
                if len(req) >= 2 and req[0] == 0x11 and req[1] == 0x02:
                    self.reset_t0 = time.perf_counter()
                    self.in_boot_stream = True
                    self._last_live_tx_t = None

            self._spc._inner._handle_uds = _hook_uds  # type: ignore[method-assign]

        def shutdown(self) -> None:
            self._spc.shutdown()

        def recv(self, timeout: float | None = None) -> object:
            msg = self._spc.recv(timeout=0.0)
            if msg is not None:
                return msg
            if timeout and timeout > 0:
                time.sleep(min(timeout, 0.0004))
            return None

        def send(self, msg: object, timeout: float | None = None) -> None:
            aid = getattr(msg, "arbitration_id")
            data = bytes(getattr(msg, "data"))
            if aid == ELV_DEV_MEM_TX_ID and len(data) == 8 and data[5:8] == b"42B":
                addr = struct.unpack_from("<I", data, 0)[0]
                length = data[4]
                if 1 <= length <= 8 and 0x4000_1200 <= addr <= 0x4000_3000 - length:
                    # Flat byte-addressable SRAM with shifted staging slots at shifted_slot0 (+0x68, +0xD0).
                    cur_slot0 = b33_slot
                    cur_slot1 = b8_slot
                    if self.in_boot_stream and self.reset_t0 is not None and shifted_slot0 <= addr < shifted_end:
                        now = time.perf_counter()
                        dt = now - self.reset_t0
                        if dt < 0.0055:
                            cur_slot0, cur_slot1 = b33_slot, b8_slot
                        elif dt < 0.0580:
                            return  # SWT reset + bootloader CRC silence (~52 ms -> ~25 dropped probes!)
                        else:
                            if self._last_live_tx_t is not None and dt < 0.0740:
                                self.post_wake_gaps.append(now - self._last_live_tx_t)
                            self._last_live_tx_t = now
                            if dt < 0.0600:
                                cur_slot0 = b"\x00" * 0x68
                            elif dt < 0.0620:
                                cur_slot0 = b2_cipher
                            elif dt < 0.0642:
                                cur_slot0 = b2_plain
                            elif dt < 0.0660:
                                cur_slot0 = b3_cipher
                            elif dt < 0.0682:
                                cur_slot0 = b3_plain
                            elif dt < 0.0700:
                                cur_slot0 = b4_cipher
                            elif dt < 0.0722:
                                cur_slot0 = b4_plain
                            elif dt < 0.0750:
                                cur_slot0 = b7_slot
                            else:
                                cur_slot0 = b33_slot
                    slots_3 = cur_slot0 + cur_slot1 + cur_slot1
                    out_b = bytearray(length)
                    for i in range(length):
                        a = addr + i
                        if shifted_slot0 <= a < shifted_end:
                            out_b[i] = slots_3[a - shifted_slot0]
                        else:
                            out_b[i] = ((a * 37) + 11) & 0xFF
                    self._spc._inner._enqueue(ELV_DEV_MEM_RX_ID, bytes(out_b).ljust(8, b"\x00"))
                    return
            self._spc.send(msg, timeout=timeout)

    hw_bus = _ShiftedHwSpcBus()
    rd = can_elv_read_dflash_spc(
        "FAKE0",
        out_dir=tmp_path / "shifted_3q0d",
        bus=hw_bus,
        reporter=NULL_REPORTER,
    )
    parsed = rd["dflash_parsed"]
    assert parsed is not None
    diag = parsed["ram_block_capture_diag"]
    assert diag["discovered_scratch_addr_hex"] == f"0x{shifted_slot0:08X}"
    assert diag["slot_addr_hex"] == f"0x{shifted_slot0:08X}"
    assert sorted(diag["blocks_recovered"]) == ["2", "3", "4"]
    assert parsed["block34"]["slot_a_hex"] == parsed_true["block34"]["slot_a_hex"]
    assert parsed["block04"]["idp_hex"] == parsed_true["block04"]["idp_hex"]
    assert parsed["block02"]["virgin_opens_left"] == 255
    assert rd["verify_02f9"]["match"] is True
    assert rd["verify_02f9"]["ram_recovered"] is True
    # Confirm pacing stayed near ~0.9 ms (NOT stuck at 2.8 ms after 52 ms silence!)
    assert hw_bus.post_wake_gaps
    assert min(hw_bus.post_wake_gaps) < 0.0018

    # Virginize also auto-locates shifted 0x40001B31 and succeeds without --seed10 or --current-k5!
    vir = can_elv_virginize(
        "FAKE0",
        backup_dir=tmp_path / "shifted_vir",
        bus=hw_bus,
        reporter=NULL_REPORTER,
    )
    assert vir["ok"] is True
    assert vir["post_status"]["mode"] == 0x01
    assert vir["virgin_k5_hex"] == parsed_true["block34"]["slot_a_hex"]


def test_spc560d_3q0b_36_46_virginize_and_idp_via_ram_staging_capture(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`3Q0905861B` (36/46 CRCs, Block 0+2+3+4 encrypted with custom seed10) virginizes & reads IDp via RAM staging capture."""
    import contitool.can.elv as can_elv_mod
    from contitool.can.elv import can_elv_read_idp, can_elv_virginize

    custom_seed = bytes.fromhex("718293A4B5C6D7E8F90A")
    raw_true = _make_spc560d_full_nvm_64k(
        part_number="3Q0905861B",
        hw_part_number="3Q0905861B",
        hw_version="H05",
        sw_version="0021",
        block0_unencrypted=False,
    )
    parsed_true = elv_parse_dflash(raw_true, seed10=ELV_SPC_DEFAULT_SEED10)
    pt_by_did = {
        int(r["data_id"]): bytes.fromhex(str(r["data_hex"]))
        for r in parsed_true["records"]
        if r.get("present")
    }
    # Encrypt all 10 AES records (Block 0 = 1 copy, Blocks 2/3/4 = 3 copies each -> 36/46 valid CRCs)
    locked_dids = [1, 5, 6, 7, 8, 9, 10, 11, 12, 13]
    raw_locked = elv_spc_update_dflash_records(
        raw_true,
        {did: pt_by_did[did] for did in locked_dids},
        seed10=custom_seed,
    )
    parsed_locked = elv_parse_dflash(raw_locked)
    assert parsed_locked["crc_valid_count"] == 36
    assert parsed_locked["crc_total_count"] == 46

    def _slot_from(did: int) -> bytes:
        rec_l = next(r for r in parsed_locked["records"] if r["data_id"] == did)
        rec_t = next(r for r in parsed_true["records"] if r["data_id"] == did)
        roff = int(str(rec_l["raw64k_offset_hex"]), 16)
        vlen = int(rec_l["vlen"])
        on_flash = raw_locked[roff + 8 : roff + 8 + vlen]
        pt = bytes.fromhex(str(rec_t["data_hex"]))
        return (pt + on_flash[len(pt) :]).ljust(0x68, b"\xff")

    stage_slots = [_slot_from(did) for did in (5, 8, 11)]
    resting = _slot_from(46)

    class _StagingOnlySpcBus(_FakeSpcElvBus):
        def __init__(self) -> None:
            super().__init__(raw_locked, seed10=custom_seed)
            self.stage_queue: list[bytes] = []
            orig_uds = self._inner._handle_uds

            def _hook_uds(req: bytes) -> None:
                orig_uds(req)
                if len(req) >= 2 and req[0] == 0x11 and req[1] == 0x02:
                    self.boot_window_reads_left = 0
                    self.stage_queue = list(stage_slots)

            self._inner._handle_uds = _hook_uds  # type: ignore[method-assign]

        def _current_eeh_scratch_1a59(self) -> bytes:
            if self.stage_queue:
                return self.stage_queue.pop(0)
            return resting

    # Force legacy _try_recover_block34_from_ram to fail so only RAM staging-slot capture can succeed.
    monkeypatch.setattr(
        can_elv_mod,
        "_try_recover_block34_from_ram",
        lambda *_a, **_k: (None, None, {"eligible": True, "recovered": False}),
    )

    bus_idp = _StagingOnlySpcBus()
    res_idp = can_elv_read_idp("FAKE0", bus=bus_idp, reporter=NULL_REPORTER)
    assert res_idp["ok"] is True
    assert res_idp["source"] == "ram_staging_capture"
    assert res_idp["idp_hex"] == parsed_true["block04"]["idp_hex"]
    assert res_idp["mutated"] is False

    bus_vir = _StagingOnlySpcBus()
    bkp_dir = tmp_path / "vir_3q0b"
    res_vir = can_elv_virginize("FAKE0", backup_dir=bkp_dir, bus=bus_vir, reporter=NULL_REPORTER)
    assert res_vir["ok"] is True
    assert res_vir["post_status"]["mode"] == 0x01
    assert res_vir["virgin_k5_hex"] == parsed_true["block34"]["slot_a_hex"]
    rep = json.loads((bkp_dir / "elv_spc_backup_report.json").read_text(encoding="utf-8"))
    assert rep["ram_block_capture_diag"]["blocks_recovered"].get("3") is not None
    assert rep["ram_captured_blocks"] == [3]


def test_spc560d_gui_virginize_reuses_ram_recovered_k5_and_preserves_drafts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """GUI ElvScreen preserves RAM-recovered K_5 across tabs and passes it to virginize/adapt/reset_idac even when _ed_cur_k5 is blank."""
    import os
    import time

    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    import contitool.gui.screens.elv as elv_mod
    from contitool.can.elv import can_elv_read_dflash_spc
    from contitool.gui.app import create_window

    custom_seed = bytes.fromhex("5A6B7C8D9EAFB0C1D2E3")
    raw_true = _make_spc560d_full_nvm_64k(
        part_number="3Q0905861B",
        hw_part_number="3Q0905861B",
        hw_version="H05",
        sw_version="0021",
        block0_unencrypted=False,
    )
    parsed_true = elv_parse_dflash(raw_true, seed10=ELV_SPC_DEFAULT_SEED10)
    true_k5 = parsed_true["block34"]["slot_a_hex"]
    pt_by_did = {
        int(r["data_id"]): bytes.fromhex(str(r["data_hex"]))
        for r in parsed_true["records"]
        if r.get("present")
    }
    raw_locked = elv_spc_update_dflash_records(
        raw_true,
        {did: pt_by_did[did] for did in (1, 5, 6, 7, 8, 9, 10, 11, 12, 13)},
        seed10=custom_seed,
    )
    parsed_locked = elv_parse_dflash(raw_locked)

    def _slot_from(did: int) -> bytes:
        rec_l = next(r for r in parsed_locked["records"] if r["data_id"] == did)
        rec_t = next(r for r in parsed_true["records"] if r["data_id"] == did)
        roff = int(str(rec_l["raw64k_offset_hex"]), 16)
        vlen = int(rec_l["vlen"])
        on_flash = raw_locked[roff + 8 : roff + 8 + vlen]
        pt = bytes.fromhex(str(rec_t["data_hex"]))
        return (pt + on_flash[len(pt) :]).ljust(0x68, b"\xff")

    stage_slots = [_slot_from(did) for did in (5, 8, 11)]
    resting = _slot_from(46)

    class _Bus(_FakeSpcElvBus):
        def __init__(self) -> None:
            super().__init__(raw_locked, seed10=custom_seed)
            self.stage_queue: list[bytes] = []
            orig_uds = self._inner._handle_uds

            def _hook(req: bytes) -> None:
                orig_uds(req)
                if len(req) >= 2 and req[0] == 0x11 and req[1] == 0x02:
                    self.boot_window_reads_left = 0
                    self.stage_queue = list(stage_slots)

            self._inner._handle_uds = _hook  # type: ignore[method-assign]

        def _current_eeh_scratch_1a59(self) -> bytes:
            return self.stage_queue.pop(0) if self.stage_queue else resting

    rd = can_elv_read_dflash_spc("FAKE0", out_dir=tmp_path / "rd", bus=_Bus(), reporter=NULL_REPORTER)
    assert rd["dflash_parsed"]["block34"]["slot_a_hex"] == true_k5
    assert rd["verify_02f9"]["match"] is True

    app, win = create_window()
    try:
        scr = win.elv_screen
        # Open status-only first and navigate to "adapt" tab so _ed_cur_k5 is mounted and empty.
        scr.open_from_read_result({"passport": rd["passport"], "status": rd["status"]})
        scr.select("adapt")
        app.processEvents()
        assert scr._ed_cur_k5 is not None and scr._ed_cur_k5.text() == ""

        # Completing a DFLASH read while on the "adapt" tab must populate _draft_cur_k5 and _ed_cur_k5.
        scr.open_from_read_result(rd)
        app.processEvents()
        assert scr.current_k5_hex == true_k5
        assert scr._draft_cur_k5 == true_k5
        assert scr._ed_cur_k5 is not None and scr._ed_cur_k5.text() == true_k5

        # Even if user clears _ed_cur_k5 ("Auto"), action_can_virginize & action_can_reset_idac reuse current_k5_hex!
        scr._ed_cur_k5.setText("")
        app.processEvents()
        assert scr._draft_cur_k5 == ""

        seen_vir_k5: list[str | None] = []
        seen_idac_k5: list[str | None] = []
        new_vir_k5 = "AB" * 16
        scr._create_session_dir = lambda *_a, **_k: tmp_path  # type: ignore[method-assign]
        monkeypatch.setattr(elv_mod, "ensure_ready", lambda *_a: True)
        monkeypatch.setattr(elv_mod, "run_dialog", lambda *_a: True)

        def _fake_reset_idac(_port: str, **kw: object) -> dict[str, object]:
            seen_idac_k5.append(kw.get("current_k5"))  # type: ignore[arg-type]
            return {"ok": True, "post_status": {"mode": 2, "idac_locked": False}}

        def _fake_vir(_port: str, **kw: object) -> dict[str, object]:
            seen_vir_k5.append(kw.get("current_k5"))  # type: ignore[arg-type]
            return {"ok": True, "virgin_k5_hex": new_vir_k5, "post_status": {"mode": 1}}

        monkeypatch.setattr(elv_mod, "can_elv_reset_idac", _fake_reset_idac)
        monkeypatch.setattr(elv_mod, "can_elv_virginize", _fake_vir)

        scr.action_can_reset_idac()
        deadline = time.monotonic() + 5.0
        while win.runner.is_busy and time.monotonic() < deadline:
            app.processEvents()
            time.sleep(0.01)
        assert seen_idac_k5 == [true_k5]

        # Test _apply_cluster_material_to_form on "adapt" tab does not get wiped by _sync_drafts()
        scr._cluster_material = {
            "vin": "TMBJJ7NE0J0123456",
            "power_class": 0x6F,
            "slot_a_hex": "CD" * 16,
            "slot_a_crc_ok": True,
        }
        scr._apply_cluster_material_to_form()
        app.processEvents()
        assert scr._ed_vin is not None and scr._ed_vin.text() == "TMBJJ7NE0J0123456"
        assert scr._ed_new_k5 is not None and scr._ed_new_k5.text() == "CD" * 16
        # And _parse_adapt_form still falls back to current_k5_hex when _ed_cur_k5 is blank!
        assert scr._ed_cur_k5 is not None and scr._ed_cur_k5.text() == true_k5
        scr._ed_cur_k5.setText("")
        app.processEvents()
        parsed_form = scr._parse_adapt_form(require_idac_check=False)
        assert parsed_form[5] == true_k5

        scr.action_can_virginize()
        deadline = time.monotonic() + 5.0
        while win.runner.is_busy and time.monotonic() < deadline:
            app.processEvents()
            time.sleep(0.01)
        assert seen_vir_k5 == [true_k5]
        # Post-virginize _draft_cur_k5 and _ed_cur_k5 must reflect virgin_k5_hex (not wiped back to "")!
        assert scr._draft_cur_k5 == new_vir_k5
        assert scr._ed_cur_k5 is not None and scr._ed_cur_k5.text() == new_vir_k5
    finally:
        end_wait = time.monotonic() + 3.0
        while win.runner.is_busy and time.monotonic() < end_wait:
            app.processEvents()
            time.sleep(0.01)
        win.close()






