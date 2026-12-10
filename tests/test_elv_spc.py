"""Tests for ST SPC560D 2B ELV (Marquardt EV_ELVMarqMQBA0) Data Flash readout support."""

from __future__ import annotations

import json
from pathlib import Path
import struct

import pytest

import contitool.core as core_pkg
from contitool.can.elv import ElvCanLink, _backup_and_resolve_current_k5
from contitool.cli.main import main as cli_main
from contitool.core.elv import (
    elv_build_dev_mem_read_frame,
    elv_compute_02f9_mac,
    elv_detect_folder_files,
    elv_detect_profile,
)
from contitool.core.elv_spc import (
    ELV_SPC_ASAM_ODX,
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
    ELV_SPC_PART_NUMBERS,
    ELV_SPC_PFLASH_RESET_WORD,
    ELV_SPC_PFLASH_SIZE,
    ELV_SPC_SYSTEM_NAME,
    ELV_V850_ASAM_ODX,
    ELV_VARIANT_SPC560D,
    ELV_VARIANT_V850,
    elv_is_spc_dflash_bytes,
    elv_is_spc_pflash_bytes,
    elv_spc_analyze_dflash,
    elv_spc_detect_variant,
    elv_spc_refuse_foreign_variant,
    elv_spc_require_variant,
)
from contitool.gui.workspace import Workspace, other_ecu_dflash_label
from contitool.i18n import set_lang
from contitool.progress import NULL_REPORTER


def _make_c90fl_eee_64k() -> bytes:
    """Build a realistic 64 KiB SPC560D `C90FL_EEE` image (1 active block with 2 records + 3 alternative blocks)."""
    buf = bytearray([0xFF]) * ELV_SPC_DFLASH_SIZE
    # Block 0 (0x00800000): ACTIVE (0x0000FFFF, erase_cycles=7, 0x0000FFFF)
    struct.pack_into(">III", buf, 0x0000, 0x0000_FFFF, 7, 0x0000_FFFF)
    # Slot 0 (+0x0C): deleted old version of ID 0x0004 (12 bytes)
    slot0 = ELV_SPC_EEE_BLOCK_HEADER_SIZE
    struct.pack_into(">IHH", buf, slot0, ELV_SPC_EEE_RECORD_DELETED, 12, 0x0004)
    buf[slot0 + 8 : slot0 + 8 + 12] = b"3Q0905861C  "
    # Slot 1 (+0x64): valid latest version of ID 0x0004 (12 bytes)
    slot1 = ELV_SPC_EEE_BLOCK_HEADER_SIZE + ELV_SPC_EEE_RECORD_STRIDE
    struct.pack_into(">IHH", buf, slot1, ELV_SPC_EEE_RECORD_VALID, 12, 0x0004)
    buf[slot1 + 8 : slot1 + 8 + 12] = b"3Q0905861C  "
    # Blocks 1..3: ALTERNATIVE (0x0000FFFF, erase_cycles=6, 0xFFFFFFFF)
    for blk_idx in (1, 2, 3):
        struct.pack_into(">III", buf, blk_idx * ELV_SPC_DFLASH_BLOCK_SIZE, 0x0000_FFFF, 6, 0xFFFF_FFFF)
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
        win.close()
        app.processEvents()


def test_c90fl_eee_erase_cycles_zero_transitional_and_brownout_resilience(tmp_path: Path) -> None:
    """`C90FL_EEE` accepts erase_cycles == 0 (with w0 == 0x0000FFFF), transitional slots, and single-slot / single-block brownout."""
    # 1. erase_cycles == 0 across active + alternative blocks
    eee_zero = bytearray(_make_c90fl_eee_64k())
    struct.pack_into(">III", eee_zero, 0x0000, 0x0000_FFFF, 0, 0x0000_FFFF)
    for blk_idx in (1, 2, 3):
        struct.pack_into(">III", eee_zero, blk_idx * ELV_SPC_DFLASH_BLOCK_SIZE, 0x0000_FFFF, 0, 0xFFFF_FFFF)
    assert elv_is_spc_dflash_bytes(bytes(eee_zero)) is True
    assert elv_is_spc_dflash_bytes(bytes(eee_zero), filename="Dflash.bin") is True
    an_zero = elv_spc_analyze_dflash(bytes(eee_zero))
    assert an_zero["eee_layout_detected"] is True
    assert an_zero["blocks"][0]["erase_cycles"] == 0
    assert an_zero["eee_record_count"] == 2

    # Blank all-zero and all-0xFF 64 KiB buffers (plus w0=0, erase_cycles=0 with 0xFF tail) MUST stay rejected without canonical filename
    assert elv_is_spc_dflash_bytes(bytes(ELV_SPC_DFLASH_SIZE)) is False
    assert elv_is_spc_dflash_bytes(bytes([0xFF]) * ELV_SPC_DFLASH_SIZE) is False
    zero_hdr_ff_tail = bytearray([0xFF]) * ELV_SPC_DFLASH_SIZE
    for blk_idx in range(ELV_SPC_DFLASH_BLOCK_COUNT):
        struct.pack_into(">III", zero_hdr_ff_tail, blk_idx * ELV_SPC_DFLASH_BLOCK_SIZE, 0x0000_0000, 0, 0x0000_0000)
    assert elv_is_spc_dflash_bytes(bytes(zero_hdr_ff_tail)) is False

    # 2. Transitional record statuses (0x0000FFFF / 0xFF00FFFF) + interrupted brownout frontier slot after valid records
    eee_brownout_slot = bytearray(_make_c90fl_eee_64k())
    slot0 = ELV_SPC_EEE_BLOCK_HEADER_SIZE
    struct.pack_into(">IHH", eee_brownout_slot, slot0, ELV_SPC_EEE_RECORD_TRANS_DELETED, 12, 0x0004)
    slot2 = ELV_SPC_EEE_BLOCK_HEADER_SIZE + 2 * ELV_SPC_EEE_RECORD_STRIDE
    struct.pack_into(">IHH", eee_brownout_slot, slot2, ELV_SPC_EEE_RECORD_TRANS_VALID, 8, 0x0010)
    eee_brownout_slot[slot2 + 8 : slot2 + 16] = b"ABCDEFGH"
    # Slot 3: interrupted mid-write brownout (unprogrammed size/id 0xFFFF, non-standard status 0xFE00FFFF)
    slot3 = ELV_SPC_EEE_BLOCK_HEADER_SIZE + 3 * ELV_SPC_EEE_RECORD_STRIDE
    struct.pack_into(">IHH", eee_brownout_slot, slot3, 0xFE00_FFFF, 0xFFFF, 0xFFFF)
    assert elv_is_spc_dflash_bytes(bytes(eee_brownout_slot)) is True
    an_slot = elv_spc_analyze_dflash(bytes(eee_brownout_slot))
    assert an_slot["eee_layout_detected"] is True
    assert an_slot["blocks"][0]["valid_records"] == 1
    assert an_slot["eee_record_count"] == 3

    # Slot-0 brownout WITHOUT any prior valid/deleted record must NOT validate that block
    bad_slot0 = bytearray([0xFF]) * ELV_SPC_DFLASH_SIZE
    struct.pack_into(">III", bad_slot0, 0x0000, 0x0000_FFFF, 1, 0x0000_FFFF)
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
        win.close()
        app.processEvents()
        set_lang("ru")
