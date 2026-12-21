"""Tests for cluster B2000 repair (CAN + DataFlash), multi-SW speaker fault patcher, and FPK_E 14 EF stream handling."""

from __future__ import annotations

from pathlib import Path
import struct
import zlib

import can
import pytest

from contitool.can.fpke import (
    FPKE_1701_CALLER_RETURN,
    FPKE_1703_CALLER_RETURN,
    FPKE_ARM_RESPONSE_ID,
    FPKE_PROFILES,
    FpkeCanLink,
    close_active_fpke_link,
    fpke_establish_level8,
    fpke_reset_b2000,
    fpke_start_coil_key_learning,
)
from contitool.can.kombi import kombi_extract_live_s0_s1_from_coil, kombi_reset_b2000
from contitool.cli.main import main as cli_main
from contitool.core.fpke import (
    aes128_ecb_decrypt,
    analyze_cluster_speaker_patch,
    analyze_fpke_b2000_dflash,
    apply_cluster_speaker_patch,
    eel_append_records,
    eel_read_record_any,
    find_cluster_dem_b2000_events,
    fpke_crc32_app,
    fpke_eel_layout,
    fpke_slots_from_s0_s1,
    repair_fpke_b2000_dflash,
    summarize_fpke_dflash_changes,
)
from contitool.core.kombi import (
    analyze_kombi_b2000_dflash,
    build_kombi_eel_dflash,
    kombi_eel_layout,
    repair_kombi_b2000_dflash,
    summarize_kombi_dflash_changes,
)
from test_fpke import FakeFpkeBus, build_synthetic_fpke_dflash
from test_kombi import _FakeKombiCanLink, _build_synthetic_kombi_records


def _build_synthetic_speaker_cflash(
    *,
    size: int = 0x200000,
    variant: str = "fpke_1711",
    memcheck_flag: int = 0x55,
) -> bytes:
    """Construct a synthetic 2 MB / 3 MB / 4 MB cluster CodeFlash/PFlash with verified speaker self-test & MemCheckCrcTblApp."""
    buf = bytearray(b"\xff" * size)
    buf[0:4] = bytes.fromhex("8007f010")

    # Embed DEM table starting with 0xA00042..0xA00044 + event 110 = 0xA00000
    dem_off = 0x180000 if size <= 0x300000 else 0x230000
    dem_events = [
        (0x00A00042, 0x03C4),
        (0x00A00041, 0x03C4),
        (0x00A00040, 0x03C4),
        (0x00A00043, 0x02C4),
        (0x00A00044, 0x02C4),
        (0x00A00049, 0x03C4),
    ]
    for i, (dtc, flg) in enumerate(dem_events):
        struct.pack_into("<IHH", buf, dem_off + i * 8, dtc, flg, 0)

    if variant == "fpke_1711":
        s_off, f_off = 0x0EB3E4, 0x0EB58A
        sample_bytes = bytes.fromhex(
            "9cf70100e30f0300c1f2dbf1800c010e94f80106bff9990d41ea9d0062eac1e5d505060a5c0f00000152"
        )
        finish_bytes = bytes.fromhex(
            "660ac90d0432bdffc893c3870300010a5b0f0000e051ea05950d5b070000c30703000432013abdff5e93"
        )
    elif variant == "fpke_83a":
        s_off, f_off = 0x0E713C, 0x0E732A
        sample_bytes = bytes.fromhex(
            "9af70100e30f0300c1f2d9f1800c010e94f80106bff9f90541da62dad1e5851ddd2f000001e2"
            "c515060a5a0f000001e2c3df0100c205dd270000e505ddd7"
        )
        finish_bytes = bytes.fromhex(
            "660ab90d0432bdff4a04c3870300db370000e051ea05950dc3070300dbb700000432013abdffe203"
        )
    elif variant == "kombi_2220":
        s_off, f_off = 0x077752, 0x0778D2
        sample_bytes = bytes.fromhex(
            "9cf70100e30f0300c1f2dbf1800c010ecdfc010665f6890d41ea62ead1e5d505060a5c0f00000152"
        )
        finish_bytes = bytes.fromhex(
            "660a3b06e91eddfec90d0432bffff803c3870300010ae0515b0f0000ea05950dc30703005b0700000432013abfff8803"
        )
    else:  # kombi_mqba0 4 MB
        s_off, f_off = 0x0C1628, 0x0C17E6
        sample_bytes = bytes.fromhex(
            "9cf70100e30f0300c1f2dbf1800c010ecdfc010665f6890d41ea62ead1e5d505060a5c0f00000152"
        )
        finish_bytes = bytes.fromhex(
            "660af90d0432beff6cde03f06308c10efe00e051830b010a5b0f00009a0dc50d03f063085b070000810e0100830b0432013abeffeadde000"
        )

    buf[s_off : s_off + len(sample_bytes)] = sample_bytes
    buf[f_off : f_off + len(finish_bytes)] = finish_bytes

    # Embed an isolated 5-word coincidental tuple with flag=0x55 and mismatched CRC outside the real table
    struct.pack_into("<5I", buf, 0x150000, 0x040000, 0x040000, 0x100000, 0xDEADBEEF, 0x55)

    # Add .MemCheckCrcTblApp table at 0x031380 with entry [0] (0..0x02EEE0) and entry [1] (0x031A00..0x171A00)
    tbl_off = 0x031380
    r0_start, r0_len = 0x000000, 0x02EEE0
    r1_start, r1_len = 0x031A00, 0x140000
    crc0 = fpke_crc32_app(bytes(buf[r0_start : r0_start + r0_len])) if memcheck_flag == 0x55 else 0xFFFFFFFF
    crc1 = fpke_crc32_app(bytes(buf[r1_start : r1_start + r1_len])) if memcheck_flag == 0x55 else 0xFFFFFFFF
    struct.pack_into("<5I", buf, tbl_off, r0_start, r0_start, r0_len, crc0, memcheck_flag)
    struct.pack_into("<5I", buf, tbl_off + 20, r1_start, r1_start, r1_len, crc1, memcheck_flag)
    return bytes(buf)


def test_fpke_1701_caller_return_and_post_stream_14ef_non_abort() -> None:
    """#371 + 14 EF fix: SW 1701 uses 0x000AA704, and post-stream 14 EF does NOT abort when 0x23 verification succeeds."""
    assert FPKE_PROFILES["1701"]["caller_return"] == FPKE_1701_CALLER_RETURN == 0x000AA704
    assert FPKE_PROFILES["1703"]["caller_return"] == FPKE_1703_CALLER_RETURN == 0x000AA714

    # 1. Cluster emits incomplete-block timeout 14 EF right after truncated burst, yet Level 8 IS active (#371).
    class Watchdog14EfSuccessBus(FakeFpkeBus):
        def __init__(self) -> None:
            super().__init__(sw_profile="1701")
            self.ident_map[0xF187] = b"83A920700   "
            self.ident_map[0xF189] = b"1701"

        def send(self, msg: can.Message, timeout: float | None = None) -> None:
            super().send(msg, timeout=timeout)
            if self.vendor_level == 8 and msg.arbitration_id == 0x17FA0E14 and msg.data[0] == 0x21:
                self.rx.append(
                    can.Message(
                        arbitration_id=FPKE_ARM_RESPONSE_ID,
                        data=bytes.fromhex("14efffffffffffff"),
                        is_extended_id=True,
                    )
                )

    close_active_fpke_link()
    ok_bus = Watchdog14EfSuccessBus()
    with FpkeCanLink("fake", bus=ok_bus) as link:
        res = fpke_establish_level8(link, frame_delay=0.0, wake_seconds=0.0, post_exploit_sleep=0.0)
        assert res["sw_profile"] == "1701"
        assert link.level8_active is True

    # 2. Unverified SW revision (e.g. 17A920790 SW 0610) where 0x23 stays locked (7F 23 33) reports clear unverified-SW error.
    class UnverifiedSwLockedBus(FakeFpkeBus):
        def __init__(self) -> None:
            super().__init__(sw_profile="0640")
            self.ident_map[0xF187] = b"17A920790   "
            self.ident_map[0xF189] = b"0610"
            self.resets: list[bytes] = []

        def send(self, msg: can.Message, timeout: float | None = None) -> None:
            super().send(msg, timeout=timeout)
            self.vendor_level = 0
            if msg.arbitration_id == 0x17FA0E14 and msg.data[0] == 0x21:
                self.rx.append(
                    can.Message(
                        arbitration_id=FPKE_ARM_RESPONSE_ID,
                        data=bytes.fromhex("14efffffffffffff"),
                        is_extended_id=True,
                    )
                )

        def _handle_uds(self, req: bytes) -> None:
            if req[:1] == b"\x11":
                self.resets.append(req)
            super()._handle_uds(req)

    unv_bus = UnverifiedSwLockedBus()
    with FpkeCanLink("fake", bus=unv_bus) as link:
        with pytest.raises(RuntimeError, match="0640"):
            fpke_establish_level8(link, frame_delay=0.0, wake_seconds=0.0, post_exploit_sleep=0.0)
        assert b"\x11\x01" in unv_bus.resets


@pytest.mark.parametrize(
    ("size", "variant", "flag"),
    [
        (0x200000, "fpke_1711", 0x55),
        (0x200000, "fpke_83a", 0x55),
        (0x300000, "kombi_2220", 0x55),
        (0x400000, "kombi_mqba0", 0xFF),
    ],
)
def test_multi_sw_speaker_patcher_and_memcheck_crc_roundtrip(
    tmp_path: Path,
    size: int,
    variant: str,
    flag: int,
) -> None:
    """Universal speaker self-test patcher auto-discovers offsets, updates .MemCheckCrcTblApp CRC-32, and restores stock byte-for-byte."""
    orig = _build_synthetic_speaker_cflash(size=size, variant=variant, memcheck_flag=flag)
    dem_map, dem_off = find_cluster_dem_b2000_events(orig)
    assert dem_off is not None
    assert dem_map[4]["dtc"] == 0xA00044

    info0 = analyze_cluster_speaker_patch(orig)
    assert info0["state"] == "stock"
    assert info0["memcheck_covering_valid"] is True

    patched, info1 = apply_cluster_speaker_patch(orig, restore_stock=False)
    assert patched != orig
    assert info1["state"] == "speaker_disabled"
    assert info1["current_bytes_hex"] == ["0000", "0000", "0000"]
    assert info1["memcheck_covering_valid"] is True
    if flag == 0x55:
        assert info1["memcheck_active_covering_count"] == 1
        entry = info1["memcheck_covering_entries"][0]
        assert entry["stored_crc"] == entry["calculated_crc"]
        assert entry["stored_crc"] != info0["memcheck_covering_entries"][0]["stored_crc"]

    restored, info2 = apply_cluster_speaker_patch(patched, restore_stock=True)
    assert info2["state"] == "stock"
    assert restored == orig

    # Verify CLI patch-speaker & restore-speaker roundtrip on the 2 MB / 3 MB / 4 MB image
    in_p = tmp_path / f"{variant}_in.bin"
    out_p = tmp_path / f"{variant}_patched.bin"
    rest_p = tmp_path / f"{variant}_restored.bin"
    in_p.write_bytes(orig)
    subcmd = "fpke" if variant.startswith("fpke") else "kombi"
    assert cli_main([subcmd, "patch-speaker", "--cflash", str(in_p), "-o", str(out_p)]) == 0
    assert out_p.read_bytes() == patched
    assert cli_main([subcmd, "restore-speaker", "--cflash", str(out_p), "-o", str(rest_p)]) == 0
    assert rest_p.read_bytes() == orig


def test_offline_b2000_dflash_repair_fpke_and_kombi(tmp_path: Path) -> None:
    """Offline B2000 DataFlash repair clears latched B2000 slots, 0x46 counters, 0x60 odometer mismatch, and Kombi CRC-16 while preserving Immo/CP/normal DTCs."""
    # 1. FPK_E 64 KiB DataFlash
    df_fpke = build_synthetic_fpke_dflash()
    lay_f = fpke_eel_layout(None, df_fpke)
    r46_dirty = bytearray(struct.pack("<H", 136) + b"\x00" * 134)
    r46_dirty[120:136] = bytes.fromhex("00000201010100020000000000000000")
    r60_bad = bytearray(struct.pack("<H", 16) + b"\xff\xff" + b"\x00" * 12)
    struct.pack_into("<3I", r60_bad, 4, 25000, 25000, 999999)  # 1 corrupted copy -> majority 25000 (50,000 km)

    faulted_fpke = eel_append_records(
        df_fpke,
        {
            0x0035: struct.pack("<H", 4) + b"\x01\x00",
            0x0046: bytes(r46_dirty),
            0x0047: struct.pack("<H", 12) + bytes([0x04, 0x03, 1, 2, 3, 4, 5, 6, 7, 0xFF]),  # event 4 = 0xA00044 speaker B2000
            0x0048: struct.pack("<H", 12) + bytes([0x7C, 0x01, 0, 0, 0, 0, 0, 0, 0, 0xFF]),  # event 124 = 0xA00000 WFS5 B2000
            0x0049: struct.pack("<H", 12) + bytes([0x32, 0x01, 0, 0, 0, 0, 0, 0, 0, 0x28]),  # normal aging DTC (aging=40)
            0x0060: bytes(r60_bad),
        },
        layout=lay_f,
    )
    an_f = analyze_fpke_b2000_dflash(faulted_fpke)
    assert an_f["needs_repair"] is True
    assert len(an_f["b2000_slots"]) == 2
    assert len(an_f["other_dtc_slots"]) == 1
    assert an_f["has_speaker_b2000"] is True
    assert an_f["eel_0x46_counters_dirty"] is True
    assert an_f["eel_0x60_check"]["valid"] is False

    rep_fpke, rep_info_f = repair_fpke_b2000_dflash(faulted_fpke)
    assert rep_info_f["changed"] is True
    assert rep_info_f["counters_0x46_reset"] is True
    assert rep_info_f["odometer_0x60_repaired"] is True
    assert eel_read_record_any(fpke_eel_layout(None, rep_fpke), rep_fpke, 0x0035)[0] == struct.pack("<H", 4) + b"\x00\x00"
    after_f = analyze_fpke_b2000_dflash(rep_fpke)
    assert after_f["needs_repair"] is False
    assert after_f["b2000_slots"] == []
    assert len(after_f["other_dtc_slots"]) == 1  # normal DTC untouched!
    chg_f = summarize_fpke_dflash_changes(faulted_fpke, rep_fpke)
    assert chg_f["is_pure_eel_update"] is True
    assert "B2000 / DTC" in chg_f["short_summary"]

    # 2. Kombi 64 KiB DataFlash (with corrupted EEL 0x30 CRC-16 + mismatched EEL 0x60 + event 4 & event 121 B2000)
    recs_k = _build_synthetic_kombi_records()
    r30_bad = bytearray(recs_k[0x0030])
    r30_bad[-1] ^= 0xFF
    recs_k[0x0030] = bytes(r30_bad)
    r60_k = bytearray(recs_k[0x0060])
    struct.pack_into("<3I", r60_k, 4, 500, 900000, 500)
    recs_k[0x0060] = bytes(r60_k)
    recs_k[0x0047] = struct.pack("<H", 12) + bytes([0x04, 0x02, 0, 0, 0, 0, 0, 0, 0, 0xFF])
    recs_k[0x0048] = struct.pack("<H", 12) + bytes([121, 0x01, 0, 0, 0, 0, 0, 0, 0, 0xFF])
    recs_k[0x0049] = struct.pack("<H", 12) + bytes([0x20, 0x01, 0, 0, 0, 0, 0, 0, 0, 0x28])
    faulted_kombi = build_kombi_eel_dflash(recs_k)

    an_k = analyze_kombi_b2000_dflash(faulted_kombi)
    assert an_k["needs_repair"] is True
    assert len(an_k["b2000_slots"]) == 2
    assert len(an_k["bad_crc16_records"]) == 1
    assert an_k["eel_0x60_check"]["valid"] is False

    rep_kombi, rep_info_k = repair_kombi_b2000_dflash(faulted_kombi)
    assert rep_info_k["changed"] is True
    assert rep_info_k["odometer_0x60_repaired"] is True
    assert rep_info_k["repaired_crc16_ids"] == ["0x0030"]
    after_k = analyze_kombi_b2000_dflash(rep_kombi)
    assert after_k["needs_repair"] is False
    assert len(after_k["other_dtc_slots"]) == 1
    lay_k = kombi_eel_layout(rep_kombi)
    assert eel_read_record_any(lay_k, rep_kombi, 0x0067)[0] == recs_k[0x0067]
    assert eel_read_record_any(lay_k, rep_kombi, 0x0068)[0] == recs_k[0x0068]
    assert eel_read_record_any(lay_k, rep_kombi, 0x006B)[0] == recs_k[0x006B]
    chg_k = summarize_kombi_dflash_changes(faulted_kombi, rep_kombi)
    assert chg_k["is_pure_eel_update"] is True
    assert "B2000 / DTC" in chg_k["short_summary"]

    # CLI offline repair-b2000-dflash check
    k_in = tmp_path / "kombi_b2000_in.bin"
    k_out = tmp_path / "kombi_b2000_out.bin"
    k_in.write_bytes(faulted_kombi)
    assert cli_main(["kombi", "repair-b2000-dflash", "--dflash", str(k_in), "-o", str(k_out)]) == 0
    assert analyze_kombi_b2000_dflash(k_out.read_bytes())["needs_repair"] is False


def test_live_can_b2000_reset_fpke_and_kombi() -> None:
    """Live CAN B2000 reset erases non-eraseable B2000 events via 2E FD FF 02 <ev> 00 and verifies post-reset 19 02 FF."""

    # 1. FPK_E live CAN reset
    class B2000FpkeBus(FakeFpkeBus):
        def __init__(self) -> None:
            super().__init__(sw_profile="1711")
            self.uds_session = 0x01
            self.normal_dtcs: list[tuple[int, int]] = [(0xD12100, 0x2F)]
            self.b2000_events: dict[int, tuple[int, int]] = {
                4: (0xA00044, 0x2F),
                110: (0xA00000, 0x2F),
            }
            self.fdff_erased: list[int] = []
            self.reassert_speaker_on_reset = False

        def _handle_uds(self, req: bytes) -> None:
            if req[:1] == b"\x10" and len(req) >= 2:
                self.uds_session = req[1]
            if req[:1] == b"\x11" and self.reassert_speaker_on_reset:
                self.b2000_events[4] = (0xA00044, 0x2F)
            if req[:2] == b"\x19\x02":
                payload = bytearray(b"\x59\x02\xff")
                for code, st in [*self.normal_dtcs, *self.b2000_events.values()]:
                    payload.extend(code.to_bytes(3, "big") + bytes([st]))
                self._push_uds_reply(bytes(payload))
                return
            if req == b"\x14\xff\xff\xff":
                # Standard UDS 0x14 clears normal DTCs ONLY, never NotEraseable B2000!
                self.normal_dtcs.clear()
                self._push_uds_reply(b"\x54")
                return
            if len(req) == 6 and req[:4] == b"\x2e\xfd\xff\x02" and req[5] == 0x00:
                if self.uds_session == 0x60 and self.vendor_level >= 6:
                    ev = req[4]
                    self.fdff_erased.append(ev)
                    self.b2000_events.pop(ev, None)
                    self._push_uds_reply(b"\x6e\xfd\xff")
                    return
                self._push_uds_reply(b"\x7f\x2e\x33")
                return
            super()._handle_uds(req)

    close_active_fpke_link()
    f_bus = B2000FpkeBus()
    with FpkeCanLink("fake", bus=f_bus) as f_link:
        res_f = fpke_reset_b2000(f_link, frame_delay=0.0, wake_seconds=0.0)
        assert res_f["ok"] is True
        assert len(res_f["before_b2000"]) == 2
        assert res_f["after_b2000"] == []
        assert 4 in f_bus.fdff_erased and 110 in f_bus.fdff_erased

        # When speaker circuit is physically open and unpatched, 0xA00044 re-asserts on reboot -> ok=False + clear guidance
        f_bus.b2000_events[4] = (0xA00044, 0x2F)
        f_bus.reassert_speaker_on_reset = True
        res_spk = fpke_reset_b2000(f_link, frame_delay=0.0, wake_seconds=0.0)
        assert res_spk["ok"] is False
        assert len(res_spk["after_b2000"]) == 1
        assert "0xA00044" in res_spk["summary"]

    # 2. Kombi live CAN reset (SL 7 + 2E FDFF 02 <ev> 00)
    class B2000KombiLink(_FakeKombiCanLink):
        def __init__(self) -> None:
            super().__init__(_build_synthetic_kombi_records())
            self.b2000_events: dict[int, tuple[int, int]] = {
                1: (0xA00041, 0x2F),
                121: (0xA00000, 0x2F),
            }
            self.fdff_erased: list[int] = []

        def request_uds(self, req: bytes, expected_first_byte: int | None = None, *, timeout: float = 2.0) -> bytes:
            if req[:2] == b"\x19\x02":
                payload = bytearray(b"\x59\x02\xff")
                for code, st in self.b2000_events.values():
                    payload.extend(code.to_bytes(3, "big") + bytes([st]))
                return bytes(payload)
            if req == b"\x14\xff\xff\xff":
                return b"\x54"
            if req == b"\x11\x01":
                self.level8_active = False
                return b"\x51\x01"
            if len(req) == 6 and req[:4] == b"\x2e\xfd\xff\x02" and req[5] == 0x00:
                assert self.session == 0x60 and self.sl_level >= 6
                ev = req[4]
                self.fdff_erased.append(ev)
                self.b2000_events.pop(ev, None)
                return b"\x6e\xfd\xff"
            return super().request_uds(req, expected_first_byte, timeout=timeout)

    k_link = B2000KombiLink()
    res_k = kombi_reset_b2000(k_link, wake_seconds=0.0)  # type: ignore[arg-type]
    assert res_k["ok"] is True
    assert len(res_k["before_b2000"]) == 2
    assert res_k["after_b2000"] == []
    assert 1 in k_link.fdff_erased and 121 in k_link.fdff_erased


def test_gui_cluster_b2000_and_speaker_repair_controls(tmp_path: Path) -> None:
    """Headless Qt 6 test for FpkeScreen, KombiScreen, and FpkeDtcDialog B2000 & speaker repair actions."""
    from PySide6.QtWidgets import QApplication

    _app = QApplication.instance() or QApplication([])
    from contitool.gui.connection import CanConnection
    from contitool.gui.dialogs.cluster import FpkeDtcDialog
    from contitool.gui.screens.fpke import FpkeScreen
    from contitool.gui.screens.kombi import KombiScreen
    from contitool.gui.worker import OperationRunner

    conn = CanConnection()
    runner = OperationRunner()

    # 1. FpkeDtcDialog renders Reset B2000 button when a B2000 DTC is present
    called = {"b2000": 0}
    dlg = FpkeDtcDialog(
        [{"code": "0xA00044", "code_int": 0xA00044, "display": "B200041", "description": "Speaker fault", "active": True}],
        clear_callback=lambda: None,
        reset_b2000_callback=lambda: (called.__setitem__("b2000", 1) or "ok"),
    )
    assert hasattr(dlg, "btn_reset_b2000")
    dlg._on_reset_b2000()
    assert called["b2000"] == 1

    # 2. KombiScreen offline B2000 DataFlash repair + 3 MB PFlash speaker patch
    recs_k = _build_synthetic_kombi_records()
    recs_k[0x0047] = struct.pack("<H", 12) + bytes([0x04, 0x01, 0, 0, 0, 0, 0, 0, 0, 0xFF])
    df_p = tmp_path / "Dflash.bin"
    cf_p = tmp_path / "Cflash.bin"
    df_p.write_bytes(build_kombi_eel_dflash(recs_k))
    cf_p.write_bytes(_build_synthetic_speaker_cflash(size=0x300000, variant="kombi_2220"))

    k_screen = KombiScreen(conn, runner)
    k_screen.open_from_files({"dflash": df_p, "cflash": cf_p}, folder=tmp_path)
    k_screen.select("read")
    k_screen.refresh()
    assert k_screen.document.cflash_speaker_info is not None
    assert k_screen.document.cflash_speaker_info["state"] == "stock"

    k_screen.repair_dflash_b2000()
    assert k_screen.is_dflash_modified is True
    assert analyze_kombi_b2000_dflash(k_screen.document.working_dflash_bytes)["needs_repair"] is False  # type: ignore[arg-type]

    k_screen.apply_cflash_speaker_patch(restore_stock=False)
    assert k_screen.document.cflash_speaker_info["state"] == "speaker_disabled"
    edited_cf = tmp_path / "ContiTool_edited" / "Cflash.bin"
    assert edited_cf.is_file()
    assert analyze_cluster_speaker_patch(edited_cf.read_bytes())["state"] == "speaker_disabled"

    k_screen.apply_cflash_speaker_patch(restore_stock=True)
    assert k_screen.document.cflash_speaker_info["state"] == "stock"

    # 3. FpkeScreen renders read page with B2000 & speaker sections cleanly
    f_dir = tmp_path / "fpke"
    f_dir.mkdir()
    f_df = f_dir / "Dflash.bin"
    f_cf = f_dir / "Cflash.bin"
    f_df.write_bytes(build_synthetic_fpke_dflash())
    f_cf.write_bytes(_build_synthetic_speaker_cflash(size=0x200000, variant="fpke_1711"))
    f_screen = FpkeScreen(conn, runner)
    f_screen.open_from_files({"dflash": f_df}, folder=f_dir)
    f_screen.load_cflash_for_speaker(f_cf)
    f_screen.select("read")
    f_screen.refresh()
    assert f_screen.document.cflash_speaker_info is not None
    assert f_screen.document.cflash_speaker_info["state"] == "stock"


def test_kombi_02f7_partner_mask_clamp_and_unlisted_own_key_s0_s1_diag() -> None:
    """V850E2 Kombi masks partner_mask bits 6..7 in 2E 02F7 (P[0x42] <= 8) and reports clear guidance when an unlisted own key has slots_flag=0."""
    kc = bytes.fromhex("7e98b88d8017cc4391f217b7c324594a")
    s0 = bytes.fromhex("e57b643f7b92c4273a7372462864533c")
    s1 = bytes.fromhex("1b7e9e407d18896394550d5859bd7caa")
    slot_a, slot_b = fpke_slots_from_s0_s1(s0, s1)
    crc_a = struct.pack("<I", zlib.crc32(slot_a) & 0xFFFFFFFF)
    crc_b = struct.pack("<I", zlib.crc32(slot_b) & 0xFFFFFFFF)
    vin = "VSSZZZ5FZJR135555"

    class KeyLearnKombiLink(_FakeKombiCanLink):
        def __init__(self) -> None:
            super().__init__(_build_synthetic_kombi_records())
            self.ecu_kind = "kombi"
            self.last_02f7: bytes = b""
            self.unlisted_coil_key = True

        def uds_request(self, req: bytes, timeout: float = 2.0) -> bytes:
            if req[:3] == b"\x2e\x02\xf7":
                self.last_02f7 = req[3:]
                return b"\x6e\x02\xf7"
            if req == b"\x22\x02\xed":
                return b"\x62\x02\xed" + bytes([3, 0, 2, 0, 0, 2, 0, 0, 0, 0])
            if req == b"\x22\x02\xe0":
                return b"\x62\x02\xe0" + bytes([0x00, 0x00, 0x00, 0x00])
            if req == b"\x22\x02\xef":
                return b"\x62\x02\xef" + bytes(6)
            if req == b"\x22\x02\xee":
                st = 0xBC if self.unlisted_coil_key else 0x05
                return b"\x62\x02\xee" + bytes([st, 0x01, 0x03, 0x02]) + bytes(6 if self.last_02f7 else 4)
            if req == b"\x22\x02\xe4":
                return b"\x62\x02\xe4" + bytes.fromhex("0123456700000000")
            resp = super().uds_request(req, timeout=timeout)
            if resp == bytes.fromhex("7f2331") and req[:2] == b"\x23\x14" and len(req) >= 7:
                size = req[6]
                return b"\x63" + (b"\x00" * size)
            return resp

    k_link = KeyLearnKombiLink()
    fpke_start_coil_key_learning(
        k_link,  # type: ignore[arg-type]
        vin=vin,
        s0_hex=s0.hex(),
        s1_hex=s1.hex(),
        kc_hex=kc.hex(),
        power_class=0xFE,
        allowed_keys=2,
        partner_mask=0xC7,  # bits 6 and 7 set (would make P[0x42] > 8 if not masked on Kombi!)
        expected_crc_a_le=crc_a,
        expected_crc_b_le=crc_b,
    )
    assert len(k_link.last_02f7) == 84
    plain_blk4 = aes128_ecb_decrypt(kc, k_link.last_02f7[64:80])
    # P[0x40..0x4F]: P[0x41] = power_class (0xFE), P[0x42] = (allowed_keys & 0x3F) | (eff_partner_mask & 0xC0) == 2
    assert plain_blk4[1] == 0xFE
    assert plain_blk4[2] == 2

    with pytest.raises(RuntimeError, match="01234567"):
        kombi_extract_live_s0_s1_from_coil(
            k_link,  # type: ignore[arg-type]
            expected_crc_a_le=crc_a,
            expected_crc_b_le=crc_b,
            wake_seconds=0.0,
            poll_timeout=0.0,
        )


def test_odis_mode3_relearn_existing_locked_keys_and_0x9911_recovery_and_dialog() -> None:
    """ODIS WFS5 Mode 3 (`22 02E0 -> 2E 02E1 <MAC> 01 <N> -> 40 01 -> 02 <learned> -> 80 02`):
    - Re-learns existing locked OEM keys (`0xBB11`) without requiring `S0 / S1`.
    - Recovers previously cluster-learned aftermarket keys (`0x9911`, where `02EE == 0xBC` `transponder_own_unlisted`)
      into `EEL 0x0067` while keeping their `Job 8` live UHF block in `EEL 0x006A`.
    - Exits `Mode 3 -> Mode 1` cleanly via `2E 02E1 <MAC> 02 <learned>` (including early exit `learned < allowed`)
      plus `2E 02E1 00 00 80 02` Channel 3 BCM sync.
    - Enables `1C. Re-learn existing keys (ODIS Mode 3)` in `ClusterLearningDialog` whenever `K_c` is loaded even with empty `S0/S1`."""
    import os

    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

    from PySide6.QtWidgets import QApplication

    from contitool.can.fpke import (
        OwnLockedKeyMissingSyncError,
        fpke_finish_coil_key_learning,
        fpke_learn_next_key_on_coil,
        fpke_start_relearn_existing_keys_mode3,
    )
    from contitool.can.kombi import kombi_finish_coil_key_learning
    from contitool.can.transport import UdsNegativeResponse
    from contitool.core.fpke import build_fpke_02e1_request, fpke_slots_from_s0_s1
    from contitool.core.kombi import (
        KOMBI_RAM_SLOTS_FLAG_ADDR,
        KOMBI_RAM_SLOT_A_ADDR,
        KOMBI_RAM_SLOT_B_ADDR,
    )
    from contitool.gui.dialogs.cluster_learning import ClusterLearningDialog

    kc = bytes.fromhex("9f97b4750592cbefbe47f55f89591f3e")

    class Mode3KombiSimulator(_FakeKombiCanLink):
        def __init__(self) -> None:
            super().__init__(_build_synthetic_kombi_records())
            self.ecu_kind = "kombi"
            self.challenge = bytearray(b"\x10\x20\x30\x40")
            self.immo_mode = 1
            self.allowed_keys = 2
            self.key_ids: list[str] = ["0A046B5F", "0A0358E0"]
            self.coil_key_id = "0A046B5F"
            self.coil_is_0x9911 = False
            self.coil_has_valid_sync = True
            self.lockout_minutes = 0
            self.sent_02e1: list[bytes] = []
            s0_valid = bytes.fromhex("e57b643f7b92c4273a7372462864533c")
            s1_valid = bytes.fromhex("1b7e9e407d18896394550d5859bd7caa")
            self.records[0x0069] = struct.pack("<H", 34) + s0_valid + s1_valid
            self.valid_slot_a, self.valid_slot_b = fpke_slots_from_s0_s1(s0_valid, s1_valid)
            r68_init = bytearray(self.records[0x0068])
            r68_init[0x38:0x3C] = struct.pack("<I", zlib.crc32(self.valid_slot_a) & 0xFFFFFFFF)
            r68_init[0x3C:0x40] = struct.pack("<I", zlib.crc32(self.valid_slot_b) & 0xFFFFFFFF)
            self.records[0x0068] = bytes(r68_init)
            self.ram_slot_a = bytearray(self.valid_slot_a)
            self.ram_slot_b = bytearray(self.valid_slot_b)
            self.ram_slots_flag = 0x03

        def request_uds(self, req: bytes, expected_first_byte: int | None = None, *, timeout: float = 2.0) -> bytes:
            resp = self.uds_request(req, timeout=timeout)
            if len(resp) >= 3 and resp[0] == 0x7F:
                raise UdsNegativeResponse(resp[1], resp[2], resp)
            if expected_first_byte is not None and (not resp or resp[0] != expected_first_byte):
                raise RuntimeError(f"Unexpected UDS response: {resp.hex()}")
            return resp

        def _roll_challenge(self) -> None:
            v = (int.from_bytes(self.challenge, "big") + 1) & 0xFFFFFFFF
            self.challenge[:] = v.to_bytes(4, "big")

        def _simulate_lf_slot_read(self) -> None:
            # Mirrors firmware `0x0019655C..0x00196634`: always decrypts Slot A into `ram_slot_a`;
            # only updates `ram_slot_b` and `ram_slots_flag` when `CRC-32(Slot A)` matches `EEL 0x0068`.
            if self.coil_has_valid_sync:
                self.ram_slot_a[:] = self.valid_slot_a
                self.ram_slot_b[:] = self.valid_slot_b
                self.ram_slots_flag = 0x03
            else:
                self.ram_slot_a[:] = b"\xde\xad\xbe\xef" * 4

        def uds_request(self, req: bytes, timeout: float = 2.0) -> bytes:
            if req[:2] == bytes.fromhex("2344") and len(req) == 10:
                addr, size = struct.unpack(">II", req[2:10])
                if addr in (KOMBI_RAM_SLOT_A_ADDR, KOMBI_RAM_SLOT_B_ADDR, KOMBI_RAM_SLOTS_FLAG_ADDR):
                    if self.sl_level < 7 or self.ram_immo_mode != 0:
                        return bytes.fromhex("7f2333")
                    if addr == KOMBI_RAM_SLOT_A_ADDR and size == 16:
                        return b"\x63" + bytes(self.ram_slot_a)
                    if addr == KOMBI_RAM_SLOT_B_ADDR and size == 16:
                        return b"\x63" + bytes(self.ram_slot_b)
                    if addr == KOMBI_RAM_SLOTS_FLAG_ADDR and size == 1:
                        return bytes([0x63, self.ram_slots_flag])
            if req == b"\x22\x02\xe0":
                return b"\x62\x02\xe0" + bytes(self.challenge)
            if req == b"\x22\x02\xed":
                life_state = 3 if self.immo_mode in (3, 4, 5) else 2
                learned = len(self.key_ids)
                rem = max(0, self.allowed_keys - learned) if self.immo_mode in (2, 3, 4, 5) else 0
                return b"\x62\x02\xed" + bytes([life_state, 1, 1, 0xFE, learned, rem if self.immo_mode != 3 else 0, rem if self.immo_mode == 3 else 0, 0, 0, 0])
            if req == b"\x22\x02\xef":
                return b"\x62\x02\xef" + bytes([0x00, self.lockout_minutes, 0x00, 0x00, 0x00, 0x00])
            if req == b"\x22\x02\xee":
                if self.coil_is_0x9911 and self.coil_key_id not in self.key_ids:
                    st = 0xBC  # transponder_own_unlisted = True (02EE checks ONLY 16 B CS + LOCK, NOT 32 B Sync!)
                else:
                    st = 0xAF if self.coil_key_id in self.key_ids else 0x05
                return b"\x62\x02\xee" + bytes([st, 0x01, 0x03, len(self.key_ids)]) + bytes(6)
            if req == b"\x22\x02\xe4":
                cid = bytes.fromhex(self.coil_key_id) if self.coil_key_id else b"\x00" * 4
                return b"\x62\x02\xe4" + cid
            if len(req) == 3 and req[0] == 0x22:
                did = int.from_bytes(req[1:3], "big")
                if 0x02E5 <= did <= 0x02EC:
                    idx = did - 0x02E5
                    kid = bytes.fromhex(self.key_ids[idx]) if idx < len(self.key_ids) else b"\x00" * 4
                    return bytes([0x62, req[1], req[2]]) + kid
            if req[:3] == b"\x2e\x02\xe1" and len(req) == 7:
                self.sent_02e1.append(req)
                mac_rx = req[3:5]
                cmd, param = req[5], req[6]
                if cmd == 0x01:
                    if self.lockout_minutes > 0:
                        return b"\x7f\x2e\x37"
                    exp_mac = build_fpke_02e1_request(cmd, param, kc=kc, challenge_r=bytes(self.challenge))[3:5]
                    if mac_rx != exp_mac or not (1 <= param <= 8):
                        return b"\x7f\x2e\x35"
                    self._roll_challenge()
                    self.immo_mode = 3
                    self.allowed_keys = param
                    self._simulate_lf_slot_read()
                    if self.coil_is_0x9911 or not self.coil_has_valid_sync:
                        self.key_ids = []
                        return b"\x7f\x2e\x25"
                    self.key_ids = [self.coil_key_id] if self.coil_key_id else []
                    return b"\x6e\x02\xe1"
                if cmd == 0x40:
                    # Exact firmware check at 0x0013A774: Mode 3 REQUIRES param == 0x01!
                    if self.immo_mode == 3 and param != 0x01:
                        return b"\x7f\x2e\x31"
                    self._simulate_lf_slot_read()
                    if self.coil_is_0x9911 or not self.coil_has_valid_sync:
                        # Job 6/7 returns NRC 0x25 on locked 0x9911 or CS-only locked key without valid 32 B Sync
                        return b"\x7f\x2e\x25"
                    if self.coil_key_id and self.coil_key_id not in self.key_ids:
                        self.key_ids.append(self.coil_key_id)
                    if len(self.key_ids) >= self.allowed_keys:
                        self.immo_mode = 1
                    return b"\x6e\x02\xe1"
                if cmd == 0x02:
                    exp_mac = build_fpke_02e1_request(cmd, param, kc=kc, challenge_r=bytes(self.challenge))[3:5]
                    if mac_rx != exp_mac or param != len(self.key_ids):
                        return b"\x7f\x2e\x22"
                    self._roll_challenge()
                    self.immo_mode = 1
                    return b"\x6e\x02\xe1"
                if cmd == 0x80 and param == 0x02:
                    if self.immo_mode != 1:
                        return b"\x7f\x2e\x22"
                    return b"\x6e\x02\xe1"
                return b"\x7f\x2e\x31"
            reply = super().uds_request(req, timeout=timeout)
            if req[:2] == b"\x3d\x44" and self.coil_is_0x9911 and self.coil_key_id:
                if bytes.fromhex(self.coil_key_id)[::-1] in self.records[0x0067][2:34]:
                    self.key_ids = [self.coil_key_id]
            return reply

    sim = Mode3KombiSimulator()

    # 1. Class 1 lockout timer guard
    sim.lockout_minutes = 4
    with pytest.raises(RuntimeError, match="4"):
        fpke_start_relearn_existing_keys_mode3(sim, kc_hex=kc.hex(), allowed_keys=3)  # type: ignore[arg-type]
    sim.lockout_minutes = 0

    # 2. Enter Mode 3 for 3 target keys; OEM Key #1 (`0A046B5F`, `0xBB11`) is on the LF coil and re-learns immediately
    res_start = fpke_start_relearn_existing_keys_mode3(sim, kc_hex=kc.hex(), allowed_keys=3)  # type: ignore[arg-type]
    assert res_start["mode"] == 3
    assert res_start["learned_keys"] == 1
    assert res_start["remaining_keys"] == 2
    assert res_start["learned_key_ids"] == ["0A046B5F"]

    # 3. OEM Key #2 (`0A0358E0`, `0xBB11`) via default `40 01`
    sim.coil_key_id = "0A0358E0"
    res_k2 = fpke_learn_next_key_on_coil(sim)  # type: ignore[arg-type]
    assert sim.sent_02e1[-1] == bytes.fromhex("2e02e100004001")
    assert res_k2["learned_keys"] == 2
    assert res_k2["learned_key_ids"] == ["0A046B5F", "0A0358E0"]

    # 4. Early exit at 2/3 learned keys via `2E 02E1 <MAC> 02 02` + `2E 02E1 00 00 80 02` Channel 3 sync!
    res_fin = kombi_finish_coil_key_learning(sim, sync_channel3=True, kc_hex=kc.hex())  # type: ignore[arg-type]
    assert sim.immo_mode == 1
    assert res_fin["exited_via_mode3_02"] is True
    assert res_fin["synced_channel3_via_80_02"] is True
    assert res_fin["poll"]["mode_family"] == 2
    assert [p[5:] for p in sim.sent_02e1[-2:]] == [b"\x02\x02", b"\x80\x02"]

    # 5. Re-enter Mode 3 with an aftermarket `0x9911` own-locked key (`DEADBEEF`, `02EE == 0xBC`, valid 32 B Sync) on Kombi SL 7
    sim.coil_key_id = "DEADBEEF"
    sim.coil_is_0x9911 = True
    sim.coil_has_valid_sync = True
    res_9911 = fpke_start_relearn_existing_keys_mode3(sim, kc_hex=kc.hex(), allowed_keys=1)  # type: ignore[arg-type]
    assert res_9911["own_locked_0x9911_recovered"] is True
    assert bytes.fromhex("DEADBEEF")[::-1] in sim.records[0x0067]
    assert "captured into EEL 0x006A" not in res_9911["summary"]
    assert "сохранены в EEL 0x006A" not in res_9911["summary"]
    assert "0x006A" in res_9911["summary"]
    # Also test fpke_finish_coil_key_learning exiting Mode 3 via `02 <k>`
    sim.key_ids = ["DEADBEEF"]
    res_fpke_fin = fpke_finish_coil_key_learning(sim, sync_channel3=False, kc_hex=kc.hex())  # type: ignore[arg-type]
    assert res_fpke_fin["exited_via_mode3_02"] is True
    assert res_fpke_fin["poll"]["mode_family"] == 2
    assert build_fpke_02e1_request(0x02, 0x01, kc=kc, challenge_r=bytes(4))[:3] == b"\x2e\x02\xe1"

    # 5b. Key `90D59A27` pre-locked externally with 16 B CS ONLY (WITHOUT 32 B Dealer Sync, e.g. 5JA920740B SW 2318):
    # `22 02EE` returns `0xBC` (`CS` match + locked), MUST NEVER be appended to `EEL 0x0067` (which would leave `SAFE`),
    # and MUST raise `OwnLockedKeyMissingSyncError` in BOTH `1A` (`Mode 5`) and `1C` (`Mode 3`, even with stale `slots_flag == 0x03`)!
    rec67_2keys = bytearray(b"\x27\x00" + bytes.fromhex("F6BC161026BC1610") + (b"\xff" * 24) + bytes([3, 2, 0, 0, 0]))
    sim.records[0x0067] = bytes(rec67_2keys)
    rec68_mode5 = bytearray(sim.records[0x0068])
    rec68_mode5[0x4B] = 0x05
    sim.records[0x0068] = bytes(rec68_mode5)
    sim.immo_mode = 5
    sim.allowed_keys = 3
    sim.key_ids = ["1016BCF6", "1016BC26"]
    sim.coil_key_id = "90D59A27"
    sim.coil_is_0x9911 = True
    sim.coil_has_valid_sync = False
    sim.ram_slots_flag = 0x03  # stale flag from `kombi_prepare_additive_coil_learning` or earlier working key!
    sim._active_coil_learn_mode = 5
    from contitool.coil_state import CoilProgress
    sim._coil_progress = CoilProgress(tuple(sim.key_ids), 1)
    with pytest.raises(OwnLockedKeyMissingSyncError, match=r"90D59A27.*Dealer Sync|90D59A27.*SAFE"):
        fpke_learn_next_key_on_coil(sim, kc_hex=kc.hex())  # type: ignore[arg-type]
    assert bytes.fromhex("90D59A27")[::-1] not in sim.records[0x0067]
    assert (sim.records[0x0067][2 + 0x21] & 0x0F) == 2

    with pytest.raises(OwnLockedKeyMissingSyncError, match=r"90D59A27.*Dealer Sync|90D59A27.*SAFE"):
        fpke_start_relearn_existing_keys_mode3(sim, kc_hex=kc.hex(), allowed_keys=3)  # type: ignore[arg-type]
    assert bytes.fromhex("90D59A27")[::-1] not in sim.records[0x0067]
    assert (sim.records[0x0067][2 + 0x21] & 0x0F) == 2

    # The GUI keeps an independent working file after a confirmed update.
    from pathlib import Path
    import tempfile
    from typing import Any
    from unittest.mock import patch
    from contitool.core.kombi import build_kombi_eel_dflash
    from contitool.gui.connection import CanConnection
    from contitool.gui.screens.fpke import FpkeCoilKeyLearnDialog, FpkeScreen
    from contitool.gui.worker import OperationRunner

    _app = QApplication.instance() or QApplication([])
    conn = CanConnection()
    runner = OperationRunner()
    dlg = FpkeCoilKeyLearnDialog(
        conn,
        runner,
        dflash_info={
            "items": [{"key_id": "kc", "hex": kc.hex()}],
            "metadata": {"vin": "VSSZZZ5FZJR135555"},
            "immo_config": {"power_class": 0xFE, "partners_mask": 0x23},
            "slot_secrets": {"A_crc32_le": "86F5DBB5", "B_crc32_le": "937206FD"},
            "transponder_records": {"learned_keys": 2, "key_ids": []},
        },
        part_number="5F0920750E",
        initial_s0_hex="",
        initial_s1_hex="",
        kombi_mode=True,
    )
    try:
        assert dlg.btn_relearn_mode3.isEnabled() is True
        assert dlg.btn_start_02f7.isEnabled() is False  # S0/S1 empty -> 02F7 disabled, Mode 3 enabled!
        assert dlg.btn_prepare_additive.isEnabled() is False
    finally:
        dlg.close()

    with tempfile.TemporaryDirectory() as td:
        orig_path = Path(td) / "kombi_dflash.bin"
        df_bytes = build_kombi_eel_dflash(sim.records)
        orig_path.write_bytes(df_bytes)
        screen = FpkeScreen(conn, runner)
        screen.open_from_files({"dflash": orig_path})
        notes: list[str] = []
        screen.note.connect(notes.append)
        captured_cb: dict[str, Any] = {}

        def _fake_run(self_dlg: FpkeCoilKeyLearnDialog) -> int:
            captured_cb["sync"] = self_dlg._on_learned_keys_synced
            self_dlg.close()
            return 0

        with patch("contitool.gui.screens.fpke.run_dialog", _fake_run):
            screen.open_coil_key_learn_dialog()
        assert callable(captured_cb.get("sync"))
        assert captured_cb["sync"](["1016BCF6", "1016BC26", "90D59A27"], 3, 3) is True
        assert not any("contextlib" in n for n in notes), notes
        edited_path = Path(td) / "ContiTool_edited" / screen._edited_dflash_name()
        assert screen.document.orig_dflash_path == orig_path
        assert orig_path.read_bytes() == screen.document.orig_dflash_bytes == df_bytes
        assert screen.document.working_dflash_path == edited_path
        assert edited_path.read_bytes() == screen.document.working_dflash_bytes != df_bytes
        screen.close()


def test_issue_390_391_nrc7f_all_slots_filled_no_false_eel6a_and_3g0920740c_verified() -> None:
    """Issues #390 & #391:
    1. `2E 02E1 00 00 40 01` returning `NRC 0x7F` when `remaining_keys == 0` (`1/1`) or when cluster is not in
       learning mode (`mode_family != 3`) raises an actionable bilingual `RuntimeError` instead of raw `7f2e7f`.
    2. `3G0920740C` (`SW 0310`) is in `KOMBI_VERIFIED_PART_NUMBERS` and assessed as verified.
    3. All 4 locales translate the updated `0x9911` no-UHF and `NRC 0x7F` messages without false `EEL 0x006A` claims.
    """
    from contitool.can.fpke import fpke_learn_next_key_on_coil
    from contitool.can.transport import UdsNegativeResponse
    from contitool.core.kombi import KOMBI_VERIFIED_PART_NUMBERS, kombi_support_info
    from contitool.i18n import get_lang, set_lang, tr

    assert "3G0920740C" in KOMBI_VERIFIED_PART_NUMBERS
    compat = kombi_support_info(f187="3G0920740C", f189="0310")
    assert compat["verified"] is True
    assert compat["warning"] is None

    class _StubNrc7fLink:
        def __init__(self, *, life_state: int, learned: int, remaining: int, nrc: int = 0x7F) -> None:
            from contitool.coil_state import CoilProgress
            self._active_coil_learn_mode = 5
            self._coil_progress = CoilProgress((), 1)
            self.life_state = life_state
            self.learned = learned
            self.remaining = remaining
            self.nrc = nrc

        def start_keepalive(self) -> None:
            return

        def request_uds(self, req: bytes, expected_sid: int | None = None, timeout: float = 2.0) -> bytes:
            if req == b"\x10\x03":
                return b"\x50\x03\x00\x32\x00\xc8"
            if req == b"\x22\x02\xed":
                return bytes([0x62, 0x02, 0xED, self.life_state, 0x01, 0x03, 0x49, self.learned, self.remaining, 0, 0, 0, 0])
            if req == b"\x22\x02\xef":
                return b"\x62\x02\xef" + b"\x00" * 6
            if req == b"\x22\x02\xe0":
                return b"\x62\x02\xe0\x11\x22\x33\x44"
            if req == b"\x22\x02\xee":
                return b"\x62\x02\xee\xfc\x00\xc0" + b"\x00" * 7
            if req == b"\x22\x02\xe4":
                return b"\x62\x02\xe4\x00\x29\xcc\x9d"
            if req == b"\x22\x02\xe5":
                return b"\x62\x02\xe5\x00\x29\xcc\x9d"
            if req[:3] == b"\x2e\x02\xe1":
                raise UdsNegativeResponse(0x2E, self.nrc, bytes([0x7F, 0x2E, self.nrc]))
            raise AssertionError(f"Unexpected UDS request: {req.hex()}")

    prev_lang = get_lang()
    try:
        set_lang("en")
        # 1. Issue #390: N=1 already learned (1/1, remaining=0) -> 7F 2E 7F explains all slots filled
        lnk_full = _StubNrc7fLink(life_state=3, learned=1, remaining=0, nrc=0x7F)
        with pytest.raises(RuntimeError, match=r"0x7F.*1/1.*0029CC9D.*Finish learning"):
            fpke_learn_next_key_on_coil(lnk_full)  # type: ignore[arg-type]

        # 2. Cluster in normal mode (life_state=2) -> 7F 2E 7F explains cluster is not in learning mode
        lnk_normal = _StubNrc7fLink(life_state=2, learned=1, remaining=0, nrc=0x7F)
        with pytest.raises(RuntimeError, match=r"0x7F.*not currently in key-learning mode"):
            fpke_learn_next_key_on_coil(lnk_normal)  # type: ignore[arg-type]

        # 3. Verify all 4 locales format every updated/new key cleanly
        for lang in ("en", "ru", "tr", "zh"):
            set_lang(lang)
            s_reg = tr("can.fpke.own_locked_0x9911_key_registered_eel67", coil_id="0029CC9D")
            assert "0029CC9D" in s_reg and "0x006A" in s_reg
            s_need = tr("can.fpke.mode3_own_locked_0x9911_needs_direct_access", coil_id="0029CC9D")
            assert "0029CC9D" in s_need
            s_m3 = tr(
                "can.fpke.odis_mode3_opened_first_key_relearned_no_uhf",
                learned=1,
                allowed_keys=1,
                rem=0,
                ids_str="0029CC9D",
            )
            assert "0029CC9D" in s_m3 and "0x006A" in s_m3
            s_next = tr(
                "can.fpke.key_learned_via_lf_coil_own_0x9911_no_uhf",
                learned=1,
                rem=0,
                ids_str="0029CC9D",
            )
            assert "0029CC9D" in s_next and "0x006A" in s_next
            s_full = tr(
                "can.fpke.key_learning_lf_coil_all_slots_filled",
                nrc_hex="0x7F",
                learned=1,
                ids_str="0029CC9D",
            )
            assert "0x7F" in s_full and "0029CC9D" in s_full
            s_mode = tr("can.fpke.key_learning_lf_coil_not_in_learning_mode", nrc_hex="0x7F")
            assert "0x7F" in s_mode
    finally:
        set_lang(prev_lang)
