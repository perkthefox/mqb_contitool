"""Regression tests for GitHub issue triage fixes (#169, #214, #217, #251, #255, #257, #258, #259, #260, #268, #270, #272)."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

import contitool.can.kombi as can_kombi_mod
from contitool.can import can_swap_status, workflows
from contitool.can.fpke import (
    FPKE_PROFILES,
    FpkeCanLink,
    fpke_detect_sw_profile,
    fpke_establish_level8,
    verify_fpke_self_tests,
)
from contitool.can.kombi import KOMBI_KNOWN_STAGING_ADDRS, _wait_fd11_timer_ready
from contitool.can.transport import LOADER_ERR_TIMEOUT, UdsNegativeResponse
from contitool.core.analyzer import split_cflash_or_app
from contitool.core.bcm import bcm_detect_profile, bcm_get_profile, bcm_support_info
from contitool.core.fpke import fpke_support_info
from contitool.core.frf import frf_ident_problems, read_frf
from contitool.core.kombi import get_kombi_sw_profile, is_kombi_ident, kombi_support_info
from contitool.i18n import set_lang


def test_issue_214_restore_dialog_skips_readonly_eeprom_and_opbt_without_keyerror(
    synth_cflash: bytes,
    synth_dflash: bytes,
    synth_uflash: bytes,
    tmp_path: Path,
) -> None:
    from contitool.gui.app import create_window
    from contitool.gui.dialogs.restore import RestoreDialog

    set_lang("en")
    _app, win = create_window()
    try:
        folder = tmp_path / "backup_all"
        folder.mkdir()
        (folder / "Cflash.bin").write_bytes(synth_cflash)
        (folder / "Dflash.bin").write_bytes(synth_dflash)
        (folder / "Uflash.bin").write_bytes(synth_uflash)
        (folder / "Eeprom.bin").write_bytes(b"\x5a" * 8192)
        (folder / "Opbt.bin").write_bytes(b"\xa5" * 32)

        dlg = RestoreDialog(win, str(folder))
        try:
            rejected = dlg.add_files(sorted(folder.iterdir()))
            assert "Eeprom.bin" in rejected
            assert "Opbt.bin" in rejected
            assert dlg.kinds == ["cflash", "dflash", "uflash"]
        finally:
            dlg.close()
    finally:
        win.close()


def test_issue_217_can_swap_status_retries_nrc_0x21_busy_repeat_request(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = {"3c00": 0}

    class _BusyThenReadyLink:
        def __init__(self, *_a: Any, **_kw: Any) -> None:
            pass

        def __enter__(self) -> _BusyThenReadyLink:
            return self

        def __exit__(self, *_a: Any) -> None:
            return None

        def request_uds(self, req: bytes, expected_sid: int | None = None, **_kw: Any) -> bytes:  # noqa: ARG002
            if req == b"\x10\x03":
                return b"\x50\x03\x00\x32\x01\xf4"
            if req == b"\x22\x3c\x00":
                calls["3c00"] += 1
                if calls["3c00"] <= 2:
                    raise UdsNegativeResponse(0x22, 0x21, b"\x7f\x22\x21")
                return b"\x62\x3c\x00" + bytes.fromhex("10000100ff100011004f")
            raise AssertionError(f"Unexpected UDS request: {req.hex()}")

    monkeypatch.setattr(workflows, "J533CanLink", _BusyThenReadyLink)
    monkeypatch.setattr(workflows.time, "sleep", lambda _s: None)
    res = can_swap_status("fake")
    assert calls["3c00"] == 3
    assert res["features"] == [
        {"fsid": 0x10000100, "status": 0xFF},
        {"fsid": 0x10001100, "status": 0x4F},
    ]


def test_issue_268_execute_faci_payloads_retries_loader_timeout_0300020001(monkeypatch: pytest.MonkeyPatch) -> None:
    sent_payloads: list[bytes] = []
    rx_frames = [
        SimpleNamespace(data=LOADER_ERR_TIMEOUT),
        SimpleNamespace(data=b"\x00\x00"),
    ]

    class _RetryingLoaderLink:
        LOADER_RX_ID = 0x6F1

        def send_loader_payload(self, payload: bytes, **_kw: Any) -> int:
            sent_payloads.append(payload)
            return len(payload)

        def receive_frame(self, identifier: int | None = None, timeout: float = 60.0) -> Any:  # noqa: ARG002
            return rx_frames.pop(0)

    monkeypatch.setattr(
        workflows,
        "read_memory_bytes",
        lambda _link, _addr, _sz: (1).to_bytes(4, "little") + (0).to_bytes(4, "little") + (0x01006000).to_bytes(4, "little"),
    )
    logs = workflows._execute_faci_payloads(
        _RetryingLoaderLink(),  # type: ignore[arg-type]
        [b"\x11\x22\x33\x44"],
        label="FACI Uflash Packet",
        status_words=3,
    )
    assert len(sent_payloads) == 2
    assert len(logs) == 1
    assert logs[0]["marker"] == 1
    assert logs[0]["fstatr"] == 0


def test_issue_270_frf_ident_problems_allows_override_for_cross_flashed_3q0_gateway(synth_cflash: bytes) -> None:
    from test_frf import _frf

    set_lang("en")
    app = bytes(split_cflash_or_app(synth_cflash)[1])
    frf = read_frf(_frf(app))
    # Cross-flashed 3Q0907530E (HW 524) running 3Q0907530AR SW 5504 -> soft warnings (overridable), not hard-blocked
    ecu_cross = {"F187": "3Q0907530AR", "F189": "5504", "F191": "3Q0907530E", "F1A3": "524"}
    hard, soft = frf_ident_problems(frf, ecu_cross)
    assert hard == []
    assert any("3Q0907530E" in s for s in soft)
    assert any("524" in s for s in soft)
    # Non-3Q0907530 hardware (e.g. MPC5604B 5Q0907530) remains strictly hard-blocked
    hard_5q0, _ = frf_ident_problems(frf, ecu_cross | {"F191": "5Q0907530"})
    assert any("5Q0907530" in s for s in hard_5q0) and any("524" in s for s in hard_5q0)


def test_issue_260_wait_fd11_timer_extends_for_live_600s_countdown(monkeypatch: pytest.MonkeyPatch) -> None:
    clock = {"t": 1000.0}

    def _fake_sleep(seconds: float, reporter: Any = None) -> None:  # noqa: ARG001
        clock["t"] += float(seconds)

    monkeypatch.setattr(can_kombi_mod.time, "monotonic", lambda: clock["t"])
    monkeypatch.setattr(can_kombi_mod, "_sleep_cancelable", _fake_sleep)

    class _TenMinuteTimerLink:
        def __init__(self) -> None:
            self.start = clock["t"]

        def request_uds(self, req: bytes, expected_first_byte: int | None = None, *, timeout: float = 2.0) -> bytes:  # noqa: ARG002
            assert req == b"\x2e\xfd\x11\x0e"
            rem_s = max(0.0, 540.0 - (clock["t"] - self.start))
            ticks = int(round(rem_s * 100.0))
            if ticks <= 0:
                return b"\x6e\xfd\x11\x00\x00\x00"
            return b"\x6e\xfd\x11\x01" + ticks.to_bytes(2, "big")

    link = _TenMinuteTimerLink()
    _wait_fd11_timer_ready(link, poll_interval_s=10.0)  # type: ignore[arg-type]
    assert clock["t"] - link.start >= 540.0


def test_issues_255_257_258_259_verified_kombi_units_and_5g1920895b_routing() -> None:
    ident_895 = [
        {"did": "F187", "value": "5G1920895B"},
        {"did": "F189", "value": "4191"},
        {"did": "F19E", "value": "EV_DashBoardVDDMQBAB"},
    ]
    assert is_kombi_ident(ident_895) is True
    assert kombi_support_info(ident_895)["verified"] is True
    assert get_kombi_sw_profile("4191", "5G1920895B")["ram_staging_addr"] == 0xFEDDC3E0

    for pn, sw in (
        ("5G1920958A", "6420"),
        ("5G1920840A", "6420"),
        ("5NA920850B", "0310"),
    ):
        assert kombi_support_info(f187=pn, f189=sw)["verified"] is True
    assert get_kombi_sw_profile("6420", "5G1920840A")["ram_staging_addr"] == 0xFEDD4AE8
    assert 0xFEDDC3E0 in KOMBI_KNOWN_STAGING_ADDRS
    assert 0xFEDD4AE8 in KOMBI_KNOWN_STAGING_ADDRS


def test_issues_251_272_169_fpke_4192_profile_sw_routing_and_bcm_0112() -> None:
    verify_fpke_self_tests()
    assert "4192" in FPKE_PROFILES
    p4192 = FPKE_PROFILES["4192"]
    assert p4192["saved_return"] == 0xFEDC3B78
    assert p4192["caller_return"] == 0x0009CB62
    assert fpke_detect_sw_profile(f189="4192", f187="83A920800B") == "4192"
    assert fpke_support_info(f189="4192", f187="83A920800B")["verified"] is True

    # #272 / #187 / #189 / #265: 4xxx / 5xxx / 6xxx SW revisions select matching generation profile instead of 1703
    assert fpke_detect_sw_profile(f189="4300", f187="565920790C") == "4320"
    assert fpke_detect_sw_profile(f189="4197", f187="3V0920790D") == "4193"
    assert fpke_detect_sw_profile(f189="5176", f187="3G0920320B") == "5400"
    assert fpke_detect_sw_profile(f189="6220", f187="3G0920320C") == "83a"

    # #272: 7F 23 33 on fpke_verify_level8_control produces a clear bilingual RuntimeError instead of raw UdsNegativeResponse
    from test_fpke import FakeFpkeBus

    class _Nrc33Bus(FakeFpkeBus):
        def _handle_uds(self, req: bytes) -> None:
            if req == b"\x22\xf1\x89":
                self._push_uds_reply(b"\x62\xf1\x894300")
                return
            if req == b"\x22\xf1\x87":
                self._push_uds_reply(b"\x62\xf1\x87565920790C")
                return
            if req[0] == 0x23:
                self._push_uds_reply(b"\x7f\x23\x33")
                return
            super()._handle_uds(req)

    set_lang("en")
    with FpkeCanLink("fake", bus=_Nrc33Bus()) as link:
        with pytest.raises(RuntimeError, match="565920790C.*7F 23 33"):
            fpke_establish_level8(link, frame_delay=0.0, wake_seconds=0.0, post_exploit_sleep=0.0)

    # #169: 5Q0937086AJ SW 0112 matches s_0112
    assert bcm_get_profile("5q0937086aj")["id"] == "s_0112"
    assert bcm_detect_profile(part_number="5Q0937086AJ", sw_version="0112")["id"] == "s_0112"
    assert bcm_support_info(part_number="5Q0937086AJ", sw_version="0112")["verified"] is True


def _build_issue_302_sw4192_pool() -> tuple[bytes, bytes]:
    """Return `(clean_golden_df, raw_fg_noisy_df)` matching an 83A920800B SW 4192 20-VB wrapped EEL pool."""
    import struct
    from contitool.core.fpke import (
        EEL_4192_IDS,
        EEL_MARK,
        FPKE_DFLASH_SIZE,
        eel_cs24,
        eel_faci_word_mask,
    )
    from test_fpke import build_synthetic_fpke_dflash

    seed_df = build_synthetic_fpke_dflash()
    seed_lay = {"vb": 0x800, "n_vb": 28, "base": 0, "threshold": 4, "ids": dict(EEL_4192_IDS)}
    from contitool.core.fpke import eel_read_record_any

    base_recs: dict[int, bytes] = {}
    for rid in (0x60, 0x63, 0x64, 0x66, 0x67, 0x68, 0x69, 0x6A, 0x6B, 0x6C, 0x6D):
        rec, _ = eel_read_record_any({"vb": 0x800, "n_vb": 28, "base": 0, "threshold": 4, "ids": dict(EEL_4192_IDS)}, seed_df, rid)
        base_recs[rid] = rec

    # SW 4192 EEL 0x45 (96 B): F189="4192", F1A2="001041", F19E="EV_DashBoardVDDMQBA0", F187="83A920800B", F191="83A920800B"
    r45 = bytearray(b"\xff" * EEL_4192_IDS[0x45])
    struct.pack_into("<H", r45, 0, len(r45))
    r45[2:6] = b"4192"
    r45[6:12] = b"001041"
    r45[12:33] = b"EV_DashBoardVDDMQBA0\x00"
    r45[37:49] = b"83A920800B  "
    r45[64:76] = b"83A920800B  "

    def _sized_rec(rid: int, fill: int) -> bytes:
        sz = EEL_4192_IDS[rid]
        buf = bytearray([fill] * sz)
        struct.pack_into("<H", buf, 0, sz)
        return bytes(buf)

    # Distribute records across wrapped active FIFO chain VB[27, 0..18] (EC=336 on VB 27, EC=337 on VB 0..18)
    vb_records: dict[int, list[tuple[int, bytes]]] = {
        27: [(235, _sized_rec(235, 0xEB)), (145, _sized_rec(145, 0x91)), (58, _sized_rec(58, 0x58))],
        0: [(0x45, bytes(r45)), (44, _sized_rec(44, 0x44))],
        1: [(0x63, base_recs[0x63])],
        2: [(0x64, base_recs[0x64])],
        3: [(0x6C, base_recs[0x6C]), (0x6D, base_recs[0x6D])],
        10: [(34, _sized_rec(34, 0x22)), (61, _sized_rec(61, 0x3D))],
        11: [(0x60, base_recs[0x60])],
        13: [(0x30, _sized_rec(0x30, 0x30))],
        15: [
            (0x66, base_recs[0x66]),
            (0x67, base_recs[0x67]),
            (0x68, base_recs[0x68]),
            (0x69, base_recs[0x69]),
            (0x6A, base_recs[0x6A]),
            (0x6B, base_recs[0x6B]),
        ],
    }
    chain = [27, *range(0, 19)]
    clean = bytearray(b"\xff" * FPKE_DFLASH_SIZE)
    prev_sep = 26 * 0x800 + 0x18
    for idx_in_chain, vb in enumerate(chain):
        b = vb * 0x800
        ec = 336 if vb == 27 else 337
        rwp = prev_sep if idx_in_chain > 0 else (26 * 0x800 + 0x28)
        struct.pack_into("<6I", clean, b, 0xFFFFFFFF, EEL_MARK, EEL_MARK, EEL_MARK, eel_cs24(ec), eel_cs24(rwp))
        recs = vb_records.get(vb, [(1, _sized_rec(1, (0x10 + vb) & 0xFF))])
        top = 0x7F8
        for ref_i, (rid, payload) in enumerate(recs):
            padded = payload + b"\xff" * (((len(payload) + 3) & ~3) - len(payload))
            for w_off in range(0, len(padded), 4):
                clean[b + top - w_off : b + top - w_off + 4] = padded[w_off : w_off + 4]
            drp = (rid & 0xFFFF) | ((top & 0x7FFF) << 16)
            struct.pack_into("<4I", clean, b + 0x18 + ref_i * 0x10, EEL_MARK, EEL_MARK, EEL_MARK, drp)
            top -= len(padded)
        prev_sep = b + 0x18 + len(recs) * 0x10

    # Prepared free blocks VB[19..22] and un-erased historical blocks VB[23..26] remains 0xFF/prepared
    for p_vb in (19, 20, 21, 22):
        pb = p_vb * 0x800
        struct.pack_into("<5I", clean, pb, 0xFFFFFFFF, EEL_MARK, 0xFFFFFFFF, 0xFFFFFFFF, eel_cs24(337))

    clean_bytes = bytes(clean)
    clean_mask = eel_faci_word_mask(seed_lay, clean_bytes)

    # Build raw CPU read with floating-gate noise in all unprogrammed words + ghost 0x55555555 in VB[3] I0 and I1
    noisy = bytearray(clean_bytes)
    for off in range(0, 28 * 0x800, 4):
        if not any(clean_mask[off : off + 4]):
            noisy[off : off + 4] = struct.pack("<I", 0x57555455 ^ ((off * 0x45D9F3B) & 0x0A0A0B0A))
    b3 = 3 * 0x800
    struct.pack_into("<I", noisy, b3, EEL_MARK)
    struct.pack_into("<I", noisy, b3 + 0x7FC, EEL_MARK)
    # Also place ghost 0x55555555 at prepared VB[19] A0 without valid RWP link
    struct.pack_into("<I", noisy, 19 * 0x800 + 8, EEL_MARK)
    return clean_bytes, bytes(noisy)


def _make_sw4192_cflash_idl_table() -> dict[int, bytes]:
    """Build live CodeFlash FDL/EEL descriptor + ID-L table slices at `0x19F150` for SW 4192."""
    import struct
    from contitool.core.fpke import EEL_4192_IDS, FDL_POOL_MAGIC_120MHZ, FPKE_CFLASH_ADDR

    idl_off = 0x19EA00
    items = sorted(EEL_4192_IDS.items())
    idl_bytes = b"".join(struct.pack("<HH", k, v) for k, v in items)
    desc = struct.pack("<HHIIHHI", 32, 4, idl_off, 0xFEDF0000, len(items), 0, 0)[:0x10] + FDL_POOL_MAGIC_120MHZ
    assert len(desc) == 0x18
    return {
        FPKE_CFLASH_ADDR + 0x19F150: desc,
        FPKE_CFLASH_ADDR + idl_off: idl_bytes,
    }


def test_issue_302_sw4192_eel_layout_ghost_i0_i1_chain_and_smart_donor_write(tmp_path: Path) -> None:
    from contitool.can.fpke import FPKE_CF_CH9_ID, can_fpke_write_dflash, close_active_fpke_link
    from contitool.core.fpke import (
        EEL_4192_IDS,
        FPKE_CFLASH_ADDR,
        analyze_fpke_dflash,
        eel_faci_word_mask,
        eel_parse_pool,
        extract_fpke_immo_passport,
        fpke_eel_layout,
        fpke_extract_dflash_ident,
        normalize_fpke_dflash_for_faci,
        transfer_fpke_donor_to_target,
    )
    from test_fpke import FakeFpkeBus, build_synthetic_fpke_dflash

    golden_df, noisy_df = _build_issue_302_sw4192_pool()

    # 1. Self-adapting EEL layout & FACI word mask heal ghost I0+I1 in VB[3] with 0 byte diffs
    lay = fpke_eel_layout(None, noisy_df)
    assert lay["ids"] == EEL_4192_IDS
    healed_df, healed_mask = normalize_fpke_dflash_for_faci(noisy_df)
    assert healed_df == golden_df
    blocks, latest = eel_parse_pool(lay, healed_df, healed_mask)
    active_vbs = {b["vb"] for b in blocks if b["state"] == "active"}
    assert active_vbs == {27, *range(0, 19)}
    assert 13 in active_vbs and 15 in active_vbs
    assert latest[0x30][0] == 13
    assert fpke_extract_dflash_ident(golden_df) == {
        "f189": "4192",
        "f1a2": "001041",
        "f19e": "EV_DashBoardVDDMQBA0",
        "f187": "83A920800B",
        "f191": "83A920800B",
    }

    # 2. Transfer donor Immo + Keys + Odometer + CP onto SW 4192 target and run CAN smart write
    from contitool.core.fpke import apply_fpke_dflash_edits

    donor_df = apply_fpke_dflash_edits(
        build_synthetic_fpke_dflash(),
        vin="DONORVIN000012345",
        odometer_km=91_826,
    )
    donor_passport = extract_fpke_immo_passport(donor_df)
    cand_df, _plan = transfer_fpke_donor_to_target(
        donor_passport,
        golden_df,
        copy_odometer=True,
        copy_cp=True,
    )

    cflash_slices = _make_sw4192_cflash_idl_table()

    class _Sw4192Bus(FakeFpkeBus):
        def __init__(self) -> None:
            super().__init__(sw_profile="4192")
            self.ident_map[0xF187] = b"83A920800B "
            self.ident_map[0xF191] = b"83A920800B "
            self.ident_map[0xF189] = b"4192"
            self.ident_map[0xF19E] = b"EV_DashBoardVDDMQBA0"
            self.dflash = noisy_df
            self.faci_mask = eel_faci_word_mask(lay, golden_df)

        def _read_region_slice(self, addr: int, size: int) -> bytes:
            for base_addr, blob in cflash_slices.items():
                if base_addr <= addr and addr + size <= base_addr + len(blob):
                    rel = addr - base_addr
                    return blob[rel : rel + size]
            if FPKE_CFLASH_ADDR <= addr < FPKE_CFLASH_ADDR + 0x200000 and addr != FPKE_CFLASH_ADDR:
                return b"\xff" * size
            return super()._read_region_slice(addr, size)

        def send(self, msg: Any, timeout: float | None = None) -> None:
            if msg.is_extended_id and msg.arbitration_id == FPKE_CF_CH9_ID and bytes(msg.data)[:1] == b"\x21":
                expected_frames = int(self.prof["pointer_frame"]) + 1
                if self._stream_idx != expected_frames or not self.forged_ptr_seen:
                    import can

                    self.rx.append(
                        can.Message(
                            arbitration_id=0x1BFCA2EE,
                            data=bytes.fromhex("14efffffffffffff"),
                            is_extended_id=True,
                        )
                    )
                    return
            super().send(msg, timeout=timeout)

    close_active_fpke_link()
    bus = _Sw4192Bus()
    try:
        sdir = tmp_path / "sw4192_write"
        res = can_fpke_write_dflash(
            "fake",
            cand_df,
            base_dflash=golden_df,
            session_dir=sdir,
            frame_delay=0.0,
            wake_seconds=0.0,
            keep_open=False,
            bus=bus,
        )
        # Dflash_before.bin is hardware-blank-checked (0 floating-gate noise bytes!)
        assert (sdir / "Dflash_before.bin").read_bytes() == golden_df
        assert res["blocks_erased"] == 0
        # VB[13] coding record (0x30) is completely untouched and new records appended cleanly after VB[18]
        after_clean, _ = normalize_fpke_dflash_for_faci(bus.dflash)
        assert after_clean[13 * 0x800 : 14 * 0x800] == golden_df[13 * 0x800 : 14 * 0x800]
        after_info = analyze_fpke_dflash(after_clean)
        assert after_info["metadata"]["odometer_km"] == 91_826
        assert after_info["metadata"]["vin"] == "DONORVIN000012345"
    finally:
        close_active_fpke_link()


def test_issue_302_wiped_ident_cluster_can_recovery_from_backup_and_gui(tmp_path: Path) -> None:
    from contitool.can.fpke import (
        FPKE_CF_CH9_ID,
        can_fpke_full_read,
        can_fpke_write_dflash,
        close_active_fpke_link,
        fpke_infer_backup_sw_profile,
    )
    from contitool.core.fpke import EEL_4192_IDS, eel_faci_word_mask, fpke_eel_layout, normalize_fpke_dflash_for_faci
    from test_fpke import FakeFpkeBus, build_synthetic_extra_area

    set_lang("en")
    golden_df, _ = _build_issue_302_sw4192_pool()
    lay = fpke_eel_layout(None, golden_df)
    assert lay["ids"] == EEL_4192_IDS

    # Simulate damaged DataFlash after partial VB erase (VB[0..3, 11..18, 27] erased -> EEL 0x45 & 0x63 wiped)
    wiped_df = bytearray(golden_df)
    for erased_vb in (27, *range(0, 4), *range(11, 19)):
        wiped_df[erased_vb * 0x800 : (erased_vb + 1) * 0x800] = b"\xff" * 0x800
    wiped_bytes = bytes(wiped_df)
    cflash_slices = _make_sw4192_cflash_idl_table()

    class _WipedSw4192Bus(FakeFpkeBus):
        def __init__(self) -> None:
            super().__init__(sw_profile="4192")
            # F187 & F189 are missing because EEL 0x45 was erased; only hardware PN F191 remains
            del self.ident_map[0xF189]
            del self.ident_map[0xF187]
            self.ident_map[0xF191] = b"83A920800B "
            self.dflash = wiped_bytes
            self.faci_mask = eel_faci_word_mask(lay, wiped_bytes)

        def _read_region_slice(self, addr: int, size: int) -> bytes:
            for base_addr, blob in cflash_slices.items():
                if base_addr <= addr and addr + size <= base_addr + len(blob):
                    rel = addr - base_addr
                    return blob[rel : rel + size]
            return super()._read_region_slice(addr, size)

        def send(self, msg: Any, timeout: float | None = None) -> None:
            if msg.is_extended_id and msg.arbitration_id == FPKE_CF_CH9_ID and bytes(msg.data)[:1] == b"\x21":
                expected_frames = int(self.prof["pointer_frame"]) + 1
                if self._stream_idx != expected_frames or not self.forged_ptr_seen:
                    import can

                    self.rx.append(
                        can.Message(
                            arbitration_id=0x1BFCA2EE,
                            data=bytes.fromhex("14efffffffffffff"),
                            is_extended_id=True,
                        )
                    )
                    return
            super().send(msg, timeout=timeout)

    # Prepare saved user backup folder
    bak_dir = tmp_path / "initial_backup"
    bak_dir.mkdir()
    bak_dflash_path = bak_dir / "Dflash.bin"
    bak_dflash_path.write_bytes(golden_df)
    assert fpke_infer_backup_sw_profile(bak_dflash_path) == "4192"

    close_active_fpke_link()
    try:
        # 1. Reading an ident-wiped cluster with no backup auto-probes profiles and recovers access on 4192
        bus_read = _WipedSw4192Bus()
        read_res = can_fpke_full_read(
            "fake",
            session_dir=tmp_path / "probe_read",
            frame_delay=0.0,
            wake_seconds=0.0,
            keep_open=False,
            bus=bus_read,
        )
        assert (Path(read_res["session_dir"]) / "Dflash.bin").read_bytes() == wiped_bytes

        # 2. Foreign ExtraArea.bin IDCODE in backup folder is refused when live FD11 is wiped
        foreign_extra = bytearray(build_synthetic_extra_area())
        foreign_extra[0x50:0x60] = b"\xee" * 16
        (bak_dir / "ExtraArea.bin").write_bytes(bytes(foreign_extra))
        bus_foreign = _WipedSw4192Bus()
        with pytest.raises(RuntimeError, match="IDCODE"):
            can_fpke_write_dflash(
                "fake",
                bak_dflash_path,
                full_rewrite=True,
                session_dir=tmp_path / "foreign_reject",
                frame_delay=0.0,
                wake_seconds=0.0,
                keep_open=False,
                bus=bus_foreign,
            )

        # 3. Matching ExtraArea.bin restores all 20 active VBs on the first attempt using inferred SW 4192
        (bak_dir / "ExtraArea.bin").write_bytes(build_synthetic_extra_area())
        bus_rec = _WipedSw4192Bus()
        rec_res = can_fpke_write_dflash(
            "fake",
            bak_dflash_path,
            full_rewrite=True,
            session_dir=tmp_path / "recover_ok",
            frame_delay=0.0,
            wake_seconds=0.0,
            keep_open=False,
            bus=bus_rec,
        )
        assert rec_res["blocks_written"] > 0
        restored_clean, _ = normalize_fpke_dflash_for_faci(bus_rec.dflash)
        assert restored_clean == golden_df
    finally:
        close_active_fpke_link()

    # 4. Headless GUI recovery banner & profile selector appear when live DID F189 is missing
    from PySide6.QtWidgets import QComboBox
    from contitool.gui.app import create_window

    _app, win = create_window()
    try:
        win.fpke_screen.open_from_ident({"ident": [{"did": "F191", "value": "83A920800B"}]})
        cmb = win.fpke_screen.findChild(QComboBox, "RecProfileCombo")
        assert cmb is not None
        idx_4192 = cmb.findData("4192")
        assert idx_4192 > 0
        cmb.setCurrentIndex(idx_4192)
        assert win.fpke_screen._recovery_sw_profile == "4192"
    finally:
        win.close()
