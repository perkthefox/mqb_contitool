"""Regression tests for v2.3.0-rc49: Issues #409, #407, #406, #405, #403, #402, #401, #400, and #276."""

from __future__ import annotations

import contextlib
import os
import struct
from pathlib import Path
from typing import Any

import can
import pytest

from contitool.i18n import get_lang, set_lang, tr
from contitool.progress import OperationReporter

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")


def _capture_reporter() -> tuple[OperationReporter, list[tuple[str, str]]]:
    events: list[tuple[str, str]] = []
    rep = OperationReporter(on_log=lambda entry: events.append((entry.level, entry.message)))
    return rep, events


def test_issue_406_windows_gs_usb_libusb_backend_priming(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Issue #406: `ensure_libusb_backend()` locates bundled `libusb-1.0.dll` and primes `usb.backend.libusb1`."""
    import usb.backend.libusb1 as libusb1

    from contitool.can import ports

    fake_meipass = tmp_path / "_internal"
    fake_meipass.mkdir(parents=True)
    fake_dll = fake_meipass / "libusb-1.0.dll"
    fake_dll.write_bytes(b"MZ-fake-libusb")

    monkeypatch.setattr(ports.sys, "_MEIPASS", str(fake_meipass), raising=False)
    assert ports.find_bundled_libusb_path() == fake_dll

    sentinel_backend = object()
    added_dirs: list[str] = []
    calls: list[Any] = []

    def _fake_get_backend(find_library: Any = None) -> object | None:
        calls.append(find_library)
        if find_library is None:
            return None
        resolved = find_library("libusb-1.0")
        assert resolved == str(fake_dll)
        return sentinel_backend

    class _DummyHandle:
        def close(self) -> None:
            pass

    monkeypatch.setattr(libusb1, "get_backend", _fake_get_backend)
    monkeypatch.setattr(ports.os, "add_dll_directory", lambda d: (added_dirs.append(d), _DummyHandle())[1], raising=False)

    got = ports.ensure_libusb_backend()
    assert got is sentinel_backend
    assert str(fake_meipass) in added_dirs
    assert len(calls) == 2 and calls[0] is None and callable(calls[1])


def test_issues_407_409_fpke_0620_0640_scratch_buffers_and_verified_support(tmp_path: Path) -> None:
    """Issues #407 & #409: `17A920790 SW 0620` & `17A920890 SW 0640` avoid `.bss` `0xFEDF3A00..0xFEDF3A21` and pass native reads."""
    from contitool.can.fpke import (
        FPKE_PROFILES,
        can_fpke_full_read,
        close_active_fpke_link,
        fpke_detect_sw_profile,
    )
    from contitool.core.fpke import fpke_support_info
    from test_fpke import FakeFpkeBus

    prof = FPKE_PROFILES["0640"]
    assert prof["applet_entry"] == 0xFEDF3A80
    assert prof["source_param"] == 0xFEDF3B80
    assert prof["result_addr"] == 0xFEDF3C80
    assert prof["marker_addr"] == 0xFEDF3D80
    assert prof["saved_mpua3_addr"] == 0xFEDF3D90
    assert prof["result_addr"] + 0x100 == prof["marker_addr"]
    assert prof["saved_mpua3_addr"] + 0x10 <= 0xFEDF3E00
    assert prof["saved_mpua3_addr"] + 0x10 <= prof["ram_eel69_addr"]

    assert fpke_detect_sw_profile(f189="0640", f187="17A920890") == "0640"
    assert fpke_detect_sw_profile(f189="0620", f187="17A920790") == "0640"
    assert fpke_support_info(f187="17A920890", f189="0640")["verified"] is True
    assert fpke_support_info(f187="17A920890A", f189="0640")["verified"] is True
    assert fpke_support_info(f187="17A920790", f189="0620")["verified"] is True

    class _CyclicBss17AFpkeBus(FakeFpkeBus):
        """Simulates VW `17A` cyclic background task writing status bytes at `0xFEDF3A00..0xFEDF3A21`."""

        def __init__(self) -> None:
            super().__init__(sw_profile="0640")
            self.ident_map[0xF187] = b"17A920890   "
            self.ident_map[0xF191] = b"17A920890   "
            self.ident_map[0xF189] = b"0640"
            self._tick = 0

        def _handle_uds(self, req: bytes) -> None:
            self._tick += 1
            # Every UDS request mutates 0xFEDF3A00..0xFEDF3A21 just like the live 17A background task
            off_3a00 = 0xFEDF3A00 - 0xFEDC0000
            for delta in (0, 1, 16, 17, 32, 33):
                self.ram[off_3a00 + delta] = (self._tick + delta) & 0xFF
            super()._handle_uds(req)

    close_active_fpke_link()
    bus = _CyclicBss17AFpkeBus()
    res = can_fpke_full_read(
        "fake",
        session_dir=tmp_path / "fpke_17a_0640",
        frame_delay=0.0,
        wake_seconds=0.0,
        read_uflash=True,
        read_bflash=True,
        read_cflash=False,
        blank_check_dflash=True,
        keep_open=False,
        bus=bus,
    )
    close_active_fpke_link()
    assert res["officially_supported"] is True
    assert res["idauth"]["accepted"] is True
    assert res["dflash"]["blank_checked"] is True
    assert (tmp_path / "fpke_17a_0640" / "ExtraArea.bin").is_file()
    assert (tmp_path / "fpke_17a_0640" / "Uflash.bin").stat().st_size == 32 * 1024
    assert (tmp_path / "fpke_17a_0640" / "Bflash.bin").stat().st_size == 96 * 1024


def test_issue_405_mrr_stuck_in_fblv_bootloader_detection_and_0902_locale() -> None:
    """Issue #405: detect `13 ACC` radar stuck in `FBLv` bootloader mode without a running application."""
    from contitool.can.mrr import MRR_UDS_RX_ID, MRR_UDS_TX_ID, MrrCanLink

    class _FblvStuckRadarBus:
        def __init__(self, *, sw: str = "X720", asam: str = "EV_ACCBOSCHVW416") -> None:
            self.sw = sw
            self.asam = asam
            self.rx_queue: list[can.Message] = []

        def recv(self, timeout: float | None = None) -> can.Message | None:
            return self.rx_queue.pop(0) if self.rx_queue else None

        def _reply(self, payload: bytes) -> None:
            if len(payload) <= 7:
                raw = bytes([len(payload)]) + payload + b"\x55" * (7 - len(payload))
                self.rx_queue.append(can.Message(arbitration_id=MRR_UDS_RX_ID, data=raw, is_extended_id=False))
                return
            ff = bytes([0x10, len(payload)]) + payload[:6]
            self.rx_queue.append(can.Message(arbitration_id=MRR_UDS_RX_ID, data=ff, is_extended_id=False))
            seq = 1
            for off in range(6, len(payload), 7):
                chunk = payload[off : off + 7]
                cf = bytes([0x20 | seq]) + chunk + b"\x55" * (7 - len(chunk))
                self.rx_queue.append(can.Message(arbitration_id=MRR_UDS_RX_ID, data=cf, is_extended_id=False))
                seq += 1

        def send(self, msg: can.Message, timeout: float | None = None) -> None:
            if msg.arbitration_id != MRR_UDS_TX_ID:
                return
            data = bytes(msg.data)
            if (data[0] >> 4) == 3:
                return
            pdu = data[1 : 1 + (data[0] & 0x0F)]
            if pdu in (b"\x10\x01", b"\x10\x02", b"\x10\x03"):
                self._reply(bytes([0x50, pdu[1], 0x00, 0x32, 0x01, 0xF4]))
            elif pdu == b"\x10\x4f":
                self._reply(b"\x7f\x10\x12")
            elif pdu == b"\x27\x03":
                self._reply(b"\x7f\x27\x7f")
            elif pdu == b"\x22\xf1\x87":
                self._reply(b"\x62\xf1\x875Q0907572M")
            elif pdu == b"\x22\xf1\x89":
                self._reply(b"\x62\xf1\x89" + self.sw.encode("ascii"))
            elif pdu == b"\x22\xf1\x9e":
                self._reply(b"\x62\xf1\x9e" + self.asam.encode("ascii"))
            elif pdu[:1] == b"\x22":
                self._reply(b"\x7f\x22\x31")
            elif pdu[:1] == b"\x2e":
                self._reply(b"\x7f\x2e\x31")

    orig = get_lang()
    try:
        for lang in ("en", "ru"):
            set_lang(lang)
            assert "EV_ACCMRRBoschVW372" not in tr("can.mrr.13_acc_radar_rejected_did_0x0902_write")
            for sw_ver in ("X720", "0620"):
                with MrrCanLink("fake", bus=_FblvStuckRadarBus(sw=sw_ver)) as link:
                    with pytest.raises(RuntimeError) as exc_info:
                        link.enable_xcp_gate_uds()
                    assert "FBLv" in str(exc_info.value)
                    assert "FRF" in str(exc_info.value)
    finally:
        set_lang(orig)


def test_issue_403_kombi_dem_dtc_eel_slot_mutation_warns_instead_of_aborting(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Issue #403: live bench `Dem` DTC mutation on 12-byte EEL slots `0x0047..0x005E` logs a warning and completes `11 02` reset."""
    import contitool.can.kombi as can_kombi_mod
    from contitool.can.kombi import KOMBI_DEM_DTC_EEL_IDS, can_kombi_write_dflash
    from contitool.core.kombi import apply_kombi_dflash_edits, build_kombi_eel_dflash, eel_append_records, kombi_eel_layout
    from test_kombi import _build_synthetic_kombi_records, _FakeKombiCanLink

    assert KOMBI_DEM_DTC_EEL_IDS == frozenset(range(0x0047, 0x005F))

    recs = _build_synthetic_kombi_records(odometer_km=1000)
    recs[0x004F] = struct.pack("<H", 12) + bytes.fromhex("112233445566778899aa")
    link = _FakeKombiCanLink(recs)

    orig_read_all = can_kombi_mod.kombi_read_all_eel_in_session
    read_calls = 0

    def _read_all_with_bench_dem_relatch(lk: Any, **kw: Any) -> Any:
        nonlocal read_calls
        read_calls += 1
        if read_calls >= 2:
            # Simulate `Dem` re-latching an active bench bus-timeout DTC in 12-byte slot 0x004F before Step 4 readback
            lk.records[0x004F] = struct.pack("<H", 12) + bytes.fromhex("ff00aa55001122334455")
        return orig_read_all(lk, **kw)

    @contextlib.contextmanager
    def _fake_session(*_a: Any, **_kw: Any) -> Any:
        yield link

    monkeypatch.setattr(can_kombi_mod, "_managed_kombi_session", _fake_session)
    monkeypatch.setattr(can_kombi_mod, "kombi_read_all_eel_in_session", _read_all_with_bench_dem_relatch)

    base_df = build_kombi_eel_dflash(recs)
    lay = kombi_eel_layout(base_df)
    cand_df = apply_kombi_dflash_edits(base_df, vin="WVWZZZAUZJW123456")
    cand_df = eel_append_records(
        cand_df,
        {0x004F: struct.pack("<H", 12) + bytes.fromhex("00000000000000000000")},
        layout=lay,
    )

    rep, logs = _capture_reporter()
    res = can_kombi_write_dflash(
        "MOCK",
        cand_df,
        base_dflash=None,
        session_dir=tmp_path / "kombi_403",
        wake_seconds=0.0,
        reset_after=True,
        reporter=rep,
    )
    assert res["ok"] is True
    assert "0x4F" in res["written_eel_ids"]
    assert res["reset"] is not None
    assert any(lvl.upper().startswith("WARN") and "0x4F" in msg for lvl, msg in logs)


def test_issues_400_401_coil_poll_kl15_off_nrc22_diagnostic() -> None:
    """Issues #400 & #401: when `02ED` shows learned keys > 0 and `02E5..` return `NRC 0x22`, report `KL15 OFF` clearly."""
    from contitool.can.fpke import FpkeCanLink, fpke_coil_poll_transponder
    from contitool.coil_state import validate_additive_source

    class _Kl15OffClusterBus:
        def __init__(self) -> None:
            self.rx: list[can.Message] = []

        def recv(self, timeout: float | None = None) -> can.Message | None:
            return self.rx.pop(0) if self.rx else None

        def _reply_uds(self, payload: bytes) -> None:
            if len(payload) <= 7:
                self.rx.append(
                    can.Message(
                        arbitration_id=0x77E,
                        data=bytes([len(payload)]) + payload + b"\x55" * (7 - len(payload)),
                        is_extended_id=False,
                    )
                )
                return
            self.rx.append(
                can.Message(
                    arbitration_id=0x77E,
                    data=bytes([0x10, len(payload)]) + payload[:6],
                    is_extended_id=False,
                )
            )
            seq = 1
            for off in range(6, len(payload), 7):
                chunk = payload[off : off + 7]
                self.rx.append(
                    can.Message(
                        arbitration_id=0x77E,
                        data=bytes([0x20 | seq]) + chunk + b"\x55" * (7 - len(chunk)),
                        is_extended_id=False,
                    )
                )
                seq += 1

        def send(self, msg: can.Message, timeout: float | None = None) -> None:
            if msg.arbitration_id != 0x714:
                return
            raw = bytes(msg.data)
            if (raw[0] >> 4) == 3:
                return
            pdu = raw[1 : 1 + (raw[0] & 0x0F)]
            if pdu == b"\x10\x03":
                self._reply_uds(b"\x50\x03\x00\x32\x01\xf4")
            elif pdu == b"\x22\x02\xed":
                # life_state=2, id_cnt=1, brand=3, pc=0x6A, learned=2, rem=0, rem2=0, 0, cfg=1, 0
                self._reply_uds(b"\x62\x02\xed" + bytes([2, 1, 3, 0x6A, 2, 0, 0, 0, 1, 0]))
            elif pdu == b"\x22\x02\xef":
                self._reply_uds(b"\x62\x02\xef" + bytes(6))
            elif pdu == b"\x22\x02\xe0":
                self._reply_uds(b"\x62\x02\xe0\x11\x22\x33\x44")
            elif pdu == b"\x22\x02\xee":
                self._reply_uds(b"\x7f\x22\x22")
            elif pdu in (b"\x22\x02\xe4", b"\x22\x02\xe5", b"\x22\x02\xe6"):
                self._reply_uds(b"\x7f\x22\x22")

    orig = get_lang()
    try:
        set_lang("ru")
        with FpkeCanLink("fake", bus=_Kl15OffClusterBus()) as link:
            poll = fpke_coil_poll_transponder(link)
        assert poll["key_ids_kl15_off"] is True
        assert "0x3C0" in poll["summary"]
        r67_payload = (
            bytes.fromhex("4433221188776655")
            + b"\xff" * 24
            + bytes([2, 0x22, 0, 0, 0])
        )
        with pytest.raises(RuntimeError) as exc_info:
            validate_additive_source(poll, r67_payload, None)
        assert "0x3C0" in str(exc_info.value) and "02E5" in str(exc_info.value)
    finally:
        set_lang(orig)


def test_issue_402_elv_02ee_post_reset_refresh_and_gui_recovered_k5_preservation() -> None:
    """Issue #402 + user report: `_verify_live_02f9` refreshes stale `02EE` after `11 02`, and `ElvScreen` retains recovered `K_5` for Virginize."""
    from PySide6.QtWidgets import QApplication

    from contitool.can.ecus import _build_slave_ecu, get_ecu_spec
    from contitool.can.elv import ELV_UDS_RX_ID, ELV_UDS_TX_ID, ElvCanLink, _verify_live_02f9
    from contitool.core.elv import elv_compute_02f9_mac
    from contitool.gui.connection import CanConnection
    from contitool.gui.screens.elv import ElvScreen
    from contitool.gui.worker import OperationRunner

    app = QApplication.instance() or QApplication([])
    assert app is not None

    # 1. `_verify_live_02f9` retries with fresh `02ED`/`02EE` when pre-reset cached `02EE` changed across `11 02`
    k5 = bytes.fromhex("0123456789abcdef0123456789abcdef")
    fazit = b"MD1-00101.01.1800010001"
    vin = b"WVWZZZAUZJW111222"
    did_02ed = bytes([0x02, 0x03, 0x05, 0x6A, 0, 0, 0, 0, 0, 0])
    stale_02ee = bytes([0x01, 0xC0, 0, 0, 0, 0, 0, 0, 0, 0])
    fresh_02ee = bytes([0x00, 0xC0, 0, 0, 0, 0, 0, 0, 0, 0])
    c_diag = bytes.fromhex("0000002a")
    live_mac = elv_compute_02f9_mac(
        k5,
        fazit=fazit,
        vin=vin,
        did_02ed=did_02ed,
        did_02ee=fresh_02ee,
        c_diag=c_diag,
    )

    class _PostResetElvBus:
        def __init__(self) -> None:
            self.rx: list[can.Message] = []

        def recv(self, timeout: float | None = None) -> can.Message | None:
            return self.rx.pop(0) if self.rx else None

        def _reply(self, payload: bytes) -> None:
            if len(payload) <= 7:
                self.rx.append(
                    can.Message(
                        arbitration_id=ELV_UDS_RX_ID,
                        data=bytes([len(payload)]) + payload + b"\x55" * (7 - len(payload)),
                        is_extended_id=False,
                    )
                )
                return
            self.rx.append(
                can.Message(
                    arbitration_id=ELV_UDS_RX_ID,
                    data=bytes([0x10, len(payload)]) + payload[:6],
                    is_extended_id=False,
                )
            )
            seq = 1
            for off in range(6, len(payload), 7):
                chunk = payload[off : off + 7]
                self.rx.append(
                    can.Message(
                        arbitration_id=ELV_UDS_RX_ID,
                        data=bytes([0x20 | seq]) + chunk + b"\x55" * (7 - len(chunk)),
                        is_extended_id=False,
                    )
                )
                seq += 1

        def send(self, msg: can.Message, timeout: float | None = None) -> None:
            if msg.arbitration_id != ELV_UDS_TX_ID:
                return
            raw = bytes(msg.data)
            if (raw[0] >> 4) == 3:
                return
            pdu = raw[1 : 1 + (raw[0] & 0x0F)]
            if pdu == b"\x22\x02\xe0":
                self._reply(b"\x62\x02\xe0" + c_diag)
            elif pdu == b"\x22\x02\xf9":
                self._reply(b"\x62\x02\xf9" + live_mac)
            elif pdu == b"\x22\x02\xed":
                self._reply(b"\x62\x02\xed" + did_02ed)
            elif pdu == b"\x22\x02\xee":
                self._reply(b"\x62\x02\xee" + fresh_02ee)

    raw_dids = {0xF17C: fazit, 0xF190: vin, 0x02ED: did_02ed, 0x02EE: stale_02ee}
    with ElvCanLink("fake", bus=_PostResetElvBus()) as elv_link:
        chk = _verify_live_02f9(elv_link, k5, {}, raw_dids)
    assert chk["verified"] is True and chk["match"] is True
    assert raw_dids[0x02EE] == fresh_02ee

    # 2. `ElvScreen` preserves `22 02F9`-recovered `K_5` both before `open_from_discovered` and across re-reads of the same ELV!
    conn = CanConnection()
    runner = OperationRunner()
    scr = ElvScreen(conn, runner)
    try:
        k5_hex = k5.hex().upper()
        pp = {"part_number": "3Q0905861B", "fazit": "MD1-00101.01.1800010001", "vin": "WVWZZZAUZJW111222"}

        # Recover K_5 in Sync Calculator BEFORE opening 2B ELV from Bus Scan
        assert scr.set_recovered_k5(k5_hex, source="02f9", passport=pp) is True
        disc = _build_slave_ecu(
            get_ecu_spec("elv"),
            [
                {"did": "F187", "value": "3Q0905861B", "label_ru": "F187", "label_en": "F187"},
                {"did": "F189", "value": "0020", "label_ru": "F189", "label_en": "F189"},
                {"did": "F17C", "value": "MD1-00101.01.1800010001", "label_ru": "F17C", "label_en": "F17C"},
                {"did": "F190", "value": "WVWZZZAUZJW111222", "label_ru": "F190", "label_en": "F190"},
            ],
            via_gateway=False,
            gateway_bridge_capable=False,
            interface="slcan",
            bus_injected=False,
            in_fbl=False,
        )
        scr.open_from_discovered(disc)
        assert scr.current_k5_hex == k5_hex
        assert scr._resolve_current_k5() == k5_hex

        # Re-reading 64 KB DataFlash with custom seed10 (CRC failed, slightly changed raw bytes) must NOT wipe recovered K_5!
        scr.open_from_read_result(
            {
                "variant": "spc560d",
                "passport": dict(pp, sw_version="0020", asam_odx="EV_ELVMarqMQBA0"),
                "status": {"mode": 2, "power_class": 0x6A, "power_class_hex": "0x6A"},
                "dflash_bytes": b"\xff" * 65536,
                "dflash_analysis": {"sha256": "00" * 32, "used_blocks": [0], "blocks": [0, 1, 2, 3], "all_blank": False},
                "dflash_parsed": {
                    "variant": "spc560d",
                    "format": "spc560d_raw64k",
                    "crc_valid_count": 36,
                    "crc_total_count": 46,
                    "all_crc_ok": False,
                    "encrypted_crc_valid_count": 0,
                    "encrypted_crc_total_count": 10,
                    "encrypted_crc_ok": False,
                    "block34": {"crc_ok": False, "slot_a_hex": ""},
                    "block04": {"crc_ok": False, "idp_hex": ""},
                    "block02": {"crc_ok": False},
                    "block31": {"crc_ok": True},
                    "identity": dict(pp),
                    "records": [],
                },
                "verify_02f9": {"verified": False, "match": False, "skipped_reason": "block34_crc_failed"},
            }
        )
        assert scr.current_k5_hex == k5_hex
        assert scr._resolve_current_k5() == k5_hex
    finally:
        scr.deleteLater()


def test_issue_276_immo_status_config_ground_truth_edit_roundtrip_gui_sync_and_5g1920891b(tmp_path: Path) -> None:
    """Issue #276 + screenshot: `5G1920891B` SL 7 support + editable `Status` (5 B) and `Config` (6 B) fields with live GUI sync."""
    from PySide6.QtWidgets import QApplication

    from contitool.core.fpke import (
        analyze_fpke_dflash,
        apply_fpke_dflash_edits,
        parse_mqb_immo_bin,
        summarize_fpke_dflash_changes,
    )
    from contitool.core.kombi import (
        analyze_kombi_dflash,
        apply_kombi_dflash_edits,
        build_kombi_eel_dflash,
        kombi_support_info,
        summarize_kombi_dflash_changes,
    )
    from contitool.gui.connection import CanConnection
    from contitool.gui.screens.kombi import KombiScreen
    from contitool.gui.worker import OperationRunner
    from test_fpke import build_synthetic_fpke_dflash
    from test_kombi import _build_synthetic_kombi_records

    app = QApplication.instance() or QApplication([])
    assert app is not None

    # 1. `5G1920891B SW 4191` officially verified in SL 7 Kombi
    assert kombi_support_info(f187="5G1920891B", f189="4191")["verified"] is True
    assert kombi_support_info(f187="5G1920891A", f189="3195")["verified"] is True
    assert kombi_support_info(f187="5G1920891", f189="3195")["verified"] is True

    # 2. Exact VVDI2 / MQB-IMMO.bin 189-byte ground-truth decoding for both Pair 1 (#276) and Pair 2 (#337)
    for exp_status, exp_cfg, pc, p_mask, kt_raw, n_keys in (
        ("1404056A32", "010302220300", 0x6A, 0x01, 0x80, 2),
        ("1404056F32", "230302330300", 0x6F, 0x23, 0x80, 3),
    ):
        r68 = bytearray(b"\xff" * 128)
        struct.pack_into("<H", r68, 0, 128)
        r68[0x02] = 0x05
        r68[0x03] = 0x04
        r68[0x04] = 0x14
        r68[0x05] = 0x32
        r68[0x16] = 0x03
        r68[0x17:0x28] = b"WVWZZZAUZJW123456"
        r68[0x28:0x38] = bytes.fromhex("00112233445566778899aabbccddeeff")
        r68[0x40] = pc
        r68[0x41] = p_mask
        r68[0x42] = 0x03
        r68[0x44] = 0x00
        r68[0x4B] = 0x01
        r68[0x4C] = 0x01
        r68[0x4D] = kt_raw

        r67 = bytearray(b"\xff" * 39)
        struct.pack_into("<H", r67, 0, 39)
        for k in range(n_keys):
            struct.pack_into("<I", r67, 2 + k * 4, 0x11223300 + k)
        r67[0x22] = n_keys
        r67[0x23] = 0x20 | n_keys
        r67[0x24:0x27] = b"\x00\x00\x00"

        r66 = bytearray(b"\xff" * 22)
        struct.pack_into("<H", r66, 0, 22)
        r66[0x02:0x06] = bytes.fromhex("a1b2c3d4")
        r66[0x10:0x12] = b"\x00\x00"

        parsed_immo = parse_mqb_immo_bin(bytes(r68) + bytes(r67) + bytes(r66))
        assert parsed_immo["immo_config"]["status_5b"] == exp_status
        assert parsed_immo["immo_config"]["config_6b"] == exp_cfg

    # 3. `apply_fpke_dflash_edits` and `apply_kombi_dflash_edits` round-trip `status_hex` and `config_hex`
    fpke_df = build_synthetic_fpke_dflash()
    fpke_edited = apply_fpke_dflash_edits(
        fpke_df,
        status_hex="1404057632",
        config_hex="230302340100",
    )
    fpke_info = analyze_fpke_dflash(fpke_edited)
    assert fpke_info["immo_config"]["status_5b"] == "1404057632"
    assert fpke_info["immo_config"]["power_class"] == 0x76
    assert fpke_info["immo_config"]["config_6b"] == "230302340100"
    assert fpke_info["immo_config"]["brand_id"] == 0x01
    assert fpke_info["immo_config"]["key_over_can"] is True
    assert fpke_info["immo_config"]["partners_mask"] == 0x23
    assert fpke_info["transponder_records"]["learned_keys"] == 3
    assert fpke_info["transponder_records"]["allowed_keys"] == 4
    fpke_diff = summarize_fpke_dflash_changes(fpke_df, fpke_edited)
    assert any("Status:" in ln for ln in fpke_diff["lines"])
    assert any("Config:" in ln for ln in fpke_diff["lines"])

    kombi_df = build_kombi_eel_dflash(_build_synthetic_kombi_records())
    kombi_edited = apply_kombi_dflash_edits(
        kombi_df,
        status_hex="1404056F32",
        config_hex="210300220304",
    )
    kombi_info = analyze_kombi_dflash(kombi_edited)
    assert kombi_info["immo_config"]["status_5b"] == "1404056F32"
    assert kombi_info["immo_config"]["power_class"] == 0x6F
    assert kombi_info["immo_config"]["config_6b"] == "210300220304"
    assert kombi_info["immo_config"]["key_over_can"] is False
    assert kombi_info["immo_config"]["cp_deferred"] is True
    kombi_diff = summarize_kombi_dflash_changes(kombi_df, kombi_edited)
    assert any("Status:" in ln for ln in kombi_diff["lines"])
    assert any("Config:" in ln for ln in kombi_diff["lines"])

    # 4. Headless GUI check: `Status` <-> `Power Class` and `Config` <-> `Partners` / `Key Reader` live sync + commit
    conn = CanConnection()
    runner = OperationRunner()
    k_scr = KombiScreen(conn, runner)
    try:
        df_file = tmp_path / "Dflash.bin"
        df_file.write_bytes(kombi_edited)
        from PySide6.QtCore import QCoreApplication, QEvent
        from PySide6.QtWidgets import QCheckBox, QComboBox, QLineEdit

        k_scr.open_from_files({"dflash": df_file}, folder=tmp_path)
        k_scr.select("immo")
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

        edits = [w for w in k_scr.findChildren(QLineEdit) if not w.isReadOnly()]
        ed_status = next(w for w in edits if w.placeholderText() == "10 HEX")
        ed_config = next(w for w in edits if w.placeholderText() == "12 HEX")
        ed_pc = next(w for w in edits if w.placeholderText() == "4C")
        combos = k_scr.findChildren(QComboBox)
        cmb_kpath = next(c for c in combos if c.count() == 2 and isinstance(c.itemData(0), bool))

        assert ed_status.text() == "1404056F32"
        assert ed_config.text() == "210300220304"
        assert ed_pc.text() == "6F"

        # Editing Status[3] updates Power Class live
        ed_status.setText("1504058A33")
        assert ed_pc.text() == "8A"

        # Editing Power Class updates Status[3] live
        ed_pc.setText("7B")
        assert ed_status.text() == "1504057B33"

        # Editing Config[0] / Config[2] updates Key Reader combo & partner checkboxes live
        ed_config.setText("230502220200")
        assert cmb_kpath.currentData() is True
        chks = [
            c
            for c in k_scr.findChildren(QCheckBox)
            if c.parentWidget() is not None and c.parentWidget().objectName() == "ResultStrip"
        ]
        assert len(chks) == 3 and all(c.isChecked() for c in chks)

        assert k_scr._page_commit_fn is not None
        assert k_scr._page_commit_fn(False) is True
        saved_cfg = (k_scr.document.dflash_info or {})["immo_config"]
        assert saved_cfg["status_5b"] == "1504057B33"
        assert saved_cfg["power_class"] == 0x7B
        assert saved_cfg["config_6b"] == "230502220200"
        assert saved_cfg["lf_reader_config"] == 0x05
        assert saved_cfg["brand_id"] == 0x02
    finally:
        k_scr.deleteLater()


def test_wfs5_sync_calculator_derive_module_cs_from_s0_s1() -> None:
    """Derive all partner module CS keys (`ECU`, `TCU`, `ELV`, `OCU`, `MSG_2`) directly from `S0 / S1` in core & GUI."""
    from PySide6.QtWidgets import QApplication

    from contitool.core.fpke import fpke_calculate_s0_s1_from_cs, fpke_derive_partner_cs
    from contitool.gui.dialogs.sync_calculator import ClusterSyncCalculatorDialog

    app = QApplication.instance() or QApplication([])
    assert app is not None

    s0_hex = "00112233445566778899AABBCCDDEEFF"
    s1_hex = "A0A1A2A3B4B5B6B7C8C9CACBDCDDDEDF"
    exp = fpke_derive_partner_cs(s0_hex, s1_hex)

    # 1. Core solver works directly from `(s0, s1)` even without a cluster dump (`crc_a_le`/`crc_b_le` omitted)
    calc = fpke_calculate_s0_s1_from_cs(s0=s0_hex, s1=s1_hex)
    assert calc["exact_factory_s0_s1"] is True
    assert calc["derived_partner_cs"] == exp

    # 2. Dialog supports both `initial_s0_hex`/`initial_s1_hex` and direct live editing of `ed_out_s0` & `ed_out_s1`
    dlg = ClusterSyncCalculatorDialog(initial_s0_hex=s0_hex, initial_s1_hex=s1_hex)
    try:
        assert dlg.ed_ecu_cs.text() == exp["ecu"]
        assert dlg.ed_tcu_cs.text() == exp["tcu"]
        assert dlg.ed_elv_cs.text() == exp["elv"]
        dlg.chk_extra_partners.setChecked(True)
        assert dlg.ed_ocu_cs.text() == exp["ocu"]
        assert dlg.ed_msg2_cs.text() == exp["msg2"]

        # Direct edit in S0 / S1 fields updates all module CS fields live
        s0_new = "102030405060708090A0B0C0D0E0F001"
        s1_new = "F1E2D3C4B5A69788796A5B4C3D2E1F02"
        exp_new = fpke_derive_partner_cs(s0_new, s1_new)
        dlg.ed_out_s0.setText(s0_new)
        dlg.ed_out_s1.setText(s1_new)
        assert dlg.ed_ecu_cs.text() == exp_new["ecu"]
        assert dlg.ed_tcu_cs.text() == exp_new["tcu"]
        assert dlg.ed_elv_cs.text() == exp_new["elv"]
        assert dlg.ed_ocu_cs.text() == exp_new["ocu"]
        assert dlg.ed_msg2_cs.text() == exp_new["msg2"]
    finally:
        dlg.deleteLater()


def test_cluster_elv_activation_syncs_eel66_learning_partners_mask_across_fpke_and_kombi() -> None:
    """REA-verified fix: activating `2B ELV` (`0x20`) must clear bit 5 in `EEL 0x0066[0x10]` (`learning_partners_mask`)."""
    from contitool.core.fpke import (
        analyze_fpke_dflash,
        apply_fpke_dflash_edits,
        eel_append_records,
        eel_read_record_any,
        fpke_eel_layout,
    )
    from contitool.core.kombi import (
        EEL_KOMBI_0310_IDS,
        EEL_KOMBI_2220_IDS,
        analyze_kombi_dflash,
        apply_kombi_dflash_edits,
        build_kombi_eel_dflash,
        kombi_eel_layout,
    )
    from test_fpke import build_synthetic_fpke_dflash
    from test_kombi import _build_synthetic_kombi_records

    # 1. RH850 FPK_E (24-byte EEL 0x0066): non-ELV cluster starts at partners_mask=0x03, r66[0x10]=0xFC, r66[0x11]=0xFF
    fpke_base = build_synthetic_fpke_dflash()
    fpke_lay = fpke_eel_layout(None, fpke_base)
    r66_fpke, _ = eel_read_record_any(fpke_lay, fpke_base, 0x66)
    r66_fpke_ba = bytearray(r66_fpke)
    r66_fpke_ba[0x04:0x06] = bytes.fromhex("c471")
    r66_fpke_ba[0x0C:0x0E] = b"\xff\xff"
    r66_fpke_ba[0x0E:0x10] = bytes.fromhex("a70c")
    r66_fpke_ba[0x10:0x18] = bytes.fromhex("fcffffffffffffff")
    fpke_no_elv = apply_fpke_dflash_edits(
        eel_append_records(fpke_base, {0x66: bytes(r66_fpke_ba)}),
        partners_mask=0x03,
        key_over_can=False,
    )

    fpke_with_elv = apply_fpke_dflash_edits(
        fpke_no_elv,
        partners_mask=0x23,
        key_over_can=True,
        partner_macs={"MSG_1": "C471", "GSG": "A70C", "ELV": "B946"},
    )
    r66_after, _ = eel_read_record_any(fpke_lay, fpke_with_elv, 0x66)
    assert r66_after[0x0C:0x0E] == bytes.fromhex("b946")
    assert r66_after[0x10] == 0xDC  # bit 5 (0x20) cleared -> ELV IDp locked
    assert r66_after[0x11:0x18] == bytes.fromhex("ffffffffffffff")  # alignment & tail preserved
    elv_entry = next(p for p in analyze_fpke_dflash(fpke_with_elv)["immo_config"]["partners"] if p["code"] == "ELV")
    assert elv_entry["adapted"] is True and elv_entry["learning"] is False and elv_entry["mac_id_hex"] == "B946"

    # Clearing ELV IDp back to blank re-opens bit 5 (0x20 -> 0xFC) for virgin ELV auto-learning
    fpke_virgin_elv = apply_fpke_dflash_edits(fpke_with_elv, partners_mask=0x23, partner_macs={"ELV": ""})
    r66_reopen, _ = eel_read_record_any(fpke_lay, fpke_virgin_elv, 0x66)
    assert r66_reopen[0x0C:0x0E] == b"\xff\xff"
    assert r66_reopen[0x10] == 0xFC

    # 2. V850E2 Kombi SW 0310 / 4270 (22-byte EEL 0x0066 with factory tail bytes at 0x11..0x15)
    recs_0310 = _build_synthetic_kombi_records()
    r66_0310 = bytearray(b"\xff" * EEL_KOMBI_0310_IDS[0x0066])
    struct.pack_into("<H", r66_0310, 0, len(r66_0310))
    r66_0310[0x02:0x06] = bytes.fromhex("1654c4ad")
    r66_0310[0x10:0x16] = bytes.fromhex("feffffffffff")
    r66_0310[0x14:0x16] = bytes.fromhex("77ff")  # factory tail bytes as seen on SW 4270 (#337)
    recs_0310[0x0066] = bytes(r66_0310)
    r68_0310 = bytearray(recs_0310[0x0068])
    r68_0310[0x41] = 0x01
    recs_0310[0x0068] = bytes(r68_0310)
    df_0310 = build_kombi_eel_dflash(recs_0310)

    df_0310_elv = apply_kombi_dflash_edits(
        df_0310,
        partners_mask=0x21,
        key_over_can=True,
        partner_macs={"MSG_1": "C4AD", "ELV": "55AA"},
    )
    r66_0310_after, _ = eel_read_record_any(kombi_eel_layout(df_0310_elv), df_0310_elv, 0x66)
    assert r66_0310_after[0x0C:0x0E] == bytes.fromhex("55aa")
    assert r66_0310_after[0x10] == 0xDE  # bits 0 (ECU) and 5 (ELV) cleared; bits 6..7 untouched
    assert r66_0310_after[0x11:0x16] == bytes.fromhex("ffffff77ff")

    # Also verify stale r66[0x10]=0xFE gets repaired when ELV IDp was already written and partners_mask=0x21 is saved
    r66_stale = bytearray(r66_0310_after)
    r66_stale[0x10] = 0xFE
    recs_0310[0x0066] = bytes(r66_stale)
    df_0310_stale = build_kombi_eel_dflash(recs_0310)
    df_0310_repaired = apply_kombi_dflash_edits(df_0310_stale, partners_mask=0x21, key_over_can=True)
    r66_0310_rep, _ = eel_read_record_any(kombi_eel_layout(df_0310_repaired), df_0310_repaired, 0x66)
    assert r66_0310_rep[0x10] == 0xDE

    # 3. V850E2 Kombi SW 2220 (17-byte EEL 0x0066 + packed r68[0x41] = (kt << 6) | (pm & 0x3F))
    r66_2220 = bytearray.fromhex("110060e7f7c5ffffffffffffffffb9abfc")
    assert len(r66_2220) == EEL_KOMBI_2220_IDS[0x0066] == 17
    r68_2220 = bytearray(recs_0310[0x0068])
    r68_2220[0x41] = 0x03
    r68_2220[0x4D:0x80] = b"\xff" * 51
    recs_2220 = {
        0x0066: bytes(r66_2220),
        0x0067: recs_0310[0x0067],
        0x0068: bytes(r68_2220),
    }
    df_2220 = build_kombi_eel_dflash(recs_2220, eel_ids=EEL_KOMBI_2220_IDS)

    df_2220_elv = apply_kombi_dflash_edits(
        df_2220,
        partners_mask=0x23,
        key_over_can=True,
        partner_macs={"ELV": "B946"},
    )
    lay_2220 = kombi_eel_layout(df_2220_elv)
    r66_2220_after, _ = eel_read_record_any(lay_2220, df_2220_elv, 0x66)
    r68_2220_after, _ = eel_read_record_any(lay_2220, df_2220_elv, 0x68)
    assert len(r66_2220_after) == 17
    assert r66_2220_after[0x0C:0x0E] == bytes.fromhex("b946")
    assert r66_2220_after[0x10] == 0xDC
    assert r68_2220_after[0x41] == 0xA3  # 0x80 (key_over_can) | 0x23 (ECU + TCU + ELV)
    info_2220 = analyze_kombi_dflash(df_2220_elv)
    assert info_2220["immo_config"]["key_over_can"] is True
    assert info_2220["immo_config"]["partners_mask"] == 0x23


def test_discover_gs_usb_winusb_pyusb_fallback(monkeypatch: Any) -> None:
    """When `GsUsb.scan()` fails (e.g. WinUSB without libusb1), `discover_gs_usb()` falls back to `usb.core.find`."""
    from contitool.can.ports import discover_gs_usb

    class _RawUsbDev:
        product = "candleLight WinUSB"
        bus = 2
        address = 4

    raw_dev = _RawUsbDev()
    monkeypatch.setattr("gs_usb.gs_usb.GsUsb.scan", classmethod(lambda cls: (_ for _ in ()).throw(RuntimeError("no libusb1"))))
    monkeypatch.setattr("gs_usb.gs_usb.GsUsb.is_gs_usb_device", staticmethod(lambda d: d is raw_dev))
    monkeypatch.setattr(
        "usb.core.find",
        lambda *, find_all=False, custom_match=None, **_kw: [d for d in (raw_dev,) if custom_match is None or custom_match(d)],
    )
    monkeypatch.setattr("usb.util.dispose_resources", lambda _d: None)

    found = discover_gs_usb()
    assert len(found) == 1
    assert found[0].interface == "gs_usb"
    assert found[0].channel == "0"
    assert found[0].title == "candleLight WinUSB"
    assert "USB 2:4" in found[0].detail


def test_fpke_5na920790d_sw1691_verified_post_write_faci_busy_and_7f277f_recovery(tmp_path: Path) -> None:
    """5NA920790D (SW 1691): official verified status, no post-write 42555359 BUSY crash, and 7F 27 7F / blank-DID recovery."""
    import can

    from contitool.can.fpke import (
        FpkeCanLink,
        can_fpke_full_read,
        can_fpke_write_dflash,
        close_active_fpke_link,
        fpke_read_dflash_blank_checked,
    )
    from contitool.core.fpke import apply_fpke_dflash_edits, fpke_support_info
    from test_fpke import FakeFpkeBus

    # 1. 5NA920790D / 565920790A (SW 1691) is officially verified without false warning
    sup_5na = fpke_support_info([{"did": "F187", "value": "5NA920790D"}, {"did": "F189", "value": "1691"}])
    assert sup_5na["verified"] is True and sup_5na["warning"] is None
    sup_565 = fpke_support_info([{"did": "F187", "value": "565920790A"}, {"did": "F189", "value": "1691"}])
    assert sup_565["verified"] is True and sup_565["warning"] is None

    # 2. fpke_read_dflash_blank_checked tolerates > 8 transient R_EEL_Handler FACI BUSY (42555359) polls
    close_active_fpke_link()
    busy_bus = FakeFpkeBus(sw_profile="1691")
    busy_bus.ident_map[0xF187] = b"5NA920790D "
    busy_bus.ident_map[0xF189] = b"1691"
    with FpkeCanLink("fake", bus=busy_bus, sw_profile="1691") as b_link:
        b_link.level8_active = True
        busy_bus.vendor_level = 8
        busy_bus.idst = b"\x00\x00\x00\x00"
        busy_bus.faci_busy_countdown = 16
        bc_slice, _bc_mask = fpke_read_dflash_blank_checked(
            b_link,
            offset=0,
            length=128,
            retry_delay=0.0,
        )
        assert bc_slice == busy_bus.dflash[:128]
        assert busy_bus.faci_busy_countdown == 0

    # 3. Post-write background R_EEL_Handler holding FACI BUSY after 128 B page verify no longer aborts write before SWRESA!
    class _PostWriteBusyBus(FakeFpkeBus):
        def __init__(self) -> None:
            super().__init__(sw_profile="1691")
            self.ident_map[0xF187] = b"5NA920790D "
            self.ident_map[0xF189] = b"1691"
            self.saw_write = False

        def _handle_uds(self, req: bytes) -> None:
            prev_writes = self.faci_words_written
            super()._handle_uds(req)
            if self.faci_words_written > prev_writes:
                self.saw_write = True
            # Once the 64 KB verify CPU read starts after page-verify, simulate R_EEL_Handler locking FENTRYR != 0 (BUSY)
            if self.saw_write and req[:2] == b"\x23\x44" and int.from_bytes(req[2:6], "big") == 0xFF200000:
                self.faci_busy_countdown = 999

    pw_bus = _PostWriteBusyBus()
    orig_df = pw_bus.dflash
    edited_odo = apply_fpke_dflash_edits(orig_df, odometer_km=7_700)
    wr_rep = can_fpke_write_dflash(
        "fake",
        edited_odo,
        base_dflash=orig_df,
        session_dir=tmp_path / "sw1691_write",
        frame_delay=0.0,
        wake_seconds=0.0,
        keep_open=False,
        bus=pw_bus,
    )
    assert wr_rep["ok"] is True
    assert wr_rep["sw_profile"] == "1691"
    assert pw_bus.swresa_resets == 1
    assert wr_rep["secrets"]["metadata"]["odometer_km"] == 7_700

    # 4. Recovery when live F187/F189 DIDs are blank after power-cycle AND 27 03 initially rejects with 7F 27 7F
    #    until 10 01 -> 10 03 session reset is performed
    class _BlankDid7F277FBus(FakeFpkeBus):
        def __init__(self) -> None:
            super().__init__(sw_profile="1691")
            self.ident_map[0xF187] = b"\xff" * 11
            self.ident_map[0xF189] = b"\xff" * 4
            self.session = 0x60
            self.seen_default_1001 = False
            self.rejected_27_7f = 0

        def send(self, msg: can.Message, timeout: float | None = None) -> None:
            super().send(msg, timeout=timeout)

        def _handle_uds(self, req: bytes) -> None:
            if req[:2] == b"\x10\x01":
                self.session = 0x01
                self.seen_default_1001 = True
                self._push_uds_reply(b"\x50\x01\x00\x32\x01\xf4")
                return
            if req[:2] == b"\x10\x60":
                self.session = 0x60
            elif req[:2] == b"\x10\x03":
                # Simulate cluster refusing direct 0x60 -> 0x03 transition unless 10 01 was sent first
                if self.session == 0x60 and not self.seen_default_1001 and self.rejected_27_7f > 0:
                    self._push_uds_reply(b"\x7f\x10\x7e")
                    return
                if self.seen_default_1001:
                    self.session = 0x03
            elif req[:2] == b"\x27\x03" and (self.session != 0x03 or not self.seen_default_1001):
                self.rejected_27_7f += 1
                self._push_uds_reply(b"\x7f\x27\x7f")
                return
            super()._handle_uds(req)

    rec_bus = _BlankDid7F277FBus()
    read_rep = can_fpke_full_read(
        "fake",
        session_dir=tmp_path / "sw1691_recover_read",
        frame_delay=0.0,
        wake_seconds=0.0,
        ident=[{"did": "F187", "value": "5NA920790D"}, {"did": "F189", "value": "1691"}],
        keep_open=False,
        bus=rec_bus,
    )
    assert read_rep["exploit"]["sw_profile"] == "1691"
    assert rec_bus.rejected_27_7f >= 1
    assert rec_bus.seen_default_1001 is True



