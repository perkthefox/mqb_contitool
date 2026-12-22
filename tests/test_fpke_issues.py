"""Regression tests for FPK_E (17) cluster profiles, classification, EC arming rejections, and bench NM wake (#121, #130, #134, #149, #154, #191, #196, #222)."""

from __future__ import annotations

from pathlib import Path

import can
import pytest

from contitool.can.fpke import (
    FPKE_1691_CALLER_RETURN,
    FPKE_1703_BLOCK_BUFFER,
    FPKE_1703_CANTP_PTR,
    FPKE_1703_FORGED_PTR,
    FPKE_1703_LEVEL_ADDRESS,
    FPKE_1703_POINTER_FRAME,
    FPKE_1703_SAVED_RETURN,
    FPKE_1703_TEMPLATE_SHA256,
    FPKE_ARM_ID,
    FPKE_ARM_RESPONSE_ID,
    FPKE_NM_WAKE_DATA,
    FPKE_NM_WAKE_ID,
    FPKE_PROFILES,
    FPKE_UDS_TX_ID,
    FpkeCanLink,
    _applet_ram_guard,
    _refine_link_profile_from_stack,
    _resolve_link_profile,
    _scan_live_saved_return,
    build_fpke_drive_frame,
    can_fpke_full_read,
    can_fpke_write_dflash,
    close_active_fpke_link,
    fpke_detect_sw_profile,
    fpke_establish_level8,
    fpke_get_profile,
    verify_fpke_self_tests,
)
from contitool.core.fpke import (
    analyze_fpke_dflash,
    apply_fpke_dflash_edits,
    fpke_is_non_continental,
    fpke_support_info,
    is_fpke_ident,
)
from contitool.i18n import get_lang, set_lang
import sys

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_fpke import FakeFpkeBus


def _make_bus_for_custom_cluster(
    *,
    sw_profile: str,
    pn: bytes,
    sw: bytes,
    fazit: bytes,
    odx: bytes,
    sys_name: bytes = b"KOMBI       ",
) -> FakeFpkeBus:
    """Create a FakeFpkeBus with custom UDS identification DIDs."""
    bus = FakeFpkeBus(sw_profile=sw_profile)
    bus.ident_map[0xF187] = pn
    bus.ident_map[0xF191] = pn
    bus.ident_map[0xF189] = sw
    bus.ident_map[0xF197] = sys_name
    bus.ident_map[0xF17C] = fazit
    bus.ident_map[0xF19E] = odx
    return bus


def test_issue_130_sw5320_profile_read_write_and_stack_refinement(tmp_path: Path) -> None:
    """#130: Audi 83A920700D SW 5320 uses dedicated profile '5320' (caller_return=0x0009DC9E) matching 5400 RAM layout."""
    verify_fpke_self_tests()

    assert "5320" in FPKE_PROFILES
    p5320 = fpke_get_profile("5320")
    p5400 = fpke_get_profile("5400")
    assert p5320["caller_return"] == 0x0009DC9E
    assert p5320["saved_return"] == 0xFEDC3B78 == p5400["saved_return"]
    for key in (
        "block_buffer",
        "cantp_channel",
        "cantp_ptr",
        "pointer_frame",
        "pointer_offset",
        "level_address",
        "forged_ptr",
        "template_sha256",
        "applet_entry",
        "source_param",
        "result_addr",
        "marker_addr",
        "saved_mpua3_addr",
        "caller_r29",
        "ram_s0_addr",
        "ram_slots_flag_addr",
        "ram_recog_state_addr",
        "ram_last_key_id_addr",
        "ram_eel67_addr",
        "ram_eel68_addr",
        "ram_eel69_addr",
    ):
        assert p5320[key] == p5400[key], f"5320 mismatch on {key}"

    ident_5320 = [
        {"did": "F187", "value": "83A920700D"},
        {"did": "F189", "value": "5320"},
        {"did": "F197", "value": "KOMBI"},
        {"did": "F17C", "value": "VD1-00001.01.21********"},
        {"did": "F19E", "value": "EV_DashBoardVDDMQBA0"},
    ]
    assert fpke_detect_sw_profile(ident_5320) == "5320"
    assert fpke_detect_sw_profile(f189="5320", f187="83A920700D") == "5320"
    assert fpke_detect_sw_profile(f189="5400", f187="83A920700D") == "5400"

    sup = fpke_support_info(ident_5320)
    assert sup["verified"] is True
    assert sup["non_continental"] is False
    assert sup["warning"] is None

    # Full read + Extra Area + IDAUTH + DFlash write on simulated 83A920700D SW 5320
    close_active_fpke_link()
    bus = _make_bus_for_custom_cluster(
        sw_profile="5320",
        pn=b"83A920700D ",
        sw=b"5320",
        fazit=b"VD1-00001.01.21********",
        odx=b"EV_DashBoardVDDMQBA0",
    )
    assert bus.ram[0xFEDC3B78] == bytes.fromhex("9edc0900")

    read_rep = can_fpke_full_read(
        "fake",
        session_dir=tmp_path / "read_5320",
        frame_delay=0.0,
        wake_seconds=0.0,
        use_stream=True,
        ident=ident_5320,
        bus=bus,
    )
    assert read_rep["sw_profile"] == "5320"
    assert read_rep["officially_supported"] is True
    assert read_rep["idauth"]["accepted"] is True
    assert read_rep["dflash"]["blank_checked"] is True
    assert bus.ed_count == p5320["pointer_frame"] + 1  # 1017 ED frames

    edited_df = apply_fpke_dflash_edits(bus.dflash, odometer_km=53_200)
    write_rep = can_fpke_write_dflash(
        "fake",
        edited_df,
        base_dflash=bus.dflash,
        session_dir=tmp_path / "write_5320",
        frame_delay=0.0,
        wake_seconds=0.0,
        keep_open=False,
        bus=bus,
    )
    assert write_rep["ok"] is True
    assert write_rep["sw_profile"] == "5320"
    assert analyze_fpke_dflash(bus.dflash)["metadata"]["odometer_km"] == 53_200

    # Stack refinement: starting on '5400' while stack holds 9edc0900 auto-switches to '5320'
    bus.vendor_level = 8
    with FpkeCanLink("fake", bus=bus, sw_profile="5400") as link:
        refined = _refine_link_profile_from_stack(link, force=True)
        assert refined["name"] == "5320"
        assert link.sw_profile == "5320"


def test_issue_154_sw1691_profile_read_write_and_stack_refinement(tmp_path: Path) -> None:
    """#154: Škoda 565920790A SW 1691 uses profile '1691' (caller_return=0x000AA6F8) matching 1703/1711 RAM layout."""
    verify_fpke_self_tests()

    assert "1691" in FPKE_PROFILES
    p1691 = fpke_get_profile("1691")
    p1703 = fpke_get_profile("1703")
    assert p1691["caller_return"] == FPKE_1691_CALLER_RETURN == 0x000AA6F8
    assert p1691["saved_return"] == FPKE_1703_SAVED_RETURN == 0xFEDC3978
    assert p1691["block_buffer"] == FPKE_1703_BLOCK_BUFFER
    assert p1691["cantp_ptr"] == FPKE_1703_CANTP_PTR
    assert p1691["pointer_frame"] == FPKE_1703_POINTER_FRAME == 964
    assert p1691["level_address"] == FPKE_1703_LEVEL_ADDRESS
    assert p1691["forged_ptr"] == FPKE_1703_FORGED_PTR
    assert p1691["template_sha256"] == FPKE_1703_TEMPLATE_SHA256
    assert p1691["caller_r29"] == p1703["caller_r29"]

    ident_1691 = [
        {"did": "F187", "value": "565920790A"},
        {"did": "F189", "value": "1691"},
        {"did": "F197", "value": "KOMBI"},
        {"did": "F17C", "value": "VDD-00002.01.18********"},
        {"did": "F19E", "value": "EV_DashBoardVDDMQBA0"},
    ]
    assert fpke_detect_sw_profile(ident_1691) == "1691"
    assert fpke_detect_sw_profile(f189="1691", f187="565920790A") == "1691"
    sup = fpke_support_info(ident_1691)
    assert sup["verified"] is True
    assert sup["non_continental"] is False
    assert sup["warning"] is None

    # Full read + Extra Area + IDAUTH + DFlash write on simulated 565920790A SW 1691
    close_active_fpke_link()
    bus = _make_bus_for_custom_cluster(
        sw_profile="1691",
        pn=b"565920790A ",
        sw=b"1691",
        fazit=b"VDD-00002.01.18********",
        odx=b"EV_DashBoardVDDMQBA0",
    )
    assert bus.ram[0xFEDC3978] == bytes.fromhex("f8a60a00")

    read_rep = can_fpke_full_read(
        "fake",
        session_dir=tmp_path / "read_1691",
        frame_delay=0.0,
        wake_seconds=0.0,
        use_stream=True,
        ident=ident_1691,
        bus=bus,
    )
    assert read_rep["sw_profile"] == "1691"
    assert read_rep["idauth"]["accepted"] is True
    assert read_rep["dflash"]["blank_checked"] is True
    assert bus.ed_count == FPKE_1703_POINTER_FRAME + 1  # 965 ED frames

    # DFlash write succeeds cleanly (both reusing Level 8 session and establishing fresh)
    edited_df = apply_fpke_dflash_edits(bus.dflash, odometer_km=16_910)
    write_rep = can_fpke_write_dflash(
        "fake",
        edited_df,
        base_dflash=bus.dflash,
        session_dir=tmp_path / "write_1691",
        frame_delay=0.0,
        wake_seconds=0.0,
        keep_open=False,
        bus=bus,
    )
    assert write_rep["ok"] is True
    assert write_rep["sw_profile"] == "1691"
    assert analyze_fpke_dflash(bus.dflash)["metadata"]["odometer_km"] == 16_910

    # Stack refinement: link starting on '1703' encountering f8a60a00 auto-switches to '1691'
    bus.vendor_level = 8
    with FpkeCanLink("fake", bus=bus, sw_profile="1703") as link:
        refined = _refine_link_profile_from_stack(link, force=True)
        assert refined["name"] == "1691"
        assert link.sw_profile == "1691"


def test_issue_121_non_continental_classification_and_blocking(tmp_path: Path) -> None:
    """#121: Magneti Marelli (MM7/MM9/MM-/EV_DashBoardMM) and JCI/Visteon are blocked without false-matching Continental."""
    # Non-Continental clusters that MUST be detected
    non_conti_cases = [
        # #121 exact cluster: 654920740A SW 3361 Magneti Marelli
        [
            {"did": "F187", "value": "654920740A"},
            {"did": "F189", "value": "3361"},
            {"did": "F197", "value": "KOMBI"},
            {"did": "F17C", "value": "MM7-00001.01.20********"},
            {"did": "F19E", "value": "EV_DashBoardMMMQBA0"},
        ],
        # MM9 / MM- FAZIT only
        [{"did": "F17C", "value": "MM9-00001.01.21********"}],
        [{"did": "F17C", "value": "MM-00001.01.21********"}],
        # JCI (#131 exact cluster: 2GJ920310 SW 2212)
        [
            {"did": "F187", "value": "2GJ920310"},
            {"did": "F189", "value": "2212"},
            {"did": "F197", "value": "KOMBI"},
            {"did": "F17C", "value": "FO3-00002.01.21********"},
            {"did": "F19E", "value": "EV_DashBoardJCIMQBAB"},
        ],
        # Visteon / JCI FAZIT and ODX
        [{"did": "F17C", "value": "WJ3-00001.01.20********"}],
        [{"did": "F19E", "value": "EV_DashBoardVistMQBA0"}],
        # Bosch Virtual Cockpit (#156 exact cluster: 8V0920790C SW 0109)
        [
            {"did": "F187", "value": "8V0920790C"},
            {"did": "F189", "value": "0109"},
            {"did": "F197", "value": "FBenRDW"},
            {"did": "F17C", "value": "BVX-00003.01.19********"},
            {"did": "F19E", "value": "EV_DashBoardFPKAU37X"},
        ],
    ]
    for ident in non_conti_cases:
        assert fpke_is_non_continental(ident) is True, f"Should be non-Continental: {ident}"
        assert is_fpke_ident(ident) is False, f"Should not match is_fpke_ident: {ident}"
        sup = fpke_support_info(ident)
        assert sup["non_continental"] is True
        assert sup["verified"] is False
        assert sup["warning"] is not None

    # Continental clusters that MUST NOT be false-matched
    continental_cases = [
        [
            {"did": "F187", "value": "2G0920790A"},
            {"did": "F189", "value": "1701"},
            {"did": "F197", "value": "KOMBI"},
            {"did": "F17C", "value": "VDD-00003.01.19********"},
            {"did": "F19E", "value": "EV_DashBoardVDDMQBA0"},
        ],
        [
            {"did": "F187", "value": "83A920700D"},
            {"did": "F189", "value": "5320"},
            {"did": "F197", "value": "KOMBI"},
            {"did": "F17C", "value": "VD1-00004.01.21********"},
            {"did": "F19E", "value": "EV_DashBoardVDDMQBA0"},
        ],
        [
            {"did": "F187", "value": "6F0920740A"},
            {"did": "F189", "value": "2511"},
            {"did": "F197", "value": "KOMBI"},
            {"did": "F17C", "value": "VO3-00005.01.19********"},
            {"did": "F19E", "value": "EV_DashBoardVDDMQBA0"},
        ],
        [
            {"did": "F187", "value": "83A920700E"},
            {"did": "F189", "value": "6181"},
            {"did": "F197", "value": "FPK_E"},
            {"did": "F17C", "value": "VDD-00006.01.23********"},
            {"did": "F19E", "value": "EV_DashBoardAU27X"},
        ],
    ]
    for ident in continental_cases:
        assert fpke_is_non_continental(ident) is False, f"False positive on Continental: {ident}"
        assert fpke_support_info(ident)["non_continental"] is False

    # Bilingual warning check for #121
    mm_ident = non_conti_cases[0]
    orig_lang = get_lang()
    try:
        set_lang("en")
        warn_en = fpke_support_info(mm_ident)["warning"]
        assert warn_en and "654920740A (SW 3361)" in warn_en and "Magneti Marelli" in warn_en
        set_lang("ru")
        warn_ru = fpke_support_info(mm_ident)["warning"]
        assert warn_ru and "654920740A (ПО 3361)" in warn_ru and "Magneti Marelli" in warn_ru
    finally:
        set_lang(orig_lang)

    # Live CAN abort BEFORE EC arming / flood stream on #121 Magneti Marelli
    close_active_fpke_link()
    mm_bus = _make_bus_for_custom_cluster(
        sw_profile="83a",
        pn=b"654920740A ",
        sw=b"3361",
        fazit=b"MM7-00001.01.20********",
        odx=b"EV_DashBoardMMMQBA0",
    )
    with FpkeCanLink("fake", bus=mm_bus) as link:
        with pytest.raises(RuntimeError, match="Magneti Marelli"):
            fpke_establish_level8(link, frame_delay=0.0, wake_seconds=0.0, post_exploit_sleep=0.0)
        assert mm_bus.ec_Count == 0
        assert mm_bus.ed_count == 0

    with pytest.raises(RuntimeError, match="Magneti Marelli"):
        can_fpke_full_read(
            "fake",
            session_dir=tmp_path / "mm_121",
            frame_delay=0.0,
            wake_seconds=0.0,
            ident=mm_ident,
            bus=mm_bus,
        )
    assert mm_bus.ec_Count == 0
    assert mm_bus.ed_count == 0


@pytest.mark.parametrize(
    ("pn", "sw", "fazit", "odx", "reject_hex", "reject_code"),
    [
        # #134: 5NA920790A SW 2170 (Gen1 12" AID) -> 14 ED
        (b"5NA920790A ", b"2170", b"VD1-00001.01.16********", b"EV_DashBoardVDDMQBAB", "14edffffffffffff", "14 ED"),
        # #149: 6F0920740A SW 2511 (analog MQBA0) -> 14 ED
        (b"6F0920740A ", b"2511", b"VO3-00002.01.19********", b"EV_DashBoardVDDMQBA0", "14edffffffffffff", "14 ED"),
        # Rejection 14 EE
        (b"6F0920740A ", b"2511", b"VO3-00002.01.19********", b"EV_DashBoardVDDMQBA0", "14eeffffffffffff", "14 EE"),
        # Rejection 14 EF
        (b"5G1920895B ", b"4191", b"VD1-00003.01.19********", b"EV_DashBoardVDDMQBAB", "14efffffffffffff", "14 EF"),
    ],
)
def test_issues_134_149_ec_arming_active_rejection_14ed_14ee_14ef(
    pn: bytes,
    sw: bytes,
    fazit: bytes,
    odx: bytes,
    reject_hex: str,
    reject_code: str,
) -> None:
    """#134 / #149: 0x1BFCA2EE rejection frames 14 ED / 14 EE / 14 EF abort immediately with bilingual PN (SW) diagnostic."""

    class RejectArmingBus(FakeFpkeBus):
        def send(self, msg: can.Message, timeout: float | None = None) -> None:
            if msg.is_extended_id and msg.arbitration_id == FPKE_ARM_ID:
                self.ec_Count += 1
                if self.ec_Count % 3 == 0:
                    self.rx.append(
                        can.Message(
                            arbitration_id=FPKE_ARM_RESPONSE_ID,
                            data=bytes.fromhex(reject_hex),
                            is_extended_id=True,
                        )
                    )
                return
            super().send(msg, timeout=timeout)

    orig_lang = get_lang()
    pn_str = pn.decode("latin1").strip()
    sw_str = sw.decode("latin1").strip()
    try:
        for lang, expected_unit, expected_phrase in (
            ("en", f"{pn_str} (SW {sw_str})", "NOT a wiring or power fault"),
            ("ru", f"{pn_str} (ПО {sw_str})", "не проблема питания или шины CAN"),
        ):
            set_lang(lang)
            close_active_fpke_link()
            bus = RejectArmingBus(sw_profile="1703")
            bus.ident_map[0xF187] = pn
            bus.ident_map[0xF191] = pn
            bus.ident_map[0xF189] = sw
            bus.ident_map[0xF17C] = fazit
            bus.ident_map[0xF19E] = odx
            with FpkeCanLink("fake", bus=bus) as link:
                with pytest.raises(RuntimeError) as exc_info:
                    fpke_establish_level8(link, frame_delay=0.0, wake_seconds=0.0, post_exploit_sleep=0.0)
                err = str(exc_info.value)
                assert expected_unit in err
                assert reject_code in err
                assert "0x1BFCA2EE" in err
                assert expected_phrase in err
                # Must fail immediately on first attempt without retrying or sending flood frames
                assert bus.ec_Count == 3
                assert bus.ed_count == 0
    finally:
        set_lang(orig_lang)


def test_ec_arming_ignores_legitimate_progress_frames_before_1402() -> None:
    """Working FPK_E clusters sending progress frames (e.g. 14 00 / 14 01) before 14 02 must never false-abort."""

    class ProgressThenReadyBus(FakeFpkeBus):
        def send(self, msg: can.Message, timeout: float | None = None) -> None:
            if msg.is_extended_id and msg.arbitration_id == FPKE_ARM_ID:
                self.ec_Count += 1
                if self.ec_Count % 3 == 0:
                    self._stream_idx = 0
                    self.forged_ptr_seen = False
                    for payload_hex in ("1400ffffffffffff", "1401ffffffffffff", "1402ffffffffffff"):
                        self.rx.append(
                            can.Message(
                                arbitration_id=FPKE_ARM_RESPONSE_ID,
                                data=bytes.fromhex(payload_hex),
                                is_extended_id=True,
                            )
                        )
                return
            super().send(msg, timeout=timeout)

    close_active_fpke_link()
    bus = ProgressThenReadyBus(sw_profile="1703")
    with FpkeCanLink("fake", bus=bus) as link:
        res = fpke_establish_level8(link, frame_delay=0.0, wake_seconds=0.0, post_exploit_sleep=0.0)
    assert res["sw_profile"] == "1703"
    assert res["vendor_level"] == 8
    assert bus.vendor_level == 8
    assert bus.ed_count == FPKE_1703_POINTER_FRAME + 1


def test_issue_147_sw4193_profile_read_write_and_stack_refinement(tmp_path: Path) -> None:
    """#147: SEAT 6F0920790A SW 4193 uses dedicated profile '4193' extracted from FL_6F0920790A_4193___S.frf."""
    verify_fpke_self_tests()

    assert "4193" in FPKE_PROFILES
    p4193 = fpke_get_profile("4193")
    assert p4193["block_buffer"] == 0xFEDEC0A0
    assert p4193["cantp_channel"] == 9
    assert p4193["cantp_ptr"] == 0xFEDEE034
    assert p4193["pointer_frame"] == 1010
    assert p4193["pointer_offset"] == 4
    assert p4193["level_address"] == 0xFEDFCBEF
    assert p4193["forged_ptr"] == 0xFEDFCBE9
    assert p4193["applet_entry"] == 0xFEDFB900
    assert p4193["saved_return"] == 0xFEDC90A4
    assert p4193["caller_return"] == 0x0009C970
    assert p4193["caller_r29"] == 0xFEDFCC8C
    assert p4193["ram_eel67_addr"] == 0xFEDFCB04
    assert p4193["ram_eel68_addr"] == 0xFEDFC7F8
    assert p4193["ram_eel69_addr"] == 0xFEDFBF58

    ident_4193 = [
        {"did": "F187", "value": "6F0920790A"},
        {"did": "F189", "value": "4193"},
        {"did": "F197", "value": "KOMBI"},
        {"did": "F17C", "value": "VD1-00007.01.21********"},
        {"did": "F19E", "value": "EV_DashBoardVDDMQBA0"},
    ]
    assert fpke_detect_sw_profile(ident_4193) == "4193"
    assert fpke_detect_sw_profile(f189="4193", f187="6F0920790A") == "4193"
    assert fpke_detect_sw_profile(f189="", f187="6F0920790A") == "4193"
    assert fpke_detect_sw_profile(f189="", f187="6F0920790") == "4193"

    sup = fpke_support_info(ident_4193)
    assert sup["verified"] is True
    assert sup["non_continental"] is False
    assert sup["warning"] is None

    # Unverified FPK_E warning lists 4193 in both EN and RU
    orig_lang = get_lang()
    try:
        for lang in ("en", "ru"):
            set_lang(lang)
            unv = fpke_support_info([{"did": "F187", "value": "6F0920790Z"}, {"did": "F189", "value": "9999"}])
            assert unv["verified"] is False
            assert unv["warning"] and "4193" in unv["warning"]
    finally:
        set_lang(orig_lang)

    close_active_fpke_link()
    bus = _make_bus_for_custom_cluster(
        sw_profile="4193",
        pn=b"6F0920790A ",
        sw=b"4193",
        fazit=b"VD1-00007.01.21********",
        odx=b"EV_DashBoardVDDMQBA0",
    )
    assert bus.ram[0xFEDC90A4] == bytes.fromhex("70c90900")

    read_rep = can_fpke_full_read(
        "fake",
        session_dir=tmp_path / "read_4193",
        frame_delay=0.0,
        wake_seconds=0.0,
        use_stream=True,
        ident=ident_4193,
        bus=bus,
    )
    assert read_rep["sw_profile"] == "4193"
    assert read_rep["officially_supported"] is True
    assert read_rep["idauth"]["accepted"] is True
    assert read_rep["dflash"]["blank_checked"] is True
    assert bus.ed_count == p4193["pointer_frame"] + 1  # 1011 ED frames

    edited_df = apply_fpke_dflash_edits(bus.dflash, odometer_km=41_930)
    write_rep = can_fpke_write_dflash(
        "fake",
        edited_df,
        base_dflash=bus.dflash,
        session_dir=tmp_path / "write_4193",
        frame_delay=0.0,
        wake_seconds=0.0,
        keep_open=False,
        bus=bus,
    )
    assert write_rep["ok"] is True
    assert write_rep["sw_profile"] == "4193"
    assert analyze_fpke_dflash(bus.dflash)["metadata"]["odometer_km"] == 41_930

    # Stack refinement: starting on '4320' while stack at 0xFEDC90A4 holds 70c90900 auto-switches to '4193'
    bus.vendor_level = 8
    with FpkeCanLink("fake", bus=bus, sw_profile="4320") as link:
        refined = _refine_link_profile_from_stack(link, force=True)
        assert refined["name"] == "4193"
        assert link.sw_profile == "4193"


def test_issue_176_sw4193_saved_return_and_live_stack_scan(tmp_path: Path) -> None:
    """#176: SW 4193 uses saved_return=0xFEDC90A4 and shifted live stack frames are resolved via scan."""

    class ScanStackBus(FakeFpkeBus):
        def _read_region_slice(self, addr: int, size: int) -> bytes:
            if addr in self.ram:
                return super()._read_region_slice(addr, size)
            if 0xFEDC2000 <= addr < 0xFEDCD000:
                buf = bytearray(b"\x55" * size)
                for k, val in self.ram.items():
                    if addr <= k < addr + size:
                        end = min(len(val), addr + size - k)
                        buf[k - addr : k - addr + end] = val[:end]
                return bytes(buf)
            return super()._read_region_slice(addr, size)

    # (a) SW 4193 saved_return is 0xFEDC90A4 and reads cleanly when 0xFEDC3378 holds 0x55555555
    p4193 = fpke_get_profile("4193")
    assert p4193["saved_return"] == 0xFEDC90A4
    ident_4193 = [
        {"did": "F187", "value": "6F0920790A"},
        {"did": "F189", "value": "4193"},
        {"did": "F197", "value": "KOMBI"},
        {"did": "F17C", "value": "VD1-00007.01.21********"},
        {"did": "F19E", "value": "EV_DashBoardVDDMQBA0"},
    ]
    close_active_fpke_link()
    bus_4193 = ScanStackBus(sw_profile="4193")
    bus_4193.ident_map[0xF187] = b"6F0920790A "
    bus_4193.ident_map[0xF191] = b"6F0920790A "
    bus_4193.ident_map[0xF189] = b"4193"
    bus_4193.ident_map[0xF197] = b"KOMBI       "
    bus_4193.ident_map[0xF17C] = b"VD1-00007.01.21********"
    bus_4193.ident_map[0xF19E] = b"EV_DashBoardVDDMQBA0"
    bus_4193.ram[0xFEDC3378] = b"\x55\x55\x55\x55"
    bus_4193.ram[0xFEDC90A4] = bytes.fromhex("70c90900")
    read_rep = can_fpke_full_read(
        "fake",
        session_dir=tmp_path / "read_176",
        frame_delay=0.0,
        wake_seconds=0.0,
        use_stream=True,
        ident=ident_4193,
        bus=bus_4193,
    )
    assert read_rep["sw_profile"] == "4193"

    # (b) Shifted unique caller_return inside 0xFEDC2000..0xFEDCD000 is found and _applet_ram_guard succeeds
    p83a = fpke_get_profile("83a")
    caller_le = int(p83a["caller_return"]).to_bytes(4, "little")
    shifted_addr = 0xFEDC8820
    bus_shifted = ScanStackBus(sw_profile="83a")
    bus_shifted.vendor_level = 8
    bus_shifted.ram[int(p83a["saved_return"])] = b"\x55\x55\x55\x55"
    bus_shifted.ram[shifted_addr] = caller_le
    with FpkeCanLink("fake", bus=bus_shifted, sw_profile="83a") as link:
        found = _scan_live_saved_return(link, p83a)
        assert found == shifted_addr
        assert _resolve_link_profile(link)["saved_return"] == shifted_addr

        link._resolved_saved_return = None
        with _applet_ram_guard(link, b"\x00" * 16) as state:
            assert _resolve_link_profile(link)["saved_return"] == shifted_addr
            assert "payload" in state
        assert state["ram_restored"] is True

    # (c) Missing or duplicated caller_return in the scan window raises RuntimeError
    bus_missing = ScanStackBus(sw_profile="83a")
    bus_missing.vendor_level = 8
    bus_missing.ram[int(p83a["saved_return"])] = b"\x55\x55\x55\x55"
    with FpkeCanLink("fake", bus=bus_missing, sw_profile="83a") as link:
        with pytest.raises(RuntimeError, match="Unexpected saved return"):
            with _applet_ram_guard(link, b"\x00" * 16):
                pass

    bus_dup = ScanStackBus(sw_profile="83a")
    bus_dup.vendor_level = 8
    bus_dup.ram[int(p83a["saved_return"])] = b"\x55\x55\x55\x55"
    bus_dup.ram[0xFEDC8820] = caller_le
    bus_dup.ram[0xFEDC9420] = caller_le
    with FpkeCanLink("fake", bus=bus_dup, sw_profile="83a") as link:
        with pytest.raises(RuntimeError, match="Unexpected saved return"):
            with _applet_ram_guard(link, b"\x00" * 16):
                pass


def test_issue_196_fpke_5400_and_4320_target_labels() -> None:
    """#196: 83A920800B ships with SW 4320 (not 5400); verify corrected target_label strings on both profiles."""
    assert FPKE_PROFILES["5400"]["target_label"] == "Audi FPK_E SW 5400 (83A920700D)"
    assert FPKE_PROFILES["4320"]["target_label"] == "Audi FPK_E SW 4320 (83A920700B / 83A920800B)"


def test_issues_191_222_fpke_keepalive_sends_nm_wake_valid_crc_3c0_and_retries_1003(monkeypatch: pytest.MonkeyPatch) -> None:
    """#191/#222: solo bench FPK_E clusters require MQB AUTOSAR NM (0x1B000010) + valid-CRC rolling 0x3C0
    to wake from CAN sleep after a J533 bridge switch, and fpke_establish_level8 retries 10 03 once after an extra wake burst."""
    from contitool.can import fpke as fpke_mod
    from contitool.can import transport as transport_mod

    class BenchSleepingFpkeBus(FakeFpkeBus):
        def __init__(self) -> None:
            super().__init__(sw_profile="83a")
            self.nm_frames: list[tuple[bool, bytes]] = []
            self.kl15_frames: list[bytes] = []
            self.uds_1003_count = 0

        def send(self, msg: can.Message, timeout: float | None = None) -> None:
            if msg.arbitration_id == FPKE_NM_WAKE_ID:
                self.nm_frames.append((bool(msg.is_extended_id), bytes(msg.data)))
                return
            if msg.arbitration_id == 0x3C0:
                self.kl15_frames.append(bytes(msg.data))
                return
            if msg.arbitration_id == FPKE_UDS_TX_ID and bytes(msg.data)[:3] == b"\x02\x10\x03":
                self.uds_1003_count += 1
                if self.uds_1003_count == 1:
                    # Simulate bench cluster still waking up on first 10 03 (drop reply -> TimeoutError)
                    return
            super().send(msg, timeout=timeout)

    # Speed up UDS timeout on the dropped first 10 03 so test runs in milliseconds
    orig_recv = fpke_mod.FpkeCanLink.receive_frame

    def _fast_recv(self, identifier: int | None = None, *, extended: bool | None = None, timeout: float = 2.0):
        return orig_recv(self, identifier, extended=extended, timeout=min(timeout, 0.03))

    monkeypatch.setattr(fpke_mod.FpkeCanLink, "receive_frame", _fast_recv)
    monkeypatch.setattr(fpke_mod.time, "sleep", lambda _s: None)

    bus = BenchSleepingFpkeBus()
    with FpkeCanLink("fake", bus=bus, sw_profile="83a") as link:
        link.set_kl15(True)
        assert (True, FPKE_NM_WAKE_DATA) in bus.nm_frames
        assert bus.kl15_frames
        valid_3c0_set = {build_fpke_drive_frame(0x3C0, c, kl15=True) for c in range(16)}
        assert all(frame in valid_3c0_set for frame in bus.kl15_frames)

        # Now establish Level 8 with wake_seconds > 0: first 10 03 drops, extra NM+KL15 burst fires, second 10 03 succeeds!
        bus.nm_frames.clear()
        bus.kl15_frames.clear()
        res = fpke_establish_level8(link, frame_delay=0.0, wake_seconds=0.05)
        assert res["vendor_level"] == 8
        assert bus.uds_1003_count >= 2
        assert (True, FPKE_NM_WAKE_DATA) in bus.nm_frames
        assert any(frame in valid_3c0_set for frame in bus.kl15_frames)

        # set_kl15(False) must also emit valid CRC8H2F 0x3C0 frames (kl15=False), never 00 00 00 00
        bus.kl15_frames.clear()
        link.set_kl15(False)
        valid_off_set = {build_fpke_drive_frame(0x3C0, c, kl15=False) for c in range(16)}
        assert len(bus.kl15_frames) == 3
        assert all(frame in valid_off_set for frame in bus.kl15_frames)
        assert b"\x00\x00\x00\x00" not in bus.kl15_frames

    # via_gateway=True must NEVER inject Komfort NM / 0x3C0 frames even when 10 03 times out with wake_seconds > 0
    bus_gw = BenchSleepingFpkeBus()
    with FpkeCanLink("fake", bus=bus_gw, via_gateway=True, sw_profile="83a") as link_gw:
        with pytest.raises(TimeoutError):
            fpke_establish_level8(link_gw, frame_delay=0.0, wake_seconds=0.05)
        assert bus_gw.nm_frames == []
        assert bus_gw.kl15_frames == []


def test_issues_223_234_mqba0_analog_clusters_route_to_kombi_vdd_not_fpke() -> None:
    """#223 (2G0920740C SW 1360) & #234 (6F0920740A SW 2511): analog VDO MQB-A0 clusters route to 17 Kombi VDD."""
    from contitool.core.kombi import is_kombi_ident

    for pn, sw in (("2G0920740C", "1360"), ("6F0920740A", "2511"), ("2G0920860A", "1360")):
        ident = [
            {"did": "F187", "value": pn},
            {"did": "F189", "value": sw},
            {"did": "F197", "value": "KOMBI"},
            {"did": "F17C", "value": "VDD-00001.01.19********"},
            {"did": "F19E", "value": "EV_DashBoardVDDMQBA0"},
        ]
        assert is_kombi_ident(ident) is True

    # Digital FPK_E clusters on EV_DashBoardVDDMQBA0 / AU27X must stay on FPK_E (is_kombi_ident == False)
    for pn, sw, odx in (
        ("2G0920790A", "1701", "EV_DashBoardVDDMQBA0"),
        ("6F0920790A", "4193", "EV_DashBoardVDDMQBA0"),
        ("2GD920320", "1703", "EV_DashBoardVDDMQBA0"),
        ("83A920700D", "5400", "EV_DashBoardVDDMQBA0"),
    ):
        ident_fpke = [
            {"did": "F187", "value": pn},
            {"did": "F189", "value": sw},
            {"did": "F197", "value": "KOMBI"},
            {"did": "F17C", "value": "VDD-00002.01.20********"},
            {"did": "F19E", "value": odx},
        ]
        assert is_kombi_ident(ident_fpke) is False
        assert is_fpke_ident(ident_fpke) is True


def test_issue_233_post_stream_14ee_rejection_diagnosed_before_uds_read() -> None:
    """#233: if 0x1BFCA2EE emits 14 ED/EE/EF during the 967-frame 0x1BFCA2ED stream, raise clear diagnostic."""

    class StreamDropRejectBus(FakeFpkeBus):
        def send(self, msg: can.Message, timeout: float | None = None) -> None:
            if msg.is_extended_id and msg.arbitration_id == 0x1BFCA2ED:
                self.ed_count += 1
                if self.ed_count == 100:
                    self.rx.append(
                        can.Message(
                            arbitration_id=FPKE_ARM_RESPONSE_ID,
                            data=bytes.fromhex("14eeffffffffffff"),
                            is_extended_id=True,
                        )
                    )
                return
            super().send(msg, timeout=timeout)

    orig_lang = get_lang()
    try:
        for lang, tok in (("ru", "14 EE"), ("en", "14 EE")):
            set_lang(lang)
            close_active_fpke_link()
            bus = StreamDropRejectBus(sw_profile="83a")
            with FpkeCanLink("fake", bus=bus, sw_profile="83a") as link:
                with pytest.raises(RuntimeError) as exc_info:
                    fpke_establish_level8(link, frame_delay=0.0, wake_seconds=0.0, post_exploit_sleep=0.0)
                assert tok in str(exc_info.value)
                assert "0x1BFCA2EE" in str(exc_info.value)
    finally:
        set_lang(orig_lang)


def test_issue_235_dflash_write_status4_prgerr_retries_with_erase() -> None:
    """#235: when a non-erased 64B DFlash write returns status==4 (PRGERR FSTATR=0x9000), retry with do_erase=True."""
    from contitool.can.fpke import fpke_write_dflash_blocks_in_session

    close_active_fpke_link()
    bus = FakeFpkeBus(sw_profile="1691")
    bus.vendor_level = 8
    bus.idst = b"\x00\x00\x00\x00"
    mask_mut = bytearray(bus.faci_mask)
    mask_mut[0x100:0x140] = b"\x01" * 64
    bus.faci_mask = bytes(mask_mut)

    blk_data = bytes(range(64))
    with FpkeCanLink("fake", bus=bus, sw_profile="1691") as link:
        rep = fpke_write_dflash_blocks_in_session(
            link,
            [{"blk_off": 0x100, "do_erase": False, "prog_mask": 0xFFFF, "data": blk_data}],
            retry_delay=0.0,
        )
    assert bus.faci_erases == 1
    assert rep["blocks_erased"] == 1
    assert rep["blocks_written"] == 1
    assert rep["busy_retries"] == 1
    assert bytes(bus.dflash[0x100:0x140]) == blk_data


def test_fpke_wedged_eel_nvm_recovery_5na920790d_sw1691(tmp_path: Path) -> None:
    """5NA920790D SW 1691 with wedged R_EEL/NvM (7F 22/2E 78 on F187/F198/0514) recovers cleanly via 22 0514 fast-path."""
    import struct

    from contitool.can import can_identify
    from contitool.can.fpke import can_fpke_write_dflash
    from contitool.core.fpke import EEL_83A_IDS, analyze_fpke_dflash, apply_fpke_dflash_edits, normalize_fpke_dflash_for_faci
    from test_fpke import _put_eel_record, build_synthetic_fpke_dflash

    # Build a clean 5NA920790D SW 1691 backup DataFlash
    clean_df_mut = bytearray(build_synthetic_fpke_dflash())
    r45 = bytearray(b"\xff" * EEL_83A_IDS[0x45])
    r45[:2] = struct.pack("<H", len(r45))
    r45[2:6] = b"1691"
    r45[37:48] = b"5NA920790D "
    _put_eel_record(clean_df_mut, 3, 0, 0x7F0, 0x45, bytes(r45), active=True)
    clean_backup_df = bytes(clean_df_mut)

    # Simulate a mid-write R_EEL collision in live DataFlash (broken FEE size header / collided record in VB 3)
    collided_df_mut = bytearray(clean_backup_df)
    collided_df_mut[3 * 0x800 + 0x7F0 : 3 * 0x800 + 0x7F4] = b"\x00\x00\x00\x00"
    collided_live_df = bytes(collided_df_mut)

    class WedgedEelFpkeBus(FakeFpkeBus):
        def __init__(self) -> None:
            super().__init__(sw_profile="1703")
            self.dflash = collided_live_df
            _, m = normalize_fpke_dflash_for_faci(self.dflash, None)
            self.faci_mask = bytearray(m)
            self.ident_map[0xF187] = b"5NA920790D "
            self.ident_map[0xF189] = b"1691"
            self.ident_map[0xF197] = b"KOMBI       "
            self.ident_map[0xF190] = b"WVWZZZ3CZWE000001"
            self.ident_map[0xF19E] = b"EV_DashBoardVDDMQBA0"
            self.ident_map[0x0514] = b"\x01"  # Loaded into RAM [0xFEDED15D] = 0x01 at boot NvM_ReadAll
            self.ondemand_eel_dids = {0xF187, 0xF191, 0xF1A3, 0xF18C, 0xF17C}
            self.sent_2e_dids: list[int] = []
            self.pre_reset_f187_count = 0

        def _handle_uds(self, req: bytes) -> None:
            sid = req[0]
            if sid == 0x22 and len(req) >= 3 and self.swresa_resets == 0:
                did = int.from_bytes(req[1:3], "big")
                if did == 0xF187:
                    self.pre_reset_f187_count += 1
                if did in self.ondemand_eel_dids:
                    # Wedged R_EEL queues NvM_ReadBlock(0x91) behind stuck pool and only emits 7F 22 78
                    self._push_uds_reply(b"\x7f\x22\x78")
                    return
            if sid == 0x2E and len(req) >= 3 and self.swresa_resets == 0:
                did = int.from_bytes(req[1:3], "big")
                self.sent_2e_dids.append(did)
                # Wedged R_EEL hangs NvM_WriteBlock(0x116 / 0x24) in 7F 2E 78 forever
                self._push_uds_reply(b"\x7f\x2e\x78")
                return
            super()._handle_uds(req)

    # 1. Direct bus identification recovers Dcm after F187 0x78 and still reads ROM/RAM DIDs (including F189=1691)
    close_active_fpke_link()
    id_bus = WedgedEelFpkeBus()
    id_res = can_identify("fake", target="fpke", bus=id_bus)
    assert id_res["responding"] is True
    assert id_res["ecu_kind"] == "fpke"
    by_did = {item["did"]: item["value"] for item in id_res["ident"]}
    assert by_did["F189"] == "1691"
    assert by_did["F197"] == "KOMBI"
    assert by_did["F190"] == "WVWZZZ3CZWE000001"

    # 2. Full backup restore skips 22 F187, 2E F198, and 2E 0514 completely and heals collided DataFlash
    close_active_fpke_link()
    restore_bus = WedgedEelFpkeBus()
    restore_path = tmp_path / "Dflash_clean_backup.bin"
    restore_path.write_bytes(clean_backup_df)
    rep_restore = can_fpke_write_dflash(
        "fake",
        restore_path,
        session_dir=tmp_path / "restore_wedged",
        frame_delay=0.0,
        wake_seconds=0.0,
        full_rewrite=True,
        keep_open=False,
        bus=restore_bus,
    )
    assert rep_restore["ok"] is True
    assert rep_restore["sw_profile"] == "1703"
    assert rep_restore["mode"] == "full_blank_checked_diff"
    assert restore_bus.pre_reset_f187_count == 0
    assert restore_bus.sent_2e_dids == []
    assert restore_bus.swresa_resets == 1
    assert any(it["did"] == "F187" and it["value"] == "5NA920790D" for it in rep_restore["ident"])
    assert analyze_fpke_dflash(restore_bus.dflash)["metadata"]["part_number"] == "5NA920790D"

    # 3. Differential write (base_dflash + odometer -> 7700 km) onto collided live DataFlash auto-upgrades to full heal
    close_active_fpke_link()
    edit_bus = WedgedEelFpkeBus()
    edited_7700 = apply_fpke_dflash_edits(clean_backup_df, odometer_km=7700)
    rep_edit = can_fpke_write_dflash(
        "fake",
        edited_7700,
        base_dflash=clean_backup_df,
        session_dir=tmp_path / "edit_wedged",
        frame_delay=0.0,
        wake_seconds=0.0,
        full_rewrite=False,
        keep_open=False,
        bus=edit_bus,
    )
    assert rep_edit["ok"] is True
    assert rep_edit["mode"] == "full_blank_checked_diff"
    assert edit_bus.sent_2e_dids == []
    info_after = analyze_fpke_dflash(edit_bus.dflash)
    assert info_after["metadata"]["part_number"] == "5NA920790D"
    assert info_after["metadata"]["odometer_km"] == 7700


def test_rc51_review_regressions_pending_fg_noise_scan_virgin_and_elv_k5(tmp_path: Path) -> None:
    """Verify rc49..rc51 review edge cases: max_pending single-0x78 timeout, FG-noise collided DRP, bus scan, virgin 0310/FPK_E, ELV K_5."""
    import struct

    from contitool.can.ecus import _read_ident_dids
    from contitool.can.fpke import _is_live_eel_pool_degraded
    from contitool.can.transport import J533CanLink
    from contitool.core.fpke import EEL_83A_IDS, EEL_MARK, fpke_eel_layout, normalize_fpke_dflash_for_faci
    from contitool.core.kombi import EEL_KOMBI_0310_IDS, analyze_kombi_dflash, apply_kombi_dflash_edits
    from contitool.gui.screens.elv import ElvScreen
    from test_fpke import _put_eel_record, build_synthetic_fpke_dflash

    # 1. FpkeCanLink.request_uds max_pending raises was_pending=True ("pending (0x78)") even when only one 0x78 frame arrived
    class Single78Bus(FakeFpkeBus):
        def _handle_uds(self, req: bytes) -> None:
            if req == b"\x22\xf1\x87":
                self._push_uds_reply(b"\x7f\x22\x78")
                return
            super()._handle_uds(req)

    close_active_fpke_link()
    s78_bus = Single78Bus(sw_profile="1703")
    s78_bus.ident_map[0xF189] = b"1691"
    s78_bus.ident_map[0x0514] = b"\x01"
    with FpkeCanLink("fake", bus=s78_bus) as link:
        with pytest.raises(TimeoutError, match=r"pending \(0x78\)") as exc_info:
            link.request_uds(b"\x22\xf1\x87", 0x62, timeout=0.1, max_pending=0.15)
        assert getattr(exc_info.value, "was_pending", False) is True

    # Full read without fallback_sw_profile on wedged F187 still marks _eel_nvm_busy and succeeds
    rd_res = can_fpke_full_read(
        "fake",
        session_dir=tmp_path / "full_read_single78",
        frame_delay=0.0,
        wake_seconds=0.0,
        ident=[{"did": "F187", "value": "17"}],
        bus=s78_bus,
    )
    assert rd_res["sw_profile"] == "1703"

    # 2. PN-dependent SW version ("0610" on 17A920790 -> profile "0640") is never misrouted to "83a" by blank ident=[{"did":"F187","value":"17"}]
    close_active_fpke_link()
    pn_dep_bus = FakeFpkeBus(sw_profile="0640")
    pn_dep_bus.ident_map[0xF189] = b"0610"
    pn_dep_bus.ident_map[0xF187] = b"17A920790  "
    rd_0610 = can_fpke_full_read(
        "fake",
        session_dir=tmp_path / "read_0610",
        frame_delay=0.0,
        wake_seconds=0.0,
        ident=[{"did": "F187", "value": "17"}],
        bus=pn_dep_bus,
    )
    assert rd_0610["sw_profile"] == "0640"

    # 3. _is_live_eel_pool_degraded ignores ghost 0x55555555 floating-gate residue before Blank-Check (`BCST == 0`)
    # and detects genuinely programmed (`BCST == 1`) torn DRPs once hardware Blank-Check has scanned the VB.
    base_df = bytearray(build_synthetic_fpke_dflash())
    r60_new = bytearray(b"\xff" * EEL_83A_IDS[0x60])
    r60_new[:2] = struct.pack("<H", len(r60_new))
    struct.pack_into("<3I", r60_new, 4, 20000, 20000, 20000)
    _put_eel_record(base_df, 3, 0, 0x7F0, 0x60, bytes(r60_new), active=True)
    clean_ref, mask_ref = normalize_fpke_dflash_for_faci(bytes(base_df), None)

    fg_collided = bytearray(base_df)
    struct.pack_into("<I", fg_collided, 0 * 0x800 + 0x7FC, EEL_MARK)
    struct.pack_into("<I", fg_collided, 0 * 0x800 + 0x700, 0xDEADBEEF)
    vb3 = 3 * 0x800
    struct.pack_into("<4I", fg_collided, vb3 + 0x28, EEL_MARK, 0xFFFFFFFF, 0xFFFFFFFF, 0x0060 | (0x7F0 << 16))
    lay = fpke_eel_layout(None, bytes(fg_collided))
    est_df, est_mask = normalize_fpke_dflash_for_faci(bytes(fg_collided), None)
    assert _is_live_eel_pool_degraded(lay, est_df, est_mask, clean_ref, mask_ref, raw_live_df=bytes(fg_collided)) is False
    hw_mask = bytearray(est_mask)
    hw_mask[vb3 + 0x28 : vb3 + 0x2C] = b"\xff\xff\xff\xff"
    hw_mask[vb3 + 0x34 : vb3 + 0x38] = b"\xff\xff\xff\xff"
    assert _is_live_eel_pool_degraded(lay, est_df, hw_mask, clean_ref, mask_ref, hw_checked_vbs={3}) is True

    # 4. GUI Bus Scan `_read_ident_dids` recovers Dcm after wedged F187 and still reads F189/F197/F190
    s78_scan_bus = Single78Bus(sw_profile="1703")
    s78_scan_bus.ident_map[0xF189] = b"1691"
    s78_scan_bus.ident_map[0xF197] = b"KOMBI       "
    s78_scan_bus.ident_map[0xF190] = b"WVWZZZ3CZWE000001"
    with J533CanLink("fake", bus=s78_scan_bus) as j_link:
        j_link.UDS_TX_ID = 0x714
        j_link.UDS_RX_ID = 0x77E
        scan_ident = _read_ident_dids(j_link, keepalive_direct_fpke=True)
    scan_map = {it["did"]: it["value"] for it in scan_ident}
    assert scan_map["F189"] == "1691"
    assert scan_map["F197"] == "KOMBI"
    assert scan_map["F190"] == "WVWZZZ3CZWE000001"

    # 5. Virgin FPK_E (24B EEL 0x66) and virgin Kombi 0310 (22B EEL 0x66) with blank r68 never misdetect SW 2220 layout
    virgin_fpke = bytearray(build_synthetic_fpke_dflash())
    # Wipe EEL 0x68 in VB 2 to all-0xFF (except 2B FEE size header) to simulate a virgin/blank r68
    lay_vf = fpke_eel_layout(None, bytes(virgin_fpke))
    edited_vf = apply_fpke_dflash_edits(
        bytes(virgin_fpke),
        cs_hex="FF" * 16,
        partners_mask=0x23,
        key_over_can=True,
    )
    vf_cfg = analyze_fpke_dflash(edited_vf)["immo_config"]
    assert vf_cfg["partners_mask"] == 0x23
    assert vf_cfg["key_over_can"] is True

    # Build a minimal virgin Kombi 0310 DataFlash (EEL 0x66 = 22 B, EEL 0x68 = all 0xFF)
    from contitool.core.kombi import build_kombi_eel_dflash
    from test_kombi import _build_synthetic_kombi_records

    recs_k0310 = _build_synthetic_kombi_records()
    recs_k0310[0x0068] = struct.pack("<H", EEL_KOMBI_0310_IDS[0x0068]) + (b"\xff" * (EEL_KOMBI_0310_IDS[0x0068] - 2))
    virgin_k0310 = build_kombi_eel_dflash(recs_k0310)
    edited_k0310 = apply_kombi_dflash_edits(virgin_k0310, partners_mask=0x23, key_over_can=True)
    k0310_cfg = analyze_kombi_dflash(edited_k0310)["immo_config"]
    assert k0310_cfg["partners_mask"] == 0x23
    assert k0310_cfg["key_over_can"] is True

    # 6. ElvScreen._has_positive_unit_match never matches on part_number alone across two different 3Q0905861B units
    assert ElvScreen._has_positive_unit_match(
        {"part_number": "3Q0905861B", "vin": "-----------------"},
        {"part_number": "3Q0905861B", "vin": "WVWZZZAUZJW000001"},
    ) is False
    assert ElvScreen._has_positive_unit_match(
        {"part_number": "3Q0905861B"},
        {"part_number": "3Q0905861B"},
    ) is False
    assert ElvScreen._has_positive_unit_match(
        {"part_number": "3Q0905861B", "fazit": "TST-ABC01.01.2000000001"},
        {"part_number": "3Q0905861B", "fazit": "TST-ABC01.01.2000000001"},
    ) is True






