"""Tests for WFS5 S0/S1 & 32-byte Dealer Sync calculator, live 22 02F9 ELV CS recovery, and 189-byte MQB-IMMO.bin."""

from __future__ import annotations

import json
import os
from pathlib import Path
import zlib

import pytest

from contitool.can.elv import can_elv_recover_cs_via_02f9
from contitool.cli.main import main as cli_main
from contitool.core import (
    MQB_IMMO_BIN_SIZE,
    build_kombi_eel_dflash,
    compare_fpke_immo_passports,
    export_mqb_immo_bin,
    extract_fpke_immo_passport,
    extract_kombi_immo_passport,
    extract_mqb_immo_passport,
    fpke_calculate_s0_s1_from_cs,
    fpke_compute_dealer_key_sync,
    fpke_derive_partner_cs,
    fpke_enumerate_elv_cs_candidates,
    fpke_recover_elv_cs_from_02f9,
    fpke_slots_from_s0_s1,
    fpke_verify_s0_s1,
    is_mqb_immo_bin,
    parse_mqb_immo_bin,
    transfer_kombi_donor_to_target,
)
from test_elv import FakeElvBus, make_synth_elv_dflash
from test_kombi import _build_synthetic_kombi_records

SYNTH_KC_HEX = "0112233445566778899AABBCCDDEEFF0"
SYNTH_S0 = bytes.fromhex("102132435465768798A9BACBDCEDFE0F")
SYNTH_S1 = bytes.fromhex("A1B2C3D4E5F60718293A4B5C6D7E8F90")


def _synth_crc_pair(s0: bytes = SYNTH_S0, s1: bytes = SYNTH_S1) -> tuple[str, str]:
    slot_a, slot_b = fpke_slots_from_s0_s1(s0, s1)
    crc_a = (zlib.crc32(slot_a) & 0xFFFFFFFF).to_bytes(4, "little").hex().upper()
    crc_b = (zlib.crc32(slot_b) & 0xFFFFFFFF).to_bytes(4, "little").hex().upper()
    return crc_a, crc_b


@pytest.mark.parametrize(
    ("mask", "use_keys"),
    [
        (0x00, ()),
        (0x01, ("ecu",)),
        (0x02, ("tcu",)),
        (0x03, ("ecu", "tcu")),
        (0x20, ("elv",)),
        (0x21, ("ecu", "elv")),
        (0x22, ("tcu", "elv")),
        (0x23, ("ecu", "tcu", "elv")),
        (0x63, ("ecu", "tcu", "elv", "ocu")),
        (0x05, ("ecu", "msg2")),
    ],
)
def test_wfs5_solver_all_sync_modes(mask: int, use_keys: tuple[str, ...]) -> None:
    crc_a, crc_b = _synth_crc_pair()
    partner_cs = fpke_derive_partner_cs(SYNTH_S0, SYNTH_S1)
    kwargs = {f"{k}_cs": partner_cs[k] for k in use_keys}

    res = fpke_calculate_s0_s1_from_cs(
        dash_cs=SYNTH_KC_HEX,
        crc_a_le=crc_a,
        crc_b_le=crc_b,
        partners_mask=mask,
        **kwargs,
    )

    ver = fpke_verify_s0_s1(
        bytes.fromhex(res["s0_hex"]),
        bytes.fromhex(res["s1_hex"]),
        crc_a,
        crc_b,
    )
    assert ver["valid"] is True
    assert res["all_adapted_partners_covered"] is True
    assert res["missing_adapted_partners"] == []
    assert len(res["dealer_sync_hex"]) == 64

    # Every provided CS must match its slice of the solved (S0, S1) byte-for-byte
    solved_cs = res["derived_partner_cs"]
    for k in use_keys:
        assert solved_cs[k] == partner_cs[k]


def test_mode_23_recovers_100_percent_exact_factory_s0_s1_and_dealer_sync() -> None:
    crc_a, crc_b = _synth_crc_pair()
    partner_cs = fpke_derive_partner_cs(SYNTH_S0, SYNTH_S1)
    expected_sync = fpke_compute_dealer_key_sync(SYNTH_KC_HEX, SYNTH_S0, SYNTH_S1).hex().upper()

    res = fpke_calculate_s0_s1_from_cs(
        dash_cs=SYNTH_KC_HEX,
        crc_a_le=crc_a,
        crc_b_le=crc_b,
        ecu_cs=partner_cs["ecu"],
        tcu_cs=partner_cs["tcu"],
        elv_cs=partner_cs["elv"],
        partners_mask=0x23,
    )

    assert res["exact_factory_s0_s1"] is True
    assert res["s0_hex"] == SYNTH_S0.hex().upper()
    assert res["s1_hex"] == SYNTH_S1.hex().upper()
    assert res["dealer_sync_hex"] == expected_sync
    assert res["slot_a_mode"] == "exact_known"
    assert res["slot_b_mode"] == "exact_crc32_recovered"


def test_mode_21_ecu_plus_elv_uses_symmetric_cyclic_slot_b_tie() -> None:
    crc_a, crc_b = _synth_crc_pair()
    partner_cs = fpke_derive_partner_cs(SYNTH_S0, SYNTH_S1)

    res = fpke_calculate_s0_s1_from_cs(
        dash_cs=SYNTH_KC_HEX,
        crc_a_le=crc_a,
        crc_b_le=crc_b,
        ecu_cs=partner_cs["ecu"],
        elv_cs=partner_cs["elv"],
        partners_mask=0x21,
    )

    assert res["all_adapted_partners_covered"] is True
    assert res["s0_hex"] == SYNTH_S0.hex().upper()
    # In mode 21 (ECU + ELV), S1[0:4] and S1[12:16] are unused and tied cyclically X_{j mod 4}: B[0:4] == B[12:16]
    s1_out = bytes.fromhex(res["s1_hex"])
    assert s1_out[4:12] == SYNTH_S1[4:12]
    assert s1_out[0:4] == s1_out[12:16]


def test_overlap_conflict_and_missing_adapted_partner_warnings() -> None:
    crc_a, crc_b = _synth_crc_pair()
    partner_cs = fpke_derive_partner_cs(SYNTH_S0, SYNTH_S1)

    # Corrupt last byte of TCU CS (which overlaps S0[15] in ECU CS)
    bad_tcu = partner_cs["tcu"][:-2] + ("00" if partner_cs["tcu"][-2:] != "00" else "FF")
    with pytest.raises(ValueError, match="S0\\[15\\]"):
        fpke_calculate_s0_s1_from_cs(
            dash_cs=SYNTH_KC_HEX,
            crc_a_le=crc_a,
            crc_b_le=crc_b,
            ecu_cs=partner_cs["ecu"],
            tcu_cs=bad_tcu,
        )

    # Cluster mask is 0x23 (ECU + TCU + ELV), but TCU CS was omitted
    partial = fpke_calculate_s0_s1_from_cs(
        dash_cs=SYNTH_KC_HEX,
        crc_a_le=crc_a,
        crc_b_le=crc_b,
        ecu_cs=partner_cs["ecu"],
        elv_cs=partner_cs["elv"],
        partners_mask=0x23,
    )
    assert partial["all_adapted_partners_covered"] is False
    assert partial["missing_adapted_partners"] == ["tcu"]
    assert partial["warnings_en"] and "02 Gearbox" in partial["warnings_en"][0]


def test_256_candidate_elv_cs_recovery_offline_and_live_can() -> None:
    crc_a, crc_b = _synth_crc_pair()
    partner_cs = fpke_derive_partner_cs(SYNTH_S0, SYNTH_S1)
    true_elv_bytes = bytes.fromhex(partner_cs["elv"])

    cands = fpke_enumerate_elv_cs_candidates(partner_cs["ecu"], partner_cs["tcu"], crc_a)
    assert len(cands) == 256
    assert len(set(cands)) == 256
    assert true_elv_bytes in cands

    # Test live read-only CAN 22 02E0 -> 22 02F9 recovery against MockElvBus
    elv_df = make_synth_elv_dflash(
        vin="WVWZZZAUZJW000001",
        k5_hex=partner_cs["elv"],
        power_class=0x6F,
        fazit="TST-ELV01.01.0000000001",
    )
    bus = FakeElvBus(elv_df, seed10=b"\x17" * 10)
    live_rec = can_elv_recover_cs_via_02f9(
        "MOCK",
        ecu_cs=partner_cs["ecu"],
        tcu_cs=partner_cs["tcu"],
        crc_a_le=crc_a,
        bus=bus,
    )
    assert live_rec["elv_cs_hex"] == partner_cs["elv"]
    assert live_rec["candidates_tested"] == 256

    # Feed recovered ELV CS into solver -> 100% exact factory S0/S1
    full = fpke_calculate_s0_s1_from_cs(
        dash_cs=SYNTH_KC_HEX,
        crc_a_le=crc_a,
        crc_b_le=crc_b,
        ecu_cs=partner_cs["ecu"],
        tcu_cs=partner_cs["tcu"],
        elv_cs=live_rec["elv_cs_hex"],
        partners_mask=0x23,
    )
    assert full["exact_factory_s0_s1"] is True
    assert full["s0_hex"] == SYNTH_S0.hex().upper()
    assert full["s1_hex"] == SYNTH_S1.hex().upper()


def test_mqb_immo_bin_189_export_parse_compare_and_transfer() -> None:
    donor_recs = _build_synthetic_kombi_records(
        vin="WVWZZZAUZGW000001",
        part_number="5NA920740B",
        cs_kc=bytes.fromhex(SYNTH_KC_HEX),
        odometer_km=42000,
    )
    donor_df = build_kombi_eel_dflash(donor_recs)

    blob, parsed = export_mqb_immo_bin(donor_df)
    assert len(blob) == MQB_IMMO_BIN_SIZE == 189
    assert is_mqb_immo_bin(blob) is True
    assert parsed["metadata"]["vin"] == "WVWZZZAUZGW000001"
    assert parsed["items"][0]["hex"].upper() == SYNTH_KC_HEX

    p_mqb = extract_mqb_immo_passport(blob)
    assert extract_fpke_immo_passport(blob)["immo"]["vin"] == "WVWZZZAUZGW000001"
    assert extract_kombi_immo_passport(blob)["immo"]["cs"] == SYNTH_KC_HEX

    cmp_res = compare_fpke_immo_passports(donor_df, blob)
    assert cmp_res["semantic_match"] is True

    # Donor A (189-byte MQB-IMMO.bin) -> Recipient B (Kombi 64 KiB DataFlash)
    recip_recs = _build_synthetic_kombi_records(
        vin="WVWZZZAUZGW000002",
        part_number="5NA920850B",
        cs_kc=bytes.fromhex("AA" * 15 + "BB"),
        odometer_km=10000,
    )
    recip_df = build_kombi_eel_dflash(recip_recs)
    updated_df, summary = transfer_kombi_donor_to_target(
        blob,
        recip_df,
        copy_immo=True,
        copy_keys=True,
        copy_odometer=False,
        copy_cp=False,
    )
    assert summary["copied_sections"]["immo"] is True
    after = extract_kombi_immo_passport(updated_df)
    assert after["immo"]["vin"] == "WVWZZZAUZGW000001"
    assert after["immo"]["cs"] == SYNTH_KC_HEX
    assert after["cluster_metadata"]["part_number"] == "5NA920850B"
    assert p_mqb["immo"]["keys"] == after["immo"]["keys"]


def test_cli_export_mqb_immo_and_calc_sync(tmp_path: Path) -> None:
    crc_a, crc_b = _synth_crc_pair()
    partner_cs = fpke_derive_partner_cs(SYNTH_S0, SYNTH_S1)
    recs = _build_synthetic_kombi_records(
        vin="WVWZZZAUZGW000001",
        cs_kc=bytes.fromhex(SYNTH_KC_HEX),
    )
    # Stamp synthetic CRC-32(A/B) and partners_mask=0x23 into EEL 0x0068
    r68 = bytearray(recs[0x68])
    r68[0x38:0x3C] = bytes.fromhex(crc_a)
    r68[0x3C:0x40] = bytes.fromhex(crc_b)
    r68[0x41] = 0x23
    recs[0x68] = bytes(r68)

    df_path = tmp_path / "Dflash.bin"
    df_path.write_bytes(build_kombi_eel_dflash(recs))
    mqb_path = tmp_path / "MQB-IMMO-WVWZZZAUZGW000001.bin"
    json_out = tmp_path / "sync_out.json"

    rc_exp = cli_main(["kombi", "export-mqb-immo", "--dflash", str(df_path), "-o", str(mqb_path)])
    assert rc_exp == 0
    assert mqb_path.stat().st_size == 189

    rc_calc = cli_main(
        [
            "kombi",
            "calc-sync",
            "--dflash",
            str(mqb_path),
            "--ecu-cs",
            partner_cs["ecu"],
            "--tcu-cs",
            partner_cs["tcu"],
            "--elv-cs",
            partner_cs["elv"],
            "-o",
            str(json_out),
        ]
    )
    assert rc_calc == 0
    out_data = json.loads(json_out.read_text(encoding="utf-8"))
    assert out_data["exact_factory_s0_s1"] is True
    assert out_data["s0_hex"] == SYNTH_S0.hex().upper()
    assert out_data["s1_hex"] == SYNTH_S1.hex().upper()
    assert out_data["dealer_sync_hex"] == fpke_compute_dealer_key_sync(SYNTH_KC_HEX, SYNTH_S0, SYNTH_S1).hex().upper()


def test_gui_sync_calculator_dialog_headless(tmp_path: Path) -> None:
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from PySide6.QtWidgets import QApplication

    from contitool.gui.dialogs.sync_calculator import ClusterSyncCalculatorDialog

    _app = QApplication.instance() or QApplication([])

    crc_a, crc_b = _synth_crc_pair()
    partner_cs = fpke_derive_partner_cs(SYNTH_S0, SYNTH_S1)
    recs = _build_synthetic_kombi_records(vin="WVWZZZAUZGW000001", cs_kc=bytes.fromhex(SYNTH_KC_HEX))
    r68 = bytearray(recs[0x68])
    r68[0x38:0x3C] = bytes.fromhex(crc_a)
    r68[0x3C:0x40] = bytes.fromhex(crc_b)
    r68[0x41] = 0x23
    recs[0x68] = bytes(r68)
    mqb_blob, _ = export_mqb_immo_bin(build_kombi_eel_dflash(recs))

    applied: list[tuple[str, str]] = []
    dlg = ClusterSyncCalculatorDialog(
        dflash_bytes=mqb_blob,
        source_path=tmp_path / "MQB-IMMO.bin",
        initial_elv_cs_hex=partner_cs["elv"],
        on_apply_s0_s1=lambda s0, s1: applied.append((s0, s1)),
    )
    try:
        assert dlg.ed_vin.text() == "WVWZZZAUZGW000001"
        assert dlg.ed_dash_cs.text() == SYNTH_KC_HEX
        assert dlg.ed_elv_cs.text() == partner_cs["elv"]

        dlg.ed_ecu_cs.setText(partner_cs["ecu"])
        dlg.ed_tcu_cs.setText(partner_cs["tcu"])

        assert dlg.ed_out_s0.text() == SYNTH_S0.hex().upper()
        assert dlg.ed_out_s1.text() == SYNTH_S1.hex().upper()
        assert len(dlg.ed_dealer_sync.text()) == 64

        dlg.apply_and_close()
        assert applied == [(SYNTH_S0.hex().upper(), SYNTH_S1.hex().upper())]
    finally:
        dlg.deleteLater()
