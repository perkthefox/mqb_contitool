"""Tests for VNCI warning, Bosch MRR T8 pinout, FRF upgrade suggestion, FBLv RSA patch, and custom SWaP RSA / FSC."""

from __future__ import annotations

import json
import os
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest  # noqa: E402

from contitool.can import (  # noqa: E402
    FoundAdapter,
    can_mrr_flash_frf,
    can_mrr_patch_fblv_rsa,
    can_mrr_set_swap_rsa_key,
    is_vnci_adapter,
)
from contitool.cli.formatting import format_guide_text  # noqa: E402
from contitool.cli.main import main as cli_main  # noqa: E402
from contitool.core import (  # noqa: E402
    MRR_FBLV_MAGIC,
    MRR_FBLV_RSA_MODULUS,
    MRR_FBLV_RSA_VERIFY_HEAD_PATCHED,
    MRR_FBLV_RSA_VERIFY_HEAD_STOCK,
    MRR_FBLV_RSA_VERIFY_TAIL,
    MRR_FBLV_SECTOR_ADDR,
    MRR_FBLV_SECTOR_SIZE,
    MRR_PROFILES,
    T8_MRR_BENCH_PINS,
    generate_rsa1024_e3_keypair,
    mrr_build_signed_swap_fsc,
    mrr_compute_ecu_boot_sum,
    mrr_frf_compatibility,
    mrr_inspect_fblv_rsa_state,
    mrr_inspect_swap_rsa_key,
    mrr_patch_fblv_rsa_check,
    mrr_recommended_frf_upgrades,
    mrr_set_swap_rsa_key,
    mrr_support_info,
    mrr_verify_swap_fsc,
    save_rsa1024_keypair_bundle,
)
from contitool.core.constants import PKCS1_DIGESTINFO_SHA1  # noqa: E402
from contitool.core.mrr import MrrFrfBlock, MrrFrfImage  # noqa: E402
from contitool.gui import connection  # noqa: E402
from contitool.gui.app import create_window  # noqa: E402
from contitool.gui.dialogs.crypto import MrrFscDialog  # noqa: E402
from contitool.gui.dialogs.guide import GuideDialog  # noqa: E402
from contitool.gui.dialogs.problem_report import ProblemReportDialog  # noqa: E402
from contitool.gui.widgets.pinout_card import MrrPinoutCard  # noqa: E402
from contitool.i18n import set_lang  # noqa: E402
from contitool.report import Failure  # noqa: E402
from test_mrr import FakeMrrBus, _build_synthetic_mrr_cflash  # noqa: E402


def _populate_synthetic_fblv_and_swap_rsa(raw_cflash: bytes, profile_code: str, *, fn_rel: int = 0x8C14) -> bytes:
    """Populate realistic FBLv header + RSA verify prologue/anchor and stock SWaP RSA modulus in a synthetic CFlash."""
    prof = MRR_PROFILES[profile_code]
    buf = bytearray(raw_cflash)
    fbl_base = MRR_FBLV_SECTOR_ADDR
    buf[fbl_base : fbl_base + 4] = MRR_FBLV_MAGIC
    fn_abs = fbl_base + fn_rel
    buf[fn_abs : fn_abs + 4] = MRR_FBLV_RSA_VERIFY_HEAD_STOCK
    buf[fn_abs + 4 : fn_abs + 4 + len(MRR_FBLV_RSA_VERIFY_TAIL)] = MRR_FBLV_RSA_VERIFY_TAIL
    mod_abs = fn_abs + 0x192
    buf[mod_abs : mod_abs + 128] = MRR_FBLV_RSA_MODULUS
    buf[mod_abs + 128 : mod_abs + 131] = b"\x00\x00\x03"
    buf[mod_abs + 131 : mod_abs + 131 + len(PKCS1_DIGESTINFO_SHA1)] = PKCS1_DIGESTINFO_SHA1

    key_pa = int(prof["swap_rsa_key_pa"])
    stock_mod = bytes.fromhex(str(prof["swap_rsa_stock_modulus_hex"]))
    buf[key_pa : key_pa + 128] = stock_mod
    if "swap_rsa_verify_patch" in prof:
        v_pa, v_stock_hex, _v_patched_hex = prof["swap_rsa_verify_patch"]
        v_stock = bytes.fromhex(str(v_stock_hex))
        buf[int(v_pa) : int(v_pa) + len(v_stock)] = v_stock
    return bytes(buf)


def _make_sample_frf(*, rsa_valid: bool = True, crc_valid: bool = True) -> MrrFrfImage:
    import zlib

    drv_data = b"\x00" * 1024
    app_data = b"\x55" * 4096
    drv = MrrFrfBlock(
        name="DB_99ERASEROUTI",
        block_id=0x99,
        data_format=0x00,
        stream=drv_data,
        data=drv_data,
        uncompressed_size=len(drv_data),
        signature=b"\x11" * 128,
        crc32=zlib.crc32(drv_data) & 0xFFFFFFFF,
        sha256="0" * 64,
        rsa_valid=rsa_valid,
        crc_valid=crc_valid,
    )
    app = MrrFrfBlock(
        name="DB_10FLASHDATA",
        block_id=0x10,
        data_format=0x00,
        stream=app_data,
        data=app_data,
        uncompressed_size=len(app_data),
        signature=b"\x22" * 128,
        crc32=zlib.crc32(app_data) & 0xFFFFFFFF,
        sha256="1" * 64,
        rsa_valid=rsa_valid,
        crc_valid=crc_valid,
    )
    return MrrFrfImage(
        name="FL_5Q0907572P_0682___S",
        kind="ODX",
        part_number="5Q0907572P",
        sw_version="0682",
        generation=2,
        mcu="MPC5675K",
        family="MRRevo14F",
        fds_project_id="VW416",
        layers=("EV_ACCBOSCHVW416",),
        sa2="6807",
        alfid="0141",
        driver=drv,
        app=app,
        profile_sw="0682",
        is_engineering=False,
    )


# ── Deliverable 1: VNCI Instability Warning ─────────────────────────────────
def test_vnci_instability_warning_detection_and_gui_visibility(monkeypatch) -> None:
    assert is_vnci_adapter("dpdu", "VW_PDUAPI") is True
    assert is_vnci_adapter("j2534", "VNCI_6154A", "VNCI J2534") is True
    assert is_vnci_adapter("slcan", "/dev/cu.usbmodem1101", "CANable2") is False

    from PySide6.QtCore import QSettings

    set_lang("ru")
    settings = QSettings()
    saved_qsettings = {k: settings.value(k) for k in ("can/interface", "can/port", "can/title")}
    app, win = create_window()
    try:
        win.conn.interface, win.conn.port, win.conn.title = "slcan", "", ""
        monkeypatch.setattr(
            connection,
            "discover_adapters",
            lambda: [
                FoundAdapter("dpdu", "VW_PDUAPI", "VAS 6154 / VNCI", "D-PDU 27.2.0 · VW_PDUAPI", driver="27.2.0"),
                FoundAdapter("slcan", "/dev/cu.usbmodem1101", "CANable2", "SLCAN · /dev/cu.usbmodem1101"),
            ],
        )
        dlg = connection.ConnectionDialog(win.conn, win)
        while dlg._scan is not None:
            dlg._scan.wait(3000)
            app.processEvents()

        # DPDU / VNCI selected -> callout visible with instability & priority warning
        assert dlg.vnci_callout.isVisibleTo(dlg)
        assert "нестабильна" in dlg.vnci_callout.label.text()
        assert "наименьшего приоритета" in dlg.vnci_callout.label.text()

        # SLCAN selected -> VNCI callout hidden
        dlg.list.setCurrentRow(1)
        assert not dlg.vnci_callout.isVisibleTo(dlg)

        # Save DPDU / VNCI -> MainWindow shows persistent VNCI warning banner and ProblemReportDialog shows callout
        dlg.list.setCurrentRow(0)
        dlg._save()
        win.show()
        app.processEvents()
        assert win.conn.is_vnci is True
        assert win.vnci_banner_wrap.isVisibleTo(win)
        assert "VNCI" in win.vnci_banner.label.text()

        #GuideDialog opened from nested ConnectionDialog still detects active MRR workspace via parent chain
        win.mrr_screen.open_offline()
        win.switch_ecu_view("mrr")
        gd_nested = GuideDialog(dlg)
        assert gd_nested.pinout_stack.currentIndex() == 3
        gd_nested.close()

        pr_dlg = ProblemReportDialog(win, Failure("Test", "Link error"), win.conn)
        assert hasattr(pr_dlg, "vnci_callout")
        assert "наименьшего приоритета" in pr_dlg.vnci_callout.label.text()
        pr_dlg.close()
    finally:
        win.close()
        for k, v in saved_qsettings.items():
            if v is None:
                settings.remove(k)
            else:
                settings.setValue(k, v)


# ── Deliverable 2: Bosch MRR T8 Pinout ──────────────────────────────────────
def test_mrr_t8_pinout_card_and_guide_dialog_auto_selection() -> None:
    set_lang("ru")
    pins = {pin: sig for pin, sig, _ru, _en in T8_MRR_BENCH_PINS}
    assert pins == {
        8: "KL15 (+12V)",
        1: "KL31 (GND)",
        2: "Ext CAN-H",
        3: "Ext CAN-L",
    }
    guide_cli = format_guide_text()
    assert "4F0 972 708" in guide_cli
    assert "Ext CAN-H" in guide_cli

    app, win = create_window()
    try:
        win.mrr_screen.open_offline()
        win.switch_ecu_view("mrr")
        gd = GuideDialog(win)
        gd.show()
        app.processEvents()
        assert len(gd.findChildren(MrrPinoutCard)) == 1
        assert gd.pinout_stack.currentIndex() == 3
        assert gd.btn_tab_mrr.isChecked()
        assert "4F0 972 708" in gd.card_mrr.lbl_warn.text()
        assert gd._scroll.widget().minimumSizeHint().width() <= gd._scroll.viewport().width()
        assert gd._scroll.widget().width() <= gd._scroll.viewport().width()
        gd.close()
    finally:
        win.close()


# ── Deliverable 3: Unsupported MRR Software -> Suggest FRF Upgrade ──────────
def test_mrr_unsupported_sw_recommends_compatible_frf_and_gui_jump(monkeypatch) -> None:
    set_lang("ru")
    # Gen 2 radar (user's exact case: HW 3QF907572 running 5Q0907572H SW 0620)
    passport_0620 = {
        "part_number": "5Q0907572H",
        "hw_part_number": "3QF907572",
        "sw_version": "0620",
        "asam_odx": "EV_ACCBOSCHVW416",
    }
    recs_g2 = mrr_recommended_frf_upgrades(passport_0620)
    assert [r["sw"] for r in recs_g2] == ["0682", "0771", "0780", "X720"]
    sup_g2 = mrr_support_info(passport_0620)
    assert sup_g2["can_upgrade_via_frf"] is True
    assert "0682" in sup_g2["warning"] and "0780" in sup_g2["warning"] and ".frf" in sup_g2["warning"]

    # Gen 1 3Q0 radar on unverified SW 0185
    sup_g1 = mrr_support_info({"part_number": "3Q0907572B", "sw_version": "0185", "asam_odx": "EV_ACCBOSCHVW48X"})
    assert sup_g1["can_upgrade_via_frf"] is True
    assert "0192" in sup_g1["warning"] and "0196" in sup_g1["warning"]

    # Older VW372 MRR1Plus (5Q0907572K) must NOT recommend incompatible 3Q0/3QF FRFs
    sup_372 = mrr_support_info({"part_number": "5Q0907572K", "sw_version": "0650", "asam_odx": "EV_ACCMRRBoschVW372"})
    assert sup_372["can_upgrade_via_frf"] is False
    assert sup_372["recommended_frf"] == []

    # GUI button jumps straight to Memory & FRF and triggers action_choose_frf
    app, win = create_window()
    try:
        scr = win.mrr_screen
        scr.open_offline()
        scr._passport = dict(passport_0620)
        scr.refresh()
        app.processEvents()
        assert hasattr(scr, "btn_suggest_frf")
        chose_calls: list[bool] = []
        monkeypatch.setattr(scr, "action_choose_frf", lambda: chose_calls.append(True) or False)
        scr.btn_suggest_frf.click()
        app.processEvents()
        assert scr._key == "memory"
        assert "firmware" in scr._expanded_sections
        assert chose_calls == [True]
    finally:
        win.close()


# ── Deliverable 4: FBLv Bootloader RSA Check Disable & Unsigned ODX Option ──
def test_mrr_fblv_rsa_patch_roundtrip_and_allow_unsigned_odx(tmp_path: Path) -> None:
    cflash = _populate_synthetic_fblv_and_swap_rsa(_build_synthetic_mrr_cflash("0682", full_image=True), "0682")
    boot_192k = cflash[:0x30000]
    fblv_64k = cflash[0x20000:0x30000]
    boot_sum_orig = mrr_compute_ecu_boot_sum(boot_192k)

    # Inspect stock across 64 KiB, 192 KiB, and 2.0 MiB images
    for img in (fblv_64k, boot_192k, cflash):
        st = mrr_inspect_fblv_rsa_state(img)
        assert st["fblv_rsa_state"] == "stock"
        assert st["verify_fn_pa"] == "0x00028C14"
        assert st["fblv_modulus_kind"] == "series"

    # Disable RSA check -> ECU_BOOT_SUM unchanged, verify prologue becomes 48030004
    patched_boot, man_off = mrr_patch_fblv_rsa_check(boot_192k, restore_stock=False)
    assert man_off["changed"] is True
    assert man_off["after_hex"] == MRR_FBLV_RSA_VERIFY_HEAD_PATCHED.hex()
    assert mrr_inspect_fblv_rsa_state(patched_boot)["fblv_rsa_state"] == "rsa_disabled"
    assert mrr_compute_ecu_boot_sum(patched_boot) == boot_sum_orig

    # Restore stock -> byte-identical to original Bootloader.bin
    restored_boot, man_on = mrr_patch_fblv_rsa_check(patched_boot, restore_stock=True)
    assert man_on["changed"] is True
    assert restored_boot == boot_192k

    # CLI patch-bootloader roundtrip
    in_p = tmp_path / "Bootloader.bin"
    out_p = tmp_path / "Bootloader_no_rsa.bin"
    in_p.write_bytes(boot_192k)
    assert cli_main(["mrr", "patch-bootloader", "--boot", str(in_p), "-o", str(out_p)]) == 0
    assert mrr_inspect_fblv_rsa_state(out_p.read_bytes())["fblv_rsa_state"] == "rsa_disabled"

    # Unsigned ODX compatibility gating (CRC-32 always required; RSA optional when allow_unsigned=True)
    unsigned_frf = _make_sample_frf(rsa_valid=False, crc_valid=True)
    passport = {"part_number": "5Q0907572P", "sw_version": "0682", "asam_odx": "EV_ACCBOSCHVW416"}
    hard_strict, _ = mrr_frf_compatibility(unsigned_frf, passport, allow_unsigned=False)
    assert len(hard_strict) == 2
    hard_unsigned, soft_unsigned = mrr_frf_compatibility(unsigned_frf, passport, allow_unsigned=True)
    assert hard_unsigned == []
    assert len(soft_unsigned) == 2

    bad_crc_frf = _make_sample_frf(rsa_valid=False, crc_valid=False)
    hard_bad_crc, _ = mrr_frf_compatibility(bad_crc_frf, passport, allow_unsigned=True)
    assert len(hard_bad_crc) == 1  # CRC-32 still hard-blocks!

    # Live CAN FBLv sector patch + unsigned ODX flash over FakeMrrBus
    bus = FakeMrrBus(sw_profile="0682", xcp_gate_open=True)
    bus.cflash[: len(cflash)] = cflash
    s_dir = tmp_path / "live_fblv"
    res_live = can_mrr_patch_fblv_rsa("", bus=bus, session_dir=s_dir)
    assert res_live["fblv_rsa"]["fblv_rsa_state"] == "rsa_disabled"
    assert (s_dir / "backup_sector_0x020000.bin").is_file()
    assert bytes(bus.cflash[0x28C14:0x28C18]) == MRR_FBLV_RSA_VERIFY_HEAD_PATCHED

    res_frf = can_mrr_flash_frf("", unsigned_frf, allow_mismatch=True, allow_unsigned=True, bus=bus)
    assert res_frf["complete"] is True
    assert res_frf["allow_unsigned"] is True


# ── Deliverable 5: Custom SWaP RSA-1024 (e=3) Key & Signed FSC Generator ────
def test_mrr_custom_swap_rsa_key_all_8_profiles_and_fsc_signing(tmp_path: Path, capsys) -> None:
    kp = generate_rsa1024_e3_keypair()
    custom_mod = bytes.fromhex(kp["n_hex"])
    d_int = int(kp["d_hex"], 16)
    key_json = tmp_path / "mrr_user_key.json"
    save_rsa1024_keypair_bundle(key_json, kp)

    # 1. Verify offline SWaP RSA key replacement + stock restore across ALL 8 verified MRR profiles
    for sw_code in ("0130", "0192", "0194", "0196", "0682", "X720", "0771", "0780"):
        cf_orig = _populate_synthetic_fblv_and_swap_rsa(_build_synthetic_mrr_cflash(sw_code, full_image=True), sw_code)
        info_st = mrr_inspect_swap_rsa_key(cf_orig, profile=sw_code)
        assert info_st["state"] == "stock"

        cf_custom, man_c = mrr_set_swap_rsa_key(cf_orig, custom_mod, profile=sw_code)
        assert man_c["changed"] is True
        info_c = mrr_inspect_swap_rsa_key(cf_custom)  # auto-detect profile even with custom RSA modulus
        assert info_c["sw"] == sw_code
        assert info_c["state"] == "custom"
        assert info_c["modulus_hex"] == custom_mod.hex()

        cf_restored, _ = mrr_set_swap_rsa_key(cf_custom, restore_stock=True, profile=sw_code)
        assert cf_restored == cf_orig

    # 2. Verify single-FeC (11 02, 171 B) and multi-FeC (11 07) SWaP FSC activation strings
    vcrn = bytes.fromhex("31a40b99cc")
    fsc_single = mrr_build_signed_swap_fsc([0x10009008], vcrn, "", custom_mod, d_int, timestamp_unix=1700000000)
    assert len(fsc_single) == 171 and fsc_single[:2] == b"\x11\x02"
    ver_single = mrr_verify_swap_fsc(fsc_single, custom_mod)
    assert ver_single["signature_valid"] is True
    assert ver_single["format"] == "1102"
    assert ver_single["fecs"] == [0x10009008]
    assert ver_single["vin"] == ""

    multi_fecs = [0x10009008, 0x10009103, 0x10009204, 0x10009307]
    fsc_multi = mrr_build_signed_swap_fsc(
        multi_fecs,
        vcrn,
        "WVWZZZAUZJW000001",
        custom_mod,
        d_int,
        timestamp_unix=1700000000,
    )
    assert len(fsc_multi) == 35 + 4 * 4 + 128 and fsc_multi[:7] == b"\x11\x07\xff\xff\xff\xff\x03"
    ver_multi = mrr_verify_swap_fsc(fsc_multi, custom_mod)
    assert ver_multi["signature_valid"] is True
    assert ver_multi["format"] == "1107"
    assert ver_multi["fecs"] == multi_fecs
    assert ver_multi["vin"] == "WVWZZZAUZJW000001"

    # 3. Verify CLI `mrr patch-rsa-key` and `mrr sign-fsc`
    cf_in = tmp_path / "Cflash_0682.bin"
    cf_out = tmp_path / "Cflash_0682_custom_key.bin"
    cf_0682 = _populate_synthetic_fblv_and_swap_rsa(_build_synthetic_mrr_cflash("0682", full_image=True), "0682")
    cf_in.write_bytes(cf_0682)
    assert cli_main(["mrr", "patch-rsa-key", "--cflash", str(cf_in), "--key", str(key_json), "-o", str(cf_out)]) == 0
    capsys.readouterr()
    assert mrr_inspect_swap_rsa_key(cf_out.read_bytes())["modulus_hex"] == custom_mod.hex()

    fsc_out = tmp_path / "mrr_multi.fsc"
    assert (
        cli_main(
            [
                "mrr",
                "sign-fsc",
                "--key",
                str(key_json),
                "--fec",
                "10009008,10009103,10009204,10009307",
                "--vcrn",
                "31A40B99CC",
                "--no-vin",
                "--timestamp",
                "1700000000",
                "-o",
                str(fsc_out),
            ]
        )
        == 0
    )
    out_stdout = capsys.readouterr().out
    assert "SWaP Activation HEX: 1107FFFFFFFF0331A40B99CC" in out_stdout
    assert mrr_verify_swap_fsc(fsc_out.read_bytes(), custom_mod)["signature_valid"] is True

    # 4. Verify live CAN `can_mrr_set_swap_rsa_key` + stock restore on FakeMrrBus
    bus = FakeMrrBus(sw_profile="0682", xcp_gate_open=True)
    bus.cflash[: len(cf_0682)] = cf_0682
    s_dir = tmp_path / "live_swap_rsa"
    res_set = can_mrr_set_swap_rsa_key("", modulus_128b=custom_mod, bus=bus, session_dir=s_dir)
    assert res_set["cflash_swap_rsa"]["state"] == "custom"
    pa_0682 = int(MRR_PROFILES["0682"]["swap_rsa_key_pa"])
    assert bytes(bus.cflash[pa_0682 : pa_0682 + 128]) == custom_mod
    assert (s_dir / "backup_sector_0x140000.bin").is_file()

    res_rst = can_mrr_set_swap_rsa_key("", restore_stock=True, bus=bus)
    assert res_rst["cflash_swap_rsa"]["state"] == "stock"
    assert bytes(bus.cflash[pa_0682 : pa_0682 + 128]) == bytes.fromhex(MRR_PROFILES["0682"]["swap_rsa_stock_modulus_hex"])

    # 5. Verify headless Qt MrrFscDialog
    app, win = create_window()
    try:
        dlg = MrrFscDialog(vcrn="31A40B99CC", vin="", generation=2, key_path=key_json, parent=win)
        assert dlg.btn_ok.isEnabled()
        assert dlg.selected_fecs == [0x10009008, 0x10009103, 0x10009204, 0x10009307]
        assert dlg.vcrn == vcrn
        assert dlg.vin == ""
        dlg.close()
    finally:
        win.close()


def test_mrr_code_review_hardening_swap_rsa_bypass_wrong_sw_and_frf_guards(tmp_path: Path) -> None:
    """Regression coverage for MRR code review fixes:
    - raw `F187`/`F189`/`F19E` passport DID keys & Gen 2 `5Q0907572G` `SW 0620` -> `MPC5675K` recommendations;
    - wrong-profile dump rejection in `mrr_set_swap_rsa_key` & `mrr_patch_swap_rsa_check`;
    - live `can_mrr_patch_swap_rsa_check` disable + restore & `can_mrr_read_keys` returning `cflash_swap_rsa`;
    - empty `<FW-SIGNATURE/>` ODX parsing, `allow_unsigned=True, allow_mismatch=False` on matching PN,
      and pre-erase Step 3 signature perturbation probe preventing bricked ECUs when FBLv still checks RSA;
    - CLI mutual-exclusion and path collision guards."""
    import xml.etree.ElementTree as ET
    import zlib
    from contitool.can.mrr import can_mrr_patch_swap_rsa_check, can_mrr_read_keys
    from contitool.core.mrr import (
        MRR_FBLV_ALFID,
        MRR_FBLV_SA2_BYTECODE,
        _mrr_parse_odx_root,
        mrr_patch_swap_rsa_check,
    )

    # 1) Raw DID keys (`F187`, `F189`, `F19E`) and `5Q0907572G` running Gen 2 `SW 0620`
    for raw_ident in (
        {"F187": "5Q0907572H", "F189": "0620", "F19E": "EV_ACCBOSCHVW416"},
        {"F187": "5Q0907572G", "F189": "0620"},
    ):
        recs = mrr_recommended_frf_upgrades(raw_ident)
        assert [r["sw"] for r in recs] == ["0682", "0771", "0780", "X720"]

    # 2) Wrong-SW dump passed with explicit profile="0682" must raise ValueError instead of corrupting offset
    cf_0771 = _populate_synthetic_fblv_and_swap_rsa(_build_synthetic_mrr_cflash("0771", full_image=True), "0771")
    kp = generate_rsa1024_e3_keypair()
    with pytest.raises(ValueError):
        mrr_set_swap_rsa_key(cf_0771, bytes.fromhex(kp["n_hex"]), profile="0682")
    with pytest.raises(ValueError):
        mrr_patch_swap_rsa_check(cf_0771, profile="0682")

    # 3) Live CAN `can_mrr_patch_swap_rsa_check` disable + restore & `can_mrr_read_keys` reporting `cflash_swap_rsa`
    cf_0682 = _populate_synthetic_fblv_and_swap_rsa(_build_synthetic_mrr_cflash("0682", full_image=True), "0682")
    bus = FakeMrrBus(sw_profile="0682", xcp_gate_open=True)
    bus.cflash[: len(cf_0682)] = cf_0682

    keys_init = can_mrr_read_keys("", bus=bus)
    assert keys_init["cflash_swap_rsa"]["state"] == "stock"
    assert keys_init["cflash_swap_rsa_check"]["state"] == "stock"

    res_dis = can_mrr_patch_swap_rsa_check("", restore_stock=False, bus=bus, session_dir=tmp_path / "live_swap_bypass")
    assert res_dis["cflash_swap_rsa_check"]["state"] == "rsa_disabled"
    exp_sec_base = int(MRR_PROFILES["0682"]["swap_rsa_verify_affected_sectors"][0][0])
    assert (tmp_path / "live_swap_bypass" / f"backup_sector_0x{exp_sec_base:06X}.bin").is_file()

    keys_after_dis = can_mrr_read_keys("", bus=bus)
    assert keys_after_dis["cflash_swap_rsa_check"]["state"] == "rsa_disabled"

    res_rest = can_mrr_patch_swap_rsa_check("", restore_stock=True, bus=bus)
    assert res_rest["cflash_swap_rsa_check"]["state"] == "stock"

    # 4) Empty `<FW-SIGNATURE></FW-SIGNATURE>` in custom ODX + `allow_unsigned=True, allow_mismatch=False` + Step 3 probe
    drv_raw = b"\x00" * 16384
    app_raw = b"\x55" * 0x150000
    drv_crc = f"{zlib.crc32(drv_raw) & 0xFFFFFFFF:08X}"
    app_crc = f"{zlib.crc32(app_raw) & 0xFFFFFFFF:08X}"
    odx_empty_sig = f"""<?xml version="1.0" encoding="UTF-8"?>
<ODX>
  <FLASH ID="FL_3Q0907572C_0196___S">
    <ECU-MEMS>
      <ECU-MEM ID="EM_0196">
        <MEM>
          <SESSIONS>
            <SESSION>
              <SHORT-NAME>SES_3Q0907572C_0196</SHORT-NAME>
              <SECURITYS>
                <SECURITY>
                  <SECURITY-METHOD>SA2</SECURITY-METHOD>
                  <FW-SIGNATURE>{MRR_FBLV_SA2_BYTECODE}</FW-SIGNATURE>
                </SECURITY>
                <SECURITY>
                  <SECURITY-METHOD>ALFID</SECURITY-METHOD>
                  <FW-SIGNATURE>{MRR_FBLV_ALFID}</FW-SIGNATURE>
                </SECURITY>
                <SECURITY>
                  <SECURITY-METHOD>SIG</SECURITY-METHOD>
                  <VALIDITY-FOR>DB_99ERASEROUTI</VALIDITY-FOR>
                  <FW-SIGNATURE></FW-SIGNATURE>
                  <FW-CHECKSUM>{drv_crc}</FW-CHECKSUM>
                </SECURITY>
                <SECURITY>
                  <SECURITY-METHOD>SIG</SECURITY-METHOD>
                  <VALIDITY-FOR>DB_10FLASHDATA</VALIDITY-FOR>
                  <FW-SIGNATURE></FW-SIGNATURE>
                  <FW-CHECKSUM>{app_crc}</FW-CHECKSUM>
                </SECURITY>
              </SECURITYS>
              <DATABLOCK-REFS>
                <DATABLOCK-REF ID-REF="DB.99"/>
                <DATABLOCK-REF ID-REF="DB.10"/>
              </DATABLOCK-REFS>
            </SESSION>
          </SESSIONS>
          <DATABLOCKS>
            <DATABLOCK ID="DB.99">
              <SHORT-NAME>DB_99ERASEROUTI</SHORT-NAME>
              <FLASHDATA-REF ID-REF="FD.99"/>
              <SEGMENTS><SEGMENT><SOURCE-START-ADDRESS>99</SOURCE-START-ADDRESS><UNCOMPRESSED-SIZE>{len(drv_raw)}</UNCOMPRESSED-SIZE></SEGMENT></SEGMENTS>
            </DATABLOCK>
            <DATABLOCK ID="DB.10">
              <SHORT-NAME>DB_10FLASHDATA</SHORT-NAME>
              <FLASHDATA-REF ID-REF="FD.10"/>
              <SEGMENTS><SEGMENT><SOURCE-START-ADDRESS>10</SOURCE-START-ADDRESS><UNCOMPRESSED-SIZE>{len(app_raw)}</UNCOMPRESSED-SIZE></SEGMENT></SEGMENTS>
            </DATABLOCK>
          </DATABLOCKS>
          <FLASHDATAS>
            <FLASHDATA ID="FD.99"><ENCRYPT-COMPRESS-METHOD>00</ENCRYPT-COMPRESS-METHOD><DATA>{drv_raw.hex().upper()}</DATA></FLASHDATA>
            <FLASHDATA ID="FD.10"><ENCRYPT-COMPRESS-METHOD>00</ENCRYPT-COMPRESS-METHOD><DATA>{app_raw.hex().upper()}</DATA></FLASHDATA>
          </FLASHDATAS>
        </MEM>
      </ECU-MEM>
    </ECU-MEMS>
  </FLASH>
</ODX>"""
    parsed_unsigned = _mrr_parse_odx_root(
        ET.fromstring(odx_empty_sig),
        name="FL_3Q0907572C_0196___S",
        kind="ODX",
    )
    assert parsed_unsigned.driver.signature == b"\x00" * 128
    assert parsed_unsigned.driver.rsa_valid is False
    assert parsed_unsigned.driver.crc_valid is True
    assert parsed_unsigned.app.signature == b"\x00" * 128
    assert parsed_unsigned.app.rsa_valid is False
    assert parsed_unsigned.app.crc_valid is True

    import dataclasses

    # Matching PN (FakeMrrBus 0682 reports 3QF907561D) succeeds with allow_unsigned=True and allow_mismatch=False!
    fast_unsigned_frf = dataclasses.replace(_make_sample_frf(rsa_valid=False, crc_valid=True), part_number="3QF907561D")
    res_match_unsigned = can_mrr_flash_frf("", fast_unsigned_frf, allow_mismatch=False, allow_unsigned=True, bus=bus)
    assert res_match_unsigned["complete"] is True

    # Real-world hazard: stock signed DB_99ERASEROUTI (driver.rsa_valid=True) + modified unsigned DB_10FLASHDATA
    # (app.rsa_valid=False) flashed onto a radar whose FBLv STILL enforces RSA -> Step 3 perturbs driver signature
    # and aborts cleanly BEFORE Step 4 erases application flash!
    mixed_unsigned_app_frf = dataclasses.replace(
        fast_unsigned_frf,
        driver=dataclasses.replace(fast_unsigned_frf.driver, rsa_valid=True),
    )

    class _StrictRsaFblBus(FakeMrrBus):
        def _handle_uds(self, pdu: bytes) -> None:
            if pdu[:4] == b"\x31\x01\x02\x02" and pdu[4:132] != mixed_unsigned_app_frf.driver.signature:
                self._enqueue_isotp(0x7C1, b"\x71\x01\x02\x02\x01")
                return
            super()._handle_uds(pdu)

    strict_bus = _StrictRsaFblBus(sw_profile="0682", xcp_gate_open=True)
    with pytest.raises(RuntimeError):
        can_mrr_flash_frf("", mixed_unsigned_app_frf, allow_mismatch=False, allow_unsigned=True, bus=strict_bus)
    assert strict_bus.fblv_erased is False  # Aborted in Step 3 BEFORE erasing application flash!

    # 5) CLI mutual-exclusion & path collision guards (cli_main catches ValueError and returns exit code 1)
    cf_file = tmp_path / "cf.bin"
    cf_file.write_bytes(cf_0682)
    key_out = tmp_path / "same.bin"
    assert (
        cli_main(
            [
                "mrr",
                "patch-rsa-key",
                "--cflash",
                str(cf_file),
                "--generate-key",
                str(key_out),
                "-o",
                str(key_out),
            ]
        )
        == 1
    )
    assert not key_out.exists()
    assert (
        cli_main(
            [
                "mrr",
                "patch-rsa-key",
                "--cflash",
                str(cf_file),
                "--restore-stock",
                "--generate-key",
                str(tmp_path / "k.json"),
                "-o",
                str(tmp_path / "out.bin"),
            ]
        )
        == 1
    )
    assert not (tmp_path / "out.bin").exists()


def test_mrr_bosch_stil_cold_boot_unbrick_and_3q_5q_scope(tmp_path: Path) -> None:
    import dataclasses
    import can
    from PySide6.QtWidgets import QApplication
    from contitool.can import can_mrr_stil_jump_fblv
    from contitool.can.mrr import _compute_gs_usb_bittiming
    from contitool.core import (
        MRR_STIL_MAGIC_PASS,
        MRR_STIL_RX_ID,
        MRR_STIL_TX_ID,
        MRR_STIL_WAKE_BITRATE,
        mrr_build_stil_download_init_request,
        mrr_build_stil_jump_fblv_stub,
        mrr_is_stil_supported_part,
        mrr_stil_compute_key,
        mrr_stil_xor16_checksum,
    )

    # 1) Strict 3Q / 5Q part-number scope guard
    for ok_pn in ("3Q0907572A", "3QF907572A", "3QF907561D", "5Q0907572R", "5QF907572"):
        assert mrr_is_stil_supported_part(ok_pn) is True
    for bad_pn in ("2Q0907572S", "2Q0 907 572 AA", "5WA907572", "7N0907572C"):
        assert mrr_is_stil_supported_part(bad_pn) is False
        assert mrr_is_stil_supported_part(bad_pn, allow_unknown=True) is False
    assert mrr_is_stil_supported_part("", allow_unknown=False) is False
    assert mrr_is_stil_supported_part("", allow_unknown=True) is True

    # 2) STIL 5.6 LFSR key, XOR-16 checksum, 80 01 PDU, and gs_usb bit-timing across 48/80/160 MHz
    stub = mrr_build_stil_jump_fblv_stub()
    assert len(stub) == 56
    chk = mrr_stil_xor16_checksum(stub)
    dl_pdu = mrr_build_stil_download_init_request(stub, module_id=0x01, target_addr=0)
    assert len(dl_pdu) == 11 + 56 + 2
    assert dl_pdu[:3] == b"\x80\x01\x01"
    assert int.from_bytes(dl_pdu[7:11], "big") == 56
    assert int.from_bytes(dl_pdu[-2:], "big") == chk
    assert mrr_stil_compute_key(0x12345678, 0x01) != 0x12345678

    class _FakeCap:
        def __init__(self, fclk: int, t1max: int, t2max: int, brpmax: int) -> None:
            self.fclk_can = fclk
            self.tseg1_min, self.tseg1_max = 1, t1max
            self.tseg2_min, self.tseg2_max = 1, t2max
            self.sjw_max = 4
            self.brp_min, self.brp_max, self.brp_inc = 1, brpmax, 1

    for cap in (
        _FakeCap(48_000_000, 16, 8, 1024),
        _FakeCap(80_000_000, 16, 8, 1024),
        _FakeCap(160_000_000, 256, 128, 512),
    ):
        _t_low, bps_low = _compute_gs_usb_bittiming(cap, MRR_STIL_WAKE_BITRATE)
        pulse_5bit_ms = 5000.0 / bps_low
        assert 1.42 <= pulse_5bit_ms <= 1.57
        _t_500, bps_500 = _compute_gs_usb_bittiming(cap, 500_000)
        assert abs(bps_500 - 500_000.0) < 1.0

    # 3) Full bricked 3QF907572A simulator: dead on 0x757 until woken by 1.475 ms gs_usb pulse -> STIL 5.6 -> VAG FBLv
    class _FakeGsUsbDev:
        def __init__(self) -> None:
            self.device_capability = _FakeCap(48_000_000, 16, 8, 1024)
            self.device_flags = 0
            self.current_timing: tuple[int, int, int, int, int] = (1, 12, 2, 1, 6)
            self.active = True
            self.timing_history: list[tuple[int, int, int, int, int]] = []

        def stop(self) -> None:
            self.active = False

        def set_timing(self, prop_seg: int, phase_seg1: int, phase_seg2: int, sjw: int, brp: int) -> None:
            self.current_timing = (prop_seg, phase_seg1, phase_seg2, sjw, brp)
            self.timing_history.append(self.current_timing)

        def restart_fast(self) -> None:
            self.active = True

        @property
        def current_bps(self) -> float:
            p, s1, s2, _sjw, brp = self.current_timing
            return 48_000_000.0 / (brp * (1 + p + s1 + s2))

    class _BrickedStilMrrBus(FakeMrrBus):
        def __init__(self, *, fblv_header_intact: bool = True) -> None:
            super().__init__(sw_profile="0682", in_fblv=False)
            self.gs_usb = _FakeGsUsbDev()
            self.bricked = True
            self.stil_active = False
            self.stil_state = 0
            self.stil_iter = 0
            self.stil_seed = 0xA5C391E7
            self.stil_mod_buf = b""
            self.fblv_header_intact = fblv_header_intact
            self._stil_mf_expected = 0
            self._stil_mf_buf = bytearray()

        def send(self, msg: can.Message, timeout: float | None = None) -> None:
            bps = self.gs_usb.current_bps
            if self.bricked and not self.stil_active:
                # Catch 1.40..1.60 ms 5-bit dominant pulse on 0x000 [00*8]
                if 3180.0 <= bps <= 3520.0 and msg.arbitration_id == 0x000 and bytes(msg.data[:8]) == bytes(8):
                    self.stil_active = True
                    self.stil_state = 0
                return
            if self.stil_active and abs(bps - 500_000.0) < 500.0:
                if msg.arbitration_id == MRR_STIL_TX_ID:
                    self._on_stil_frame(bytes(msg.data))
                return
            if not self.bricked and abs(bps - 500_000.0) < 500.0:
                super().send(msg, timeout=timeout)

        def _on_stil_frame(self, frame: bytes) -> None:
            pci = frame[0] >> 4
            if pci == 0x0:
                ln = frame[0] & 0x0F
                self._handle_stil(frame[1 : 1 + ln])
            elif pci == 0x1:
                self._stil_mf_expected = frame[1]
                self._stil_mf_buf = bytearray(frame[2:8])
                self._enqueue_frame(MRR_STIL_RX_ID, b"\x30\x0f\x00\x00\x00\x00\x00\x00")
            elif pci == 0x2:
                self._stil_mf_buf.extend(frame[1:8])
                if len(self._stil_mf_buf) >= self._stil_mf_expected:
                    pdu = bytes(self._stil_mf_buf[: self._stil_mf_expected])
                    self._stil_mf_expected = 0
                    self._handle_stil(pdu)

        def _handle_stil(self, pdu: bytes) -> None:
            sid = pdu[0]
            if sid == 0x10 and pdu == b"\x10\x84":
                self.stil_state = 1
                self._enqueue_isotp(MRR_STIL_RX_ID, b"\x50\x84")
                return
            if sid == 0x27 and self.stil_state >= 1:
                if len(pdu) == 11 and pdu[1] == 0x79 and pdu[3:] == MRR_STIL_MAGIC_PASS:
                    self.stil_iter = pdu[2]
                    self._enqueue_isotp(MRR_STIL_RX_ID, b"\x67\x79" + self.stil_seed.to_bytes(4, "big"))
                    return
                if len(pdu) == 6 and pdu[1] == 0x7A:
                    got_key = int.from_bytes(pdu[2:6], "big")
                    if got_key == mrr_stil_compute_key(self.stil_seed, self.stil_iter):
                        self.stil_state = 2
                        self._enqueue_isotp(MRR_STIL_RX_ID, b"\x67\x7a")
                    else:
                        self._enqueue_isotp(MRR_STIL_RX_ID, b"\x7f\x27\x35")
                    return
            if sid == 0x80 and self.stil_state == 2:
                sub = pdu[1]
                if sub == 0x01 and len(pdu) >= 13:
                    code_len = int.from_bytes(pdu[7:11], "big")
                    code = pdu[11 : 11 + code_len]
                    got_chk = int.from_bytes(pdu[11 + code_len : 13 + code_len], "big")
                    if got_chk == mrr_stil_xor16_checksum(code):
                        self.stil_mod_buf = code
                        self._enqueue_isotp(MRR_STIL_RX_ID, b"\xc0\x01\x01\x40\x00\x24\x00")
                    else:
                        self._enqueue_isotp(MRR_STIL_RX_ID, b"\xc0\x01\x88\x00\x00\x00\x00")
                    return
                if sub == 0x04 and pdu == b"\x80\x04\x01\x00\x00\x00\x00" and self.stil_mod_buf:
                    if not self.fblv_header_intact:
                        # Stub returns via se_blr when 0x00020000 lacks "FBLv"
                        self._enqueue_isotp(MRR_STIL_RX_ID, b"\xc0\x04\x02\x00\x00\x00\x00")
                        return
                    # Stub jumps into FBLv entry2 -> STIL terminates, VAG FBLv boots on 0x757 -> 0x7C1!
                    self.stil_active = False
                    self.bricked = False
                    self.in_fblv = True
                    return

    frf_3qf = dataclasses.replace(_make_sample_frf(rsa_valid=True, crc_valid=True), part_number="3QF907561D")

    # 3a) Explicit stil_recovery=True unbricks dead radar and flashes stock FRF end-to-end
    brick1 = _BrickedStilMrrBus()
    res1 = can_mrr_flash_frf("", frf_3qf, stil_recovery=True, interface="gs_usb", bus=brick1)
    assert res1["complete"] is True
    assert res1["stil_recovery"] is True
    assert res1["stil_recovery_info"]["wake_method"] == "gs_usb_cold_pulse"
    assert res1["stil_recovery_info"]["sram_stub_addr"] == "0x40002400"
    assert abs(brick1.gs_usb.current_bps - 500_000.0) < 1.0  # restored to 500 kbit/s

    # 3b) Issue #372 auto-fallback: user ticks normal recovery_mode=True on gs_usb bench, 0x757 gets rx=0 -> auto STIL!
    brick2 = _BrickedStilMrrBus()
    res2 = can_mrr_flash_frf("", frf_3qf, recovery_mode=True, stil_recovery=False, interface="gs_usb", bus=brick2)
    assert res2["complete"] is True
    assert res2["stil_recovery_info"]["wake_method"] == "gs_usb_cold_pulse"

    # 3c) Standalone jump STIL -> VAG FBLv (`can_mrr_stil_jump_fblv`)
    brick3 = _BrickedStilMrrBus()
    res3 = can_mrr_stil_jump_fblv("", part_number="3QF907572A", interface="gs_usb", bus=brick3)
    assert res3["complete"] is True
    assert brick3.in_fblv is True and brick3.bricked is False

    # 3d) Corrupt/missing FBLv sector at 0x00020000 -> stub returns cleanly to STIL and reports diagnostic error
    brick_no_fblv = _BrickedStilMrrBus(fblv_header_intact=False)
    with pytest.raises(RuntimeError, match="0x00020000"):
        can_mrr_stil_jump_fblv("", part_number="3QF907572A", interface="gs_usb", bus=brick_no_fblv)

    # 3e) Guards: 2Q0 rejected, via_gateway rejected, non-gs_usb rejected when dead
    frf_2q0 = dataclasses.replace(frf_3qf, part_number="2Q0907572S")
    with pytest.raises(RuntimeError, match="2Q0907572S"):
        can_mrr_flash_frf("", frf_2q0, stil_recovery=True, interface="gs_usb", bus=_BrickedStilMrrBus())
    with pytest.raises(RuntimeError):
        can_mrr_flash_frf("", frf_3qf, stil_recovery=True, via_gateway=True, interface="gs_usb", bus=_BrickedStilMrrBus())

    class _DeadSlcanBus(FakeMrrBus):
        def send(self, msg: can.Message, timeout: float | None = None) -> None:
            return

    with pytest.raises(RuntimeError, match="gs_usb"):
        can_mrr_stil_jump_fblv("", part_number="3Q0907572B", interface="slcan", bus=_DeadSlcanBus())

    # 4) GUI visibility check: Bosch STIL controls shown on 3Q/5Q MrrScreen, hidden if 2Q0 part number is present
    from contitool.i18n import tr

    app, win = create_window()
    try:
        mrr_scr = win.mrr_screen
        mrr_scr.open_offline()
        mrr_scr._passport = {"part_number": "3QF907572A", "sw_version": "0682"}
        mrr_scr.select("memory")
        mrr_scr.refresh()
        app.processEvents()
        btn_lbl = tr("ui.mrr.jump_stil_to_fblv_btn")
        chk_lbl = tr("ui.mrr.bosch_stil_cold_boot_recovery_checkbox")
        texts_3q = [
            w.text() for w in mrr_scr.page_area.widget().findChildren(object)
            if hasattr(w, "text") and callable(w.text)
        ]
        assert btn_lbl in texts_3q
        assert chk_lbl in texts_3q

        mrr_scr._passport = {"part_number": "2Q0907572S", "sw_version": "0396"}
        mrr_scr.refresh()
        app.processEvents()
        texts_2q = [
            w.text() for w in mrr_scr.page_area.widget().findChildren(object)
            if hasattr(w, "text") and callable(w.text)
        ]
        assert btn_lbl not in texts_2q
        assert chk_lbl not in texts_2q
    finally:
        win.close()


