"""Main entry point & localized CLI commands for ContiTool."""

from __future__ import annotations

import argparse
import contextlib
import inspect
import os
import re
import shutil
import sys
import traceback
from pathlib import Path
from typing import Any

from contitool import __version__, session_log
from contitool.can import (
    FPKE_DEFAULT_FRAME_DELAY,
    FPKE_NATIVE_INTERFACES,
    FPKE_PROFILES,
    SUPPORTED_CAN_INTERFACES,
    can_ars4b_flash_app,
    can_ars4b_read_app,
    can_ars4b_read_keys,
    can_ars4b_read_memory,
    can_ars4b_read_patch_flash,
    can_ars4b_status,
    can_ars4b_write_keys,
    can_backup,
    can_bcm_adapt_ffb,
    can_bcm_adapt_ffb_from_cluster,
    can_bcm_clear_dtcs,
    can_bcm_read_gfa,
    can_bcm_read_keys,
    can_bcm_read_nvm_backup,
    can_bcm_repair_nvm_and_b2000,
    can_bcm_status,
    can_bcm_write_keys,
    can_bcm_write_nvm_backup,
    can_elv_adapt,
    can_elv_check_bootloader,
    can_elv_clear_dtc,
    can_elv_read_dflash,
    can_elv_read_dflash_spc,
    can_elv_read_idp,
    can_elv_recover_cs_via_02f9,
    can_elv_reset_b2000,
    can_elv_reset_idac,
    can_elv_status,
    can_elv_virginize,
    can_elv_write_coding,
    can_fpke_full_read,
    can_fpke_read_region,
    can_fpke_write_dflash,
    can_health_check,
    can_identify,
    can_kombi_full_read,
    can_kombi_write_dflash,
    can_learn_mfl_button,
    can_mrr_activate_swap,
    can_mrr_deactivate_cp,
    can_mrr_flash_frf,
    can_mrr_patch_fblv_rsa,
    can_mrr_patch_swap_rsa_check,
    can_mrr_read_keys,
    can_mrr_read_memory,
    can_mrr_reset_cp_counter,
    can_mrr_restore_cp_stock,
    can_mrr_restore_swap_stock,
    can_mrr_set_swap_rsa_key,
    can_mrr_status,
    can_mrr_stil_jump_fblv,
    can_mrr_swap_status,
    can_mrr_write_keys,
    can_read_eeprom,
    can_read_memory,
    can_read_opbt,
    can_scan_bus,
    can_turnkey_read_patch_flash,
    can_upload_zdc_datasets,
    can_verify,
    can_write_cflash,
    can_write_dflash,
    can_write_eeprom,
    can_write_uflash,
    default_session_dir,
    discover_gs_usb,
    discover_j2534,
    discover_serial_ports,
    verify_fpke_self_tests,
)
from contitool.cli.formatting import (
    CliProgressDisplay,
    Style,
    format_banks_table,
    format_cflash_report,
    format_dflash_report,
    format_eeprom_report,
    format_fpke_derive_profile,
    format_guide_text,
    format_opbt_report,
    format_startup_banner,
    format_uflash_report,
)
from contitool.cli.help import ArgumentParser
from contitool.can.fpke import atomic_write
from contitool.core.fpke_image import derive_fpke_unlock_layout
from contitool.cluster_files import read_immo_passport, require_separate_output
from contitool.core import (
    DEFAULT_CAVE_VADDR,
    ELV_SPC_DFLASH_SIZE,
    GATEWAY_SWAP_SLOT_ORDER,
    STOCK_FBL_MODULUS,
    STOCK_SWAP_MODULUS,
    FpaDataset,
    SlotSpec,
    ZdcAutoParamConfig,
    analyze_cflash,
    analyze_dflash,
    analyze_dflash_datasets,
    analyze_dflash_swap,
    analyze_eeprom,
    analyze_fpke_dflash,
    analyze_fpke_extra_area,
    analyze_kombi_dflash,
    analyze_opbt,
    analyze_uflash,
    apply_cflash_patch,
    apply_cflash_rsa_modulus,
    apply_dflash_swap_fecs,
    apply_dflash_swap_rsa_modulus,
    apply_engineering_patch,
    apply_fpa_dataset,
    apply_mke_config,
    apply_ssa_config,
    apply_uflash_rsa_patch,
    apply_zdc_passport,
    bind_cp_turnkey,
    build_fpa_preset_block,
    build_signed_fsc,
    check_key_warnings,
    clean_user_path,
    clear_dflash_slots,
    compare_fpke_immo_passports,
    discover_hw_identity,
    dtc,
    elv_adapt_dflash,
    elv_extract_cluster_material,
    elv_extract_seed10_from_pflash,
    elv_is_dflash_bytes,
    elv_is_spc_dflash_bytes,
    elv_parse_dflash,
    elv_spc_analyze_dflash,
    elv_spc_repair_b2000_dflash,
    elv_virginize_dflash,
    erase_zdc_block,
    export_mqb_immo_bin,
    export_zdc_block,
    extract_fpke_immo_passport,
    extract_kombi_immo_passport,
    format_fpke_immo_comparison,
    format_fpke_report,
    format_fpke_transfer_plan,
    format_kombi_report,
    format_kombi_transfer_plan,
    format_wfs5_sync_summary,
    fpke_calculate_s0_s1_from_cs,
    generate_rsa1024_e3_keypair,
    import_zdc_block,
    inject_bem_preset,
    inject_mke_preset,
    inject_ssa_preset,
    load_rsa1024_key_material,
    mrr_apply_cp_disable_patch,
    mrr_apply_swap_patch,
    mrr_build_signed_swap_fsc,
    mrr_inspect_cflash_cp_state,
    mrr_inspect_cflash_swap_state,
    mrr_inspect_fblv_rsa_state,
    mrr_inspect_swap_rsa_check,
    mrr_inspect_swap_rsa_key,
    mrr_parse_dflash_fee,
    mrr_patch_fblv_rsa_check,
    mrr_patch_swap_rsa_check,
    mrr_read_frf,
    mrr_set_swap_rsa_key,
    parameterize_dflash_for_fecs,
    parse_fec_code,
    parse_fec_list,
    parse_hex_key,
    parse_mke_block,
    parse_slot_list,
    parse_slot_selector,
    parse_ssa_block,
    parse_zdc_passport,
    plan_fpke_a_to_b_transfer,
    plan_kombi_a_to_b_transfer,
    replace_bem_slot_from_rom,
    save_rsa1024_keypair_bundle,
    sign_fbl_odx_application,
    write_dflash_slots,
)
from contitool.i18n import (
    available_languages,
    detect_early_cli_lang,
    localized,
    normalize_lang_code,
    set_lang,
    tr,
)


def _cli_lang_type(val: str) -> str:
    norm = normalize_lang_code(val)
    if not norm:
        raise argparse.ArgumentTypeError(
            tr("cli.main.unsupported_language", languages=", ".join(available_languages()))
        )
    return norm


def _out_style(args: argparse.Namespace) -> Style:
    enabled = (not getattr(args, "no_color", False)) and sys.stdout.isatty() and ("NO_COLOR" not in os.environ)
    return Style(enabled)


def _make_cli_display(args: argparse.Namespace) -> CliProgressDisplay:
    color = False if getattr(args, "no_color", False) else None
    disp = CliProgressDisplay(sys.stderr, color=color)
    iface = getattr(args, "interface", None)
    if iface is not None:
        from contitool.can.ports import is_vnci_adapter

        if is_vnci_adapter(str(iface), str(getattr(args, "port", "") or "")):
            disp.create_reporter().warning(tr("common.vnci_instability_warning"))
    return disp


def _u32_timestamp(ts: int | None) -> int | None:
    """An FSC holds the time in 32 bits: refuse what would be cut to fit."""
    if ts is not None and not 0 <= ts <= 0xFFFFFFFF:
        raise ValueError(tr("cli.main.timestamp_out_range_0_0xffffffff_ts", ts=ts))
    return ts


def _parse_u8_hex(val: str) -> int:
    """Parse one hex byte (`80`, `01`, `6F`, or `0x80`), rejecting values outside `0x00..0xFF`."""
    s = str(val).strip()
    if not s:
        raise argparse.ArgumentTypeError(
            tr("cli.main.expected_hex_byte_00_ff_got_empty")
        )
    if s.lower().startswith("0x"):
        body = s[2:]
    elif s.startswith(("+", "-")):
        raise argparse.ArgumentTypeError(
            tr("cli.main.invalid_hex_byte_value_val_expected_00", val=f'{val!r}')
        )
    else:
        body = s
    if not body or not all(c in "0123456789abcdefABCDEF" for c in body):
        raise argparse.ArgumentTypeError(
            tr("cli.main.invalid_hex_byte_value_val_expected_00", val=f'{val!r}')
        )
    parsed = int(body, 16)
    if not (0 <= parsed <= 0xFF):
        raise argparse.ArgumentTypeError(
            tr("cli.main.byte_value_out_range_0x00_0xff_val", val=f'{val!r}')
        )
    return parsed


def _apply_allow_dpdu_driver(args: argparse.Namespace) -> None:
    """Honor --allow-dpdu-driver for any CLI subcommand talking to a D-PDU adapter."""
    if getattr(args, "interface", None) == "dpdu" and getattr(args, "allow_dpdu_driver", False):
        from contitool.can import dpdu

        allow_fn = getattr(dpdu, "allow_untested_driver", None)
        if callable(allow_fn):
            allow_fn(True)
        dpdu.accepted_drivers.update(api["version"] for api in dpdu.discover_dpdu())


def _copy_primary_read_artifact(res: dict[str, Any], out_file: Path) -> None:
    """Copy the requested primary artifact (JSON report or Dflash.bin) from a session folder to `out_file`."""
    import json

    out_file.parent.mkdir(parents=True, exist_ok=True)
    if out_file.suffix.lower() == ".json":
        rep_str = res.get("report_path")
        src = Path(rep_str) if rep_str else None
        if src is not None and src.is_file():
            if src.resolve() != out_file.resolve():
                shutil.copy2(src, out_file)
        else:
            out_file.write_text(json.dumps(res, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        return

    df_meta = res.get("dflash") if isinstance(res.get("dflash"), dict) else {}
    df_str = df_meta.get("output")
    src = Path(df_str) if df_str else (Path(res["session_dir"]) / "Dflash.bin" if res.get("session_dir") else None)
    if src is None or not src.is_file():
        raise FileNotFoundError(
            tr("cli.main.primary_dflash_bin_artifact_not_found_session", out_file=out_file)
        )
    if src.resolve() != out_file.resolve():
        shutil.copy2(src, out_file)


def _check_cluster_output(args: argparse.Namespace, action: str) -> None:
    if action not in ("export-immo", "export-mqb-immo", "plan-transfer", "calc-sync") or not args.output:
        return
    inputs = (getattr(args, name, None) for name in ("dflash", "dflash_b", "cflash", "cflash_b", "elv_dflash"))
    require_separate_output(clean_user_path(args.output), *(clean_user_path(src) for src in inputs if src))


def _load_cluster_immo_passport(
    path: Path,
    cflash: bytes | None = None,
    *,
    default_family: str = "fpke",
) -> dict[str, Any]:
    """Load an Immo passport from a `.json` file or auto-detected Kombi/FPK_E DataFlash dump."""
    from contitool.core.fpke import is_fpke_dflash
    from contitool.core.kombi import is_kombi_dflash

    if path.suffix.lower() == ".json":
        return read_immo_passport(path)
    raw = path.read_bytes()
    if is_kombi_dflash(raw):
        return extract_kombi_immo_passport(raw, cflash)
    if is_fpke_dflash(raw):
        return extract_fpke_immo_passport(raw, cflash)
    if default_family == "kombi":
        return extract_kombi_immo_passport(raw, cflash)
    return extract_fpke_immo_passport(raw, cflash)


def _plan_fpke_transfer_from_passports(donor: dict[str, Any], recipient: dict[str, Any]) -> dict[str, Any]:
    """Build a static FPK_E Donor A -> Recipient B transfer plan directly from two Immo passport dicts."""
    im_a = donor.get("immo") or {}
    im_b = recipient.get("immo") or {}
    meta_a = donor.get("cluster_metadata") or {}
    meta_b = recipient.get("cluster_metadata") or {}
    mf_a = im_a.get("mode_and_flags") or {}
    s0_s1_a = im_a.get("s0_s1") or {}
    q6a_a = im_a.get("key_queue_0x6a") or {}

    warnings: list[str] = []
    if not im_a.get("personalized"):
        warnings.append(
            tr("common.donor_not_personalized_cs_empty_ff_16")
        )
    if im_a.get("vin_state") != "present":
        warnings.append(
            tr("cli.main.donor_vin_state_vin_state", vin_state=im_a.get('vin_state'))
        )
    if s0_s1_a.get("state") != "present":
        warnings.append(
            tr("common.donor_s0_s1_0x69_empty_normal_mode")
        )
    if donor.get("platform") and recipient.get("platform") and donor.get("platform") != recipient.get("platform"):
        warnings.append(
            tr(
                "cli.main.cross_platform_transfer_platform_platform_2_only",
                platform=donor.get('platform'),
                platform_2=recipient.get('platform'),
            )
        )

    return {
        "schema": "contitool.fpke.transfer_plan.v1",
        "read_only": True,
        "raw_dflash_clone_prohibited": True,
        "donor_a": {
            "dflash_sha256": str(donor.get("dflash_sha256") or ""),
            "platform": donor.get("platform") or "unknown",
            "part_number": meta_a.get("part_number"),
            "personalized": bool(im_a.get("personalized")),
        },
        "recipient_b": {
            "dflash_sha256": str(recipient.get("dflash_sha256") or ""),
            "platform": recipient.get("platform") or "unknown",
            "part_number": meta_b.get("part_number"),
            "personalized": bool(im_b.get("personalized")),
            "current_kc_on_b": im_b.get("cs"),
        },
        "transfer_from_a": {
            "vin": im_a.get("vin"),
            "cs": im_a.get("cs"),
            "k_ffb": im_a.get("k_ffb"),
            "vdo_cs_plus": im_a.get("vdo_cs_plus"),
            "crc32_a_le": im_a.get("crc32_a_le"),
            "crc32_b_le": im_a.get("crc32_b_le"),
            "power_class": im_a.get("power_class"),
            "power_class_hex": im_a.get("power_class_hex"),
            "mac_fields": dict(im_a.get("mac_fields") or {}),
            "mac4": im_a.get("mac4"),
            "keys": list(im_a.get("keys") or []),
            "counts": dict(im_a.get("counts") or {}),
            "partners_mask_hex": mf_a.get("partners_mask_hex"),
            "adapted_partner_codes": list(mf_a.get("adapted_partner_codes") or []),
            "immo_mode": mf_a.get("immo_mode"),
            "key_over_can": mf_a.get("key_over_can"),
            "lf_reader_config": mf_a.get("lf_reader_config"),
        },
        "preserve_on_b": {
            "part_number": meta_b.get("part_number"),
            "sw_version_eel": meta_b.get("sw_version_eel"),
            "dataset_pn": meta_b.get("dataset_pn"),
            "coding_hex": meta_b.get("coding_hex"),
            "odometer_km_on_b": meta_b.get("odometer_km"),
            "current_kc_on_b": im_b.get("cs"),
        },
        "odometer_sync": {
            "donor_a_km": meta_a.get("odometer_km"),
            "recipient_b_km": meta_b.get("odometer_km"),
            "eel_id": "0x60",
        },
        "component_protection_separate": {
            "donor_a": donor.get("component_protection_separate") or {},
            "recipient_b": recipient.get("component_protection_separate") or {},
        },
        "s0_s1_and_0x6a_policy": {
            "donor_s0_s1_state": s0_s1_a.get("state"),
            "donor_0x6a_usable": q6a_a.get("usable_key_data"),
            "allow_02f7_with_stub_s0_s1": False,
        },
        "warnings": warnings,
    }


def cmd_gui(args: argparse.Namespace) -> int:
    from contitool.gui.app import run_gui

    return run_gui(explicit_lang=getattr(args, "lang", None))


def cmd_banks(args: argparse.Namespace) -> int:
    print(format_banks_table(_out_style(args)))
    return 0


def cmd_guide(args: argparse.Namespace) -> int:
    print(format_guide_text(_out_style(args)))
    return 0


def cmd_inspect(args: argparse.Namespace) -> int:
    if not (args.cflash or args.dflash or args.uflash or args.eeprom or args.opbt):
        raise ValueError(
            tr("cli.main.provide_least_one_dump_path_cflash_dflash")
        )
    st = _out_style(args)
    blocks: list[str] = []
    cflash_bytes: bytes | None = None
    if args.cflash:
        p = clean_user_path(args.cflash)
        cflash_bytes = p.read_bytes()
        blocks.append(format_cflash_report(analyze_cflash(cflash_bytes), st, str(p)))
    if args.uflash:
        p = clean_user_path(args.uflash)
        blocks.append(format_uflash_report(analyze_uflash(p.read_bytes()), st, str(p)))
    if args.dflash:
        p = clean_user_path(args.dflash)
        raw_df = p.read_bytes()
        blocks.append(
            format_dflash_report(
                analyze_dflash(raw_df),
                analyze_dflash_swap(raw_df),
                st,
                str(p),
                dataset_summary=analyze_dflash_datasets(raw_df),
            )
        )
    if args.eeprom:
        p = clean_user_path(args.eeprom)
        blocks.append(format_eeprom_report(analyze_eeprom(p.read_bytes(), cflash_bytes), st, str(p)))
    if args.opbt:
        p = clean_user_path(args.opbt)
        extra_idcode, chip_id = discover_hw_identity(p.parent, has_opbt_file=True)
        blocks.append(
            format_opbt_report(
                analyze_opbt(p.read_bytes(), extra_idcode=extra_idcode, chip_id=chip_id),
                st,
                str(p),
            )
        )
    print("\n\n".join(blocks))
    return 0


def _collect_bank_key_updates(
    bank: str | None,
    key: str | None,
    set_pairs: list[str] | None,
    *,
    force_master: bool,
    allow_suspicious: bool,
) -> list[tuple[SlotSpec, bytes]]:
    pairs: list[tuple[str, str]] = []
    if bank or key:
        if not (bank and key):
            raise ValueError(
                tr("cli.main.provide_both_bank_key_use_set_bank")
            )
        pairs.append((bank, key))
    for item in set_pairs or []:
        if "=" not in item:
            raise ValueError(tr("cli.main.invalid_set_item_expected_bank_key", item=item))
        b_tok, k_tok = item.split("=", 1)
        pairs.append((b_tok, k_tok))
    if not pairs:
        raise ValueError(tr("cli.main.no_target_bank_key_provided"))

    updates: list[tuple[SlotSpec, bytes]] = []
    for b_tok, k_tok in pairs:
        spec = parse_slot_selector(b_tok, allow_master=force_master)
        key_bytes = parse_hex_key(k_tok)
        for sev, msg in check_key_warnings(key_bytes):
            if sev == "STOP" and not allow_suspicious:
                raise ValueError(
                    f"{msg}\n"
                    + tr("cli.main.pass_allow_suspicious_key_override")
                )
            print(f"⚠ {msg}", file=sys.stderr)
        updates.append((spec, key_bytes))
    return updates


def cmd_bind_cp(args: argparse.Namespace) -> int:
    cf_in = clean_user_path(args.cflash_in)
    df_in = clean_user_path(args.dflash_in)
    cf_out = clean_user_path(args.cflash_out)
    df_out = clean_user_path(args.dflash_out)
    updates = _collect_bank_key_updates(
        args.bank,
        args.key,
        args.set_pairs,
        force_master=args.force_master,
        allow_suspicious=args.allow_suspicious_key,
    )
    disp = _make_cli_display(args)
    patched_cf, patched_df, summary = bind_cp_turnkey(
        cf_in.read_bytes(),
        df_in.read_bytes(),
        updates,
        force_bypass_eeprom_mask=args.bypass_eeprom_mask,
        ignore_input_crc=args.ignore_input_crc,
        reporter=disp.create_reporter(),
    )
    disp.finish()
    cf_out.parent.mkdir(parents=True, exist_ok=True)
    df_out.parent.mkdir(parents=True, exist_ok=True)
    cf_out.write_bytes(patched_cf)
    df_out.write_bytes(patched_df)
    print(f"✓ CodeFlash -> {cf_out} (CRC-16: 0x{summary['cflash_crc16']:04X})")
    print(f"✓ DataFlash -> {df_out}")
    return 0


def cmd_patch_cflash(args: argparse.Namespace) -> int:
    in_path = clean_user_path(args.input)
    out_path = clean_user_path(args.output)
    mode = "restore_stock" if args.restore_stock else ("global_plain" if args.global_plain else "hybrid")
    disp = _make_cli_display(args)
    out_bytes, desc, new_crc = apply_cflash_patch(
        in_path.read_bytes(),
        mode=mode,
        bypass_eeprom_mask=args.bypass_eeprom_mask,
        cave_vaddr=args.cave_vaddr,
        ignore_input_crc=args.ignore_input_crc,
        reporter=disp.create_reporter(),
    )
    disp.finish()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(out_bytes)
    print(f"✓ {desc}\n✓ {out_path} (CRC-16: 0x{new_crc:04X})")
    return 0


def cmd_set_cp_key(args: argparse.Namespace) -> int:
    in_path = clean_user_path(args.input)
    out_path = clean_user_path(args.output)
    updates = _collect_bank_key_updates(
        args.bank,
        args.key,
        args.set_pairs,
        force_master=args.force_master,
        allow_suspicious=args.allow_suspicious_key,
    )
    disp = _make_cli_display(args)
    out_df, _ = write_dflash_slots(in_path.read_bytes(), updates, reporter=disp.create_reporter())
    disp.finish()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(out_df)
    print(f"✓ DataFlash -> {out_path}")
    return 0


def cmd_clear_cp_key(args: argparse.Namespace) -> int:
    in_path = clean_user_path(args.input)
    out_path = clean_user_path(args.output)
    specs = parse_slot_list(" ".join(args.banks), allow_master=args.force_master)
    disp = _make_cli_display(args)
    out_df = clear_dflash_slots(in_path.read_bytes(), specs, reporter=disp.create_reporter())
    disp.finish()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(out_df)
    print(f"✓ DataFlash -> {out_path}")
    return 0


def cmd_patch_engineering(args: argparse.Namespace) -> int:
    if not args.cflash_in and not args.uflash_in:
        raise ValueError(tr("cli.main.specify_cflash_uflash"))
    if args.cflash_in and not args.cflash_out:
        raise ValueError(tr("cli.main.cflash_out_required_cflash"))
    if args.uflash_in and not args.uflash_out:
        raise ValueError(tr("cli.main.uflash_out_required_uflash"))

    disp = _make_cli_display(args)
    rep = disp.create_reporter()
    if args.cflash_in:
        cf_in = clean_user_path(args.cflash_in)
        cf_out = clean_user_path(args.cflash_out)
        patched_cf, desc, new_crc = apply_engineering_patch(
            cf_in.read_bytes(),
            restore_stock=args.restore_stock,
            ignore_input_crc=args.ignore_input_crc,
            reporter=rep,
        )
        cf_out.parent.mkdir(parents=True, exist_ok=True)
        cf_out.write_bytes(patched_cf)
        print(f"✓ CodeFlash: {desc} -> {cf_out} (CRC-16: 0x{new_crc:04X})")
    if args.uflash_in:
        uf_in = clean_user_path(args.uflash_in)
        uf_out = clean_user_path(args.uflash_out)
        patched_uf, udesc = apply_uflash_rsa_patch(
            uf_in.read_bytes(),
            restore_stock=args.restore_stock,
            reporter=rep,
        )
        uf_out.parent.mkdir(parents=True, exist_ok=True)
        uf_out.write_bytes(patched_uf)
        print(f"✓ Uflash: {udesc} -> {uf_out}")
    disp.finish()
    return 0


def _only_with(option: str, used: list[str]) -> None:
    """Options that change something only together with `option`: refuse them alone rather than ignore them."""
    if used:
        names = ", ".join(used)
        raise ValueError(tr(
            "cli.main.without_option_these_options_do_nothing_names",
            option=option,
            names=names,
        ))


def cmd_activate_swap(args: argparse.Namespace) -> int:
    if not args.auto_parameterize:
        _only_with("--auto-parameterize", [o for o, v in (
            ("--fpa-preset", args.fpa_preset), ("--button-mode", args.button_mode), ("--mfl-key", args.mfl_key),
            ("--kl15-memory", args.kl15_memory or None)) if v is not None])
    raw_df = clean_user_path(args.input).read_bytes()
    enable_tokens: list[str | int] = []
    if args.all_gateway:
        enable_tokens.extend(GATEWAY_SWAP_SLOT_ORDER)
    if args.all_supported:
        ds = analyze_dflash_datasets(raw_df)
        enable_tokens.extend(ds.supported_fecs)
    if args.enable_fecs:
        enable_tokens.extend(args.enable_fecs)
    disable_tokens: list[str | int] = list(args.disable_fecs or [])

    if not enable_tokens and not disable_tokens and not args.replace:
        if args.all_supported:
            raise ValueError(
                tr("cli.main.no_valid_zdc_datasets_found_current_dataflash")
            )
        raise ValueError(
            tr("cli.main.specify_fec_all_supported_all_gateway_disable")
        )

    vin_arg: str | None = "" if args.no_vin else args.vin
    disp = _make_cli_display(args)
    rep = disp.create_reporter()

    if getattr(args, "auto_parameterize", False):
        cur_sw = analyze_dflash_swap(raw_df)
        target_set = set() if args.replace else {f.fec_code for f in cur_sw.active_fscs}
        target_set |= set(parse_fec_list(enable_tokens))  # same parsing as the activation itself: "a,b" works
        target_set -= set(parse_fec_list(disable_tokens))
        ap_cfg = ZdcAutoParamConfig(
            enabled=True,
            fpa_preset=args.fpa_preset or "surgical",
            button_mode=args.button_mode or "keep",
            mfl_keycode=0x19 if args.mfl_key is None else args.mfl_key,
            kl15_persist_profiles=args.kl15_memory,  # S029 only; the S075 pass-through has its own flag
        )
        raw_df, _ = parameterize_dflash_for_fecs(raw_df, sorted(target_set), ap_cfg, reporter=rep)

    out_df, summary = apply_dflash_swap_fecs(
        raw_df,
        enable_fecs=enable_tokens,
        disable_fecs=disable_tokens,
        vin=vin_arg,
        timestamp_unix=_u32_timestamp(args.timestamp),
        preserve_existing_active=not args.replace,
        reporter=rep,
    )
    disp.finish()

    out_p = clean_user_path(args.output)
    out_p.parent.mkdir(parents=True, exist_ok=True)
    out_p.write_bytes(out_df)
    active_hex = ", ".join(summary["active_fecs"]) or "none"
    print(f"✓ DataFlash Multi-FSC -> {out_p} (NvM 0x7C CRC-32: 0x{summary['nvm_7c_crc32']:08X})")
    print(tr(
        "cli.main.active_fecs_active_fecs_count_active_hex",
        active_fecs_count=len(summary['active_fecs']),
        active_hex=active_hex,
    ))
    return 0


def cmd_parameterize(args: argparse.Namespace) -> int:
    if getattr(args, "fpa_schema", None) is not None:
        raise ValueError(
            tr("cli.main.fpa_schema_ignored_no_longer_supported_built")
        )
    if getattr(args, "mfl_long_press", False) or getattr(args, "mfl_hold_ms", None) is not None:
        raise ValueError(
            tr("cli.main.single_button_mfl_hold_mfl_long_press")
        )
    if not args.button_mode:
        _only_with("--button-mode", [o for o, v in (
            ("--mfl-key", args.mfl_key), ("--mfl-second-key", args.mfl_second_key),
            ("--mfl-second-ring", args.mfl_second_ring),
            ("--console-ring", args.console_ring), ("--mfl-ring", args.mfl_ring)) if v is not None])
    if (args.mfl_second_key is None) != (args.mfl_second_ring is None):
        raise ValueError(
            tr("cli.main.specify_mfl_second_key_mfl_second_ring")
        )
    for opt, kmh in (("--mke-speed-on", args.mke_speed_on), ("--mke-speed-off-high", args.mke_speed_off_high)):
        if kmh is not None and not 0 <= kmh <= 255:
            raise ValueError(tr("cli.main.opt_allowed_0_255_km_h_given", opt=opt, kmh=kmh))
    raw_df = clean_user_path(args.input).read_bytes()
    disp = _make_cli_display(args)
    rep = disp.create_reporter()

    for spec in args.export_block or []:
        if "=" not in spec:
            raise ValueError(f"Expected IDX=PATH for --export-block, got '{spec}'")
        idx_s, p_s = spec.split("=", 1)
        idx = int(idx_s, 0)
        dest = clean_user_path(p_s)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(export_zdc_block(raw_df, idx))
        print(tr("cli.main.exported_zdc_idx_dest", idx=idx, dest=dest))

    modified = False
    out_df = raw_df

    for spec in args.import_block or []:
        if "=" not in spec:
            raise ValueError(f"Expected IDX=PATH for --import-block, got '{spec}'")
        idx_s, p_s = spec.split("=", 1)
        idx = int(idx_s, 0)
        blob = clean_user_path(p_s).read_bytes()
        out_df = import_zdc_block(out_df, idx, blob, fix_crc=True, reporter=rep)
        modified = True

    if args.mke_preset:
        if args.mke_preset == "erase":
            out_df = erase_zdc_block(out_df, 1, reporter=rep)
        else:
            out_df = inject_mke_preset(out_df, args.mke_preset, reporter=rep)
        modified = True

    if args.mke_speed_on is not None or args.mke_speed_off_high is not None:
        mke = parse_mke_block(out_df)
        if mke.empty or not mke.plausible:
            out_df = inject_mke_preset(out_df, "86", reporter=rep)
            mke = parse_mke_block(out_df)
        if args.mke_speed_on is not None:
            mke.speed_on_kmh = args.mke_speed_on
        if args.mke_speed_off_high is not None:
            mke.speed_off_high_kmh = args.mke_speed_off_high
        out_df = apply_mke_config(out_df, mke, reporter=rep)
        modified = True

    if args.ssa_preset:
        if args.ssa_preset == "erase":
            out_df = erase_zdc_block(out_df, 2, reporter=rep)
        else:
            out_df = inject_ssa_preset(out_df, reporter=rep)
        modified = True

    if args.ssa_bap_mode is not None:
        ssa = parse_ssa_block(out_df)
        if ssa.empty or not ssa.crc_ok:
            out_df = inject_ssa_preset(out_df, reporter=rep)
            ssa = parse_ssa_block(out_df)
        ssa.bap_output_mode = args.ssa_bap_mode
        out_df = apply_ssa_config(out_df, ssa, reporter=rep)
        modified = True

    if args.bem_preset:
        if args.bem_preset == "erase":
            out_df = erase_zdc_block(out_df, 6, reporter=rep)
        else:
            out_df = inject_bem_preset(out_df, args.bem_preset, reporter=rep)
        modified = True

    for bspec in args.bem_slot or []:
        if "=" not in bspec:
            raise ValueError(f"Expected SLOT=ROM_IDX for --bem-slot, got '{bspec}'")
        s_tok, r_tok = bspec.split("=", 1)
        s_idx = int(s_tok, 0)
        r_idx = None if r_tok.strip().lower() in ("clear", "empty", "none", "ff") else int(r_tok, 0)
        out_df = replace_bem_slot_from_rom(out_df, s_idx, r_idx, reporter=rep)
        modified = True

    fpa_touched = any(
        (
            args.fpa_preset,
            args.enable_fpa_slots,
            args.disable_fpa_slots,
            args.button_mode,
            args.kl15_profiles,
            args.kl15_powertrain,
        )
    )
    if fpa_touched:
        cur_fpa = FpaDataset.from_dflash(out_df)
        loaded_fpa = FpaDataset(bytes(cur_fpa.buf))
        if args.fpa_preset == "erase":
            out_df = erase_zdc_block(out_df, 4, reporter=rep)
            cur_fpa = FpaDataset.from_dflash(out_df)
        else:
            if args.fpa_preset:
                fpa = build_fpa_preset_block(args.fpa_preset, target_schema=args.fpa_schema, existing_zdc4=bytes(cur_fpa.buf))
            elif cur_fpa.empty or not cur_fpa.crc_ok:
                fpa = build_fpa_preset_block("fwd_dcc", target_schema=args.fpa_schema)
            else:
                fpa = cur_fpa
            for sl in args.enable_fpa_slots or []:
                fpa.set_slot_enabled(int(sl), True)
            for sl in args.disable_fpa_slots or []:
                fpa.set_slot_enabled(int(sl), False)
            if args.button_mode:
                c_ring = [int(x, 0) for x in args.console_ring.split(",") if x.strip()] if args.console_ring else None
                m_ring = [int(x, 0) for x in args.mfl_ring.split(",") if x.strip()] if args.mfl_ring else None
                m2_ring = [int(x, 0) for x in args.mfl_second_ring.split(",") if x.strip()] if args.mfl_second_ring else None
                fpa.configure_buttons(
                    mode=args.button_mode,
                    mfl_keycode=0x19 if args.mfl_key is None else args.mfl_key,
                    console_ring=c_ring,
                    mfl_ring=m_ring,
                    mfl_second_keycode=0 if args.mfl_second_key is None else args.mfl_second_key,
                    mfl_second_ring=m2_ring,
                )
            if args.kl15_profiles or args.kl15_powertrain:
                fpa.set_kl15_persistence(
                    persist_profiles=(args.kl15_profiles == "keep") if args.kl15_profiles else None,
                    persist_powertrain=(args.kl15_powertrain == "keep") if args.kl15_powertrain else None,
                    original=loaded_fpa,  # "reset" puts back what the dump had
                )
            out_df = apply_fpa_dataset(out_df, fpa, reporter=rep)
        modified = True

    if args.dataset_pn or args.dataset_ver or args.dataset_equip is not None:
        out_df = apply_zdc_passport(
            out_df,
            dataset_pn=args.dataset_pn,
            dataset_ver=args.dataset_ver,
            equip=args.dataset_equip,
            clean_pads=True,
            reporter=rep,
        )
        modified = True
    elif modified:
        pp = parse_zdc_passport(out_df)
        if pp.empty or not pp.crc_ok:
            ds_chk = analyze_dflash_datasets(out_df)
            if ds_chk.has_any_valid_dataset:
                out_df = apply_zdc_passport(out_df, reporter=rep)

    disp.finish()

    if modified:
        if not args.output:
            raise ValueError(tr("cli.main.provide_o_output_modified_dataflash"))
        out_p = clean_user_path(args.output)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_bytes(out_df)
        print(tr("cli.main.parameterized_dataflash_out_p", out_p=out_p))
    elif not args.export_block:
        raise ValueError(
            tr("cli.main.no_parameterization_export_options_specified_see")
        )
    return 0


def cmd_gen_rsa_key(args: argparse.Namespace) -> int:
    out_json = clean_user_path(args.output)
    disp = _make_cli_display(args)
    kp = generate_rsa1024_e3_keypair(reporter=disp.create_reporter())
    disp.finish()
    j_path, priv_path, pub_path = save_rsa1024_keypair_bundle(out_json, kp)
    print(f"✓ JSON        : {j_path}")
    print(f"✓ Private PEM : {priv_path}")
    print(f"✓ Public PEM  : {pub_path}")
    return 0


def cmd_set_rsa_key(args: argparse.Namespace) -> int:
    if not args.cflash_in and not args.dflash_in:
        raise ValueError(tr("cli.main.provide_cflash_dflash"))
    if args.cflash_in and not args.cflash_out:
        raise ValueError(tr("cli.main.provide_cflash_out"))
    if args.dflash_in and not args.dflash_out:
        raise ValueError(tr("cli.main.provide_dflash_out"))
    if args.dflash_in and args.target == "fbl":
        raise ValueError(tr("cli.main.dflash_dataflash_holds_only_swap_key_target"))

    disp = _make_cli_display(args)
    rep = disp.create_reporter()
    patch_swap = args.target in ("swap", "both")
    patch_fbl = args.target in ("fbl", "both")

    if args.restore_stock:
        swap_mod = STOCK_SWAP_MODULUS
        fbl_mod = STOCK_FBL_MODULUS
    elif args.generate_key:
        kp = generate_rsa1024_e3_keypair(reporter=rep)
        j_path, priv_path, _ = save_rsa1024_keypair_bundle(clean_user_path(args.generate_key), kp)
        print(f"✓ Generated RSA-1024 keypair: {j_path} ({priv_path})")
        swap_mod = bytes.fromhex(kp["n_hex"])
        fbl_mod = swap_mod
    elif args.key:
        mod, _ = load_rsa1024_key_material(args.key)
        swap_mod = mod
        fbl_mod = mod
    else:
        raise ValueError(
            tr("cli.main.specify_key_generate_key_restore_stock")
        )

    if args.cflash_in:
        raw_cf = clean_user_path(args.cflash_in).read_bytes()
        if args.restore_stock and patch_swap and patch_fbl:
            raw_cf, _, _ = apply_cflash_rsa_modulus(
                raw_cf, swap_mod, patch_swap=True, patch_fbl=False, ignore_input_crc=args.ignore_input_crc, reporter=rep
            )
            out_cf, _, new_crc = apply_cflash_rsa_modulus(
                raw_cf, fbl_mod, patch_swap=False, patch_fbl=True, ignore_input_crc=True, reporter=rep
            )
        else:
            mod_use = swap_mod if patch_swap else fbl_mod
            out_cf, _, new_crc = apply_cflash_rsa_modulus(
                raw_cf,
                mod_use,
                patch_swap=patch_swap,
                patch_fbl=patch_fbl,
                ignore_input_crc=args.ignore_input_crc,
                reporter=rep,
            )
        cf_out = clean_user_path(args.cflash_out)
        cf_out.parent.mkdir(parents=True, exist_ok=True)
        cf_out.write_bytes(out_cf)
        print(f"✓ CodeFlash -> {cf_out} (CRC-16: 0x{new_crc:04X})")

    if args.dflash_in:
        raw_df = clean_user_path(args.dflash_in).read_bytes()
        out_df, crc32_val, _ = apply_dflash_swap_rsa_modulus(raw_df, swap_mod, reporter=rep)
        df_out = clean_user_path(args.dflash_out)
        df_out.parent.mkdir(parents=True, exist_ok=True)
        df_out.write_bytes(out_df)
        print(f"✓ DataFlash -> {df_out} (NvM 0x7C CRC-32: 0x{crc32_val:08X})")

    disp.finish()
    return 0


def cmd_sign_fsc(args: argparse.Namespace) -> int:
    n_bytes, d_int = load_rsa1024_key_material(args.key)
    if d_int is None:
        raise ValueError(
            tr("cli.main.signing_requires_private_rsa_1024_key_json")
        )
    fec_code = parse_fec_code(args.fec)
    vcrn_5b = b""
    vin_str = ""
    if args.dflash:
        sw = analyze_dflash_swap(clean_user_path(args.dflash).read_bytes())
        vcrn_5b = sw.vcrn
        vin_str = sw.vin
    if args.vcrn:
        vcrn_clean = re.sub(r"0x", "", args.vcrn.strip(), flags=re.IGNORECASE)
        vcrn_clean = re.sub(r"[\s:\-_]+", "", vcrn_clean)
        vcrn_5b = bytes.fromhex(vcrn_clean)
    if args.no_vin:
        vin_str = ""
    elif args.vin is not None:
        vin_str = args.vin

    if len(vcrn_5b) != 5:
        raise ValueError(
            tr("cli.main.provide_5_byte_vcrn_10_hex_chars")
        )

    disp = _make_cli_display(args)
    fsc = build_signed_fsc(
        fec_code,
        vcrn_5b,
        vin_str,
        n_bytes,
        d_int,
        timestamp_unix=_u32_timestamp(args.timestamp),
        reporter=disp.create_reporter(),
    )
    disp.finish()
    if args.output:
        out_p = clean_user_path(args.output)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_bytes(fsc)
        print(f"✓ FSC (171 B) -> {out_p}")
    print(f"FSC HEX (0xAB): {fsc.hex().upper()}")
    print(f"UDS Routine 0x0655: 3101065500{fsc.hex().upper()}")
    return 0


def cmd_sign_odx(args: argparse.Namespace) -> int:
    n_bytes, d_int = load_rsa1024_key_material(args.key)
    if d_int is None:
        raise ValueError(
            tr("cli.main.odx_signing_requires_private_rsa_1024_key")
        )
    disp = _make_cli_display(args)
    sig = sign_fbl_odx_application(
        clean_user_path(args.input).read_bytes(),
        n_bytes,
        d_int,
        ignore_input_crc=args.ignore_input_crc,
        reporter=disp.create_reporter(),
    )
    disp.finish()
    if args.output:
        out_p = clean_user_path(args.output)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_bytes(sig)
        print(f"✓ Signature (128 B) -> {out_p}")
    print(f"<FW-SIGNATURE TYPE=\"A_BYTEFIELD\">{sig.hex().upper()}</FW-SIGNATURE>")
    return 0


def print_dtc_report(records: list[dict]) -> None:
    """Faults first (active, then stored) with ODIS code and description; codes never tested are only counted."""
    groups: dict[str, list[tuple[int, int]]] = {"active": [], "stored": [], "untested": []}
    for r in records:
        code, st = int(str(r.get("dtc", "0")), 16), int(str(r.get("status", "0")), 16)
        groups[dtc.group(st)].append((code, st))
    titles = {
        "active": tr("common.active_failing_now"),
        "stored": tr("common.stored_failed_earlier"),
    }
    for key in ("active", "stored"):
        if not groups[key]:
            continue
        print(f"\n{titles[key]} ({len(groups[key])}):")
        for code, st in groups[key]:
            display, text = dtc.describe(code)
            print(f"  {display or '-':<8} {code:06X}  {text}  [{dtc.status_text(st)}]")
    if not groups["active"] and not groups["stored"]:
        print(tr("cli.main.no_faults"))
    if groups["untested"]:
        print(
            tr("cli.main.untested_count_more_checks_have_not_run", untested_count=len(groups['untested']))
        )


def cmd_can(args: argparse.Namespace) -> int:
    action = args.can_action
    if action == "ports":
        from contitool.can import dpdu

        ports = discover_serial_ports()
        gs_devs = discover_gs_usb()
        passthru = discover_j2534()
        pdu_apis = dpdu.discover_dpdu()
        if not ports and not gs_devs and not passthru and not pdu_apis:
            print(tr("cli.main.no_adapters_detected_usb_com_ports_j2534"))
            return 0
        for p in ports:
            tag = "★ CAN" if p.is_likely_can else "  USB"
            print(f"{tag}  {p.device:<36}  {p.description}")
        for g in gs_devs:
            print(f"GSUSB  {g.channel:<36}  {g.title} ({g.detail})")
        for d in passthru:
            note = "" if d.usable else tr("cli.main.bits_bit_driver_not_usable", bits=d.bits)
            print(f"J2534  {d.name:<36}  {d.dll}{note}")
        if passthru:
            print(tr("cli.main.j2534_interface_j2534_port"))
        for api in pdu_apis:
            note = "" if dpdu.driver_supported(api["version"]) else tr("cli.main.30_unstable_needs_allow_dpdu_driver") if dpdu.driver_unstable(api["version"]) else tr("cli.main.unverified_version_needs_allow_dpdu_driver")
            print(f"D-PDU  {api['name']:<36}  {api['version'] or '?'}{note}")
        return 0

    if not args.port and args.interface not in ("j2534", "dpdu", "gs_usb"):  # these pick the installed driver themselves
        raise ValueError(
            tr("cli.main.specify_adapter_port_via_port_list_available")
        )

    _apply_allow_dpdu_driver(args)

    write_actions = ("write-uflash", "write-dflash", "write-cflash", "write-eeprom", "turnkey", "zdc-upload")
    if action in write_actions and not args.yes:
        raise ValueError(
            tr("cli.main.operation_action_erases_programs_gateway_flash", action=action)
        )

    base_out = clean_user_path(args.output_dir) if args.output_dir else None

    def _make_session_dir() -> Path:
        return default_session_dir(base_out, action.replace("-", "_"))

    disp = _make_cli_display(args)
    rep = disp.create_reporter()

    try:
        if action == "scan":
            scan_res = can_scan_bus(
                args.port,
                interface=args.interface,
                target_kind=getattr(args, "target", "all"),
                reporter=rep,
            )
            print(
                tr(
                    "cli.main.can_bus_topology_topology_ecus_count_ecu",
                    topology=scan_res.topology,
                    ecus_count=len(scan_res.ecus),
                )
            )
            for ecu in scan_res.ecus:
                route = (
                    tr("cli.main.via_j533_gateway_bus_label", bus_label=ecu.bus_label)
                    if ecu.via_gateway
                    else tr("can.ars4b.direct_can")
                )
                print(
                    f"  [{ecu.diag_addr}] {ecu.part_number:<14} "
                    f"0x{ecu.uds_tx_id:03X}->0x{ecu.uds_rx_id:03X}  {route:<32}  {ecu.access_summary}"
                )
            return 0
        if action == "verify":
            session_dir = _make_session_dir()
            res = can_verify(args.port, interface=args.interface, session_dir=session_dir, reporter=rep)
            print(f"✓ RSA status: {res['rsa_status']} | Session: {res['session_dir']}")
        elif action == "backup":
            ident = can_identify(args.port, interface=args.interface)
            print(tr("cli.main.ecu_found"))
            for item in ident["ident"]:
                print(f"  {localized(item['label_ru'], item['label_en']):<22} {item['value']}")
            if not args.yes and sys.stdin.isatty():
                answer = input(tr("cli.main.read_ecu_memory_y_n")).strip().lower()
                if answer not in ("y", "yes", "д", "да"):
                    print(tr("cli.main.cancelled"))
                    return 1
            session_dir = _make_session_dir()
            res = can_backup(
                args.port,
                interface=args.interface,
                session_dir=session_dir,
                include_extras=not getattr(args, "no_extras", False),
                reporter=rep,
            )
            print(f"✓ Backup folder: {res['session_dir']}")
            for w_msg in res.get("warnings") or []:
                print(f"⚠ {w_msg}", file=sys.stderr)
        elif action == "read-eeprom":
            cf_bytes = clean_user_path(args.input).read_bytes() if args.input else None
            session_dir = _make_session_dir()
            out_bin = clean_user_path(args.out_file) if args.out_file else (session_dir / "Eeprom.bin")
            res = can_read_eeprom(
                args.port,
                out_bin,
                interface=args.interface,
                session_dir=session_dir,
                cflash_bytes=cf_bytes,
                reporter=rep,
            )
            print(format_eeprom_report(analyze_eeprom(out_bin.read_bytes(), cf_bytes), _out_style(args), str(out_bin)))
            print(f"✓ Eeprom.bin -> {out_bin} | Session: {res['session_dir']}")
        elif action == "read-opbt":
            session_dir = _make_session_dir()
            out_bin = clean_user_path(args.out_file) if args.out_file else (session_dir / "Opbt.bin")
            res = can_read_opbt(
                args.port,
                out_bin,
                interface=args.interface,
                session_dir=session_dir,
                reporter=rep,
            )
            op_meta = res.get("opbt") if isinstance(res.get("opbt"), dict) else {}
            print(
                format_opbt_report(
                    analyze_opbt(
                        out_bin.read_bytes(),
                        extra_idcode=op_meta.get("idcode"),
                        chip_id=op_meta.get("chip_id"),
                    ),
                    _out_style(args),
                    str(out_bin),
                )
            )
            print(f"✓ Opbt.bin -> {out_bin} | Session: {res['session_dir']}")
        elif action == "read-mem":
            if args.address is None or args.length is None:
                raise ValueError(
                    tr("cli.main.read_mem_requires_address_0x_length_byte")
                )
            session_dir = _make_session_dir()
            out_bin = (
                clean_user_path(args.out_file)
                if args.out_file
                else (session_dir / f"mem_0x{args.address:08X}_{args.length}.bin")
            )
            res = can_read_memory(
                args.port,
                args.address,
                args.length,
                out_bin,
                interface=args.interface,
                session_dir=session_dir,
                reporter=rep,
            )
            print(tr(
                "cli.main.memory_dump_bytes_b_out_bin_session",
                bytes=f"{res['bytes']:,}",
                out_bin=out_bin,
                session_dir=res['session_dir'],
            ))
        elif action == "health":
            session_dir = _make_session_dir()
            res = can_health_check(
                args.port,
                interface=args.interface,
                session_dir=session_dir,
                clear_dtc=args.clear_dtc,
                reporter=rep,
            )
            print(tr("cli.main.gateway_online_session_session_dir", session_dir=res['session_dir']))
            print_dtc_report(res.get("dtc_records") or [])
        elif action == "write-uflash":
            in_uf = clean_user_path(args.input) if args.input else None
            if in_uf is not None and not in_uf.is_file():
                raise FileNotFoundError(str(in_uf))
            session_dir = _make_session_dir()
            res = can_write_uflash(
                args.port,
                input_uflash=in_uf,
                restore_stock=args.restore_stock,
                raw_image=args.raw_image,
                interface=args.interface,
                session_dir=session_dir,
                reporter=rep,
            )
            print(f"✓ Uflash programmed & verified | Session: {res['session_dir']}")
        elif action == "write-dflash":
            if not args.input:
                raise ValueError(
                    tr("cli.main.write_dflash_requires_i_input_path_dflash")
                )
            in_df = clean_user_path(args.input)
            if not in_df.is_file():
                raise FileNotFoundError(str(in_df))
            session_dir = _make_session_dir()
            res = can_write_dflash(
                args.port,
                in_df,
                full_rewrite=args.full_rewrite,
                allow_icus_tail=args.allow_icus_tail,
                interface=args.interface,
                session_dir=session_dir,
                reporter=rep,
            )
            print(
                f"✓ DataFlash programmed & verified ({res.get('blocks_changed', 0)} blocks) | Session: {res['session_dir']}"
            )
        elif action == "write-eeprom":
            if not args.input:
                raise ValueError(tr("cli.main.write_eeprom_requires_input"))
            in_ee = clean_user_path(args.input)
            if not in_ee.is_file():
                raise FileNotFoundError(str(in_ee))
            session_dir = _make_session_dir()
            res = can_write_eeprom(
                args.port,
                in_ee,
                interface=args.interface,
                session_dir=session_dir,
                reporter=rep,
            )
            print(f"✓ EEPROM programmed & verified ({res['pages_changed']} pages) | Session: {res['session_dir']}")
        elif action == "write-cflash":
            if not args.input:
                raise ValueError(tr("cli.main.write_cflash_requires_i_input_path_cflash"))
            in_cf = clean_user_path(args.input)
            if not in_cf.is_file():
                raise FileNotFoundError(str(in_cf))
            session_dir = _make_session_dir()
            res = can_write_cflash(
                args.port,
                in_cf,
                ignore_input_crc=args.ignore_input_crc,
                raw_faci=args.raw_faci,
                preserve_selfid=not args.overwrite_selfid,
                interface=args.interface,
                session_dir=session_dir,
                reporter=rep,
            )
            print(f"✓ CodeFlash programmed & verified | Session: {res['session_dir']}")
        elif action == "turnkey":
            cp_updates = None
            if args.set_pairs:
                cp_updates = _collect_bank_key_updates(
                    None,
                    None,
                    args.set_pairs,
                    force_master=args.force_master,
                    allow_suspicious=args.allow_suspicious_key,
                )
            session_dir = _make_session_dir()
            res = can_turnkey_read_patch_flash(
                args.port,
                patch_cp_hybrid=not args.no_cp_patch,
                bypass_eeprom_mask=args.bypass_eeprom_mask,
                patch_engineering_cflash=not args.no_engineering_patch,
                unlock_engineering_uflash=True,
                cp_updates=cp_updates,
                clear_dtc_after=args.clear_dtc,
                interface=args.interface,
                session_dir=session_dir,
                reporter=rep,
            )
            print(f"✓ Turnkey CAN workflow complete | Session: {res['session_dir']}")
        elif action == "zdc-upload":
            if not args.input:
                raise ValueError(
                    tr("cli.main.zdc_upload_requires_i_input_path_dflash")
                )
            zdc_df_bytes = clean_user_path(args.input).read_bytes()
            session_dir = _make_session_dir()
            res = can_upload_zdc_datasets(
                args.port,
                zdc_df_bytes,
                interface=args.interface,
                session_dir=session_dir,
                reporter=rep,
            )
            print(tr(
                "cli.main.zdc_blocks_uploaded_uploaded_blocks_count_session",
                uploaded_blocks_count=len(res['uploaded_blocks']),
                session_dir=res.get('session_dir', session_dir),
            ))
        elif action == "learn-mfl":
            res = can_learn_mfl_button(args.port, interface=args.interface, reporter=rep)
            if res.get("captured") and res.get("keycode"):
                print(f"✓ MFL_Tastencode = 0x{int(res['keycode']):02X} ({localized(res.get('label_ru', ''), res.get('label_en', ''))})")
            elif res.get("gra_button_detected"):
                print(tr("cli.main.gra_neu_cruise_travel_assist_key_detected"))
            else:
                print(tr("cli.main.no_mfl_button_press_detected_within_timeout"))
    finally:
        disp.finish()
    return 0


def cmd_canhacker(args: argparse.Namespace) -> int:
    """Adapter-only tooling for CAN Hacker 3.x: identity and the built-in 120 Ω terminator."""
    from contitool.can import canhacker

    if not args.port:
        raise ValueError(
            tr("cli.main.specify_can_hacker_port_via_port_e")
        )
    canhacker.load_defaults()
    channel_no = int(args.channel if args.channel is not None else canhacker.default_channel)
    with canhacker.CanHackerBus(args.port, channel_no=channel_no, open_channel=False) as bus:
        info = bus.device_info()
        if args.canhacker_action == "info":
            print(tr("cli.main.can_hacker"))
            print(f"  {tr("cli.main.hardware")}: {info.get('hardware') or '—'}")
            print(f"  {tr("cli.main.firmware")}: {info.get('firmware') or '—'}")
            print(f"  {tr("cli.main.serial")}: {info.get('serial') or '—'}")
            print(f"  {tr("cli.main.channels")}: {info.get('channels') or '—'}")
            feats = info.get("channel_features") or {}
            for ch in sorted(feats):
                names = ", ".join(feats[ch]) or tr("cli.main.none")
                print(f"  {tr("cli.main.channel")} {ch}: {names}")
            return 0

        feats = info.get("channel_features") or {}
        supported = "TERMINATOR" in feats.get(channel_no, [])
        if not args.on and not args.off:
            print(tr("cli.main.built_120_terminator_per_channel"))
            for ch in sorted(feats):
                print(f"  {tr("cli.main.channel")} {ch}: "
                      + (tr("cli.main.120_terminator") if "TERMINATOR" in feats[ch]
                         else tr("cli.main.no_terminator")))
            return 0
        if not supported:
            raise ValueError(tr("cli.main.channel_channel_no_has_no_built_120", channel_no=channel_no))
        enabled = bool(args.on)
        bus.set_terminator(channel_no, enabled)
        # Keep the running process consistent: later links open with the same terminator/channel.
        canhacker.default_terminator = enabled
        canhacker.default_channel = channel_no
        canhacker.save_defaults()
        print(tr(
            "cli.main.channel_channel_no_120_terminator_enabled",
            channel_no=channel_no,
            enabled=(tr("cli.main.value") if enabled else tr("cli.main.off")),
        ))
        if enabled:
            print(tr("cli.main.note_vehicle_bus_terminator_must_be_off"))
        return 0


def _run_cli_cluster_sync_or_mqb(
    args: argparse.Namespace,
    action: str,
    *,
    default_family: str,
) -> int:
    import json

    if action == "export-mqb-immo":
        if not args.dflash or not args.output:
            raise ValueError(
                tr(
                    f"{default_family} export-mqb-immo требует --dflash <путь> и -o <MQB-IMMO.bin>.",
                    f"{default_family} export-mqb-immo requires --dflash <path> and -o <MQB-IMMO.bin>.",
                )
            )
        in_p = clean_user_path(args.dflash)
        out_p = clean_user_path(args.output)
        cf_bytes = clean_user_path(args.cflash).read_bytes() if getattr(args, "cflash", None) else None
        blob, parsed = export_mqb_immo_bin(in_p.read_bytes(), cf_bytes)
        atomic_write(out_p, blob)
        vin = (parsed.get("metadata") or {}).get("vin") or "—"
        sync_lbl = localized(
            (parsed.get("sync_modules") or {}).get("label_ru", ""),
            (parsed.get("sync_modules") or {}).get("label_en", ""),
        )
        print(
            tr(
                f"Экспортирован 189 Б MQB-IMMO: {out_p} (VIN: {vin}, модули: {sync_lbl})",
                f"Exported 189 B MQB-IMMO: {out_p} (VIN: {vin}, modules: {sync_lbl})",
            )
        )
        return 0

    # action == "calc-sync"
    vin = str(getattr(args, "vin", "") or "").strip().upper()
    pc: str | int | None = getattr(args, "power_class", None)
    dash_cs = getattr(args, "dash_cs", None)
    crc_a = getattr(args, "crc_a", None)
    crc_b = getattr(args, "crc_b", None)
    pm: int | None = getattr(args, "partners_mask", None)

    if getattr(args, "dflash", None):
        cf_bytes = clean_user_path(args.cflash).read_bytes() if getattr(args, "cflash", None) else None
        passport = _load_cluster_immo_passport(
            clean_user_path(args.dflash),
            cf_bytes,
            default_family=default_family,
        )
        im = passport.get("immo") or {}
        mf = im.get("mode_and_flags") or {}
        if not vin and im.get("vin"):
            vin = str(im["vin"])
        if pc is None and im.get("power_class_hex"):
            pc = str(im["power_class_hex"])
        if not dash_cs and im.get("cs"):
            dash_cs = str(im["cs"])
        if not crc_a and im.get("crc32_a_le"):
            crc_a = str(im["crc32_a_le"])
        if not crc_b and im.get("crc32_b_le"):
            crc_b = str(im["crc32_b_le"])
        if pm is None and mf.get("partners_mask") is not None:
            pm = int(mf["partners_mask"])

    elv_cs = getattr(args, "elv_cs", None)
    if not elv_cs and getattr(args, "elv_dflash", None):
        elv_raw = clean_user_path(args.elv_dflash).read_bytes()
        parsed_elv = elv_parse_dflash(elv_raw)
        elv_cs = str((parsed_elv.get("block34") or {}).get("slot_a_hex") or "") or None
        if not elv_cs:
            raise ValueError(
                tr(
                    "Не удалось извлечь ELV CS (Block 34) из указанного --elv-dflash.",
                    "Could not extract ELV CS (Block 34) from --elv-dflash.",
                )
            )

    calc = fpke_calculate_s0_s1_from_cs(
        dash_cs=dash_cs,
        crc_a_le=crc_a,
        crc_b_le=crc_b,
        ecu_cs=getattr(args, "ecu_cs", None),
        tcu_cs=getattr(args, "tcu_cs", None),
        elv_cs=elv_cs,
        ocu_cs=getattr(args, "ocu_cs", None),
        msg2_cs=getattr(args, "msg2_cs", None),
        partners_mask=pm,
    )
    out_p = clean_user_path(args.output) if getattr(args, "output", None) else None
    want_json = bool(getattr(args, "json_out", False)) or (
        out_p is not None and out_p.suffix.lower() == ".json"
    )
    if want_json:
        payload = json.dumps({"vin": vin or None, "power_class": pc, **calc}, ensure_ascii=False, indent=2) + "\n"
    else:
        payload = format_wfs5_sync_summary(calc, vin=vin, power_class=pc)
    if out_p is not None:
        atomic_write(out_p, payload.encode("utf-8"))
    print(payload, end="")
    return 0


def cmd_fpke(args: argparse.Namespace) -> int:
    action = args.fpke_action
    _check_cluster_output(args, action)
    if action in ("calc-sync", "export-mqb-immo"):
        return _run_cli_cluster_sync_or_mqb(args, action, default_family="fpke")
    if action == "check":
        verify_fpke_self_tests()
        print(tr("cli.main.all_fpk_e_sw_83a_1703_1711"))
        return 0

    if action == "inspect":
        if not args.dflash and not args.extra:
            raise ValueError(
                tr("cli.main.fpke_inspect_requires_dflash_path_dflash_bin")
            )
        cf_bytes = clean_user_path(args.cflash).read_bytes() if args.cflash else None
        df_info = analyze_fpke_dflash(clean_user_path(args.dflash).read_bytes(), cf_bytes) if args.dflash else None
        ex_info = analyze_fpke_extra_area(clean_user_path(args.extra).read_bytes()) if args.extra else None
        print(format_fpke_report(dflash_info=df_info, extra_info=ex_info))
        return 0

    if action == "derive-profile":
        if not args.cflash:
            raise ValueError(tr("cli.main.fpke_derive_profile_requires_cflash"))
        cflash_path = clean_user_path(args.cflash)
        image = cflash_path.read_bytes()
        layout = derive_fpke_unlock_layout(image)
        known = [
            (name, int(prof["block_buffer"]), int(prof["level_address"]))
            for name, prof in FPKE_PROFILES.items()
        ]
        print(format_fpke_derive_profile(layout, source=str(cflash_path), size=len(image), known=known))
        return 0

    if action == "export-immo":
        import json

        if not args.dflash:
            raise ValueError(tr("cli.main.fpke_export_immo_requires_dflash_path_dflash"))
        cf_bytes = clean_user_path(args.cflash).read_bytes() if args.cflash else None
        passport = extract_fpke_immo_passport(clean_user_path(args.dflash).read_bytes(), cf_bytes)
        payload = json.dumps(passport, ensure_ascii=False, indent=2) + "\n"
        if args.output:
            out_p = clean_user_path(args.output)
            atomic_write(out_p, payload.encode("utf-8"))
            print(tr("cli.main.immo_passport_saved_out_p", out_p=out_p))
        else:
            print(payload, end="")
        return 0

    if action == "compare-immo":

        if not args.dflash or not args.dflash_b:
            raise ValueError(
                tr("cli.main.fpke_compare_immo_requires_dflash_path_dflash")
            )
        p_a = clean_user_path(args.dflash)
        p_b = clean_user_path(args.dflash_b)
        cf_a = clean_user_path(args.cflash).read_bytes() if args.cflash else None
        cf_b = clean_user_path(args.cflash_b).read_bytes() if args.cflash_b else None
        pass_a = read_immo_passport(p_a) if p_a.suffix.lower() == ".json" else extract_fpke_immo_passport(p_a.read_bytes(), cf_a)
        pass_b = read_immo_passport(p_b) if p_b.suffix.lower() == ".json" else extract_fpke_immo_passport(p_b.read_bytes(), cf_b)
        cmp_res = compare_fpke_immo_passports(pass_a, pass_b)
        print(format_fpke_immo_comparison(cmp_res, pass_a, pass_b))
        return 0 if cmp_res["semantic_match"] else 2

    if action == "plan-transfer":
        import json

        from contitool.core.kombi import is_kombi_dflash

        if not args.dflash or not args.dflash_b:
            raise ValueError(
                tr("cli.main.fpke_plan_transfer_requires_dflash_donor_bin")
            )
        p_a = clean_user_path(args.dflash)
        p_b = clean_user_path(args.dflash_b)
        cf_a = clean_user_path(args.cflash).read_bytes() if args.cflash else None
        cf_b = clean_user_path(args.cflash_b).read_bytes() if args.cflash_b else None
        is_json_pair = p_a.suffix.lower() == ".json" or p_b.suffix.lower() == ".json"
        if is_json_pair:
            pass_a = _load_cluster_immo_passport(p_a, cf_a, default_family="fpke")
            pass_b = _load_cluster_immo_passport(p_b, cf_b, default_family="fpke")
            plan = _plan_fpke_transfer_from_passports(pass_a, pass_b)
        else:
            raw_a = p_a.read_bytes()
            raw_b = p_b.read_bytes()
            if is_kombi_dflash(raw_a) or is_kombi_dflash(raw_b):
                pass_a = extract_kombi_immo_passport(raw_a, cf_a) if is_kombi_dflash(raw_a) else extract_fpke_immo_passport(raw_a, cf_a)
                pass_b = extract_kombi_immo_passport(raw_b, cf_b) if is_kombi_dflash(raw_b) else extract_fpke_immo_passport(raw_b, cf_b)
                plan = _plan_fpke_transfer_from_passports(pass_a, pass_b)
            else:
                plan = plan_fpke_a_to_b_transfer(
                    raw_a,
                    raw_b,
                    donor_cflash=cf_a,
                    recipient_cflash=cf_b,
                )
        print(format_fpke_transfer_plan(plan))
        if args.output:
            out_p = clean_user_path(args.output)
            atomic_write(out_p, (json.dumps(plan, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
            print(tr("cli.main.transfer_plan_saved_out_p", out_p=out_p))
        return 0

    if action == "repair-b2000-dflash":
        if not args.dflash or not args.output:
            raise ValueError(tr("cli.main.cluster_repair_b2000_dflash_requires_io"))
        from contitool.core.fpke import repair_fpke_b2000_dflash

        in_df = clean_user_path(args.dflash).read_bytes()
        cf_opt = clean_user_path(args.cflash).read_bytes() if args.cflash else None
        out_df, rep_b2 = repair_fpke_b2000_dflash(in_df, cf_opt)
        out_p = clean_user_path(args.output)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        tmp_p = out_p.with_name(f".{out_p.name}.tmp")
        tmp_p.write_bytes(out_df)
        tmp_p.replace(out_p)
        print(
            tr(
                "cli.main.cluster_b2000_dflash_repair_saved",
                family="17 FPK_E",
                out_p=out_p,
                slot_count=len(rep_b2["cleared_slots"]),
                eel_ids=", ".join(rep_b2["updated_eel_ids"]) or "none",
            )
        )
        return 0

    if action in ("patch-speaker", "restore-speaker"):
        if not args.cflash or not args.output:
            raise ValueError(tr("cli.main.cluster_patch_speaker_requires_cflash_output"))
        from contitool.core.fpke import apply_cluster_speaker_patch

        in_cf = clean_user_path(args.cflash).read_bytes()
        out_cf, spk_after = apply_cluster_speaker_patch(in_cf, restore_stock=(action == "restore-speaker"))
        out_p = clean_user_path(args.output)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        tmp_p = out_p.with_name(f".{out_p.name}.tmp")
        tmp_p.write_bytes(out_cf)
        tmp_p.replace(out_p)
        print(
            tr(
                "cli.main.cluster_speaker_patch_saved",
                family="17 FPK_E",
                state=spk_after["state"],
                out_p=out_p,
                offsets=", ".join(spk_after["patch_offsets"]),
                crc_count=spk_after["memcheck_active_covering_count"],
            )
        )
        return 0

    if action == "dataset-inspect":
        if not args.dflash:
            raise ValueError(tr("cli.main.fpke_dataset_requires_dflash"))
        from contitool.core.fpke_dataset import (
            analyze_fpke_dataset,
            format_fpke_dataset_report,
            list_fpke_dataset_presets,
        )

        in_df = clean_user_path(args.dflash).read_bytes()
        cf_opt = clean_user_path(args.cflash).read_bytes() if args.cflash else None
        ds_info = analyze_fpke_dataset(in_df, cf_opt)
        if getattr(args, "json_out", False):
            import json

            # Convert non-JSON-serializable tuples cleanly via json.dumps
            serializable = {
                k: v for k, v in ds_info.items() if k not in ("layout", "rom_table")
            }
            serializable["presets"] = list_fpke_dataset_presets()
            print(json.dumps(serializable, ensure_ascii=False, indent=2))
        else:
            print(format_fpke_dataset_report(ds_info))
        return 0

    if action == "dataset-edit":
        if not args.dflash or not args.output:
            raise ValueError(tr("cli.main.fpke_dataset_edit_requires_dflash_output"))
        from contitool.core.fpke_dataset import (
            apply_fpke_dataset_edits,
            load_fpke_dataset_preset,
            load_fpke_dataset_source,
        )

        in_df = clean_user_path(args.dflash).read_bytes()
        cf_opt = clean_user_path(args.cflash).read_bytes() if args.cflash else None
        donor_bundle = None
        if getattr(args, "dataset_preset", None):
            donor_bundle = load_fpke_dataset_preset(str(args.dataset_preset))
        elif getattr(args, "dataset_donor", None):
            donor_bundle = load_fpke_dataset_source(clean_user_path(args.dataset_donor), cflash=cf_opt)

        out_df, rep_ds = apply_fpke_dataset_edits(
            in_df,
            cflash=cf_opt,
            carline_row=getattr(args, "carline", None),
            body_col=getattr(args, "body_col", None),
            active_tank_slot=getattr(args, "tank_slot", None),
            donor=donor_bundle,
            import_family=not getattr(args, "no_import_family", False),
            import_tanks=not getattr(args, "no_import_tanks", False),
            import_extra_params=bool(getattr(args, "import_extra", False)),
            auto_fix_coding=True,
            allow_without_cflash=bool(getattr(args, "allow_without_cflash", False)),
            allow_cross_brand=bool(getattr(args, "allow_cross_brand", False)),
        )
        out_p = clean_user_path(args.output)
        atomic_write(out_p, out_df)
        eel_str = ", ".join(f"0x{eid:02X}" for eid in rep_ds["changed_eel_ids"]) or "none"
        print(
            tr(
                "cli.main.fpke_dataset_saved",
                out_p=out_p,
                carline=rep_ds["after"].get("carline_label", "—"),
                body=rep_ds["after"].get("body_label", "—"),
                slot=rep_ds["after"].get("active_tank_slot"),
                eel_ids=eel_str,
            )
        )
        return 0

    via_gw = bool(getattr(args, "via_gateway", False))
    allowed_ifaces = (*FPKE_NATIVE_INTERFACES, "dpdu")
    if args.interface not in allowed_ifaces:
        raise ValueError(
            tr(
                "cli.main.fpk_e_instrument_cluster_only_supports_native",
                items=', '.join(FPKE_NATIVE_INTERFACES),
                interface=args.interface,
            )
        )
    if not args.port and args.interface not in ("dpdu", "gs_usb"):
        raise ValueError(
            tr("cli.main.specify_native_can_adapter_port_via_port")
        )
    _apply_allow_dpdu_driver(args)
    port = args.port or ""

    base_out = clean_user_path(args.output_dir) if args.output_dir else None
    out_file = clean_user_path(args.output) if args.output else None
    cf_bytes = clean_user_path(args.cflash).read_bytes() if args.cflash else None
    disp = _make_cli_display(args)
    rep = disp.create_reporter()
    try:
        if action == "write-dflash":
            if not args.dflash:
                raise ValueError(
                    tr("cli.main.fpke_write_dflash_requires_dflash_path_dflash")
                )
            if not getattr(args, "yes", False):
                raise ValueError(
                    tr("cli.main.operation_fpke_write_dflash_writes_changes_cluster")
                )
            sdir = default_session_dir(base_out, "fpke_write")
            base_df = clean_user_path(args.base_dflash) if getattr(args, "base_dflash", None) else None
            gw_ch = int(getattr(args, "gateway_channel", 0) or 0)
            res = can_fpke_write_dflash(
                port,
                clean_user_path(args.dflash),
                interface=args.interface,
                base_dflash=base_df,
                cflash_bytes=cf_bytes,
                session_dir=sdir,
                frame_delay=args.frame_delay,
                wake_seconds=args.wake_seconds,
                full_rewrite=getattr(args, "full_rewrite", False),
                allow_foreign=getattr(args, "allow_foreign", False),
                reset_after=not getattr(args, "no_reset", False),
                sw_profile=getattr(args, "sw_profile", None),
                keep_open=False,
                via_gateway=via_gw,
                gateway_bridge=via_gw,
                gateway_channel=gw_ch,
                reporter=rep,
            )
            print(
                f"\n✓ DataFlash written & verified ({res['blocks_written']} blocks, erased {res['blocks_erased']}) "
                f"| Session: {res['session_dir']}"
            )
            return 0
        if action == "reset-b2000":
            if not getattr(args, "yes", False):
                raise ValueError(tr("cli.main.cluster_reset_b2000_requires_yes"))
            from contitool.can.fpke import can_fpke_reset_b2000

            gw_ch = int(getattr(args, "gateway_channel", 0) or 0)
            res = can_fpke_reset_b2000(
                port,
                interface=args.interface,
                via_gateway=via_gw,
                gateway_bridge=via_gw,
                gateway_channel=gw_ch,
                keep_open=False,
                reset_after=not getattr(args, "no_reset", False),
                sw_profile=getattr(args, "sw_profile", None),
                frame_delay=args.frame_delay,
                wake_seconds=args.wake_seconds,
                reporter=rep,
            )
            mark = "✓" if res.get("ok", True) else "⚠"
            print(f"\n{mark} {res['summary']}")
            return 0 if res.get("ok", True) else 2
        gw_ch = int(getattr(args, "gateway_channel", 0) or 0)
        do_blank_check = not bool(getattr(args, "no_blank_check", False))
        if args.mode == "report":
            sdir = default_session_dir(base_out, "fpke_read")
            res = can_fpke_full_read(
                port,
                interface=args.interface,
                session_dir=sdir,
                frame_delay=args.frame_delay,
                wake_seconds=args.wake_seconds,
                dflash_chunk=args.chunk,
                use_stream=args.stream,
                blank_check_dflash=do_blank_check,
                read_uflash=args.read_uflash,
                read_bflash=args.read_bflash,
                read_cflash=args.read_cflash,
                cflash_bytes=cf_bytes,
                sw_profile=getattr(args, "sw_profile", None),
                via_gateway=via_gw,
                gateway_bridge=via_gw,
                gateway_channel=gw_ch,
                reporter=rep,
            )
            if out_file is not None:
                _copy_primary_read_artifact(res, out_file)
            print(
                format_fpke_report(
                    dflash_info=res.get("secrets"),
                    extra_info=res.get("extra_area"),
                    idauth_info=res.get("idauth"),
                )
            )
            extra_out = f" | Output: {out_file}" if out_file is not None else ""
            print(f"\n✓ Session: {res['session_dir']} | Report: {res['report_path']}{extra_out}")
        else:
            sdir = out_file.parent if out_file is not None else default_session_dir(base_out, f"fpke_{args.mode}")
            res = can_fpke_read_region(
                port,
                mode=args.mode,
                interface=args.interface,
                source=args.source,
                length=args.length,
                chunk_size=args.chunk,
                frame_delay=args.frame_delay,
                wake_seconds=args.wake_seconds,
                use_stream=args.stream,
                blank_check_dflash=(args.mode == "dflash" and do_blank_check),
                idcode_hex=args.idcode,
                fd11_key_hex=args.fd11_key,
                output_path=out_file,
                session_dir=sdir,
                sw_profile=getattr(args, "sw_profile", None),
                via_gateway=via_gw,
                gateway_bridge=via_gw,
                gateway_channel=gw_ch,
                reporter=rep,
            )
            if "secrets" in res or "extra_analysis" in res:
                print(
                    format_fpke_report(
                        dflash_info=res.get("secrets"),
                        extra_info=res.get("extra_analysis"),
                        idauth_info=res.get("idauth"),
                    )
                )
            print(f"\n✓ Output: {res['output']} | Report: {res['report_path']}")
    finally:
        disp.finish()
    return 0


def cmd_kombi(args: argparse.Namespace) -> int:
    """CLI handler for V850E2/Dx4 17 Kombi VDD (5NA 920 740 B SW 0310, EV_DashBoardVDDMQBAB) at Supplier Level 7."""
    import json

    action = args.kombi_action
    _check_cluster_output(args, action)
    if action in ("calc-sync", "export-mqb-immo"):
        return _run_cli_cluster_sync_or_mqb(args, action, default_family="kombi")
    if action == "inspect":
        if not args.dflash:
            raise ValueError(
                tr("cli.main.kombi_inspect_requires_dflash_path_dflash_bin")
            )
        cf_bytes = clean_user_path(args.cflash).read_bytes() if args.cflash else None
        df_info = analyze_kombi_dflash(clean_user_path(args.dflash).read_bytes(), cf_bytes)
        print(format_kombi_report(dflash_info=df_info))
        return 0

    if action == "export-immo":
        if not args.dflash:
            raise ValueError(tr("cli.main.kombi_export_immo_requires_dflash_path_dflash"))
        cf_bytes = clean_user_path(args.cflash).read_bytes() if args.cflash else None
        passport = extract_kombi_immo_passport(clean_user_path(args.dflash).read_bytes(), cf_bytes)
        payload = json.dumps(passport, ensure_ascii=False, indent=2) + "\n"
        if args.output:
            out_p = clean_user_path(args.output)
            atomic_write(out_p, payload.encode("utf-8"))
            print(tr("cli.main.17_kombi_immo_passport_saved_out_p", out_p=out_p))
        else:
            print(payload, end="")
        return 0

    if action == "compare-immo":
        if not args.dflash or not args.dflash_b:
            raise ValueError(
                tr("cli.main.kombi_compare_immo_requires_dflash_path_dflash")
            )
        p_a = clean_user_path(args.dflash)
        p_b = clean_user_path(args.dflash_b)
        cf_a = clean_user_path(args.cflash).read_bytes() if args.cflash else None
        cf_b = clean_user_path(args.cflash_b).read_bytes() if args.cflash_b else None
        pass_a = read_immo_passport(p_a) if p_a.suffix.lower() == ".json" else extract_kombi_immo_passport(p_a.read_bytes(), cf_a)
        pass_b = read_immo_passport(p_b) if p_b.suffix.lower() == ".json" else extract_kombi_immo_passport(p_b.read_bytes(), cf_b)
        cmp_res = compare_fpke_immo_passports(pass_a, pass_b)
        print(format_fpke_immo_comparison(cmp_res, pass_a, pass_b))
        return 0 if cmp_res["semantic_match"] else 2

    if action == "plan-transfer":
        if not args.dflash or not args.dflash_b:
            raise ValueError(
                tr("cli.main.kombi_plan_transfer_requires_dflash_donor_bin")
            )
        cf_a = clean_user_path(args.cflash).read_bytes() if args.cflash else None
        cf_b = clean_user_path(args.cflash_b).read_bytes() if args.cflash_b else None
        pass_a = _load_cluster_immo_passport(clean_user_path(args.dflash), cf_a, default_family="kombi")
        pass_b = _load_cluster_immo_passport(clean_user_path(args.dflash_b), cf_b, default_family="kombi")
        plan = plan_kombi_a_to_b_transfer(pass_a, pass_b)
        print(format_kombi_transfer_plan(plan))
        if args.output:
            out_p = clean_user_path(args.output)
            atomic_write(out_p, (json.dumps(plan, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
            print(tr("cli.main.transfer_plan_saved_out_p", out_p=out_p))
        return 0

    if action == "repair-b2000-dflash":
        if not args.dflash or not args.output:
            raise ValueError(tr("cli.main.cluster_repair_b2000_dflash_requires_io"))
        from contitool.core.kombi import repair_kombi_b2000_dflash

        in_df = clean_user_path(args.dflash).read_bytes()
        cf_opt = clean_user_path(args.cflash).read_bytes() if args.cflash else None
        out_df, rep_b2 = repair_kombi_b2000_dflash(in_df, cf_opt)
        out_p = clean_user_path(args.output)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        tmp_p = out_p.with_name(f".{out_p.name}.tmp")
        tmp_p.write_bytes(out_df)
        tmp_p.replace(out_p)
        print(
            tr(
                "cli.main.cluster_b2000_dflash_repair_saved",
                family="17 Kombi",
                out_p=out_p,
                slot_count=len(rep_b2["cleared_slots"]),
                eel_ids=", ".join(rep_b2["updated_eel_ids"]) or "none",
            )
        )
        return 0

    if action in ("patch-speaker", "restore-speaker"):
        if not args.cflash or not args.output:
            raise ValueError(tr("cli.main.cluster_patch_speaker_requires_cflash_output"))
        from contitool.core.kombi import apply_cluster_speaker_patch

        in_cf = clean_user_path(args.cflash).read_bytes()
        out_cf, spk_after = apply_cluster_speaker_patch(in_cf, restore_stock=(action == "restore-speaker"))
        out_p = clean_user_path(args.output)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        tmp_p = out_p.with_name(f".{out_p.name}.tmp")
        tmp_p.write_bytes(out_cf)
        tmp_p.replace(out_p)
        print(
            tr(
                "cli.main.cluster_speaker_patch_saved",
                family="17 Kombi",
                state=spk_after["state"],
                out_p=out_p,
                offsets=", ".join(spk_after["patch_offsets"]),
                crc_count=spk_after["memcheck_active_covering_count"],
            )
        )
        return 0

    if not args.port and args.interface not in ("j2534", "dpdu", "gs_usb"):
        raise ValueError(
            tr("cli.main.specify_can_adapter_port_via_port_list")
        )
    _apply_allow_dpdu_driver(args)
    port = args.port or ""
    via_gw = bool(getattr(args, "via_gateway", False))
    gw_ch = int(getattr(args, "gateway_channel", 0) or 0)
    base_out = clean_user_path(args.output_dir) if args.output_dir else None
    out_file = clean_user_path(args.output) if args.output else None
    cf_bytes = clean_user_path(args.cflash).read_bytes() if args.cflash else None
    disp = _make_cli_display(args)
    rep = disp.create_reporter()
    try:
        if action == "write-dflash":
            if not args.dflash:
                raise ValueError(
                    tr("cli.main.kombi_write_dflash_requires_dflash_path_dflash")
                )
            if not getattr(args, "yes", False):
                raise ValueError(
                    tr("cli.main.operation_kombi_write_dflash_writes_eel_dataflash")
                )
            sdir = default_session_dir(base_out, "kombi_write")
            base_df = clean_user_path(args.base_dflash) if getattr(args, "base_dflash", None) else None
            res = can_kombi_write_dflash(
                port,
                clean_user_path(args.dflash),
                interface=args.interface,
                base_dflash=base_df,
                cflash_bytes=cf_bytes,
                session_dir=sdir,
                wake_seconds=args.wake_seconds,
                allow_foreign=getattr(args, "allow_foreign", False),
                reset_after=not getattr(args, "no_reset", False),
                keep_open=False,
                via_gateway=via_gw,
                gateway_bridge=via_gw,
                gateway_channel=gw_ch,
                reporter=rep,
            )
            print(
                f"\n✓ 17 Kombi EEL DataFlash written & verified ({res['blocks_written']} records: {', '.join(res.get('written_eel_ids', []))}) "
                f"| Session: {res['session_dir']}"
            )
            return 0
        if action == "reset-b2000":
            if not getattr(args, "yes", False):
                raise ValueError(tr("cli.main.cluster_reset_b2000_requires_yes"))
            from contitool.can.kombi import can_kombi_reset_b2000

            res = can_kombi_reset_b2000(
                port,
                interface=args.interface,
                via_gateway=via_gw,
                keep_open=False,
                reset_after=not getattr(args, "no_reset", False),
                wake_seconds=args.wake_seconds,
                reporter=rep,
            )
            mark = "✓" if res.get("ok", True) else "⚠"
            print(f"\n{mark} {res['summary']}")
            return 0 if res.get("ok", True) else 2
        sdir = default_session_dir(base_out, "kombi_read")
        res = can_kombi_full_read(
            port,
            interface=args.interface,
            session_dir=sdir,
            wake_seconds=args.wake_seconds,
            cflash_bytes=cf_bytes,
            via_gateway=via_gw,
            gateway_bridge=via_gw,
            gateway_channel=gw_ch,
            reporter=rep,
        )
        if out_file is not None:
            _copy_primary_read_artifact(res, out_file)
        print(
            format_kombi_report(
                dflash_info=res.get("secrets"),
                ident=res.get("ident"),
            )
        )
        extra_out = f" | Output: {out_file}" if out_file is not None else ""
        print(f"\n✓ Session: {res['session_dir']} | Report: {res['report_path']}{extra_out}")
    finally:
        disp.finish()
    return 0


def cmd_bcm(args: argparse.Namespace) -> int:
    import json

    action = args.bcm_action
    if action in ("write-keys", "adapt-ffb", "write-nvm", "repair-b2000") and not bool(getattr(args, "yes", False)):
        raise ValueError(
            tr("cli.main.bcm_action_writes_keys_adaptation_09_bcm", action=action)
        )
    if action == "write-keys" and not getattr(args, "current_ika", None):
        raise ValueError(
            tr("cli.main.current_ika_required_bcm_write_keys")
        )
    if action == "write-nvm" and not getattr(args, "nvm_input", None):
        raise ValueError(
            tr("cli.main.input_required_for_bcm_write_nvm")
        )
    if not args.port and args.interface not in ("j2534", "dpdu", "gs_usb"):
        raise ValueError(
            tr("cli.main.specify_can_adapter_port_via_port_list")
        )
    # Validate manual adapt-ffb parameters BEFORE touching CAN
    manual_ffb_keys: list[dict[str, object]] = []
    is_cluster_ffb = bool(getattr(args, "from_live_cluster", False) or getattr(args, "cluster_dflash", None))
    if action == "adapt-ffb" and not is_cluster_ffb:
        kc_arg = getattr(args, "kc", None)
        k_ffb_arg = getattr(args, "k_ffb", None)
        if not (kc_arg or k_ffb_arg):
            raise ValueError(
                tr("cli.main.manual_bcm_adapt_ffb_requires_kc_k")
            )
        if kc_arg:
            parse_hex_key(kc_arg)
        if k_ffb_arg:
            parse_hex_key(k_ffb_arg)
        if getattr(args, "new_gfa", None):
            parse_hex_key(args.new_gfa)
        raw_ffb_keys = getattr(args, "ffb_keys", None) or []
        if not getattr(args, "clear_all", False) and not raw_ffb_keys:
            raise ValueError(
                tr("cli.main.manual_bcm_adapt_ffb_requires_least_one")
            )
        for idx, k_spec in enumerate(raw_ffb_keys, start=1):
            spec_str = str(k_spec).strip()
            if "=" in spec_str:
                slot_str, spec_body = spec_str.split("=", 1)
                slot_num = int(slot_str.lstrip("#").strip(), 10)
            else:
                slot_num = idx
                spec_body = spec_str
            parts = spec_body.split(":", 1)
            ser_hex = parts[0].strip()
            ser_clean = "".join(ser_hex.split()).replace("0x", "").replace("0X", "")
            if len(ser_clean) != 8 or not all(c in "0123456789abcdefABCDEF" for c in ser_clean):
                raise ValueError(
                    tr("cli.main.ffb_key_idx_serial_id_must_be", idx=idx, ser_hex=f'{ser_hex!r}')
                )
            cnt_str = parts[1].strip() if len(parts) > 1 else ""
            if cnt_str:
                cnt_val = int(cnt_str, 16) if cnt_str.lower().startswith("0x") else int(cnt_str, 10)
            else:
                cnt_val = 0
            if not (0 <= cnt_val <= 0xFFFFFFFF):
                raise ValueError(
                    tr("cli.main.ffb_key_idx_rolling_counter_out_range", idx=idx, cnt_val=cnt_val)
                )
            manual_ffb_keys.append(
                {
                    "slot_number": slot_num,
                    "serial_id": ser_hex,
                    "rolling_counter": cnt_val,
                }
            )

    _apply_allow_dpdu_driver(args)
    from contitool.storage import runs_root

    port = args.port or ""
    via_gw = bool(getattr(args, "via_gateway", False))
    gw_ch = int(getattr(args, "gateway_channel", 0) or 0)
    sw_prof = getattr(args, "profile", None)
    base_out = clean_user_path(args.output_dir) if getattr(args, "output_dir", None) else None
    out_file_arg = clean_user_path(args.output) if getattr(args, "output", None) else None
    bcm_out_root = base_out if base_out is not None else (out_file_arg.parent if out_file_arg is not None else runs_root())
    disp = _make_cli_display(args)
    rep = disp.create_reporter()
    try:
        if action == "status":
            res = can_bcm_status(
                port,
                interface=args.interface,
                via_gateway=via_gw,
                gateway_bridge=via_gw,
                gateway_channel=gw_ch,
                sw_profile=sw_prof,
                include_nvm_slots=True,
                out_root=bcm_out_root,
                reporter=rep,
            )
        elif action == "read-gfa":
            res = can_bcm_read_gfa(
                port,
                interface=args.interface,
                via_gateway=via_gw,
                gateway_bridge=via_gw,
                gateway_channel=gw_ch,
                sw_profile=sw_prof,
                out_root=bcm_out_root,
                reporter=rep,
            )
        elif action == "read-keys":
            res = can_bcm_read_keys(
                port,
                interface=args.interface,
                via_gateway=via_gw,
                gateway_bridge=via_gw,
                gateway_channel=gw_ch,
                sw_profile=sw_prof,
                out_root=bcm_out_root,
                reporter=rep,
            )
        elif action == "read-nvm":
            res = can_bcm_read_nvm_backup(
                port,
                include_xcp_sram=bool(getattr(args, "xcp_sram", False)),
                interface=args.interface,
                via_gateway=via_gw,
                gateway_bridge=via_gw,
                gateway_channel=gw_ch,
                sw_profile=sw_prof,
                out_root=bcm_out_root,
                reporter=rep,
            )
        elif action == "write-nvm":
            res = can_bcm_write_nvm_backup(
                port,
                clean_user_path(args.nvm_input),
                only_datasets=bool(getattr(args, "datasets_only", False)),
                skip_ffb_slots=bool(getattr(args, "keep_ffb", False)),
                hard_reset=not bool(getattr(args, "no_reset", False)),
                interface=args.interface,
                via_gateway=via_gw,
                sw_profile=sw_prof,
                out_root=bcm_out_root,
                reporter=rep,
            )
        elif action == "repair-b2000":
            res = can_bcm_repair_nvm_and_b2000(
                port,
                rewrite_all_nvm=bool(getattr(args, "all_nvm", False)),
                reset_cp_counter=bool(getattr(args, "reset_cp_counter", False)),
                hard_reset=not bool(getattr(args, "no_reset", False)),
                interface=args.interface,
                via_gateway=via_gw,
                sw_profile=sw_prof,
                out_root=bcm_out_root,
                reporter=rep,
            )
        elif action == "clear-dtc":
            res = can_bcm_clear_dtcs(
                port,
                interface=args.interface,
                via_gateway=via_gw,
                sw_profile=sw_prof,
                reporter=rep,
            )
        elif action == "write-keys":
            res = can_bcm_write_keys(
                port,
                current_ika=args.current_ika,
                new_ika=getattr(args, "new_ika", None),
                new_gfa=getattr(args, "new_gfa", None),
                hard_reset=not bool(getattr(args, "no_reset", False)),
                interface=args.interface,
                via_gateway=via_gw,
                gateway_bridge=via_gw,
                gateway_channel=gw_ch,
                sw_profile=sw_prof,
                out_root=bcm_out_root,
                reporter=rep,
            )
        elif action == "adapt-ffb":
            if is_cluster_ffb:
                df_bytes = (
                    clean_user_path(args.cluster_dflash).read_bytes()
                    if getattr(args, "cluster_dflash", None)
                    else None
                )
                extra_cluster_kw: dict[str, Any] = {}
                freq_arg = getattr(args, "freq", None)
                if freq_arg is not None:
                    if "freq_code" in inspect.signature(can_bcm_adapt_ffb_from_cluster).parameters:
                        extra_cluster_kw["freq_code"] = freq_arg
                    else:
                        print(
                            tr("cli.main.freq_ignored_live_cluster_cluster_dflash_frequency"),
                            file=sys.stderr,
                        )
                res = can_bcm_adapt_ffb_from_cluster(
                    port,
                    fpke_dflash=df_bytes,
                    gfa_override=getattr(args, "new_gfa", None),
                    sync_bcm_gfa_to_cluster=bool(getattr(args, "sync_gfa", False)),
                    current_bcm_ika=getattr(args, "current_ika", None),
                    interface=args.interface,
                    via_gateway=via_gw,
                    gateway_bridge=via_gw,
                    gateway_channel=gw_ch,
                    sw_profile=sw_prof,
                    out_root=bcm_out_root,
                    reporter=rep,
                    **extra_cluster_kw,
                )
            else:
                res = can_bcm_adapt_ffb(
                    port,
                    gfa=getattr(args, "new_gfa", None),
                    kc=getattr(args, "kc", None),
                    k_ffb=getattr(args, "k_ffb", None),
                    keys=manual_ffb_keys or None,
                    freq_code=getattr(args, "freq", None),
                    clear_all=bool(getattr(args, "clear_all", False)),
                    interface=args.interface,
                    via_gateway=via_gw,
                    gateway_bridge=via_gw,
                    gateway_channel=gw_ch,
                    sw_profile=sw_prof,
                    out_root=bcm_out_root,
                    reporter=rep,
                )
        else:
            raise ValueError(
                tr("cli.main.unsupported_bcm_action_action", action=action)
            )
    finally:
        disp.finish()

    out_txt = json.dumps(res, ensure_ascii=False, indent=2)
    print(out_txt)
    if getattr(args, "output", None):
        out_path = clean_user_path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(out_txt + "\n", encoding="utf-8")
    return 0


def _parse_mrr_swap_groups(raw: str | None) -> tuple[int, int, int, int]:
    if not raw:
        return (8, 3, 4, 7)
    parts = [p.strip() for p in str(raw).replace(":", ",").replace(" ", ",").split(",") if p.strip()]
    if len(parts) != 4:
        raise ValueError(
            tr("cli.main.expected_4_gen_2_swap_group_variants", raw=f'{raw!r}')
        )
    return (int(parts[0], 0), int(parts[1], 0), int(parts[2], 0), int(parts[3], 0))


def cmd_mrr(args: argparse.Namespace) -> int:
    import json

    action = args.mrr_action
    if action == "inspect":
        frf_arg = getattr(args, "frf", None)
        if not args.dflash and not args.cflash and not frf_arg:
            raise ValueError(
                tr("cli.main.mrr_inspect_requires_dflash_cflash_frf")
            )
        cf_bytes = clean_user_path(args.cflash).read_bytes() if args.cflash else None
        report: dict[str, object] = {}
        if frf_arg:
            frf_p = clean_user_path(frf_arg)
            report["frf"] = mrr_read_frf(frf_p.read_bytes(), frf_p.name).summary()
        if args.dflash:
            df_bytes = clean_user_path(args.dflash).read_bytes()
            report["dflash_fee"] = mrr_parse_dflash_fee(df_bytes, cflash_or_boot_bytes=cf_bytes)
        if cf_bytes is not None:
            if len(cf_bytes) < 0x150000:
                from contitool.core.mrr import mrr_compute_ecu_boot_sum

                report["bootloader_size"] = len(cf_bytes)
                if len(cf_bytes) >= 0xA000 and not (len(cf_bytes) == 0x10000 and cf_bytes[:4] == b"FBLv"):
                    report["ecu_boot_sum_hex"] = mrr_compute_ecu_boot_sum(cf_bytes).hex()
                else:
                    report["ecu_boot_sum_hex"] = None
                with contextlib.suppress(ValueError):
                    report["fblv_rsa"] = mrr_inspect_fblv_rsa_state(cf_bytes)
            else:
                prof_arg = getattr(args, "profile", None)
                report["cflash_cp"] = mrr_inspect_cflash_cp_state(cf_bytes, profile=prof_arg)
                report["cflash_swap"] = mrr_inspect_cflash_swap_state(cf_bytes, profile=prof_arg)
                with contextlib.suppress(ValueError):
                    report["cflash_swap_rsa"] = mrr_inspect_swap_rsa_key(cf_bytes, profile=prof_arg)
                with contextlib.suppress(ValueError):
                    report["cflash_swap_rsa_check"] = mrr_inspect_swap_rsa_check(cf_bytes, profile=prof_arg)
                with contextlib.suppress(ValueError):
                    report["fblv_rsa"] = mrr_inspect_fblv_rsa_state(cf_bytes)
        out_txt = json.dumps(report, ensure_ascii=False, indent=2)
        print(out_txt)
        if getattr(args, "output", None):
            out_p = clean_user_path(args.output)
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_text(out_txt + "\n", encoding="utf-8")
        return 0

    if action == "patch-cp":
        if not args.cflash or not args.output:
            raise ValueError(
                tr("cli.main.mrr_patch_cp_requires_cflash_input_bin")
            )
        src_p = clean_user_path(args.cflash)
        out_p = clean_user_path(args.output)
        if src_p.resolve() == out_p.resolve():
            raise ValueError(tr("cli.main.refusing_overwrite_input_dump"))
        patched, manifest = mrr_apply_cp_disable_patch(
            src_p.read_bytes(),
            restore_stock=bool(getattr(args, "restore_stock", False)),
            profile=getattr(args, "profile", None),
        )
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_bytes(patched)
        manifest["input_file"] = str(src_p)
        manifest["output_file"] = str(out_p)
        print(json.dumps(manifest, ensure_ascii=False, indent=2))
        return 0

    if action == "patch-swap":
        if not args.cflash or not args.output:
            raise ValueError(
                tr("cli.main.mrr_patch_swap_requires_cflash_input_bin")
            )
        src_p = clean_user_path(args.cflash)
        out_p = clean_user_path(args.output)
        if src_p.resolve() == out_p.resolve():
            raise ValueError(tr("cli.main.refusing_overwrite_input_dump"))
        pkg_idx = 6 if getattr(args, "swap_package", None) is None else int(args.swap_package)
        grp_tuple = _parse_mrr_swap_groups(getattr(args, "swap_groups", None))
        patched, manifest = mrr_apply_swap_patch(
            src_p.read_bytes(),
            restore_stock=bool(getattr(args, "restore_stock", False)),
            profile=getattr(args, "profile", None),
            package_index=pkg_idx,
            groups=grp_tuple,
        )
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_bytes(patched)
        manifest["input_file"] = str(src_p)
        manifest["output_file"] = str(out_p)
        print(json.dumps(manifest, ensure_ascii=False, indent=2))
        return 0

    if action == "patch-bootloader":
        if not args.cflash or not args.output:
            raise ValueError(tr("cli.main.mrr_patch_bootloader_requires_cflash_output"))
        src_p = clean_user_path(args.cflash)
        out_p = clean_user_path(args.output)
        if src_p.resolve() == out_p.resolve():
            raise ValueError(tr("cli.main.refusing_overwrite_input_dump"))
        patched, manifest = mrr_patch_fblv_rsa_check(
            src_p.read_bytes(),
            restore_stock=bool(getattr(args, "restore_stock", False)),
        )
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_bytes(patched)
        manifest["input_file"] = str(src_p)
        manifest["output_file"] = str(out_p)
        print(json.dumps(manifest, ensure_ascii=False, indent=2))
        return 0

    if action == "patch-swap-rsa":
        if not args.cflash or not args.output:
            raise ValueError(tr("cli.main.mrr_patch_swap_rsa_requires_cflash_output"))
        src_p = clean_user_path(args.cflash)
        out_p = clean_user_path(args.output)
        if src_p.resolve() == out_p.resolve():
            raise ValueError(tr("cli.main.refusing_overwrite_input_dump"))
        patched, manifest = mrr_patch_swap_rsa_check(
            src_p.read_bytes(),
            restore_stock=bool(getattr(args, "restore_stock", False)),
            profile=getattr(args, "profile", None),
        )
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_bytes(patched)
        manifest["input_file"] = str(src_p)
        manifest["output_file"] = str(out_p)
        print(json.dumps(manifest, ensure_ascii=False, indent=2))
        return 0

    if action == "patch-rsa-key":
        if not args.cflash or not args.output:
            raise ValueError(tr("cli.main.mrr_patch_rsa_key_requires_cflash_output"))
        src_p = clean_user_path(args.cflash)
        out_p = clean_user_path(args.output)
        if src_p.resolve() == out_p.resolve():
            raise ValueError(tr("cli.main.refusing_overwrite_input_dump"))
        restore_st = bool(getattr(args, "restore_stock", False))
        gen_key_arg = getattr(args, "generate_key", None)
        key_arg = getattr(args, "key", None)
        if sum((1 if restore_st else 0, 1 if gen_key_arg else 0, 1 if key_arg else 0)) != 1:
            raise ValueError(tr("cli.main.specify_key_generate_key_restore_stock"))
        raw_src = src_p.read_bytes()
        modulus_use: bytes | None = None
        key_saved_path: str | None = None
        gen_target_p: Path | None = None
        generated_kp: dict[str, str] | None = None
        if not restore_st:
            if gen_key_arg:
                gen_target_p = clean_user_path(gen_key_arg)
                gen_candidates = {
                    gen_target_p.resolve(),
                    gen_target_p.with_suffix(".json").resolve(),
                    gen_target_p.with_name(f"{gen_target_p.stem}_private.pem").resolve(),
                    gen_target_p.with_name(f"{gen_target_p.stem}_public.pem").resolve(),
                }
                if {src_p.resolve(), out_p.resolve()} & gen_candidates:
                    raise ValueError(tr("cli.main.refusing_overwrite_input_dump"))
                disp_k = CliProgressDisplay(sys.stderr, color=False if getattr(args, "no_color", False) else None)
                generated_kp = generate_rsa1024_e3_keypair(reporter=disp_k.create_reporter())
                disp_k.finish()
                modulus_use = bytes.fromhex(generated_kp["n_hex"])
            elif key_arg:
                modulus_use, _ = load_rsa1024_key_material(key_arg)
        patched, manifest = mrr_set_swap_rsa_key(
            raw_src,
            modulus_use,
            restore_stock=restore_st,
            profile=getattr(args, "profile", None),
        )
        if gen_target_p is not None and generated_kp is not None:
            j_path, _, _ = save_rsa1024_keypair_bundle(gen_target_p, generated_kp)
            key_saved_path = str(j_path)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_bytes(patched)
        manifest["input_file"] = str(src_p)
        manifest["output_file"] = str(out_p)
        if key_saved_path:
            manifest["generated_key_bundle"] = key_saved_path
        print(json.dumps(manifest, ensure_ascii=False, indent=2))
        return 0

    if action == "sign-fsc":
        zero_sig = bool(getattr(args, "zero_signature", False))
        n_bytes: bytes | None = None
        d_int: int | None = None
        if not zero_sig:
            key_arg = getattr(args, "key", None)
            if not key_arg:
                raise ValueError(tr("cli.main.signing_requires_private_rsa_1024_key_json"))
            n_bytes, d_int = load_rsa1024_key_material(key_arg)
            if d_int is None:
                raise ValueError(tr("cli.main.signing_requires_private_rsa_1024_key_json"))
        fec_raw = getattr(args, "fec", None)
        if not fec_raw:
            raise ValueError(tr("cli.main.mrr_sign_fsc_requires_fec"))
        fec_tokens = list(fec_raw) if isinstance(fec_raw, (list, tuple)) else [str(fec_raw)]
        fecs = parse_fec_list(fec_tokens)
        vcrn_raw = getattr(args, "vcrn", None) or ""
        vcrn_clean = re.sub(r"0x", "", str(vcrn_raw).strip(), flags=re.IGNORECASE)
        vcrn_clean = re.sub(r"[\s:\-_]+", "", vcrn_clean)
        try:
            vcrn_5b = bytes.fromhex(vcrn_clean) if vcrn_clean else b""
        except ValueError as exc:
            raise ValueError(tr("cli.main.provide_5_byte_vcrn_10_hex_chars")) from exc
        if len(vcrn_5b) != 5:
            raise ValueError(tr("cli.main.provide_5_byte_vcrn_10_hex_chars"))
        vin_str = "" if bool(getattr(args, "no_vin", False)) else str(getattr(args, "vin", None) or "").strip()
        fsc = mrr_build_signed_swap_fsc(
            fecs,
            vcrn_5b,
            vin_str,
            n_bytes,
            d_int,
            timestamp_unix=_u32_timestamp(getattr(args, "timestamp", None)),
            force_multi_1107=bool(getattr(args, "multi_1107", False)),
            zero_signature=zero_sig,
        )
        if getattr(args, "output", None):
            out_p = clean_user_path(args.output)
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_bytes(fsc)
            print(f"✓ MRR SWaP FSC ({len(fsc)} B) -> {out_p}")
        hex_up = fsc.hex().upper()
        print(f"SWaP Activation HEX: {hex_up}")
        print(f"UDS 2E 3C 01: 2E3C01{hex_up}")
        return 0

    if action in (
        "cp-off",
        "cp-restore",
        "swap-on",
        "swap-restore",
        "flash-frf",
        "fblv-rsa-off",
        "fblv-rsa-restore",
        "swap-rsa-off",
        "swap-rsa-restore",
        "set-rsa-key",
    ) and not bool(getattr(args, "yes", False)):
        raise ValueError(
            tr("cli.main.mrr_action_erases_reprograms_live_code_flash", action=action)
        )
    if action == "flash-frf" and not getattr(args, "frf", None):
        raise ValueError(
            tr("cli.main.mrr_flash_frf_requires_frf_path_file")
        )
    if action in ("write-keys", "reset-cp-counter") and not bool(getattr(args, "yes", False)):
        raise ValueError(
            tr("cli.main.mrr_action_modifies_live_cp_keys_state", action=action)
        )

    if action == "read-mem":
        addr_arg = getattr(args, "address", None)
        len_arg = getattr(args, "length", None)
        if (addr_arg is None) != (len_arg is None):
            raise ValueError(
                tr("cli.main.custom_range_mrr_read_mem_requires_both")
            )
        reg_arg = (getattr(args, "region", "dflash") or "dflash").strip().lower()
        if getattr(args, "output", None) and reg_arg == "all" and addr_arg is None:
            raise ValueError(
                tr("cli.main.o_output_cannot_be_combined_region_all")
            )

    if not args.port and args.interface not in ("j2534", "dpdu", "gs_usb"):
        raise ValueError(
            tr("cli.main.specify_can_adapter_port_via_port_list")
        )
    _apply_allow_dpdu_driver(args)
    port = args.port or ""

    disp = _make_cli_display(args)
    rep = disp.create_reporter()
    via_gw = bool(getattr(args, "via_gateway", False))
    gw_ch = 2 if getattr(args, "gateway_channel", None) is None else int(args.gateway_channel)
    sw_prof = getattr(args, "profile", None)
    base_out = clean_user_path(args.output_dir) if getattr(args, "output_dir", None) else None

    try:
        if action == "status":
            res = can_mrr_status(
                port,
                interface=args.interface,
                via_gateway=via_gw,
                gateway_bridge=False,
                gateway_channel=gw_ch,
                sw_profile=sw_prof,
                reporter=rep,
            )
        elif action == "swap-status":
            res = can_mrr_swap_status(
                port,
                interface=args.interface,
                via_gateway=via_gw,
                gateway_bridge=False,
                gateway_channel=gw_ch,
                sw_profile=sw_prof,
                reporter=rep,
            )
        elif action == "read-keys":
            s_dir = default_session_dir(base_out, "mrr_keys") if base_out else None
            res = can_mrr_read_keys(
                port,
                interface=args.interface,
                via_gateway=via_gw,
                gateway_bridge=via_gw,
                gateway_channel=gw_ch,
                sw_profile=sw_prof,
                session_dir=s_dir,
                reporter=rep,
            )
        elif action == "write-keys":
            res = can_mrr_write_keys(
                port,
                current_ika=getattr(args, "current_ika", None),
                new_ika=getattr(args, "new_ika", None),
                new_gfa=getattr(args, "new_gfa", None),
                force=bool(getattr(args, "force", False)),
                reset_after=not bool(getattr(args, "no_reset", False)),
                interface=args.interface,
                via_gateway=via_gw,
                gateway_bridge=via_gw,
                gateway_channel=gw_ch,
                sw_profile=sw_prof,
                reporter=rep,
            )
        elif action == "read-mem":
            out_p = clean_user_path(args.output) if getattr(args, "output", None) else None
            s_dir = default_session_dir(base_out, "mrr_read")
            res = can_mrr_read_memory(
                port,
                region=getattr(args, "region", "dflash") or "dflash",
                address=getattr(args, "address", None),
                length=getattr(args, "length", None),
                fast=not bool(getattr(args, "slow", False)),
                interface=args.interface,
                via_gateway=via_gw,
                gateway_bridge=via_gw,
                gateway_channel=gw_ch,
                sw_profile=sw_prof,
                session_dir=s_dir,
                output_path=out_p,
                reporter=rep,
            )
        elif action in ("cp-off", "cp-restore"):
            app_p = clean_user_path(args.cflash) if getattr(args, "cflash", None) else None
            if app_p is not None and not app_p.is_file():
                raise FileNotFoundError(str(app_p))
            s_dir = default_session_dir(base_out, "mrr_cp")
            fn = can_mrr_restore_cp_stock if action == "cp-restore" else can_mrr_deactivate_cp
            res = fn(
                port,
                app_image=app_p,
                force=bool(getattr(args, "force", False)),
                interface=args.interface,
                via_gateway=via_gw,
                gateway_bridge=via_gw,
                gateway_channel=gw_ch,
                sw_profile=sw_prof,
                session_dir=s_dir,
                reporter=rep,
            )
        elif action in ("swap-on", "swap-restore"):
            app_p = clean_user_path(args.cflash) if getattr(args, "cflash", None) else None
            if app_p is not None and not app_p.is_file():
                raise FileNotFoundError(str(app_p))
            if action == "swap-restore":
                s_dir = default_session_dir(base_out, "mrr_swap")
                res = can_mrr_restore_swap_stock(
                    port,
                    app_image=app_p,
                    force=bool(getattr(args, "force", False)),
                    interface=args.interface,
                    via_gateway=via_gw,
                    gateway_bridge=via_gw,
                    gateway_channel=gw_ch,
                    sw_profile=sw_prof,
                    session_dir=s_dir,
                    reporter=rep,
                )
            else:
                pkg_idx = 6 if getattr(args, "swap_package", None) is None else int(args.swap_package)
                grp_tuple = _parse_mrr_swap_groups(getattr(args, "swap_groups", None))
                s_dir = default_session_dir(base_out, "mrr_swap")
                res = can_mrr_activate_swap(
                    port,
                    package_index=pkg_idx,
                    groups=grp_tuple,
                    app_image=app_p,
                    force=bool(getattr(args, "force", False)),
                    interface=args.interface,
                    via_gateway=via_gw,
                    gateway_bridge=via_gw,
                    gateway_channel=gw_ch,
                    sw_profile=sw_prof,
                    session_dir=s_dir,
                    reporter=rep,
                )
        elif action == "reset-cp-counter":
            res = can_mrr_reset_cp_counter(
                port,
                force=bool(getattr(args, "force", False)),
                reset_after=not bool(getattr(args, "no_reset", False)),
                interface=args.interface,
                via_gateway=via_gw,
                gateway_bridge=via_gw,
                gateway_channel=gw_ch,
                sw_profile=sw_prof,
                reporter=rep,
            )
        elif action == "flash-frf":
            frf_p = clean_user_path(args.frf)
            if not frf_p.is_file():
                raise FileNotFoundError(str(frf_p))
            s_dir = default_session_dir(base_out, "mrr_frf")
            res = can_mrr_flash_frf(
                port,
                frf_p,
                allow_mismatch=bool(getattr(args, "allow_mismatch", False)),
                allow_unsigned=bool(getattr(args, "allow_unsigned", False)),
                recovery_mode=bool(getattr(args, "recovery", False)),
                stil_recovery=bool(getattr(args, "stil_recovery", False)),
                interface=args.interface,
                via_gateway=via_gw,
                sw_profile=sw_prof,
                session_dir=s_dir,
                reporter=rep,
            )
        elif action == "stil-to-fblv":
            s_dir = default_session_dir(base_out, "mrr_stil")
            res = can_mrr_stil_jump_fblv(
                port,
                interface=args.interface,
                via_gateway=via_gw,
                sw_profile=sw_prof,
                session_dir=s_dir,
                reporter=rep,
            )
        elif action in ("fblv-rsa-off", "fblv-rsa-restore"):
            boot_p = clean_user_path(args.cflash) if getattr(args, "cflash", None) else None
            if boot_p is not None and not boot_p.is_file():
                raise FileNotFoundError(str(boot_p))
            s_dir = default_session_dir(base_out, "mrr_fblv")
            res = can_mrr_patch_fblv_rsa(
                port,
                restore_stock=(action == "fblv-rsa-restore"),
                boot_image=boot_p,
                force=bool(getattr(args, "force", False)),
                interface=args.interface,
                via_gateway=via_gw,
                gateway_bridge=via_gw,
                gateway_channel=gw_ch,
                sw_profile=sw_prof,
                session_dir=s_dir,
                reporter=rep,
            )
        elif action in ("swap-rsa-off", "swap-rsa-restore"):
            app_p = clean_user_path(args.cflash) if getattr(args, "cflash", None) else None
            if app_p is not None and not app_p.is_file():
                raise FileNotFoundError(str(app_p))
            s_dir = default_session_dir(base_out, "mrr_swap_rsa_check")
            res = can_mrr_patch_swap_rsa_check(
                port,
                restore_stock=(action == "swap-rsa-restore"),
                app_image=app_p,
                force=bool(getattr(args, "force", False)),
                interface=args.interface,
                via_gateway=via_gw,
                gateway_bridge=via_gw,
                gateway_channel=gw_ch,
                sw_profile=sw_prof,
                session_dir=s_dir,
                reporter=rep,
            )
        elif action == "set-rsa-key":
            app_p = clean_user_path(args.cflash) if getattr(args, "cflash", None) else None
            if app_p is not None and not app_p.is_file():
                raise FileNotFoundError(str(app_p))
            restore_st = bool(getattr(args, "restore_stock", False))
            gen_key_arg = getattr(args, "generate_key", None)
            key_arg = getattr(args, "key", None)
            if sum((1 if restore_st else 0, 1 if gen_key_arg else 0, 1 if key_arg else 0)) != 1:
                raise ValueError(tr("cli.main.specify_key_generate_key_restore_stock"))
            mod_live: bytes | None = None
            generated_path: str | None = None
            if not restore_st:
                if gen_key_arg:
                    gen_target_p = clean_user_path(gen_key_arg)
                    key_json_cand = (
                        gen_target_p if gen_target_p.suffix.lower() == ".json" else gen_target_p.with_suffix(".json")
                    )
                    out_cand = clean_user_path(args.output).resolve() if getattr(args, "output", None) else None
                    if (app_p is not None and key_json_cand.resolve() == app_p.resolve()) or (
                        out_cand is not None and key_json_cand.resolve() == out_cand
                    ):
                        raise ValueError(tr("cli.main.refusing_overwrite_input_dump"))
                    kp = generate_rsa1024_e3_keypair(reporter=rep)
                    j_path, _, _ = save_rsa1024_keypair_bundle(gen_target_p, kp)
                    mod_live = bytes.fromhex(kp["n_hex"])
                    generated_path = str(j_path)
                elif key_arg:
                    mod_live, _ = load_rsa1024_key_material(key_arg)
            s_dir = default_session_dir(base_out, "mrr_swap_rsa")
            res = can_mrr_set_swap_rsa_key(
                port,
                modulus_128b=mod_live,
                restore_stock=restore_st,
                app_image=app_p,
                force=bool(getattr(args, "force", False)),
                interface=args.interface,
                via_gateway=via_gw,
                gateway_bridge=via_gw,
                gateway_channel=gw_ch,
                sw_profile=sw_prof,
                session_dir=s_dir,
                reporter=rep,
            )
            if generated_path:
                res["generated_key_bundle"] = generated_path
        else:
            raise ValueError(
                tr("cli.main.unsupported_mrr_action_action", action=action)
            )
    finally:
        disp.finish()

    out_txt = json.dumps(res, ensure_ascii=False, indent=2)
    print(out_txt)
    if getattr(args, "output", None) and action != "read-mem":
        out_path = clean_user_path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(out_txt + "\n", encoding="utf-8")
    return 0


def _ars4b_key(value: str, flag: str) -> bytes:
    raw = bytes.fromhex(str(value).strip())
    if len(raw) != 16:
        raise ValueError(
            tr("cli.main.flag_16_byte_key_32_hex_digits", flag=flag)
        )
    return raw


def _call_ars4b_cli(fn: Any, *args: Any, **kwargs: Any) -> Any:
    """Forward gateway routing kwargs to `can_ars4b_*` when supported by `fn`."""
    try:
        params = inspect.signature(fn).parameters
    except (TypeError, ValueError):
        params = {}
    has_varkw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
    if not has_varkw and params:
        for opt_k in ("via_gateway", "gateway_bridge", "gateway_channel", "db51_block"):
            if opt_k in kwargs and opt_k not in params:
                kwargs.pop(opt_k)
    return fn(*args, **kwargs)


def _ars4b_cli_resume_session_dir(base_out: Path, prefix: str) -> Path:
    """Reuse `base_out` if it directly holds `app_state.json`, or an incomplete session subfolder under `base_out`."""
    import json

    if (base_out / "app_state.json").is_file():
        return base_out
    if base_out.is_dir():
        cands: list[Path] = []
        try:
            for p in base_out.iterdir():
                if p.is_dir() and (p.name.startswith(f"{prefix}_") or p.name.endswith(f"_{prefix}")):
                    cands.append(p)
        except OSError:
            cands = []
        cands.sort(key=lambda p: p.name, reverse=True)
        for cand in cands:
            st_file = cand / "app_state.json"
            if not st_file.is_file():
                continue
            try:
                st = json.loads(st_file.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            off = int(st.get("off", 0) or 0)
            length = int(st.get("length", 0) or 0)
            if 0 < off < length:
                return cand
    return default_session_dir(base_out, prefix)


def cmd_ars4b(args: argparse.Namespace) -> int:
    import json

    from contitool.core.ars4b import (
        apply_app_patch,
        extract_ars4b_odx_app_image,
        extract_ars4b_odx_db51_block,
        inspect_app_patch,
        is_ars4b_odx_or_frf_bytes,
        resolve_companion_db51_for_app_file,
        serialize_ars4b_db51_sidecar,
    )

    action = args.ars4b_action

    if action == "inspect":
        if not args.cflash:
            raise ValueError(
                tr("cli.main.ars4b_inspect_requires_cflash_application_image")
            )
        raw_in = clean_user_path(args.cflash).read_bytes()
        app_in = extract_ars4b_odx_app_image(raw_in)["app_image"] if is_ars4b_odx_or_frf_bytes(raw_in) else raw_in
        report = inspect_app_patch(app_in)
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0

    if action == "patch":
        if not args.cflash or not args.output:
            raise ValueError(
                tr("cli.main.ars4b_patch_requires_cflash_input_bin_odx")
            )
        src_p = clean_user_path(args.cflash)
        out_p = clean_user_path(args.output)
        if src_p.resolve() == out_p.resolve():
            raise ValueError(tr("cli.main.refusing_overwrite_input_dump"))
        raw_groups = getattr(args, "swap_groups", None)
        parsed_groups: tuple[int, ...] | None = None
        if raw_groups and not bool(getattr(args, "no_swap", False)):
            parsed_groups = tuple(int(part.strip()) for part in str(raw_groups).split(",") if part.strip() != "")
        raw_src = src_p.read_bytes()
        is_cont = is_ars4b_odx_or_frf_bytes(raw_src)
        app_src = extract_ars4b_odx_app_image(raw_src)["app_image"] if is_cont else raw_src
        db51_blk = extract_ars4b_odx_db51_block(raw_src) if is_cont else None
        patched, manifest = apply_app_patch(
            app_src,
            cp_off=not bool(getattr(args, "no_cp", False)),
            swap_level=(
                None
                if bool(getattr(args, "no_swap", False))
                else (None if getattr(args, "swap_level", None) is None else int(args.swap_level))
            ),
            swap_groups=parsed_groups,
            bypass_self_check=not bool(getattr(args, "no_self_check", False)),
            suppress_cp_errors=bool(getattr(args, "suppress_cp_errors", False)),
        )
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_bytes(patched)
        manifest["input_file"] = str(src_p)
        manifest["output_file"] = str(out_p)
        if db51_blk is not None:
            sidecar_p = out_p.with_name(out_p.name + ".db51.json")
            sidecar_p.write_text(
                json.dumps(serialize_ars4b_db51_sidecar(db51_blk), ensure_ascii=False, indent=2),
                encoding="utf-8",
            )
            manifest["db51_sidecar"] = str(sidecar_p)
        print(json.dumps(manifest, ensure_ascii=False, indent=2))
        return 0

    if action in ("write-keys", "flash-app", "auto-patch") and not bool(getattr(args, "yes", False)):
        raise ValueError(
            tr("cli.main.ars4b_action_changes_radar_keys_firmware_pass", action=action)
        )

    if not args.port and args.interface not in ("j2534", "dpdu", "gs_usb"):
        raise ValueError(
            tr("cli.main.specify_can_adapter_port_via_port_list")
        )
    _apply_allow_dpdu_driver(args)
    port = args.port or ""

    disp = _make_cli_display(args)
    rep = disp.create_reporter()
    via_gw = bool(getattr(args, "via_gateway", False))
    gw_ch = 2 if getattr(args, "gateway_channel", None) is None else int(args.gateway_channel)
    base_out = clean_user_path(args.output_dir) if getattr(args, "output_dir", None) else None

    try:
        if action == "status":
            res = _call_ars4b_cli(
                can_ars4b_status,
                port,
                interface=args.interface,
                via_gateway=via_gw,
                gateway_bridge=via_gw,
                gateway_channel=gw_ch,
                reporter=rep,
            )
        elif action == "read-keys":
            s_dir = default_session_dir(base_out, "ars4b_keys") if base_out else None
            res = _call_ars4b_cli(
                can_ars4b_read_keys,
                port,
                interface=args.interface,
                via_gateway=via_gw,
                gateway_bridge=via_gw,
                gateway_channel=gw_ch,
                session_dir=s_dir,
                reporter=rep,
            )
        elif action == "read-mem":
            addr_arg = getattr(args, "address", None)
            len_arg = getattr(args, "length", None)
            if (addr_arg is None) != (len_arg is None):
                raise ValueError(
                    tr("cli.main.custom_range_ars4b_read_mem_requires_both")
                )
            s_dir = default_session_dir(base_out, "ars4b_read")
            res = _call_ars4b_cli(
                can_ars4b_read_memory,
                port,
                region=(getattr(args, "region", "app") or "app").strip().lower(),
                address=addr_arg,
                length=len_arg,
                interface=args.interface,
                via_gateway=via_gw,
                gateway_bridge=via_gw,
                gateway_channel=gw_ch,
                session_dir=s_dir,
                reporter=rep,
            )
        elif action == "read-app":
            if base_out is None:
                raise ValueError(
                    tr("cli.main.ars4b_read_app_requires_output_dir_application")
                )
            s_dir = _ars4b_cli_resume_session_dir(base_out, "ars4b_app")
            res = _call_ars4b_cli(
                can_ars4b_read_app,
                port,
                interface=args.interface,
                via_gateway=via_gw,
                gateway_bridge=via_gw,
                gateway_channel=gw_ch,
                session_dir=s_dir,
                with_dflash=not bool(getattr(args, "no_dflash", False)),
                reporter=rep,
            )
        elif action == "auto-patch":
            drv_bytes: bytes | None = None
            chk_bytes: bytes | None = None
            if getattr(args, "driver", None):
                driver_p = clean_user_path(args.driver)
                if not driver_p.is_file():
                    raise FileNotFoundError(str(driver_p))
                drv_bytes = driver_p.read_bytes()
            if getattr(args, "check_payload", None):
                chk_p = clean_user_path(args.check_payload)
                if not chk_p.is_file():
                    raise FileNotFoundError(str(chk_p))
                chk_bytes = chk_p.read_bytes()
            if base_out is None:
                raise ValueError(
                    tr("cli.main.ars4b_auto_patch_requires_output_dir")
                )
            raw_groups = getattr(args, "swap_groups", None)
            parsed_groups = (
                tuple(int(part.strip()) for part in str(raw_groups).split(",") if part.strip() != "")
                if (raw_groups and not bool(getattr(args, "no_swap", False)))
                else None
            )
            s_dir = _ars4b_cli_resume_session_dir(base_out, "ars4b_auto")
            res = _call_ars4b_cli(
                can_ars4b_read_patch_flash,
                port,
                driver_image=drv_bytes,
                check_payload=chk_bytes,
                cp_off=not bool(getattr(args, "no_cp", False)),
                swap_level=None if bool(getattr(args, "no_swap", False)) else int(getattr(args, "swap_level", 3)),
                swap_groups=parsed_groups,
                bypass_self_check=not bool(getattr(args, "no_self_check", False)),
                suppress_cp_errors=bool(getattr(args, "suppress_cp_errors", False)),
                with_dflash=not bool(getattr(args, "no_dflash", False)),
                interface=args.interface,
                via_gateway=via_gw,
                gateway_bridge=via_gw,
                gateway_channel=gw_ch,
                session_dir=s_dir,
                ensure_launch_gate=not bool(getattr(args, "no_launch_gate", False)),
                reporter=rep,
            )
        elif action == "write-keys":
            current = _ars4b_key(args.current_ika, "--current-ika") if getattr(args, "current_ika", None) else None
            if current is None:
                raise ValueError(
                    tr("cli.main.ars4b_write_keys_requires_current_ika_32")
                )
            res = _call_ars4b_cli(
                can_ars4b_write_keys,
                port,
                current_ika=current,
                new_ika=_ars4b_key(args.new_ika, "--new-ika") if getattr(args, "new_ika", None) else None,
                new_gfa=_ars4b_key(args.new_gfa, "--new-gfa") if getattr(args, "new_gfa", None) else None,
                interface=args.interface,
                via_gateway=via_gw,
                gateway_bridge=via_gw,
                gateway_channel=gw_ch,
                reset_after=not bool(getattr(args, "no_reset", False)),
                reporter=rep,
            )
        elif action == "flash-app":
            if not getattr(args, "image", None):
                raise ValueError(tr("cli.main.ars4b_flash_app_requires_image"))
            image_p = clean_user_path(args.image)
            if not image_p.is_file():
                raise FileNotFoundError(str(image_p))
            drv_bytes = None
            chk_bytes = None
            if getattr(args, "driver", None):
                driver_p = clean_user_path(args.driver)
                if not driver_p.is_file():
                    raise FileNotFoundError(str(driver_p))
                drv_bytes = driver_p.read_bytes()
            if getattr(args, "check_payload", None):
                chk_p = clean_user_path(args.check_payload)
                if not chk_p.is_file():
                    raise FileNotFoundError(str(chk_p))
                chk_bytes = chk_p.read_bytes()
            s_dir = default_session_dir(base_out, "ars4b_flash")
            raw_img = image_p.read_bytes()
            comp_db51 = (
                None
                if is_ars4b_odx_or_frf_bytes(raw_img)
                else resolve_companion_db51_for_app_file(image_p, raw_img)
            )
            res = _call_ars4b_cli(
                can_ars4b_flash_app,
                port,
                image=raw_img,
                db51_block=comp_db51,
                driver_image=drv_bytes,
                check_payload=chk_bytes,
                interface=args.interface,
                via_gateway=via_gw,
                gateway_bridge=via_gw,
                gateway_channel=gw_ch,
                session_dir=s_dir,
                ensure_launch_gate=not bool(getattr(args, "no_launch_gate", False)),
                reporter=rep,
            )
        else:
            raise ValueError(
                tr("cli.main.unsupported_ars4b_action_action", action=action)
            )
    finally:
        disp.finish()

    out_txt = json.dumps(res, ensure_ascii=False, indent=2)
    print(out_txt)
    if getattr(args, "output", None) and action != "read-mem":
        out_path = clean_user_path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(out_txt + "\n", encoding="utf-8")
    return 0


def cmd_elv(args: argparse.Namespace) -> int:
    """Offline and live CAN workflows for VAG MQB 2B ELV / J764 (Marquardt 3Q0 905 861)."""
    import json

    from contitool.core.elv import _norm_hex_bytes, _norm_vin17, _validate_u8

    action = args.elv_action

    # Optional explicit seed10 or PFLASH (256 KiB / 1 KiB 0x3FC00..0x3FFFF sector)
    eff_seed10: bytes | None = None
    pflash_arg = getattr(args, "pflash", None)
    seed10_arg = getattr(args, "seed10", None)
    if pflash_arg and seed10_arg:
        raise ValueError(
            tr("cli.main.specify_either_pflash_seed10_not_both")
        )
    if pflash_arg:
        eff_seed10 = elv_extract_seed10_from_pflash(clean_user_path(pflash_arg).read_bytes())
    elif seed10_arg:
        eff_seed10 = _norm_hex_bytes(seed10_arg, 10, "--seed10")

    # ── Offline DFLASH workflows ──
    if action == "inspect":
        if not args.dflash:
            raise ValueError(tr("cli.main.elv_inspect_requires_dflash_path_bin"))
        df_p = clean_user_path(args.dflash)
        raw_df = df_p.read_bytes()
        force_spc = str(getattr(args, "variant", "auto") or "auto") == "spc560d"
        if not force_spc and elv_is_dflash_bytes(raw_df):
            info = elv_parse_dflash(raw_df, seed10=eff_seed10)
            if not getattr(args, "records", False):
                info = {k: v for k, v in info.items() if k != "records"}
        elif elv_is_spc_dflash_bytes(raw_df, filename=df_p.name) or (force_spc and len(raw_df) == ELV_SPC_DFLASH_SIZE):
            info = elv_spc_analyze_dflash(raw_df, seed10=eff_seed10)
            info = {k: v for k, v in info.items() if k != "dflash_parsed"}
            if not getattr(args, "records", False):
                info = {k: v for k, v in info.items() if k not in ("eee_records", "records")}
        else:
            info = elv_parse_dflash(raw_df, seed10=eff_seed10)
            if not getattr(args, "records", False):
                info = {k: v for k, v in info.items() if k != "records"}
        out_txt = json.dumps(info, ensure_ascii=False, indent=2)
        print(out_txt)
        if getattr(args, "output", None):
            out_p = clean_user_path(args.output)
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_text(out_txt + "\n", encoding="utf-8")
        return 0

    if action == "virginize-dflash":
        if not (args.dflash and args.output):
            raise ValueError(
                tr("cli.main.elv_virginize_dflash_requires_dflash_input_bin")
            )
        in_p = clean_user_path(args.dflash)
        out_p = clean_user_path(args.output)
        if in_p.resolve() == out_p.resolve():
            raise ValueError(tr("cli.main.refusing_overwrite_input_dump"))
        new_raw = elv_virginize_dflash(
            in_p.read_bytes(),
            virgin_k5=getattr(args, "virgin_k5", None),
            seed10=eff_seed10,
        )
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_bytes(new_raw)
        summary = elv_parse_dflash(new_raw, seed10=eff_seed10)
        summary = {k: v for k, v in summary.items() if k != "records"}
        summary["output_path"] = str(out_p)
        print(json.dumps(summary, ensure_ascii=False, indent=2))
        return 0

    if action == "adapt-dflash":
        if not (args.dflash and args.output):
            raise ValueError(
                tr("cli.main.elv_adapt_dflash_requires_dflash_input_bin")
            )
        in_p = clean_user_path(args.dflash)
        out_p = clean_user_path(args.output)
        if in_p.resolve() == out_p.resolve():
            raise ValueError(tr("cli.main.refusing_overwrite_input_dump"))
        vin = getattr(args, "vin", None)
        k5 = getattr(args, "k5", None)
        pc = getattr(args, "power_class", None)
        idac = getattr(args, "idac", None)
        if getattr(args, "cluster_dflash", None):
            cl_df = clean_user_path(args.cluster_dflash).read_bytes()
            cl_cf = clean_user_path(args.cluster_cflash).read_bytes() if getattr(args, "cluster_cflash", None) else None
            mat = elv_extract_cluster_material(cl_df, cl_cf)
            if mat.get("slot_a_crc_ok") is False:
                raise ValueError(
                    tr("cli.main.slot_k_5_key_fpk_e_cluster")
                )
            vin = vin or mat["vin"]
            k5 = k5 or mat["slot_a_hex"]
            if pc is None:
                pc = mat["power_class"]
            if idac is None and getattr(args, "lock_cluster_idac", False):
                idac = mat["cluster_mac_id"] or None
        if not (vin and k5 and pc is not None):
            raise ValueError(
                tr("cli.main.specify_cluster_dflash_all_three_parameters_vin")
            )
        new_raw = elv_adapt_dflash(
            in_p.read_bytes(),
            vin=vin,
            k5=k5,
            power_class=int(pc),
            idac=idac,
            config_byte=getattr(args, "cfg", None),
            brand_byte=getattr(args, "brand", None),
            seed10=eff_seed10,
        )
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_bytes(new_raw)
        summary = elv_parse_dflash(new_raw, seed10=eff_seed10)
        summary = {k: v for k, v in summary.items() if k != "records"}
        summary["output_path"] = str(out_p)
        print(json.dumps(summary, ensure_ascii=False, indent=2))
        return 0

    if action == "repair-b2000-dflash":
        if not (args.dflash and args.output):
            raise ValueError(
                tr("cli.main.elv_repair_b2000_dflash_requires_dflash_output")
            )
        in_p = clean_user_path(args.dflash)
        out_p = clean_user_path(args.output)
        if in_p.resolve() == out_p.resolve():
            raise ValueError(tr("cli.main.refusing_overwrite_input_dump"))
        new_raw = elv_spc_repair_b2000_dflash(
            in_p.read_bytes(),
            seed10=eff_seed10,
        )
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_bytes(new_raw)
        summary = elv_parse_dflash(new_raw, seed10=eff_seed10)
        summary = {k: v for k, v in summary.items() if k != "records"}
        summary["output_path"] = str(out_p)
        print(json.dumps(summary, ensure_ascii=False, indent=2))
        return 0

    # ── Online CAN workflows ──

    needs_confirm = (
        action in ("adapt", "virginize", "reset-idac", "clear-dtc", "reset-b2000", "write-coding")
        or (action == "check-bootloader" and bool(getattr(args, "enter_programming", False)))
        or (
            action == "read-idp"
            and (bool(getattr(args, "reset_idac", False)) or bool(getattr(args, "lock_cluster_idac", False)))
        )
    )
    if needs_confirm and not getattr(args, "yes", False):
        if action == "check-bootloader":
            raise ValueError(
                tr("cli.main.elv_check_bootloader_enter_programming_switches_2b")
            )
        if action == "read-idp":
            raise ValueError(
                tr("cli.main.elv_read_idp_reset_idac_lock_cluster")
            )
        raise ValueError(
            tr("cli.main.elv_action_modifies_live_state_2b_elv", action=action)
        )

    if not args.port and args.interface not in ("j2534", "dpdu", "gs_usb"):
        raise ValueError(
            tr("cli.main.specify_can_adapter_port_via_port_list")
        )

    # Validate ELV parameters BEFORE calling default_session_dir() so invalid arguments never create empty folders
    if getattr(args, "current_k5", None) is not None:
        _norm_hex_bytes(args.current_k5, 16, "--current-k5")
    if getattr(args, "virgin_k5", None) is not None:
        _norm_hex_bytes(args.virgin_k5, 16, "--virgin-k5")
    if getattr(args, "cfg", None) is not None:
        _validate_u8(int(args.cfg), "--cfg")
    if getattr(args, "brand", None) is not None:
        _validate_u8(int(args.brand), "--brand")
    if getattr(args, "power_class", None) is not None:
        _validate_u8(int(args.power_class), "--power-class")
    if getattr(args, "idac", None) is not None:
        _norm_hex_bytes(args.idac, 2, "--idac")
    if action == "write-coding":
        if not getattr(args, "coding", None):
            raise ValueError(tr("cli.main.elv_write_coding_requires_coding_16_hex"))
        _norm_hex_bytes(args.coding, 8, "--coding")
        if getattr(args, "wsc", None) is not None:
            _norm_hex_bytes(args.wsc, 6, "--wsc")

    adapt_vin: str | None = None
    adapt_k5: str | None = None
    adapt_pc: int | None = None
    adapt_cluster_mat: dict[str, Any] | None = None
    if action == "adapt":
        adapt_vin = getattr(args, "vin", None)
        adapt_k5 = getattr(args, "k5", None)
        adapt_pc = getattr(args, "power_class", None)
        if getattr(args, "cluster_dflash", None):
            cl_df_bytes = clean_user_path(args.cluster_dflash).read_bytes()
            cl_cf_bytes = clean_user_path(args.cluster_cflash).read_bytes() if getattr(args, "cluster_cflash", None) else None
            adapt_cluster_mat = elv_extract_cluster_material(cl_df_bytes, cl_cf_bytes)
            if adapt_cluster_mat.get("slot_a_crc_ok") is False and not adapt_k5:
                raise RuntimeError(
                    tr("can.elv.slot_k_5_key_fpk_e_cluster")
                )
            adapt_vin = adapt_vin or adapt_cluster_mat.get("vin") or None
            adapt_k5 = adapt_k5 or adapt_cluster_mat.get("slot_a_hex") or None
            if adapt_pc is None:
                adapt_pc = adapt_cluster_mat.get("power_class")
        if not (adapt_vin and adapt_k5 and adapt_pc is not None):
            raise ValueError(
                tr("cli.main.elv_adapt_requires_cluster_dflash_vin_k5")
            )
        _norm_vin17(adapt_vin)
        _norm_hex_bytes(adapt_k5, 16, "--k5")
        _validate_u8(int(adapt_pc), "--power-class")

    _apply_allow_dpdu_driver(args)
    port = args.port or ""
    via_gw = bool(getattr(args, "via_gateway", False))
    gw_ch = 0 if getattr(args, "gateway_channel", None) is None else int(args.gateway_channel)
    base_out = clean_user_path(args.output_dir) if getattr(args, "output_dir", None) else None
    disp = _make_cli_display(args)
    rep = disp.create_reporter()
    try:
        if action == "status":
            res = can_elv_status(
                port,
                interface=args.interface,
                via_gateway=via_gw,
                gateway_bridge=via_gw,
                gateway_channel=gw_ch,
                reporter=rep,
            )
        elif action == "read-dflash":
            eff_cl_idac = getattr(args, "idac", None)
            if eff_cl_idac is None and getattr(args, "cluster_dflash", None):
                cl_df_b = clean_user_path(args.cluster_dflash).read_bytes()
                cl_cf_b = clean_user_path(args.cluster_cflash).read_bytes() if getattr(args, "cluster_cflash", None) else None
                eff_cl_idac = elv_extract_cluster_material(cl_df_b, cl_cf_b).get("cluster_mac_id") or None
            s_dir = default_session_dir(base_out, "elv_dflash")
            res = can_elv_read_dflash(
                port,
                out_dir=s_dir,
                seed10=eff_seed10,
                cluster_idac=eff_cl_idac,
                interface=args.interface,
                via_gateway=via_gw,
                gateway_bridge=via_gw,
                gateway_channel=gw_ch,
                verify_02f9=not bool(getattr(args, "no_verify_02f9", False)),
                reporter=rep,
            )
            res = {k: v for k, v in res.items() if k != "dflash_bytes"}
            if "dflash_parsed" in res and not getattr(args, "records", False):
                res["dflash_parsed"] = {k: v for k, v in res["dflash_parsed"].items() if k != "records"}
        elif action == "read-dflash-spc":
            eff_cl_idac = getattr(args, "idac", None)
            if eff_cl_idac is None and getattr(args, "cluster_dflash", None):
                cl_df_b = clean_user_path(args.cluster_dflash).read_bytes()
                cl_cf_b = clean_user_path(args.cluster_cflash).read_bytes() if getattr(args, "cluster_cflash", None) else None
                eff_cl_idac = elv_extract_cluster_material(cl_df_b, cl_cf_b).get("cluster_mac_id") or None
            s_dir = default_session_dir(base_out, "elv_dflash_spc")
            res = can_elv_read_dflash_spc(
                port,
                out_dir=s_dir,
                variant=str(getattr(args, "variant", "auto") or "auto"),
                seed10=eff_seed10,
                cluster_idac=eff_cl_idac,
                interface=args.interface,
                via_gateway=via_gw,
                gateway_bridge=via_gw,
                gateway_channel=gw_ch,
                verify_02f9=not bool(getattr(args, "no_verify_02f9", False)),
                reporter=rep,
            )
            res = {k: v for k, v in res.items() if k != "dflash_bytes"}
            if not getattr(args, "records", False):
                if isinstance(res.get("dflash_parsed"), dict):
                    res["dflash_parsed"] = {k: v for k, v in res["dflash_parsed"].items() if k != "records"}
                if isinstance(res.get("dflash_analysis"), dict):
                    res["dflash_analysis"] = {k: v for k, v in res["dflash_analysis"].items() if k != "eee_records"}
        elif action == "read-idp":
            eff_cl_idac = getattr(args, "idac", None)
            eff_cur_k5 = getattr(args, "current_k5", None)
            eff_pc = getattr(args, "power_class", None)
            if getattr(args, "cluster_dflash", None):
                cl_df_b = clean_user_path(args.cluster_dflash).read_bytes()
                cl_cf_b = clean_user_path(args.cluster_cflash).read_bytes() if getattr(args, "cluster_cflash", None) else None
                cl_mat = elv_extract_cluster_material(cl_df_b, cl_cf_b)
                if eff_cl_idac is None:
                    eff_cl_idac = cl_mat.get("cluster_mac_id") or None
                if eff_pc is None:
                    eff_pc = cl_mat.get("power_class")
            res = can_elv_read_idp(
                port,
                current_k5=eff_cur_k5,
                power_class=eff_pc,
                cluster_idac=eff_cl_idac,
                allow_reset_idac=bool(getattr(args, "reset_idac", False)),
                lock_cluster_idac=bool(getattr(args, "lock_cluster_idac", False)),
                seed10=eff_seed10,
                interface=args.interface,
                via_gateway=via_gw,
                gateway_bridge=via_gw,
                gateway_channel=gw_ch,
                reporter=rep,
            )
        elif action == "adapt":
            assert adapt_vin is not None and adapt_k5 is not None and adapt_pc is not None
            s_dir = default_session_dir(base_out, "elv_adapt")
            res = can_elv_adapt(
                port,
                new_vin=adapt_vin,
                new_k5=adapt_k5,
                new_power_class=int(adapt_pc),
                current_k5=getattr(args, "current_k5", None),
                seed10=eff_seed10,
                cfg_byte=0x80 if getattr(args, "cfg", None) is None else int(args.cfg),
                brand_byte=0x01 if getattr(args, "brand", None) is None else int(args.brand),
                backup_dir=s_dir,
                interface=args.interface,
                via_gateway=via_gw,
                gateway_bridge=via_gw,
                gateway_channel=gw_ch,
                reporter=rep,
            )
            if adapt_cluster_mat is not None:
                res["cluster_material"] = adapt_cluster_mat
        elif action == "virginize":
            s_dir = default_session_dir(base_out, "elv_virginize")
            res = can_elv_virginize(
                port,
                current_k5=getattr(args, "current_k5", None),
                virgin_k5=getattr(args, "virgin_k5", None),
                seed10=eff_seed10,
                backup_dir=s_dir,
                interface=args.interface,
                via_gateway=via_gw,
                gateway_bridge=via_gw,
                gateway_channel=gw_ch,
                reporter=rep,
            )
        elif action == "reset-idac":
            s_dir = default_session_dir(base_out, "elv_reset_idac")
            res = can_elv_reset_idac(
                port,
                current_k5=getattr(args, "current_k5", None),
                seed10=eff_seed10,
                backup_dir=s_dir,
                interface=args.interface,
                via_gateway=via_gw,
                gateway_bridge=via_gw,
                gateway_channel=gw_ch,
                reporter=rep,
            )
        elif action == "check-bootloader":
            res = can_elv_check_bootloader(
                port,
                current_k5=getattr(args, "current_k5", None),
                power_class=getattr(args, "power_class", None),
                idac=getattr(args, "idac", None),
                enter_programming=bool(getattr(args, "enter_programming", False)),
                interface=args.interface,
                via_gateway=via_gw,
                gateway_bridge=via_gw,
                gateway_channel=gw_ch,
                reporter=rep,
            )
        elif action == "clear-dtc":
            res = can_elv_clear_dtc(
                port,
                interface=args.interface,
                via_gateway=via_gw,
                gateway_bridge=via_gw,
                gateway_channel=gw_ch,
                reporter=rep,
            )
        elif action == "reset-b2000":
            s_dir = default_session_dir(base_out, "elv_reset_b2000")
            res = can_elv_reset_b2000(
                port,
                hard_reset=not bool(getattr(args, "no_reset", False)),
                interface=args.interface,
                via_gateway=via_gw,
                gateway_bridge=via_gw,
                gateway_channel=gw_ch,
                log_path=s_dir / "can.jsonl",
                reporter=rep,
            )
        elif action == "write-coding":
            res = can_elv_write_coding(
                port,
                coding=str(args.coding),
                wsc=getattr(args, "wsc", None),
                interface=args.interface,
                via_gateway=via_gw,
                gateway_bridge=via_gw,
                gateway_channel=gw_ch,
                reporter=rep,
            )
        elif action == "recover-cs":
            ecu_h = getattr(args, "ecu_cs", None)
            tcu_h = getattr(args, "tcu_cs", None)
            crc_a_h = getattr(args, "crc_a", None)
            if not crc_a_h and getattr(args, "cluster_dflash", None):
                cl_cf_b = (
                    clean_user_path(args.cluster_cflash).read_bytes()
                    if getattr(args, "cluster_cflash", None)
                    else None
                )
                cl_pass = _load_cluster_immo_passport(
                    clean_user_path(args.cluster_dflash),
                    cl_cf_b,
                    default_family="fpke",
                )
                crc_a_h = (cl_pass.get("immo") or {}).get("crc32_a_le")
            if not (ecu_h and tcu_h and crc_a_h):
                raise ValueError(
                    tr(
                        "elv recover-cs требует --ecu-cs, --tcu-cs и --crc-a (или --cluster-dflash).",
                        "elv recover-cs requires --ecu-cs, --tcu-cs, and --crc-a (or --cluster-dflash).",
                    )
                )
            res = can_elv_recover_cs_via_02f9(
                port,
                ecu_cs=ecu_h,
                tcu_cs=tcu_h,
                crc_a_le=crc_a_h,
                interface=args.interface,
                via_gateway=via_gw,
                gateway_bridge=via_gw,
                gateway_channel=gw_ch,
                reporter=rep,
            )
        else:
            raise ValueError(tr("cli.main.unsupported_elv_action_action", action=action))
    finally:
        disp.finish()

    out_txt = json.dumps(res, ensure_ascii=False, indent=2)
    print(out_txt)
    if getattr(args, "output", None):
        out_p = clean_user_path(args.output)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(out_txt + "\n", encoding="utf-8")
    return 0


def cmd_rvc(args: argparse.Namespace) -> int:
    """Calibration of the `6C` rear view camera."""
    import json

    from contitool.can.rvc import can_rvc_calibrate, can_rvc_dump, can_rvc_status
    from contitool.can.workflows import default_session_dir
    from contitool.core.rvc import RVC_TYPICAL_ANGLES, rvc_check_angles

    action = args.rvc_action
    given = (args.alpha, args.beta, args.gamma)
    angles: tuple[float, float, float] | None = None
    restore: bytes | None = None
    if action == "angles":
        if args.model and all(v is None for v in given):
            angles = RVC_TYPICAL_ANGLES[args.model]
        elif not args.model and None not in given:
            angles = given
        else:
            raise ValueError(tr("cli.rvc.needs_angles"))
        rvc_check_angles(*angles, args.height)
    elif action == "restore":
        if not args.input:
            raise ValueError(tr("cli.rvc.needs_input"))
        restore = clean_user_path(args.input).read_bytes()
    if action in ("angles", "restore", "clear-fault") and not args.yes:
        raise ValueError(tr("cli.rvc.needs_yes"))

    _apply_allow_dpdu_driver(args)
    disp = _make_cli_display(args)
    rep = disp.create_reporter()
    try:
        if action == "status":
            res = can_rvc_status(args.port or "", interface=args.interface, reporter=rep)
        elif action == "dump":
            res = can_rvc_dump(
                args.port or "",
                default_session_dir(clean_user_path(args.output_dir) if args.output_dir else None, "camera_6c_dump"),
                interface=args.interface,
                via_gateway=args.via_gateway,
                gateway_channel=args.gateway_channel,
                reporter=rep,
            )
        else:
            base_out = clean_user_path(args.output_dir) if args.output_dir else None
            session = default_session_dir(base_out, "camera_6c")
            res = can_rvc_calibrate(
                args.port or "",
                session,
                angles=angles,
                height=args.height,
                restore=restore,
                clear_fault=action == "clear-fault" or bool(args.clear_fault and action in ("angles", "restore")),
                interface=args.interface,
                log_path=session / "can_trace.jsonl",
                via_gateway=args.via_gateway,
                gateway_channel=args.gateway_channel,
                reporter=rep,
            )
            if angles is not None or restore is not None:
                rep.warning(tr("cli.rvc.check_lines"))
    finally:
        disp.finish()
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0


def build_arg_parser() -> argparse.ArgumentParser:
    ap = ArgumentParser(
        prog="contitool",
        description=tr("cli.main.contitool_v_version_desktop_gui_studio_cli", version=__version__),
    )
    ap.add_argument("--version", action="version", version=f"ContiTool v{__version__}", help=tr("cli.help.version"))
    languages = tuple(available_languages())
    ap.add_argument("-l", "--lang", type=_cli_lang_type, choices=languages, help=tr("cli.main.language"))
    ap.add_argument("--no-color", action="store_true", help=tr("cli.main.disable_ansi_colors"))

    sub_common = ArgumentParser(add_help=False)
    sub_common.add_argument(
        "-l", "--lang", type=_cli_lang_type, choices=languages, default=argparse.SUPPRESS, help=tr("cli.main.language")
    )
    sub_common.add_argument(
        "--no-color", action="store_true", default=argparse.SUPPRESS, help=tr("cli.main.disable_ansi_colors")
    )

    sub = ap.add_subparsers(dest="cmd", required=False)

    def _add(name: str, desc: str) -> argparse.ArgumentParser:
        return sub.add_parser(name, parents=[sub_common], help=desc.replace("%", "%%"), description=desc)

    p_gui = _add("gui", tr("cli.main.launch_contitool_desktop_gui_default_when_run"))
    p_gui.set_defaults(func=cmd_gui)

    p_wiz = _add("wizard", tr("cli.main.alias_launch_contitool_desktop_gui"))
    p_wiz.set_defaults(func=cmd_gui)

    p_bnk = _add("banks", tr("cli.main.show_reference_table_all_12_cp_banks"))
    p_bnk.set_defaults(func=cmd_banks)

    p_gde = _add("guide", tr("cli.main.show_bench_reference_guide_64_kb_programmer"))
    p_gde.set_defaults(func=cmd_guide)

    p_ins = _add("inspect", tr("cli.main.inspect_codeflash_dataflash_uflash_external_m95640"))
    p_ins.add_argument("--cflash", help=tr("cli.main.path_codeflash_bin_1_5_mb_fd"))
    p_ins.add_argument("--dflash", help=tr("cli.main.path_dataflash_bin_64_kb"))
    p_ins.add_argument("--uflash", help=tr("cli.main.path_uflash_bin_32_kb"))
    p_ins.add_argument("--eeprom", help=tr("cli.main.path_eeprom_bin_m95640_bin_8_kb"))
    p_ins.add_argument("--opbt", help=tr("cli.main.path_opbt_bin_32_36_b_extraarea"))
    p_ins.set_defaults(func=cmd_inspect)

    p_bcp = _add("bind-cp", tr("cli.main.turnkey_patch_codeflash_write_16b_ika_keys"))
    p_bcp.add_argument("--cflash-in", required=True)
    p_bcp.add_argument("--dflash-in", required=True)
    p_bcp.add_argument("--cflash-out", required=True)
    p_bcp.add_argument("--dflash-out", required=True)
    p_bcp.add_argument("-b", "-s", "--bank", "--slot", dest="bank")
    p_bcp.add_argument("-k", "--key")
    p_bcp.add_argument("--set", dest="set_pairs", action="append", metavar="BANK=KEY")
    p_bcp.add_argument("--bypass-eeprom-mask", action="store_true")
    p_bcp.add_argument("--force-master", action="store_true")
    p_bcp.add_argument("--allow-suspicious-key", action="store_true")
    p_bcp.add_argument("--ignore-input-crc", action="store_true")
    p_bcp.set_defaults(func=cmd_bind_cp)

    p_pat = _add("patch-cflash", tr("cli.main.install_hybrid_kschutz_cp_patch_recalculate_app"))
    p_pat.add_argument("-i", "--input", required=True)
    p_pat.add_argument("-o", "--output", required=True)
    mgrp = p_pat.add_mutually_exclusive_group()
    mgrp.add_argument("--global-plain", action="store_true")
    mgrp.add_argument("--restore-stock", action="store_true")
    p_pat.add_argument("--cave-vaddr", type=lambda x: int(x, 0), default=DEFAULT_CAVE_VADDR)
    p_pat.add_argument("--bypass-eeprom-mask", action="store_true")
    p_pat.add_argument("--ignore-input-crc", action="store_true")
    p_pat.set_defaults(func=cmd_patch_cflash)

    p_key = _add("set-cp-key", tr("cli.main.write_16_byte_plaintext_ika_key_into"))
    p_key.add_argument("-i", "--input", required=True)
    p_key.add_argument("-o", "--output", required=True)
    p_key.add_argument("-b", "-s", "--bank", "--slot", dest="bank")
    p_key.add_argument("-k", "--key")
    p_key.add_argument("--set", dest="set_pairs", action="append", metavar="BANK=KEY")
    p_key.add_argument("--force-master", action="store_true")
    p_key.add_argument("--allow-suspicious-key", action="store_true")
    p_key.set_defaults(func=cmd_set_cp_key)

    p_clr = _add("clear-cp-key", tr("cli.main.clear_selected_cp_banks_dataflash_bin_back"))
    p_clr.add_argument("-i", "--input", required=True)
    p_clr.add_argument("-o", "--output", required=True)
    p_clr.add_argument("-b", "-s", "--bank", "--slot", dest="banks", nargs="+", required=True)
    p_clr.add_argument("--force-master", action="store_true")
    p_clr.set_defaults(func=cmd_clear_cp_key)

    p_eng = _add("patch-engineering", tr("cli.main.engineering_mode_rsa_free_uflash_feature_0x80"))
    p_eng.add_argument("-i", "--cflash-in", dest="cflash_in")
    p_eng.add_argument("-o", "--cflash-out", dest="cflash_out")
    p_eng.add_argument("--uflash-in")
    p_eng.add_argument("--uflash-out")
    p_eng.add_argument("--restore-stock", action="store_true")
    p_eng.add_argument("--ignore-input-crc", action="store_true")
    p_eng.set_defaults(func=cmd_patch_engineering)

    p_asw = _add(
        "activate-swap",
        tr("cli.main.directly_activate_deactivate_swap_fec_features"),
    )
    p_asw.add_argument("-i", "--input", required=True, help=tr("cli.main.input_dataflash_bin_path_64_kb"))
    p_asw.add_argument("-o", "--output", required=True, help=tr("cli.main.output_dataflash_bin_path"))
    p_asw.add_argument(
        "-f",
        "--fec",
        "--enable",
        dest="enable_fecs",
        nargs="+",
        help=tr("cli.main.fec_codes_enable_e_g_10000100_10000300"),
    )
    p_asw.add_argument(
        "--disable",
        dest="disable_fecs",
        nargs="+",
        help=tr("cli.main.fec_codes_disable"),
    )
    p_asw.add_argument(
        "--all-supported",
        action="store_true",
        help=tr("cli.main.enable_all_fecs_supported_current_zdc_dataset"),
    )
    p_asw.add_argument(
        "--all-gateway",
        action="store_true",
        help=tr("cli.main.enable_all_13_standard_j533_gateway_fecs"),
    )
    p_asw.add_argument(
        "--replace",
        action="store_true",
        help=tr("cli.main.deactivate_previously_active_fecs_not_enabled_set"),
    )
    vin_asw = p_asw.add_mutually_exclusive_group()
    vin_asw.add_argument("--vin", help=tr("cli.main.override_17_char_vin_fsc_slots"))
    vin_asw.add_argument("--no-vin", action="store_true", help=tr("cli.main.leave_vin_empty_00_00_fsc_slots"))
    p_asw.add_argument("--timestamp", type=lambda x: int(x, 0), default=None, help=tr("cli.main.unix_timestamp_fsc_slots"))
    p_asw.add_argument(
        "--auto-parameterize",
        action="store_true",
        help=tr("cli.main.auto_parameterize_zdc_1_zdc_4_enabled"),
    )
    p_asw.add_argument("--fpa-preset", choices=("surgical", "fwd", "fwd_dcc", "awd", "awd_dcc"))
    p_asw.add_argument("--button-mode", choices=("keep", "console", "both", "mfl"))
    p_asw.add_argument("--mfl-key", type=lambda x: int(x, 0))
    p_asw.add_argument("--kl15-memory", action="store_true", help=tr("cli.main.keep_selected_profile_after_ignition_off"))
    p_asw.set_defaults(func=cmd_activate_swap)

    p_par = _add(
        "parameterize",
        tr("cli.main.edit_zdc_parameterization_dataflash_fpa_profiles"),
    )
    p_par.add_argument("-i", "--input", required=True, help=tr("cli.main.input_dataflash_bin_64_kb"))
    p_par.add_argument("-o", "--output", help=tr("cli.main.output_dataflash_bin"))
    p_par.add_argument("--fpa-preset", choices=("fwd", "fwd_dcc", "awd", "awd_dcc", "erase"))
    p_par.add_argument("--fpa-schema", choices=("JC00", "PC00", "NC00"))
    p_par.add_argument("--enable-fpa-slots", type=int, nargs="+")
    p_par.add_argument("--disable-fpa-slots", type=int, nargs="+")
    p_par.add_argument("--button-mode", choices=("none", "console", "mfl", "both"))
    p_par.add_argument("--mfl-key", type=lambda x: int(x, 0))
    p_par.add_argument("--mfl-second-key", type=lambda x: int(x, 0))
    p_par.add_argument("--mfl-second-ring")
    p_par.add_argument("--mfl-long-press", action="store_true", help=argparse.SUPPRESS)
    p_par.add_argument("--mfl-hold-ms", type=int, default=None, help=argparse.SUPPRESS)
    p_par.add_argument("--console-ring")
    p_par.add_argument("--mfl-ring")
    p_par.add_argument("--kl15-profiles", choices=("keep", "reset"))
    p_par.add_argument("--kl15-powertrain", choices=("keep", "reset"))
    p_par.add_argument("--mke-preset", choices=("86", "84", "erase"))
    p_par.add_argument("--mke-speed-on", type=int)
    p_par.add_argument("--mke-speed-off-high", type=int)
    p_par.add_argument("--ssa-preset", choices=("4C", "erase"))
    p_par.add_argument("--ssa-bap-mode", type=int, choices=(0, 1, 2, 3))
    p_par.add_argument("--bem-preset", choices=("2222", "0101", "erase"))
    p_par.add_argument("--bem-slot", action="append", metavar="SLOT=ROM_IDX")
    p_par.add_argument("--dataset-pn")
    p_par.add_argument("--dataset-ver")
    p_par.add_argument("--dataset-equip")
    p_par.add_argument("--export-block", action="append", metavar="IDX=PATH")
    p_par.add_argument("--import-block", action="append", metavar="IDX=PATH")
    p_par.set_defaults(func=cmd_parameterize)

    p_grk = _add("gen-rsa-key", tr("cli.main.generate_rsa_1024_e_3_keypair_json"))
    p_grk.add_argument("-o", "--output", required=True)
    p_grk.set_defaults(func=cmd_gen_rsa_key)

    p_srk = _add("set-rsa-key", tr("cli.main.embed_rsa_1024_e_3_public_modulus"))
    p_srk.add_argument("-k", "--key")
    p_srk.add_argument("--generate-key")
    p_srk.add_argument("--cflash-in")
    p_srk.add_argument("--cflash-out")
    p_srk.add_argument("--dflash-in")
    p_srk.add_argument("--dflash-out")
    p_srk.add_argument("--target", choices=("swap", "fbl", "both"), default="swap")
    p_srk.add_argument("--restore-stock", action="store_true")
    p_srk.add_argument("--ignore-input-crc", action="store_true")
    p_srk.set_defaults(func=cmd_set_rsa_key)

    p_fsc = _add("sign-fsc", tr("cli.main.sign_171_byte_swap_fsc_v2_certificate"))
    p_fsc.add_argument("-k", "--key", required=True)
    p_fsc.add_argument("--fec", required=True)
    p_fsc.add_argument("--dflash")
    p_fsc.add_argument("--vcrn")
    vin_fsc = p_fsc.add_mutually_exclusive_group()
    vin_fsc.add_argument("--vin")
    vin_fsc.add_argument("--no-vin", action="store_true")
    p_fsc.add_argument("--timestamp", type=lambda x: int(x, 0), default=None)
    p_fsc.add_argument("-o", "--output")
    p_fsc.set_defaults(func=cmd_sign_fsc)

    p_odx = _add("sign-odx", tr("cli.main.sign_codeflash_fd_0data_odx"))
    p_odx.add_argument("-i", "--input", required=True)
    p_odx.add_argument("-k", "--key", required=True)
    p_odx.add_argument("-o", "--output")
    p_odx.add_argument("--ignore-input-crc", action="store_true")
    p_odx.set_defaults(func=cmd_sign_odx)

    iface_choices = tuple(code for code, _, _ in SUPPORTED_CAN_INTERFACES)
    p_can = _add("can", tr("cli.main.live_diagnosis_can_operations_500_kbit_s"))
    p_can.add_argument(
        "can_action",
        choices=("ports", "scan", "verify", "backup", "read-mem", "read-eeprom", "read-opbt", "write-uflash", "write-dflash", "write-cflash", "write-eeprom", "zdc-upload", "learn-mfl", "health", "turnkey"),
    )
    p_can.add_argument("--port", help=tr("cli.main.adapter_port_e_g_com4_dev_cu"))
    p_can.add_argument("--interface", choices=iface_choices, default="slcan")
    p_can.add_argument(
        "--target",
        choices=("all", "j533", "fpke", "kombi", "bcm", "mrr", "ars4b", "elv", "rvc"),
        default="all",
        help=tr("cli.main.target_ecu_can_scan_all_j533_fpke"),
    )
    p_can.add_argument(
        "-i",
        "--input",
        "--dflash",
        "--cflash",
        "--uflash",
        dest="input",
        help=tr("cli.main.input_dump_write_uflash_write_dflash_write"),
    )
    p_can.add_argument("-o", "--output-dir", help=tr("cli.main.base_output_directory_default_contitool_runs_next"))
    p_can.add_argument("--address", type=lambda x: int(x, 0), help=tr("cli.main.start_address_read_mem_e_g_0xff200000"))
    p_can.add_argument("--length", type=lambda x: int(x, 0), help=tr("cli.main.byte_length_read_mem_e_g_0x10000"))
    p_can.add_argument("--out-file", help=tr("cli.main.output_file_path_read_mem_read_eeprom"))
    p_can.add_argument("--no-extras", action="store_true", help=tr("cli.main.skip_external_m95640_eeprom_opbt_during_full"))
    p_can.add_argument("--restore-stock", action="store_true", help=tr("cli.main.restore_stock_rsa_check_write_uflash"))
    p_can.add_argument("--raw-image", action="store_true", help=tr("cli.main.write_raw_uflash_image_without_auto_patching"))
    p_can.add_argument("--full-rewrite", action="store_true", help=tr("cli.main.rewrite_all_user_dataflash_blocks_write_dflash"))
    p_can.add_argument("--allow-icus-tail", action="store_true", help=tr("cli.main.allow_writing_dataflash_tail_0xf800_0xffff"))
    p_can.add_argument("--raw-faci", action="store_true", help=tr("cli.main.write_all_changed_codeflash_blocks_directly_via"))
    p_can.add_argument("--overwrite-selfid", action="store_true", help=tr("cli.main.allow_overwriting_mcu_selfid_0x0000ab00"))
    p_can.add_argument("--ignore-input-crc", action="store_true")
    p_can.add_argument("--set", dest="set_pairs", action="append", metavar="BANK=KEY", help=tr("cli.main.bind_ika_keys_into_dataflash_over_can"))
    p_can.add_argument("--force-master", action="store_true")
    p_can.add_argument("--allow-suspicious-key", action="store_true")
    p_can.add_argument("--clear-dtc", action="store_true", help=tr("cli.main.clear_dtcs_health_turnkey"))
    p_can.add_argument("--bypass-eeprom-mask", action="store_true", help=tr("cli.main.enable_95640_mask_bypass_turnkey"))
    p_can.add_argument("--no-cp-patch", action="store_true", help=tr("cli.main.skip_kschutz_cp_patch_turnkey"))
    p_can.add_argument("--no-engineering-patch", action="store_true", help=tr("cli.main.skip_codeflash_engineering_patch_turnkey"))
    p_can.add_argument("--yes", action="store_true", help=tr("cli.main.confirm_flash_erase_write_can_termination"))
    p_can.add_argument(
        "--allow-dpdu-driver",
        action="store_true",
        help=tr("cli.main.allow_unverified_installed_d_pdu_driver_version"),
    )
    p_can.set_defaults(func=cmd_can)

    p_canhacker = _add(
        "canhacker",
        tr("cli.main.can_hacker_3_x_adapter_canhacker_ru"),
    )
    p_canhacker.add_argument(
        "canhacker_action",
        choices=("info", "terminator"),
        help=tr("cli.main.action_info_terminator"),
    )
    p_canhacker.add_argument("--port", help=tr("cli.main.adapter_port_e_g_com7"))
    p_canhacker.add_argument("-c", "--channel", type=int, default=None, help=tr("cli.main.adapter_channel_1_2"))
    term_grp = p_canhacker.add_mutually_exclusive_group()
    term_grp.add_argument("--on", action="store_true", help=tr("cli.main.enable_120_terminator"))
    term_grp.add_argument("--off", action="store_true", help=tr("cli.main.disable_120_terminator"))
    p_canhacker.set_defaults(func=cmd_canhacker)

    def _add_sync_calc_args(p: argparse.ArgumentParser) -> None:
        p.add_argument("--dash-cs", help=tr("16 Б MQB CS приборки (32 HEX)", "16 B cluster MQB CS / K_c (32 HEX)"))
        p.add_argument("--crc-a", help=tr("CRC-32 Slot A (8 HEX LE, EEL 0x68+0x38)", "CRC-32 Slot A (8 HEX LE, EEL 0x68+0x38)"))
        p.add_argument("--crc-b", help=tr("CRC-32 Slot B (8 HEX LE, EEL 0x68+0x3C)", "CRC-32 Slot B (8 HEX LE, EEL 0x68+0x3C)"))
        p.add_argument("--ecu-cs", help=tr("16 Б ECU CS 01 Двигатель (32 HEX)", "16 B 01 Engine ECU CS (32 HEX)"))
        p.add_argument("--tcu-cs", help=tr("16 Б TCU CS 02 КПП / DSG (32 HEX)", "16 B 02 Gearbox TCU CS (32 HEX)"))
        p.add_argument("--elv-cs", help=tr("16 Б ELV CS 2B Защёлка руля (32 HEX)", "16 B 2B Steering Lock ELV CS (32 HEX)"))
        p.add_argument("--elv-dflash", help=tr("Путь к дампу DFlash 2B ELV (32/64 КБ) для автоизвлечения ELV CS", "Path to 2B ELV DFlash (32/64 KB) to auto-extract ELV CS"))
        p.add_argument("--ocu-cs", help=tr("16 Б OCU CS 75 Телематика (32 HEX)", "16 B 75 Telematics OCU CS (32 HEX)"))
        p.add_argument("--msg2-cs", help=tr("16 Б MSG_2 CS (32 HEX)", "16 B MSG_2 CS (32 HEX)"))
        p.add_argument("--partners-mask", type=_parse_u8_hex, help=tr("Байт привязанных модулей EEL 0x68+0x41 (например 03, 21, 23)", "Adapted modules mask byte EEL 0x68+0x41 (e.g. 03, 21, 23)"))
        p.add_argument("--vin", help=tr("cli.main.target_17_character_vehicle_vin"))
        p.add_argument("--power-class", type=_parse_u8_hex, help=tr("cli.main.vehicle_powerclass_byte_hex_e_g_6f"))
        p.add_argument("--json", dest="json_out", action="store_true", help=tr("Вывести результат calc-sync в формате JSON", "Print calc-sync result as JSON"))

    p_fpke = _add(
        "fpke",
        tr("cli.main.vag_fpk_e_audi_83a920700e_sw_83a"),
    )
    p_fpke.add_argument(
        "fpke_action",
        choices=(
            "check",
            "inspect",
            "derive-profile",
            "read",
            "write-dflash",
            "reset-b2000",
            "repair-b2000-dflash",
            "patch-speaker",
            "restore-speaker",
            "export-immo",
            "export-mqb-immo",
            "compare-immo",
            "plan-transfer",
            "calc-sync",
            "dataset-inspect",
            "dataset-edit",
        ),
        help=tr("cli.main.action_check_inspect_read_write_dflash_export"),
    )
    p_fpke.add_argument("--port", help=tr("cli.main.can_adapter_port_canable_slcan_candlelight_optional"))
    p_fpke.add_argument("--interface", choices=(*FPKE_NATIVE_INTERFACES, "dpdu"), default="slcan")
    p_fpke.add_argument(
        "--mode",
        choices=("report", "dflash", "cflash", "extra", "uflash", "bflash", "direct", "known-key"),
        default="report",
        help=tr("cli.main.can_read_mode_default_report_extra_area"),
    )
    p_fpke.add_argument("-i", "--dflash", "--donor-dflash", dest="dflash", help=tr("cli.main.path_dflash_bin_64_kb_donor"))
    p_fpke.add_argument("--base-dflash", help=tr("cli.main.optional_original_dflash_bin_compute_eel_record"))
    p_fpke.add_argument("--full-rewrite", action="store_true", help=tr("cli.main.full_differential_rewrite_all_64_kb_dataflash"))
    p_fpke.add_argument("--allow-foreign", action="store_true", help=tr("cli.main.allow_writing_dump_different_fd11_identifier"))
    p_fpke.add_argument("--no-reset", action="store_true", help=tr("cli.main.skip_swresa_hardware_reset_after_write"))
    p_fpke.add_argument("-y", "--yes", action="store_true", help=tr("cli.main.confirm_can_dataflash_write"))
    p_fpke.add_argument("--dflash-b", "--recipient-dflash", dest="dflash_b", help=tr("cli.main.second_dflash_bin_recipient_b_compare_immo"))
    p_fpke.add_argument("--extra", help=tr("cli.main.path_extraarea_bin_256_b_inspect"))
    p_fpke.add_argument("--cflash", "--donor-cflash", dest="cflash", help=tr("cli.main.optional_cflash_bin_2_mb_donor"))
    p_fpke.add_argument("--cflash-b", "--recipient-cflash", dest="cflash_b", help=tr("cli.main.optional_cflash_bin_recipient_b"))
    p_fpke.add_argument("--source", type=lambda x: int(x, 0), help=tr("cli.main.override_source_address_e_g_0xff200000"))
    p_fpke.add_argument("--length", type=lambda x: int(x, 0), help=tr("cli.main.override_read_length_bytes"))
    p_fpke.add_argument("--chunk", type=lambda x: int(x, 0), default=500, help=tr("cli.main.uds_0x23_chunk_size_1_500_default"))
    p_fpke.add_argument("--frame-delay", type=float, default=FPKE_DEFAULT_FRAME_DELAY, help=tr("cli.main.inter_frame_delay_block_stream_s_default"))
    p_fpke.add_argument("--wake-seconds", type=float, default=4.0, help=tr("cli.main.can_keepalive_wake_duration_default_4_0"))
    p_fpke.add_argument("--stream", action="store_true", help=tr("cli.main.use_fast_rscan0_tm17_0x6f1_stream_auto"))
    p_fpke.add_argument("--no-blank-check", action="store_true", help=tr("cli.main.skip_hardware_faci_blank_check_0x71_when"))
    p_fpke.add_argument("--read-uflash", action="store_true", help=tr("cli.main.also_read_uflash_32_kb_report_mode"))
    p_fpke.add_argument("--read-bflash", action="store_true", help=tr("cli.main.also_read_bflash_96_kb_report_mode"))
    p_fpke.add_argument("--read-cflash", action="store_true", help=tr("cli.main.also_read_codeflash_2_mb_report_mode"))
    p_fpke.add_argument("--idcode", help=tr("cli.main.optional_16_byte_idcode_32_hex_idauth"))
    p_fpke.add_argument("--fd11-key", help=tr("cli.main.known_16_byte_fd11_key_32_hex"))
    p_fpke.add_argument(
        "--sw-profile",
        choices=tuple(FPKE_PROFILES),
        help=tr("cli.main.explicitly_override_fpk_e_sw_profile_recovering"),
    )
    p_fpke.add_argument("--via-gateway", action="store_true", help=tr("cli.main.access_cluster_through_j533_gateway_diagnosis_can"))
    p_fpke.add_argument("--gateway-channel", type=int, default=0, help=tr("cli.main.j533_rscan0_sub_bus_channel_default_0"))
    p_fpke.add_argument("-o", "--output", help=tr("cli.main.output_bin_file_path"))
    p_fpke.add_argument("--output-dir", help=tr("cli.main.base_output_directory_session"))
    p_fpke.add_argument(
        "--allow-dpdu-driver",
        action="store_true",
        help=tr("cli.main.allow_unverified_installed_d_pdu_driver_version"),
    )
    p_fpke.add_argument("--dataset-preset", help=tr("cli.main.fpke_dataset_preset_help"))
    p_fpke.add_argument("--dataset-donor", help=tr("cli.main.fpke_dataset_donor_help"))
    p_fpke.add_argument("--carline", type=lambda x: int(x, 0), help=tr("cli.main.fpke_dataset_carline_help"))
    p_fpke.add_argument("--body-col", type=lambda x: int(x, 0), help=tr("cli.main.fpke_dataset_body_col_help"))
    p_fpke.add_argument("--tank-slot", type=int, help=tr("cli.main.fpke_dataset_tank_slot_help"))
    p_fpke.add_argument("--no-import-family", action="store_true", help=tr("cli.main.fpke_dataset_no_import_family_help"))
    p_fpke.add_argument("--no-import-tanks", action="store_true", help=tr("cli.main.fpke_dataset_no_import_tanks_help"))
    p_fpke.add_argument("--import-extra", action="store_true", help=tr("cli.main.fpke_dataset_import_extra_help"))
    p_fpke.add_argument(
        "--allow-without-cflash",
        action="store_true",
        help=tr("cli.main.fpke_dataset_allow_without_cflash_help"),
    )
    p_fpke.add_argument(
        "--allow-cross-brand",
        action="store_true",
        help=tr("cli.main.fpke_dataset_allow_cross_brand_help"),
    )
    _add_sync_calc_args(p_fpke)
    p_fpke.set_defaults(func=cmd_fpke)

    p_kombi = _add(
        "kombi",
        tr("cli.main.17_kombi_vdd_instrument_cluster_5na_920"),
    )
    p_kombi.add_argument(
        "kombi_action",
        choices=(
            "inspect",
            "read",
            "write-dflash",
            "reset-b2000",
            "repair-b2000-dflash",
            "patch-speaker",
            "restore-speaker",
            "export-immo",
            "export-mqb-immo",
            "compare-immo",
            "plan-transfer",
            "calc-sync",
        ),
        help=tr("cli.main.action_inspect_read_write_dflash_export_immo"),
    )
    p_kombi.add_argument("--port", help=tr("cli.main.can_adapter_port"))
    p_kombi.add_argument("--interface", choices=iface_choices, default="slcan")
    p_kombi.add_argument("-i", "--dflash", "--donor-dflash", dest="dflash", help=tr("cli.main.path_dflash_bin_64_kb_eellogical_bin"))
    p_kombi.add_argument("--base-dflash", help=tr("cli.main.optional_original_dflash_bin_compute_eel_record"))
    p_kombi.add_argument("--allow-foreign", action="store_true", help=tr("cli.main.allow_writing_dump_different_fd11_identifier"))
    p_kombi.add_argument("--no-reset", action="store_true", help=tr("cli.main.skip_11_02_reset_after_write"))
    p_kombi.add_argument("-y", "--yes", action="store_true", help=tr("cli.main.confirm_can_eel_dataflash_write"))
    p_kombi.add_argument("--dflash-b", "--recipient-dflash", dest="dflash_b", help=tr("cli.main.second_dflash_bin_recipient_b_compare_immo"))
    p_kombi.add_argument("--cflash", "--donor-cflash", dest="cflash", help=tr("cli.main.optional_cflash_bin_donor"))
    p_kombi.add_argument("--cflash-b", "--recipient-cflash", dest="cflash_b", help=tr("cli.main.optional_cflash_bin_recipient_b"))
    p_kombi.add_argument("--wake-seconds", type=float, default=1.0, help=tr("cli.main.can_keepalive_wake_duration_default_1_0"))
    p_kombi.add_argument("--via-gateway", action="store_true", help=tr("cli.main.access_17_kombi_cluster_through_j533_gateway"))
    p_kombi.add_argument("--gateway-channel", type=int, default=0, help=tr("cli.main.j533_rscan0_sub_bus_channel_default_0"))
    p_kombi.add_argument("-o", "--output", help=tr("cli.main.output_file_path_bin_json"))
    p_kombi.add_argument("--output-dir", help=tr("cli.main.base_output_directory_session"))
    p_kombi.add_argument(
        "--allow-dpdu-driver",
        action="store_true",
        help=tr("cli.main.allow_unverified_installed_d_pdu_driver_version"),
    )
    _add_sync_calc_args(p_kombi)
    p_kombi.set_defaults(func=cmd_kombi)

    p_bcm = _add(
        "bcm",
        tr("cli.main.09_bcm_j519_central_electrics_5q0_937"),
    )
    p_bcm.add_argument(
        "bcm_action",
        choices=(
            "status",
            "read-gfa",
            "read-keys",
            "read-nvm",
            "write-nvm",
            "repair-b2000",
            "clear-dtc",
            "write-keys",
            "adapt-ffb",
        ),
        help=tr("cli.main.action_status_read_gfa_read_keys_write"),
    )
    p_bcm.add_argument(
        "--xcp-sram",
        action="store_true",
        help=tr("cli.main.include_xcp_permitted_sram_in_bcm_read_nvm"),
    )
    p_bcm.add_argument(
        "-i",
        "--input",
        dest="nvm_input",
        help=tr("cli.main.path_to_bcm_nvm_backup_json_or_bin"),
    )
    p_bcm.add_argument(
        "--datasets-only",
        action="store_true",
        help=tr("cli.main.write_only_14_bcm_parameterization_dataset_nvm"),
    )
    p_bcm.add_argument(
        "--keep-ffb",
        action="store_true",
        help=tr("cli.main.skip_ffb_remote_key_nvm_blocks_0x02"),
    )
    p_bcm.add_argument(
        "--all-nvm",
        action="store_true",
        help=tr("cli.main.rewrite_all_readable_nvm_blocks_via_3d_12"),
    )
    p_bcm.add_argument(
        "--reset-cp-counter",
        action="store_true",
        help=tr("cli.main.reset_bcm_cp_mismatch_counter_nvm_0x62"),
    )
    p_bcm.add_argument("--port", help=tr("cli.main.can_adapter_port_optional_dpdu_j2534"))
    p_bcm.add_argument("--interface", choices=iface_choices, default="slcan")
    p_bcm.add_argument("--via-gateway", action="store_true", help=tr("cli.main.access_bcm_through_j533_gateway_diagnosis_can"))
    p_bcm.add_argument("--gateway-channel", type=int, default=0, help=tr("cli.main.j533_rscan0_sub_bus_channel_default_0"))
    p_bcm.add_argument(
        "--profile",
        choices=("ea_0511", "dg_0312", "dd_0273", "cq_0253", "cg_0236", "bq_0212", "bl_0175", "ac_0137", "s_0112"),
        help=tr("cli.main.explicit_bcm_ram_profile_ea_0511_dg"),
    )
    p_bcm.add_argument("--current-ika", help=tr("cli.main.current_16_byte_bcm_ika_32_hex"))
    p_bcm.add_argument("--new-ika", help=tr("cli.main.new_16_byte_ika_32_hex_write"))
    p_bcm.add_argument("--new-gfa", "--gfa", dest="new_gfa", help=tr("cli.main.16_byte_vehicle_group_key_gfa_32"))
    p_bcm.add_argument("--no-reset", action="store_true", help=tr("cli.main.skip_11_01_hardreset_after_write_keys"))
    p_bcm.add_argument("--kc", help=tr("cli.main.16_byte_cluster_immobilizer_master_key_k"))
    p_bcm.add_argument("--k-ffb", dest="k_ffb", help=tr("cli.main.16_byte_derived_ffb_secret_k_ffb"))
    p_bcm.add_argument("--cluster-dflash", help=tr("cli.main.path_17_fpk_e_cluster_dflash_bin"))
    p_bcm.add_argument("--from-live-cluster", action="store_true", help=tr("cli.main.read_17_fpk_e_cluster_over_can"))
    p_bcm.add_argument("--sync-gfa", action="store_true", help=tr("cli.main.write_cluster_gfa_1_09_bcm_2e"))
    p_bcm.add_argument("--key", dest="ffb_keys", action="append", metavar="SERIAL[:COUNTER]", help=tr("cli.main.ffb_key_serial_id_8_hex_optionally"))
    p_bcm.add_argument("--freq", type=lambda x: int(x, 0), help=tr("cli.main.did_0x0a65_frequency_code_0x00_no_rf"))
    p_bcm.add_argument("--clear-all", action="store_true", help=tr("cli.main.clear_all_ffb_remote_key_slots_80"))
    p_bcm.add_argument("-y", "--yes", action="store_true", help=tr("cli.main.confirm_live_09_bcm_nvm_write_write"))
    p_bcm.add_argument("-o", "--output", help=tr("cli.main.output_json_file_path"))
    p_bcm.add_argument("--output-dir", help=tr("cli.main.root_folder_automatic_09_bcm_session_reports"))
    p_bcm.add_argument(
        "--allow-dpdu-driver",
        action="store_true",
        help=tr("cli.main.allow_unverified_installed_d_pdu_driver_version"),
    )
    p_bcm.set_defaults(func=cmd_bcm)

    p_mrr = _add(
        "mrr",
        tr("cli.main.13_acc_radar_mrrevo14f_gen1_gen2_3q0"),
    )
    p_mrr.add_argument(
        "mrr_action",
        choices=(
            "status",
            "swap-status",
            "read-keys",
            "write-keys",
            "read-mem",
            "flash-frf",
            "stil-to-fblv",
            "cp-off",
            "cp-restore",
            "swap-on",
            "swap-restore",
            "fblv-rsa-off",
            "fblv-rsa-restore",
            "swap-rsa-off",
            "swap-rsa-restore",
            "set-rsa-key",
            "reset-cp-counter",
            "inspect",
            "patch-cp",
            "patch-swap",
            "patch-bootloader",
            "patch-swap-rsa",
            "patch-rsa-key",
            "sign-fsc",
        ),
        help=tr("cli.main.action_status_swap_status_read_keys_write"),
    )
    p_mrr.add_argument("--port", help=tr("cli.main.can_adapter_port"))
    p_mrr.add_argument("--interface", choices=iface_choices, default="slcan")
    p_mrr.add_argument("--via-gateway", action="store_true", help=tr("cli.main.access_mrr_through_j533_gateway_diagnosis_can"))
    p_mrr.add_argument("--gateway-channel", type=int, default=2, help=tr("cli.main.j533_rscan0_sub_bus_channel_default_2"))
    p_mrr.add_argument("--profile", type=str.upper, choices=("0130", "0192", "0194", "0196", "0682", "X720", "0771", "0780"), help=tr("cli.main.explicit_radar_firmware_profile"))
    p_mrr.add_argument("--region", choices=("dflash", "boot", "app", "cflash", "sram", "all"), default="dflash", help=tr("cli.main.memory_region_read_mem"))
    p_mrr.add_argument("--address", type=lambda x: int(x, 0), help=tr("cli.main.custom_start_address_read_mem"))
    p_mrr.add_argument("--length", type=lambda x: int(x, 0), help=tr("cli.main.custom_byte_length_read_mem"))
    p_mrr.add_argument("--slow", action="store_true", help=tr("cli.main.use_standard_xcp_short_upload_instead_fast"))
    p_mrr.add_argument("--current-ika", help=tr("cli.main.current_16_byte_radar_ika_32_hex"))
    p_mrr.add_argument("--new-ika", help=tr("cli.main.new_16_byte_ika_32_hex_write"))
    p_mrr.add_argument("--new-gfa", "--gfa", dest="new_gfa", help=tr("cli.main.16_byte_vehicle_group_key_gfa_32_2"))
    p_mrr.add_argument("--no-reset", action="store_true", help=tr("cli.main.skip_11_02_reset_after_operation"))
    p_mrr.add_argument("--dflash", help=tr("cli.main.path_dflash_bin_64_kb_inspect"))
    p_mrr.add_argument("--cflash", "--app", "--boot", dest="cflash", help=tr("cli.main.path_codeflash_bin_application_bin_inspect_patch"))
    p_mrr.add_argument("--frf", "--odx", dest="frf", help=tr("cli.main.path_factory_odis_frf_odx_container_flash"))
    p_mrr.add_argument("--allow-mismatch", action="store_true", help=tr("cli.main.allow_cross_flashing_different_part_number_same"))
    p_mrr.add_argument("--allow-unsigned", action="store_true", help=tr("cli.main.mrr_allow_unsigned_odx_help"))
    p_mrr.add_argument("--recovery", action="store_true", help=tr("cli.main.bootloader_recovery_mode_fblv_if_application"))
    p_mrr.add_argument("--stil-recovery", action="store_true", help=tr("cli.main.mrr_stil_recovery_help"))
    p_mrr.add_argument("--restore-stock", action="store_true", help=tr("cli.main.restore_stock_cp_swap_check_patch_cp"))
    p_mrr.add_argument("--key", help=tr("cli.main.mrr_rsa_key_path_help"))
    p_mrr.add_argument("--generate-key", help=tr("cli.main.mrr_generate_rsa_key_help"))
    p_mrr.add_argument("--fec", action="append", help=tr("cli.main.mrr_sign_fsc_fec_help"))
    p_mrr.add_argument("--vcrn", help=tr("cli.main.mrr_sign_fsc_vcrn_help"))
    p_mrr.add_argument("--vin", help=tr("cli.main.target_17_character_vehicle_vin"))
    p_mrr.add_argument("--no-vin", action="store_true", help=tr("cli.main.mrr_sign_fsc_no_vin_help"))
    p_mrr.add_argument("--timestamp", type=int, help=tr("cli.main.mrr_sign_fsc_timestamp_help"))
    p_mrr.add_argument("--multi-1107", action="store_true", help=tr("cli.main.mrr_sign_fsc_multi_1107_help"))
    p_mrr.add_argument("--zero-signature", "--zero-sig", dest="zero_signature", action="store_true", help=tr("cli.main.mrr_sign_fsc_zero_sig_help"))
    p_mrr.add_argument("--swap-package", type=int, default=6, choices=(0, 1, 2, 4, 5, 6), help=tr("cli.main.gen_1_swap_package_index_0130_0196"))
    p_mrr.add_argument("--swap-groups", default="8,3,4,7", help=tr("cli.main.gen_2_swap_4_group_variants_g0"))
    p_mrr.add_argument("--force", action="store_true", help=tr("cli.main.force_sector_reflash_even_if_sha_256"))
    p_mrr.add_argument("-y", "--yes", action="store_true", help=tr("cli.main.confirm_live_flash_nvm_write_cp_off"))
    p_mrr.add_argument("-o", "--output", help=tr("cli.main.output_file_path_bin_json"))
    p_mrr.add_argument("--output-dir", help=tr("cli.main.base_session_output_directory"))
    p_mrr.add_argument(
        "--allow-dpdu-driver",
        action="store_true",
        help=tr("cli.main.allow_unverified_installed_d_pdu_driver_version"),
    )
    p_mrr.set_defaults(func=cmd_mrr)

    p_ars4b = _add(
        "ars4b",
        tr("cli.main.continental_ars4b_13_acc_radar_2q0_907"),
    )
    p_ars4b.add_argument(
        "ars4b_action",
        choices=("status", "read-keys", "read-mem", "read-app", "write-keys", "flash-app", "auto-patch", "inspect", "patch"),
        help=tr("cli.main.action_status_read_keys_read_mem_read"),
    )
    p_ars4b.add_argument("--port", help=tr("cli.main.can_adapter_port"))
    p_ars4b.add_argument("--interface", choices=iface_choices, default="slcan")
    p_ars4b.add_argument(
        "--via-gateway",
        action="store_true",
        help=tr("cli.main.access_ars4b_through_j533_gateway_diagnosis_can"),
    )
    p_ars4b.add_argument(
        "--gateway-channel",
        type=int,
        default=2,
        help=tr("cli.main.j533_rscan0_sub_bus_channel_default_2"),
    )
    p_ars4b.add_argument("--region", choices=("app", "dflash", "vfbl", "bres"), default="app", help=tr("cli.main.memory_region_read_mem"))
    p_ars4b.add_argument("--address", type=lambda x: int(x, 0), help=tr("cli.main.custom_start_address_read_mem"))
    p_ars4b.add_argument("--length", type=lambda x: int(x, 0), help=tr("cli.main.custom_byte_length_read_mem"))
    p_ars4b.add_argument("--current-ika", help=tr("cli.main.current_16_byte_radar_ika_32_hex_2"))
    p_ars4b.add_argument("--new-ika", help=tr("cli.main.new_16_byte_ika_32_hex_write"))
    p_ars4b.add_argument("--new-gfa", "--gfa", dest="new_gfa", help=tr("cli.main.16_byte_vehicle_group_key_gfa_32_2"))
    p_ars4b.add_argument("--no-reset", action="store_true", help=tr("cli.main.skip_11_02_reset_after_writing_keys"))
    p_ars4b.add_argument("--cflash", "--app", dest="cflash", help=tr("cli.main.application_image_inspect_patch"))
    p_ars4b.add_argument("--image", help=tr("cli.main.application_image_flash_app"))
    p_ars4b.add_argument("--driver", help=tr("cli.main.db_30_flash_driver_image_flash_app"))
    p_ars4b.add_argument("--check-payload", help=tr("cli.main.checkmemory_payload_31_01_02_02_flash"))
    p_ars4b.add_argument("--no-launch-gate", action="store_true", help=tr("cli.main.do_not_queue_nvm_block_6_job"))
    p_ars4b.add_argument("--swap-groups", help=tr("cli.main.4_fec_swap_groups_g0_g1_g2"))
    p_ars4b.add_argument("--swap-level", type=int, default=3, help=tr("cli.main.uniform_swap_level_patch_legacy_mode_when"))
    p_ars4b.add_argument("--no-dflash", action="store_true", help=tr("cli.main.do_not_read_dataflash_read_app_auto"))
    p_ars4b.add_argument("--no-swap", action="store_true", help=tr("cli.main.do_not_change_swap_level_auto_patch"))
    p_ars4b.add_argument("--suppress-cp-errors", action="store_true", help=tr("cli.main.suppress_cp_automaton_fault_codes_u110000_u110100"))
    p_ars4b.add_argument("--no-cp", action="store_true", help=tr("cli.main.do_not_disable_component_protection_patch"))
    p_ars4b.add_argument("--no-self-check", action="store_true", help=tr("cli.main.do_not_bypass_application_crc_self_check"))
    p_ars4b.add_argument("-y", "--yes", action="store_true", help=tr("cli.main.confirm_live_key_firmware_write"))
    p_ars4b.add_argument("-o", "--output", help=tr("cli.main.output_file_path_bin_json"))
    p_ars4b.add_argument("--output-dir", help=tr("cli.main.base_session_output_directory"))
    p_ars4b.add_argument(
        "--allow-dpdu-driver",
        action="store_true",
        help=tr("cli.main.allow_unverified_installed_d_pdu_driver_version"),
    )
    p_ars4b.set_defaults(func=cmd_ars4b)

    p_elv = _add(
        "elv",
        tr("cli.main.2b_elv_j764_steering_column_lock_marquardt"),
    )
    p_elv.add_argument(
        "elv_action",
        choices=(
            "status",
            "read-dflash",
            "read-dflash-spc",
            "read-idp",
            "recover-cs",
            "adapt",
            "virginize",
            "reset-idac",
            "check-bootloader",
            "clear-dtc",
            "reset-b2000",
            "write-coding",
            "inspect",
            "virginize-dflash",
            "adapt-dflash",
            "repair-b2000-dflash",
        ),
        help=tr("cli.main.action_status_read_dflash_read_dflash_spc"),
    )
    p_elv.add_argument("--coding", help=tr("cli.main.elv_coding_8_bytes_16_hex"))
    p_elv.add_argument("--wsc", help=tr("cli.main.elv_repair_shop_code_f198_12_hex"))
    p_elv.add_argument("--port", help=tr("cli.main.can_adapter_port"))
    p_elv.add_argument("--interface", choices=iface_choices, default="slcan")
    p_elv.add_argument("--via-gateway", action="store_true", help=tr("cli.main.access_elv_through_j533_gateway_diagnosis_can"))
    p_elv.add_argument("--gateway-channel", type=int, default=0, help=tr("cli.main.j533_rscan0_sub_bus_channel_default_0"))
    p_elv.add_argument("--dflash", help=tr("cli.main.path_elv_data_flash_dump_32_kb"))
    p_elv.add_argument("--pflash", help=tr("cli.main.optional_path_elv_pflash_256_kb_1"))
    p_elv.add_argument("--seed10", help=tr("cli.main.optional_10_byte_eeh_seed10_key_20"))
    p_elv.add_argument("--cluster-dflash", help=tr("cli.main.path_17_fpk_e_cluster_dflash_bin_2"))
    p_elv.add_argument("--cluster-cflash", help=tr("cli.main.optional_17_fpk_e_cluster_cflash_bin"))
    p_elv.add_argument("--ecu-cs", help=tr("16 Б ECU CS 01 Двигатель (32 HEX, для recover-cs)", "16 B 01 Engine ECU CS (32 HEX, for recover-cs)"))
    p_elv.add_argument("--tcu-cs", help=tr("16 Б TCU CS 02 КПП / DSG (32 HEX, для recover-cs)", "16 B 02 Gearbox TCU CS (32 HEX, for recover-cs)"))
    p_elv.add_argument("--crc-a", help=tr("CRC-32 Slot A приборки (8 HEX LE, для recover-cs)", "Cluster CRC-32 Slot A (8 HEX LE, for recover-cs)"))
    p_elv.add_argument("--vin", help=tr("cli.main.target_17_character_vehicle_vin"))
    p_elv.add_argument("--k5", "--slot-a", dest="k5", help=tr("cli.main.new_16_byte_wfs5_k_5_slot"))
    p_elv.add_argument("--current-k5", help=tr("cli.main.current_16_byte_elv_k_5_key"))
    p_elv.add_argument("--virgin-k5", help=tr("cli.main.optional_16_byte_virgin_transport_k_5"))
    p_elv.add_argument("--power-class", type=_parse_u8_hex, help=tr("cli.main.vehicle_powerclass_byte_hex_e_g_6f"))
    p_elv.add_argument("--idac", "--cluster-idac", dest="idac", help=tr("cli.main.optional_2_byte_instrument_cluster_idac_4"))
    p_elv.add_argument("--reset-idac", action="store_true", help=tr("cli.main.read_idp_allow_resetting_idac_2e_02e1"))
    p_elv.add_argument("--lock-cluster-idac", action="store_true", help=tr("cli.main.adapt_dflash_read_idp_lock_0xaa_supplied"))
    p_elv.add_argument("--cfg", type=_parse_u8_hex, help=tr("cli.main.wfs5_config_byte_hex_e_g_80"))
    p_elv.add_argument("--brand", type=_parse_u8_hex, help=tr("cli.main.wfs5_brand_byte_hex_e_g_01"))
    p_elv.add_argument(
        "--variant",
        choices=("auto", "spc560d"),
        default="auto",
        help=tr("cli.main.unit_variant_read_dflash_spc_auto_require"),
    )
    p_elv.add_argument("--no-verify-02f9", action="store_true", help=tr("cli.main.skip_live_22_02f9_mac_check_after"))
    p_elv.add_argument("--no-reset", action="store_true", help=tr("cli.main.elv_no_reset_help"))
    p_elv.add_argument("--enter-programming", action="store_true", help=tr("cli.main.check_bootloader_enter_10_02_test_securityaccess"))
    p_elv.add_argument("--records", action="store_true", help=tr("cli.main.include_full_list_all_47_eeelib_records"))
    p_elv.add_argument("-y", "--yes", action="store_true", help=tr("cli.main.confirm_live_write_reset_2b_elv_adapt"))
    p_elv.add_argument("-o", "--output", help=tr("cli.main.output_file_path_bin_json"))
    p_elv.add_argument("--output-dir", help=tr("cli.main.base_session_output_directory"))
    p_elv.add_argument(
        "--allow-dpdu-driver",
        action="store_true",
        help=tr("cli.main.allow_unverified_installed_d_pdu_driver_version"),
    )
    p_elv.set_defaults(func=cmd_elv)

    p_rvc = _add("rvc", tr("cli.rvc.command"))
    p_rvc.add_argument(
        "rvc_action", choices=("status", "backup", "dump", "angles", "restore", "clear-fault"), help=tr("cli.rvc.action")
    )
    p_rvc.add_argument("--port", help=tr("cli.main.can_adapter_port"))
    p_rvc.add_argument("--interface", choices=iface_choices, default="slcan")
    p_rvc.add_argument("--via-gateway", action="store_true", help=tr("cli.rvc.via_gateway"))
    p_rvc.add_argument(
        "--gateway-channel", type=int, choices=(0, 1, 2, 4, 5), default=4, help=tr("cli.rvc.gateway_channel")
    )
    for angle in ("alpha", "beta", "gamma"):
        p_rvc.add_argument(f"--{angle}", type=float, help=tr("cli.rvc.angle"))
    p_rvc.add_argument("--model", choices=("arteon", "kodiaq", "passat", "superb", "tiguan"), help=tr("cli.rvc.model"))
    p_rvc.add_argument("--height", type=float, help=tr("cli.rvc.height"))
    p_rvc.add_argument("-i", "--input", help=tr("cli.rvc.input"))
    p_rvc.add_argument("--clear-fault", action="store_true", help=tr("cli.rvc.clear_fault"))
    p_rvc.add_argument("-y", "--yes", action="store_true", help=tr("cli.rvc.confirm"))
    p_rvc.add_argument("--output-dir", help=tr("cli.main.base_session_output_directory"))
    p_rvc.add_argument(
        "--allow-dpdu-driver",
        action="store_true",
        help=tr("cli.main.allow_unverified_installed_d_pdu_driver_version"),
    )
    p_rvc.set_defaults(func=cmd_rvc)

    return ap


def main(argv: list[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if raw_argv and raw_argv[0] not in ("gui", "wizard"):
        for name in ("stdin", "stdout", "stderr"):  # None in a windowed build (no console): run the command all the same
            stream = getattr(sys, name, None)
            if stream is None:
                setattr(sys, name, open(os.devnull, "r" if name == "stdin" else "w", encoding="utf-8"))
            elif name in ("stdout", "stderr") and hasattr(stream, "reconfigure"):
                enc = (getattr(stream, "encoding", "") or "").lower().replace("-", "")
                if enc != "utf8":
                    with contextlib.suppress(OSError, ValueError):
                        stream.reconfigure(encoding="utf-8", errors="replace")

    early_lang = detect_early_cli_lang(raw_argv)
    if early_lang:
        set_lang(early_lang)

    ap = build_arg_parser()
    args = ap.parse_args(raw_argv)
    if getattr(args, "lang", None):
        set_lang(args.lang)

    if args.cmd is None or args.cmd in ("gui", "wizard"):
        return cmd_gui(args)
    with session_log.session_scope(mode="cli", command=str(args.cmd), argv=raw_argv) as sess:
        if getattr(args, "interface", None) or getattr(args, "port", None):
            session_log.record_adapter(
                interface=str(getattr(args, "interface", "") or ""),
                port=str(getattr(args, "port", "") or ""),
                out_dir=str(getattr(args, "output_dir", "") or ""),
            )
        try:
            err_color = (not getattr(args, "no_color", False)) and sys.stderr.isatty() and ("NO_COLOR" not in os.environ)
            print(format_startup_banner(Style(err_color)), file=sys.stderr)
            rc = args.func(args)
            if sess is not None and rc != 0:
                sess.set_exit_reason(f"exit:{rc}")
            session_log.record_event("CLI", f"Command '{args.cmd}' exited with code {rc}")
            return rc
        except (ValueError, RuntimeError, OSError) as exc:
            session_log.record_exception("cli", type(exc), exc, exc.__traceback__)
            if sess is not None:
                sess.set_exit_reason(f"error:{type(exc).__name__}")
            print(f"\n✗ {tr("common.error")}: {exc}", file=sys.stderr)
            print(_issue_hint(), file=sys.stderr)
            return 1
        except Exception as exc:  # noqa: BLE001 - an unexpected error: keep the traceback, point at the issue tracker
            session_log.record_exception("cli", type(exc), exc, exc.__traceback__)
            if sess is not None:
                sess.set_exit_reason(f"error:{type(exc).__name__}")
            traceback.print_exc()
            print(_issue_hint(), file=sys.stderr)
            return 1


def _issue_hint() -> str:
    from contitool.report import ISSUES_PAGE

    return tr("cli.main.if_cause_unclear_open_issue_github_issues", issues_page=ISSUES_PAGE)


if __name__ == "__main__":
    sys.exit(main())
