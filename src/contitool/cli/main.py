"""Main entry point & localized CLI commands for ContiTool."""

from __future__ import annotations

import argparse
import contextlib
import inspect
import os
from pathlib import Path
import re
import shutil
import sys
import traceback
from typing import Any

from contitool import __version__
from contitool.can import (
    FPKE_DEFAULT_FRAME_DELAY,
    FPKE_NATIVE_INTERFACES,
    FPKE_PROFILES,
    SUPPORTED_CAN_INTERFACES,
    can_backup,
    can_bcm_adapt_ffb,
    can_bcm_adapt_ffb_from_cluster,
    can_bcm_read_gfa,
    can_bcm_read_keys,
    can_bcm_status,
    can_bcm_write_keys,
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
    can_mrr_read_keys,
    can_mrr_read_memory,
    can_mrr_reset_cp_counter,
    can_mrr_restore_cp_stock,
    can_mrr_restore_swap_stock,
    can_mrr_status,
    can_mrr_swap_status,
    can_mrr_write_keys,
    can_ars4b_flash_app,
    can_ars4b_read_app,
    can_ars4b_read_keys,
    can_ars4b_read_memory,
    can_ars4b_read_patch_flash,
    can_ars4b_status,
    can_ars4b_write_keys,    can_elv_adapt,
    can_elv_check_bootloader,
    can_elv_clear_dtc,
    can_elv_read_dflash,
    can_elv_read_dflash_spc,
    can_elv_read_idp,
    can_elv_reset_idac,
    can_elv_status,
    can_elv_virginize,
    can_read_eeprom,
    can_read_memory,
    can_read_opbt,
    can_scan_bus,
    can_turnkey_read_patch_flash,
    can_upload_zdc_datasets,
    can_verify,
    can_write_cflash,
    can_write_dflash,
    can_write_uflash,
    default_session_dir,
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
    format_guide_text,
    format_opbt_report,
    format_startup_banner,
    format_uflash_report,
)
from contitool.core import (
    DEFAULT_CAVE_VADDR,
    FpaDataset,
    GATEWAY_SWAP_SLOT_ORDER,
    STOCK_FBL_MODULUS,
    STOCK_SWAP_MODULUS,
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
    compare_fpke_immo_passports,
    extract_fpke_immo_passport,
    extract_kombi_immo_passport,
    format_fpke_immo_comparison,
    format_fpke_report,
    format_fpke_transfer_plan,
    format_kombi_report,
    format_kombi_transfer_plan,
    plan_fpke_a_to_b_transfer,
    plan_kombi_a_to_b_transfer,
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
    discover_hw_identity,
    ELV_SPC_DFLASH_SIZE,
    elv_is_dflash_bytes,
    elv_is_spc_dflash_bytes,
    elv_spc_analyze_dflash,
    erase_zdc_block,
    export_zdc_block,
    generate_rsa1024_e3_keypair,
    import_zdc_block,
    inject_bem_preset,
    mrr_apply_cp_disable_patch,
    mrr_apply_swap_patch,
    mrr_inspect_cflash_cp_state,
    mrr_inspect_cflash_swap_state,
    mrr_parse_dflash_fee,
    mrr_read_frf,
    elv_adapt_dflash,
    elv_extract_cluster_material,
    elv_extract_seed10_from_pflash,
    elv_parse_dflash,
    elv_virginize_dflash,
    inject_mke_preset,
    inject_ssa_preset,
    load_rsa1024_key_material,
    parameterize_dflash_for_fecs,
    parse_fec_code,
    parse_fec_list,
    parse_hex_key,
    parse_mke_block,
    parse_slot_list,
    parse_slot_selector,
    parse_ssa_block,
    parse_zdc_passport,
    replace_bem_slot_from_rom,
    save_rsa1024_keypair_bundle,
    sign_fbl_odx_application,
    write_dflash_slots,
)
from contitool.core import dtc
from contitool.i18n import detect_early_cli_lang, normalize_lang_code, set_lang, tr


def _cli_lang_type(val: str) -> str:
    norm = normalize_lang_code(val)
    if not norm:
        raise argparse.ArgumentTypeError("Use 'ru' or 'en'")
    return norm


def _out_style(args: argparse.Namespace) -> Style:
    enabled = (not getattr(args, "no_color", False)) and sys.stdout.isatty() and ("NO_COLOR" not in os.environ)
    return Style(enabled)


def _make_cli_display(args: argparse.Namespace) -> CliProgressDisplay:
    color = False if getattr(args, "no_color", False) else None
    return CliProgressDisplay(sys.stderr, color=color)


def _u32_timestamp(ts: int | None) -> int | None:
    """An FSC holds the time in 32 bits: refuse what would be cut to fit."""
    if ts is not None and not 0 <= ts <= 0xFFFFFFFF:
        raise ValueError(tr(f"--timestamp вне диапазона 0..0xFFFFFFFF: {ts}", f"--timestamp out of range 0..0xFFFFFFFF: {ts}"))
    return ts


def _parse_u8_hex(val: str) -> int:
    """Parse one hex byte (`80`, `01`, `6F`, or `0x80`), rejecting values outside `0x00..0xFF`."""
    s = str(val).strip()
    if not s:
        raise argparse.ArgumentTypeError(
            tr("Ожидается байт в hex (00..FF), получена пустая строка", "Expected hex byte (00..FF), got empty string")
        )
    if s.lower().startswith("0x"):
        body = s[2:]
    elif s.startswith(("+", "-")):
        raise argparse.ArgumentTypeError(
            tr(f"Недопустимое значение байта в hex: {val!r} (ожидается 00..FF)", f"Invalid hex byte value: {val!r} (expected 00..FF)")
        )
    else:
        body = s
    if not body or not all(c in "0123456789abcdefABCDEF" for c in body):
        raise argparse.ArgumentTypeError(
            tr(f"Недопустимое значение байта в hex: {val!r} (ожидается 00..FF)", f"Invalid hex byte value: {val!r} (expected 00..FF)")
        )
    parsed = int(body, 16)
    if not (0 <= parsed <= 0xFF):
        raise argparse.ArgumentTypeError(
            tr(f"Байт вне диапазона 0x00..0xFF: {val!r}", f"Byte value out of range 0x00..0xFF: {val!r}")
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
            tr(
                f"Не найден основной файл Dflash.bin в сессии для копирования в {out_file}",
                f"Primary Dflash.bin artifact not found in session to copy to {out_file}",
            )
        )
    if src.resolve() != out_file.resolve():
        shutil.copy2(src, out_file)


def _load_cluster_immo_passport(
    path: Path,
    cflash: bytes | None = None,
    *,
    default_family: str = "fpke",
) -> dict[str, Any]:
    """Load an Immo passport from a `.json` file or auto-detected Kombi/FPK_E DataFlash dump."""
    import json

    from contitool.core.fpke import is_fpke_dflash
    from contitool.core.kombi import is_kombi_dflash

    if path.suffix.lower() == ".json":
        obj = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(obj, dict) or "immo" not in obj:
            raise ValueError(
                tr(
                    f"Файл {path.name} не является Immo-паспортом JSON (отсутствует ключ 'immo').",
                    f"File {path.name} is not an Immo passport JSON (missing 'immo' key).",
                )
            )
        return obj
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
            tr(
                "Донор A не персонализирован (CS пустой: FF×16).",
                "Donor A is not personalized (CS is empty FF*16).",
            )
        )
    if im_a.get("vin_state") != "present":
        warnings.append(
            tr(
                f"Состояние VIN Донора A: {im_a.get('vin_state')}.",
                f"Donor A VIN state is {im_a.get('vin_state')}.",
            )
        )
    if s0_s1_a.get("state") != "present":
        warnings.append(
            tr(
                "Слоты S0/S1 (0x69) Донора A пусты (норма для режима 1): не вызывайте UDS 02F7 с заглушкой/FF S0/S1.",
                "Donor A S0/S1 (0x69) is empty (normal in mode 1): do not invoke UDS 02F7 with stub/FF S0/S1.",
            )
        )
    if donor.get("platform") and recipient.get("platform") and donor.get("platform") != recipient.get("platform"):
        warnings.append(
            tr(
                f"Межплатформенный перенос ({donor.get('platform')} → {recipient.get('platform')}): "
                "переносятся только семантические поля WFS5/CP/пробега.",
                f"Cross-platform transfer ({donor.get('platform')} → {recipient.get('platform')}): "
                "only semantic WFS5/CP/odometer fields are mapped.",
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
            tr(
                "Укажите хотя бы один дамп: --cflash, --dflash, --uflash, --eeprom или --opbt",
                "Provide at least one dump path: --cflash, --dflash, --uflash, --eeprom, or --opbt",
            )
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
                tr(
                    "Укажите одновременно --bank и --key (либо используйте --set БАНК=КЛЮЧ)",
                    "Provide both --bank and --key (or use --set BANK=KEY)",
                )
            )
        pairs.append((bank, key))
    for item in set_pairs or []:
        if "=" not in item:
            raise ValueError(tr(f"Неверный формат --set '{item}', ожидается БАНК=КЛЮЧ", f"Invalid --set '{item}', expected BANK=KEY"))
        b_tok, k_tok = item.split("=", 1)
        pairs.append((b_tok, k_tok))
    if not pairs:
        raise ValueError(tr("Не указан ни один банк и ключ для записи", "No target bank & key provided"))

    updates: list[tuple[SlotSpec, bytes]] = []
    for b_tok, k_tok in pairs:
        spec = parse_slot_selector(b_tok, allow_master=force_master)
        key_bytes = parse_hex_key(k_tok)
        for sev, msg in check_key_warnings(key_bytes):
            if sev == "STOP" and not allow_suspicious:
                raise ValueError(
                    f"{msg}\n"
                    + tr(
                        "(Для принудительной записи добавьте --allow-suspicious-key)",
                        "(Pass --allow-suspicious-key to override)",
                    )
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
        raise ValueError(tr("Укажите --cflash-in и/или --uflash-in", "Specify --cflash-in and/or --uflash-in"))
    if args.cflash_in and not args.cflash_out:
        raise ValueError(tr("Для --cflash-in обязательно укажите --cflash-out", "--cflash-out is required with --cflash-in"))
    if args.uflash_in and not args.uflash_out:
        raise ValueError(tr("Для --uflash-in обязательно укажите --uflash-out", "--uflash-out is required with --uflash-in"))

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
        raise ValueError(tr(f"Без {option} эти параметры ничего не меняют: {names}",
                            f"Without {option} these options do nothing: {names}"))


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
                tr(
                    "В текущем DataFlash нет валидных датасетов ZDC — список поддерживаемых FeC пуст (укажите --fec явно)",
                    "No valid ZDC datasets found in current DataFlash — supported FeC list is empty (pass --fec explicitly)",
                )
            )
        raise ValueError(
            tr(
                "Укажите --fec / --all-supported / --all-gateway и/или --disable / --replace",
                "Specify --fec / --all-supported / --all-gateway and/or --disable / --replace",
            )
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
    print(tr(f"  Активные FeC ({len(summary['active_fecs'])}): {active_hex}", f"  Active FeCs ({len(summary['active_fecs'])}): {active_hex}"))
    return 0


def cmd_parameterize(args: argparse.Namespace) -> int:
    if getattr(args, "fpa_schema", None) is not None:
        raise ValueError(
            tr(
                "Флаг --fpa-schema игнорируется и больше не поддерживается: встроенные пресеты FPA всегда сохраняют "
                "собственный тег датасета (PC00/NC00).",
                "--fpa-schema is ignored and no longer supported: built-in FPA presets always keep their own "
                "dataset tag (PC00/NC00).",
            )
        )
    if getattr(args, "mfl_long_press", False) or getattr(args, "mfl_hold_ms", None) is not None:
        raise ValueError(
            tr(
                "Удержание одной кнопки руля (--mfl-long-press / --mfl-hold-ms) не поддерживается прошивкой шлюза "
                "J533 (FUN_c0864 сбрасывает таймер S018 на пустых 20 мс тактах очереди MFL_01). Обычные кнопки руля "
                "работают по одиночному нажатию (--mfl-key); для сенсорной кнопки R используйте --mfl-key 0x71 или "
                "--mfl-key 0x70 --mfl-second-key 0x71 --mfl-second-ring 6.",
                "Single-button MFL hold (--mfl-long-press / --mfl-hold-ms) is not supported by J533 firmware "
                "(FUN_c0864 resets the S018 timer on empty 20 ms MFL_01 queue ticks). Standard wheel buttons trigger "
                "on press (--mfl-key); for capacitive R buttons use --mfl-key 0x71 or --mfl-key 0x70 "
                "--mfl-second-key 0x71 --mfl-second-ring 6.",
            )
        )
    if not args.button_mode:
        _only_with("--button-mode", [o for o, v in (
            ("--mfl-key", args.mfl_key), ("--mfl-second-key", args.mfl_second_key),
            ("--mfl-second-ring", args.mfl_second_ring),
            ("--console-ring", args.console_ring), ("--mfl-ring", args.mfl_ring)) if v is not None])
    if (args.mfl_second_key is None) != (args.mfl_second_ring is None):
        raise ValueError(
            tr(
                "Укажите одновременно --mfl-second-key и --mfl-second-ring (например --mfl-second-key 0x71 --mfl-second-ring 6).",
                "Specify --mfl-second-key and --mfl-second-ring together (e.g. --mfl-second-key 0x71 --mfl-second-ring 6).",
            )
        )
    for opt, kmh in (("--mke-speed-on", args.mke_speed_on), ("--mke-speed-off-high", args.mke_speed_off_high)):
        if kmh is not None and not 0 <= kmh <= 255:
            raise ValueError(tr(f"{opt}: допустимо 0..255 км/ч, указано {kmh}", f"{opt}: allowed 0..255 km/h, given {kmh}"))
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
        print(tr(f"✓ ZDC #{idx} экспортирован -> {dest}", f"✓ Exported ZDC #{idx} -> {dest}"))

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
            raise ValueError(tr("Укажите выходной файл -o / --output", "Provide -o / --output for modified DataFlash"))
        out_p = clean_user_path(args.output)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_bytes(out_df)
        print(tr(f"✓ DataFlash параметрирован -> {out_p}", f"✓ Parameterized DataFlash -> {out_p}"))
    elif not args.export_block:
        raise ValueError(
            tr(
                "Не указано ни одной операции параметризации или экспорта (см. contitool parameterize --help)",
                "No parameterization or export options specified (see contitool parameterize --help)",
            )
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
        raise ValueError(tr("Укажите --cflash-in и/или --dflash-in", "Provide --cflash-in and/or --dflash-in"))
    if args.cflash_in and not args.cflash_out:
        raise ValueError(tr("Укажите --cflash-out", "Provide --cflash-out"))
    if args.dflash_in and not args.dflash_out:
        raise ValueError(tr("Укажите --dflash-out", "Provide --dflash-out"))
    if args.dflash_in and args.target == "fbl":
        raise ValueError(tr(
            "--dflash-in: в DataFlash хранится только ключ SWaP, с --target fbl менять там нечего. "
            "Уберите --dflash-in или укажите --target swap / both",
            "--dflash-in: DataFlash holds only the SWaP key, with --target fbl there is nothing to change there. "
            "Leave out --dflash-in or use --target swap / both",
        ))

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
            tr(
                "Укажите --key, --generate-key или --restore-stock",
                "Specify --key, --generate-key, or --restore-stock",
            )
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
            tr(
                "Для подписи нужен приватный ключ RSA-1024 (.json или .private.pem с экспонентой d)!",
                "Signing requires a private RSA-1024 key (.json or .private.pem containing private exponent d)!",
            )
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
            tr(
                "Укажите 5-байтный --vcrn (10 hex-символов) или передайте --dflash для авточтения VCRN!",
                "Provide 5-byte --vcrn (10 hex chars) or pass --dflash to auto-extract VCRN!",
            )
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
            tr(
                "Для подписи ODX нужен приватный ключ RSA-1024 (.json или .private.pem)!",
                "ODX signing requires a private RSA-1024 key (.json or .private.pem)!",
            )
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
        "active": tr("Активные — неисправность есть сейчас", "Active — failing now"),
        "stored": tr("Сохранённые — неисправность была", "Stored — failed earlier"),
    }
    for key in ("active", "stored"):
        if not groups[key]:
            continue
        print(f"\n{titles[key]} ({len(groups[key])}):")
        for code, st in groups[key]:
            display, text = dtc.describe(code)
            print(f"  {display or '-':<8} {code:06X}  {text}  [{dtc.status_text(st)}]")
    if not groups["active"] and not groups["stored"]:
        print(tr("Неисправностей нет.", "No faults."))
    if groups["untested"]:
        print(
            tr(
                f"Ещё {len(groups['untested'])} проверок блок не выполнял после стирания ошибок — результата у них нет, "
                "это не неисправности.",
                f"{len(groups['untested'])} more checks have not run since codes were cleared — they have no result, "
                "these are not faults.",
            )
        )


def cmd_can(args: argparse.Namespace) -> int:
    action = args.can_action
    if action == "ports":
        from contitool.can import dpdu

        ports = discover_serial_ports()
        passthru = discover_j2534()
        pdu_apis = dpdu.discover_dpdu()
        if not ports and not passthru and not pdu_apis:
            print(tr("Адаптеры не обнаружены (USB/COM порты и J2534).", "No adapters detected (USB/COM ports and J2534)."))
            return 0
        for p in ports:
            tag = "★ CAN" if p.is_likely_can else "  USB"
            print(f"{tag}  {p.device:<36}  {p.description}")
        for d in passthru:
            note = "" if d.usable else tr(f"  [драйвер {d.bits}-бит — не подходит]", f"  [{d.bits}-bit driver — not usable]")
            print(f"J2534  {d.name:<36}  {d.dll}{note}")
        if passthru:
            print(tr('J2534: --interface j2534 --port "<имя>"', 'J2534: --interface j2534 --port "<name>"'))
        for api in pdu_apis:
            note = "" if dpdu.driver_supported(api["version"]) else tr(
                "  [30+: нестабилен — нужен --allow-dpdu-driver]", "  [30+: unstable — needs --allow-dpdu-driver]",
            ) if dpdu.driver_unstable(api["version"]) else tr(
                "  [версия не проверена — нужен --allow-dpdu-driver]", "  [unverified version — needs --allow-dpdu-driver]")
            print(f"D-PDU  {api['name']:<36}  {api['version'] or '?'}{note}")
        return 0

    if not args.port and args.interface not in ("j2534", "dpdu"):  # these pick the installed driver themselves
        raise ValueError(
            tr(
                "Укажите порт адаптера через --port (список портов: contitool can ports)",
                "Specify adapter port via --port (list available ports with: contitool can ports)",
            )
        )

    _apply_allow_dpdu_driver(args)

    write_actions = ("write-uflash", "write-dflash", "write-cflash", "turnkey", "zdc-upload")
    if action in write_actions and not args.yes:
        raise ValueError(
            tr(
                f"Операция '{action}' стирает и перепрошивает память шлюза. Убедитесь, что включён CAN-терминатор (или стоит резистор 120 Ом) "
                "и стабильного питания +12 В, затем добавьте флаг --yes.",
                f"Operation '{action}' erases and programs gateway flash. Confirm CAN termination is on (or a 120 Ohm resistor is fitted) "
                "and stable +12V bench power, then pass --yes.",
            )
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
                    f"\n✓ Топология шины CAN: {scan_res.topology} (найдено блоков: {len(scan_res.ecus)})",
                    f"\n✓ CAN bus topology: {scan_res.topology} ({len(scan_res.ecus)} ECU(s) discovered)",
                )
            )
            for ecu in scan_res.ecus:
                route = (
                    tr(f"через шлюз J533 ({ecu.bus_label})", f"via J533 gateway ({ecu.bus_label})")
                    if ecu.via_gateway
                    else tr("прямой CAN", "direct CAN")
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
            print(tr("Блок на связи:", "ECU found:"))
            for item in ident["ident"]:
                print(f"  {tr(item['label_ru'], item['label_en']):<22} {item['value']}")
            if not args.yes and sys.stdin.isatty():
                answer = input(tr("Продолжить чтение памяти? [y/N] ", "Read the ECU memory? [y/N] ")).strip().lower()
                if answer not in ("y", "yes", "д", "да"):
                    print(tr("Отменено.", "Cancelled."))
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
                    tr(
                        "Для read-mem укажите --address 0x... и --length ЧИСЛО_БАЙТ",
                        "read-mem requires --address 0x... and --length BYTE_COUNT",
                    )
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
            print(tr(f"✓ Дамп памяти ({res['bytes']:,} Б) -> {out_bin} | Сессия: {res['session_dir']}",
                     f"✓ Memory dump ({res['bytes']:,} B) -> {out_bin} | Session: {res['session_dir']}"))
        elif action == "health":
            session_dir = _make_session_dir()
            res = can_health_check(
                args.port,
                interface=args.interface,
                session_dir=session_dir,
                clear_dtc=args.clear_dtc,
                reporter=rep,
            )
            print(tr(f"✓ Шлюз на связи | Сессия: {res['session_dir']}", f"✓ Gateway online | Session: {res['session_dir']}"))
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
                    tr(
                        "Для write-dflash укажите -i / --input ПУТЬ_К_DFLASH.bin",
                        "write-dflash requires -i / --input PATH_TO_DFLASH.bin",
                    )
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
        elif action == "write-cflash":
            if not args.input:
                raise ValueError(tr("Для write-cflash укажите -i / --input ПУТЬ_К_CFLASH.bin", "write-cflash requires -i / --input PATH_TO_CFLASH.bin"))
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
                    tr(
                        "Для zdc-upload укажите -i / --input ПУТЬ_К_DFLASH.bin",
                        "zdc-upload requires -i / --input PATH_TO_DFLASH.bin",
                    )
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
            print(tr(f"✓ Загружено блоков ZDC: {len(res['uploaded_blocks'])} | Сессия: {res.get('session_dir', session_dir)}",
                     f"✓ ZDC blocks uploaded ({len(res['uploaded_blocks'])}) | Session: {res.get('session_dir', session_dir)}"))
        elif action == "learn-mfl":
            res = can_learn_mfl_button(args.port, interface=args.interface, reporter=rep)
            if res.get("captured") and res.get("keycode"):
                print(f"✓ MFL_Tastencode = 0x{int(res['keycode']):02X} ({tr(res.get('label_ru', ''), res.get('label_en', ''))})")
            elif res.get("gra_button_detected"):
                print(tr("⚠ Нажата кнопка круиз-контроля GRA_Neu / Travel Assist (нет MFL_Tastencode)",
                         "⚠ GRA_Neu cruise/Travel Assist key detected (no MFL_Tastencode)"))
            else:
                print(tr("⚠ За время ожидания нажатие кнопки руля не обнаружено", "⚠ No MFL button press detected within timeout"))
    finally:
        disp.finish()
    return 0


def cmd_canhacker(args: argparse.Namespace) -> int:
    """Adapter-only tooling for CAN Hacker 3.x: identity and the built-in 120 Ω terminator."""
    from contitool.can import canhacker

    if not args.port:
        raise ValueError(
            tr(
                "Укажите порт CAN Hacker через --port (например COM7).",
                "Specify the CAN Hacker port via --port (e.g. COM7).",
            )
        )
    canhacker.load_defaults()
    channel_no = int(args.channel if args.channel is not None else canhacker.default_channel)
    with canhacker.CanHackerBus(args.port, channel_no=channel_no, open_channel=False) as bus:
        info = bus.device_info()
        if args.canhacker_action == "info":
            print(tr("CAN Hacker", "CAN Hacker"))
            print(f"  {tr('Аппаратура', 'Hardware')}: {info.get('hardware') or '—'}")
            print(f"  {tr('Прошивка', 'Firmware')}: {info.get('firmware') or '—'}")
            print(f"  {tr('Серийный', 'Serial')}: {info.get('serial') or '—'}")
            print(f"  {tr('Каналы', 'Channels')}: {info.get('channels') or '—'}")
            feats = info.get("channel_features") or {}
            for ch in sorted(feats):
                names = ", ".join(feats[ch]) or tr("без особенностей", "none")
                print(f"  {tr('канал', 'channel')} {ch}: {names}")
            return 0

        feats = info.get("channel_features") or {}
        supported = "TERMINATOR" in feats.get(channel_no, [])
        if not args.on and not args.off:
            print(tr("Встроенный терминатор 120 Ом по каналам:", "Built-in 120 Ω terminator per channel:"))
            for ch in sorted(feats):
                print(f"  {tr('канал', 'channel')} {ch}: "
                      + (tr("терминатор 120 Ом", "120 Ω terminator") if "TERMINATOR" in feats[ch]
                         else tr("без терминатора", "no terminator")))
            return 0
        if not supported:
            raise ValueError(tr(
                f"Канал {channel_no} не поддерживает встроенный терминатор 120 Ом.",
                f"Channel {channel_no} has no built-in 120 Ω terminator.",
            ))
        enabled = bool(args.on)
        bus.set_terminator(channel_no, enabled)
        # Keep the running process consistent: later links open with the same terminator/channel.
        canhacker.default_terminator = enabled
        canhacker.default_channel = channel_no
        canhacker.save_defaults()
        print(tr(
            f"Канал {channel_no}: терминатор 120 Ом {'ВКЛЮЧЕН' if enabled else 'ВЫКЛЮЧЕН'}",
            f"Channel {channel_no}: 120 Ω terminator {'ON' if enabled else 'OFF'}",
        ))
        if enabled:
            print(tr(
                "Внимание: на шине автомобиля терминатор должен быть ВЫКЛЮЧЕН — включайте только на стенде.",
                "Note: on a vehicle bus the terminator must be OFF — enable it only on the bench.",
            ))
        return 0


def cmd_fpke(args: argparse.Namespace) -> int:
    action = args.fpke_action
    if action == "check":
        verify_fpke_self_tests()
        print(tr("✓ Все самопроверки модуля FPK_E (SW 83A / 1703 / 1711) пройдены успешно.", "✓ All FPK_E (SW 83A / 1703 / 1711) self-tests passed."))
        return 0

    if action == "inspect":
        if not args.dflash and not args.extra:
            raise ValueError(
                tr(
                    "Для fpke inspect укажите --dflash ПУТЬ_К_DFLASH.bin и/или --extra ПУТЬ_К_EXTRA.bin",
                    "fpke inspect requires --dflash PATH_TO_DFLASH.bin and/or --extra PATH_TO_EXTRA.bin",
                )
            )
        cf_bytes = clean_user_path(args.cflash).read_bytes() if args.cflash else None
        df_info = analyze_fpke_dflash(clean_user_path(args.dflash).read_bytes(), cf_bytes) if args.dflash else None
        ex_info = analyze_fpke_extra_area(clean_user_path(args.extra).read_bytes()) if args.extra else None
        print(format_fpke_report(dflash_info=df_info, extra_info=ex_info))
        return 0

    if action == "export-immo":
        import json

        if not args.dflash:
            raise ValueError(tr("Для fpke export-immo укажите --dflash ПУТЬ_К_DFLASH.bin", "fpke export-immo requires --dflash PATH_TO_DFLASH.bin"))
        cf_bytes = clean_user_path(args.cflash).read_bytes() if args.cflash else None
        passport = extract_fpke_immo_passport(clean_user_path(args.dflash).read_bytes(), cf_bytes)
        payload = json.dumps(passport, ensure_ascii=False, indent=2) + "\n"
        if args.output:
            out_p = clean_user_path(args.output)
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_text(payload, encoding="utf-8")
            print(tr(f"✓ Immo-паспорт сохранён: {out_p}", f"✓ Immo passport saved: {out_p}"))
        else:
            print(payload, end="")
        return 0

    if action == "compare-immo":
        import json

        if not args.dflash or not args.dflash_b:
            raise ValueError(
                tr(
                    "Для fpke compare-immo укажите --dflash ПУТЬ_A и --dflash-b ПУТЬ_B",
                    "fpke compare-immo requires --dflash PATH_A and --dflash-b PATH_B",
                )
            )
        p_a = clean_user_path(args.dflash)
        p_b = clean_user_path(args.dflash_b)
        cf_a = clean_user_path(args.cflash).read_bytes() if args.cflash else None
        cf_b = clean_user_path(args.cflash_b).read_bytes() if args.cflash_b else None
        pass_a = json.loads(p_a.read_text(encoding="utf-8")) if p_a.suffix.lower() == ".json" else extract_fpke_immo_passport(p_a.read_bytes(), cf_a)
        pass_b = json.loads(p_b.read_text(encoding="utf-8")) if p_b.suffix.lower() == ".json" else extract_fpke_immo_passport(p_b.read_bytes(), cf_b)
        cmp_res = compare_fpke_immo_passports(pass_a, pass_b)
        print(format_fpke_immo_comparison(cmp_res, pass_a, pass_b))
        return 0 if cmp_res["semantic_match"] else 2

    if action == "plan-transfer":
        import json

        from contitool.core.kombi import is_kombi_dflash

        if not args.dflash or not args.dflash_b:
            raise ValueError(
                tr(
                    "Для fpke plan-transfer укажите --dflash ДОНОР_A.bin и --dflash-b РЕЦИПИЕНТ_B.bin",
                    "fpke plan-transfer requires --dflash DONOR_A.bin and --dflash-b RECIPIENT_B.bin",
                )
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
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_text(json.dumps(plan, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            print(tr(f"\n✓ План переноса сохранён: {out_p}", f"\n✓ Transfer plan saved: {out_p}"))
        return 0

    via_gw = bool(getattr(args, "via_gateway", False))
    allowed_ifaces = (*FPKE_NATIVE_INTERFACES, "dpdu") if via_gw else FPKE_NATIVE_INTERFACES
    if args.interface not in allowed_ifaces:
        if args.interface == "dpdu":
            raise ValueError(
                tr(
                    "Интерфейс «dpdu» (VAS 6154 / VNCI) для приборной панели FPK_E поддерживается только с флагом --via-gateway.",
                    "Interface “dpdu” (VAS 6154 / VNCI) for FPK_E is only supported together with --via-gateway.",
                )
            )
        raise ValueError(
            tr(
                f"Приборная панель FPK_E поддерживает только нативные CAN-адаптеры ({', '.join(FPKE_NATIVE_INTERFACES)}) "
                f"или «dpdu» с --via-gateway. Интерфейс «{args.interface}» не поддерживается.",
                f"FPK_E instrument cluster only supports native CAN adapters ({', '.join(FPKE_NATIVE_INTERFACES)}) "
                f"or “dpdu” with --via-gateway. Interface “{args.interface}” is not supported.",
            )
        )
    if not args.port and args.interface != "dpdu":
        raise ValueError(
            tr(
                "Укажите порт нативного CAN-адаптера через --port (список портов: contitool can ports)",
                "Specify native CAN adapter port via --port (list available ports with: contitool can ports)",
            )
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
                    tr(
                        "Для fpke write-dflash укажите --dflash ПУТЬ_К_DFLASH.bin",
                        "fpke write-dflash requires --dflash PATH_TO_DFLASH.bin",
                    )
                )
            if not getattr(args, "yes", False):
                raise ValueError(
                    tr(
                        "Операция 'fpke write-dflash' записывает изменения в DataFlash приборной панели по CAN. "
                        "Убедитесь в стабильном питании +12 В и добавьте флаг --yes.",
                        "Operation 'fpke write-dflash' writes changes to cluster DataFlash over CAN. "
                        "Confirm stable +12V bench power and pass --yes.",
                    )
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
    if action == "inspect":
        if not args.dflash:
            raise ValueError(
                tr(
                    "Для kombi inspect укажите --dflash ПУТЬ_К_DFLASH.bin (или EelLogical.bin)",
                    "kombi inspect requires --dflash PATH_TO_DFLASH.bin (or EelLogical.bin)",
                )
            )
        cf_bytes = clean_user_path(args.cflash).read_bytes() if args.cflash else None
        df_info = analyze_kombi_dflash(clean_user_path(args.dflash).read_bytes(), cf_bytes)
        print(format_kombi_report(dflash_info=df_info))
        return 0

    if action == "export-immo":
        if not args.dflash:
            raise ValueError(tr("Для kombi export-immo укажите --dflash ПУТЬ_К_DFLASH.bin", "kombi export-immo requires --dflash PATH_TO_DFLASH.bin"))
        cf_bytes = clean_user_path(args.cflash).read_bytes() if args.cflash else None
        passport = extract_kombi_immo_passport(clean_user_path(args.dflash).read_bytes(), cf_bytes)
        payload = json.dumps(passport, ensure_ascii=False, indent=2) + "\n"
        if args.output:
            out_p = clean_user_path(args.output)
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_text(payload, encoding="utf-8")
            print(tr(f"✓ Immo-паспорт 17 Kombi сохранён: {out_p}", f"✓ 17 Kombi immo passport saved: {out_p}"))
        else:
            print(payload, end="")
        return 0

    if action == "compare-immo":
        if not args.dflash or not args.dflash_b:
            raise ValueError(
                tr(
                    "Для kombi compare-immo укажите --dflash ПУТЬ_A и --dflash-b ПУТЬ_B",
                    "kombi compare-immo requires --dflash PATH_A and --dflash-b PATH_B",
                )
            )
        p_a = clean_user_path(args.dflash)
        p_b = clean_user_path(args.dflash_b)
        cf_a = clean_user_path(args.cflash).read_bytes() if args.cflash else None
        cf_b = clean_user_path(args.cflash_b).read_bytes() if args.cflash_b else None
        pass_a = json.loads(p_a.read_text(encoding="utf-8")) if p_a.suffix.lower() == ".json" else extract_kombi_immo_passport(p_a.read_bytes(), cf_a)
        pass_b = json.loads(p_b.read_text(encoding="utf-8")) if p_b.suffix.lower() == ".json" else extract_kombi_immo_passport(p_b.read_bytes(), cf_b)
        cmp_res = compare_fpke_immo_passports(pass_a, pass_b)
        print(format_fpke_immo_comparison(cmp_res, pass_a, pass_b))
        return 0 if cmp_res["semantic_match"] else 2

    if action == "plan-transfer":
        if not args.dflash or not args.dflash_b:
            raise ValueError(
                tr(
                    "Для kombi plan-transfer укажите --dflash ДОНОР_A.bin и --dflash-b РЕЦИПИЕНТ_B.bin",
                    "kombi plan-transfer requires --dflash DONOR_A.bin and --dflash-b RECIPIENT_B.bin",
                )
            )
        cf_a = clean_user_path(args.cflash).read_bytes() if args.cflash else None
        cf_b = clean_user_path(args.cflash_b).read_bytes() if args.cflash_b else None
        pass_a = _load_cluster_immo_passport(clean_user_path(args.dflash), cf_a, default_family="kombi")
        pass_b = _load_cluster_immo_passport(clean_user_path(args.dflash_b), cf_b, default_family="kombi")
        plan = plan_kombi_a_to_b_transfer(pass_a, pass_b)
        print(format_kombi_transfer_plan(plan))
        if args.output:
            out_p = clean_user_path(args.output)
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_text(json.dumps(plan, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            print(tr(f"\n✓ План переноса сохранён: {out_p}", f"\n✓ Transfer plan saved: {out_p}"))
        return 0

    if not args.port and args.interface not in ("j2534", "dpdu"):
        raise ValueError(
            tr(
                "Укажите порт CAN-адаптера через --port (список портов: contitool can ports)",
                "Specify CAN adapter port via --port (list available ports with: contitool can ports)",
            )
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
                    tr(
                        "Для kombi write-dflash укажите --dflash ПУТЬ_К_DFLASH.bin",
                        "kombi write-dflash requires --dflash PATH_TO_DFLASH.bin",
                    )
                )
            if not getattr(args, "yes", False):
                raise ValueError(
                    tr(
                        "Операция 'kombi write-dflash' записывает блоки EEL DataFlash в приборную панель 17 Kombi по CAN (UDS 0x3D на SL 7). "
                        "Убедитесь в стабильном питании +12 В и добавьте флаг --yes.",
                        "Operation 'kombi write-dflash' writes EEL DataFlash records to the 17 Kombi cluster over CAN (UDS 0x3D at SL 7). "
                        "Confirm stable +12V bench power and pass --yes.",
                    )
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
    if action in ("write-keys", "adapt-ffb") and not bool(getattr(args, "yes", False)):
        raise ValueError(
            tr(
                f"Команда bcm {action} записывает ключи/адаптацию в NvM блока 09 BCM. Для подтверждения добавьте флаг --yes.",
                f"bcm {action} writes keys/adaptation to 09 BCM NvM. Pass --yes to confirm.",
            )
        )
    if action == "write-keys" and not getattr(args, "current_ika", None):
        raise ValueError(
            tr(
                "Для bcm write-keys требуется указать --current-ika.",
                "--current-ika is required for bcm write-keys.",
            )
        )
    if not args.port and args.interface not in ("j2534", "dpdu"):
        raise ValueError(
            tr(
                "Укажите порт CAN-адаптера через --port (список портов: contitool can ports)",
                "Specify CAN adapter port via --port (list available ports with: contitool can ports)",
            )
        )
    # Validate manual adapt-ffb parameters BEFORE touching CAN
    manual_ffb_keys: list[dict[str, object]] = []
    is_cluster_ffb = bool(getattr(args, "from_live_cluster", False) or getattr(args, "cluster_dflash", None))
    if action == "adapt-ffb" and not is_cluster_ffb:
        kc_arg = getattr(args, "kc", None)
        k_ffb_arg = getattr(args, "k_ffb", None)
        if not (kc_arg or k_ffb_arg):
            raise ValueError(
                tr(
                    "Для ручной адаптации bcm adapt-ffb укажите --kc или --k-ffb (либо --cluster-dflash / --from-live-cluster).",
                    "Manual bcm adapt-ffb requires --kc or --k-ffb (or --cluster-dflash / --from-live-cluster).",
                )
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
                tr(
                    "Для ручной адаптации bcm adapt-ffb укажите хотя бы один ключ --key SERIAL[:COUNTER] или флаг --clear-all.",
                    "Manual bcm adapt-ffb requires at least one --key SERIAL[:COUNTER] or --clear-all.",
                )
            )
        for idx, k_spec in enumerate(raw_ffb_keys, start=1):
            parts = str(k_spec).split(":", 1)
            ser_hex = parts[0].strip()
            ser_clean = "".join(ser_hex.split()).replace("0x", "").replace("0X", "")
            if len(ser_clean) != 8 or not all(c in "0123456789abcdefABCDEF" for c in ser_clean):
                raise ValueError(
                    tr(
                        f"Серийный ID ключа #{idx} должен быть 8 hex-символов, получено: {ser_hex!r}",
                        f"FFB key #{idx} serial_id must be 8 hex digits, got {ser_hex!r}",
                    )
                )
            cnt_str = parts[1].strip() if len(parts) > 1 else ""
            if cnt_str:
                cnt_val = int(cnt_str, 16) if cnt_str.lower().startswith("0x") else int(cnt_str, 10)
            else:
                cnt_val = 0
            if not (0 <= cnt_val <= 0xFFFFFFFF):
                raise ValueError(
                    tr(
                        f"Счётчик ключа #{idx} вне диапазона 0..0xFFFFFFFF: {cnt_val}",
                        f"FFB key #{idx} rolling counter out of range 0..0xFFFFFFFF: {cnt_val}",
                    )
                )
            manual_ffb_keys.append(
                {
                    "slot_number": idx,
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
                            tr(
                                "⚠ Параметр --freq игнорируется в режиме --from-live-cluster / --cluster-dflash "
                                "(частота берётся из DID 0x0A65 блока 09 BCM).",
                                "⚠ --freq is ignored with --from-live-cluster / --cluster-dflash "
                                "(frequency is read from 09 BCM DID 0x0A65).",
                            ),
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
                tr(f"Неподдерживаемое действие bcm: {action}", f"Unsupported bcm action: {action}")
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
            tr(
                f"Ожидались 4 варианта групп SWaP Gen 2 (g0,g1,g2,g3), получено: {raw!r}",
                f"Expected 4 Gen 2 SWaP group variants (g0,g1,g2,g3), got: {raw!r}",
            )
        )
    return (int(parts[0], 0), int(parts[1], 0), int(parts[2], 0), int(parts[3], 0))


def cmd_mrr(args: argparse.Namespace) -> int:
    import json

    action = args.mrr_action
    if action == "inspect":
        frf_arg = getattr(args, "frf", None)
        if not args.dflash and not args.cflash and not frf_arg:
            raise ValueError(
                tr(
                    "Для mrr inspect укажите --dflash, --cflash и/или --frf",
                    "mrr inspect requires --dflash, --cflash and/or --frf",
                )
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
                if len(cf_bytes) >= 0xA000:
                    report["ecu_boot_sum_hex"] = mrr_compute_ecu_boot_sum(cf_bytes).hex()
                else:
                    report["ecu_boot_sum_hex"] = None
            else:
                prof_arg = getattr(args, "profile", None)
                report["cflash_cp"] = mrr_inspect_cflash_cp_state(cf_bytes, profile=prof_arg)
                report["cflash_swap"] = mrr_inspect_cflash_swap_state(cf_bytes, profile=prof_arg)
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
                tr(
                    "Для mrr patch-cp укажите --cflash ВХОДНОЙ.bin и -o / --output ВЫХОДНОЙ.bin",
                    "mrr patch-cp requires --cflash INPUT.bin and -o / --output OUTPUT.bin",
                )
            )
        src_p = clean_user_path(args.cflash)
        out_p = clean_user_path(args.output)
        if src_p.resolve() == out_p.resolve():
            raise ValueError(tr("Отказ перезаписывать исходный дамп", "Refusing to overwrite input dump"))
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
                tr(
                    "Для mrr patch-swap укажите --cflash ВХОДНОЙ.bin и -o / --output ВЫХОДНОЙ.bin",
                    "mrr patch-swap requires --cflash INPUT.bin and -o / --output OUTPUT.bin",
                )
            )
        src_p = clean_user_path(args.cflash)
        out_p = clean_user_path(args.output)
        if src_p.resolve() == out_p.resolve():
            raise ValueError(tr("Отказ перезаписывать исходный дамп", "Refusing to overwrite input dump"))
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

    if action in ("cp-off", "cp-restore", "swap-on", "swap-restore", "flash-frf") and not bool(getattr(args, "yes", False)):
        raise ValueError(
            tr(
                f"Команда mrr {action} стирает и перепрошивает Code Flash радара. Для подтверждения добавьте флаг --yes.",
                f"mrr {action} erases and reprograms live Code Flash on the radar. Pass --yes to confirm.",
            )
        )
    if action == "flash-frf" and not getattr(args, "frf", None):
        raise ValueError(
            tr(
                "Для mrr flash-frf укажите путь к файлу через --frf ПУТЬ_К_ФАЙЛУ.frf (или .odx)",
                "mrr flash-frf requires --frf PATH_TO_FILE.frf (or .odx)",
            )
        )
    if action in ("write-keys", "reset-cp-counter") and not bool(getattr(args, "yes", False)):
        raise ValueError(
            tr(
                f"Команда mrr {action} изменяет ключи / состояние CP радара 13 ACC. Для подтверждения добавьте флаг --yes.",
                f"mrr {action} modifies live CP / keys state on the 13 ACC radar. Pass --yes to confirm.",
            )
        )

    if action == "read-mem":
        addr_arg = getattr(args, "address", None)
        len_arg = getattr(args, "length", None)
        if (addr_arg is None) != (len_arg is None):
            raise ValueError(
                tr(
                    "Для произвольного диапазона mrr read-mem укажите оба параметра: --address и --length.",
                    "Custom range for mrr read-mem requires both --address and --length.",
                )
            )
        reg_arg = (getattr(args, "region", "dflash") or "dflash").strip().lower()
        if getattr(args, "output", None) and reg_arg == "all" and addr_arg is None:
            raise ValueError(
                tr(
                    "Флаг -o/--output нельзя использовать вместе с --region all; укажите --output-dir.",
                    "-o/--output cannot be combined with --region all; use --output-dir instead.",
                )
            )

    if not args.port and args.interface not in ("j2534", "dpdu"):
        raise ValueError(
            tr(
                "Укажите порт CAN-адаптера через --port (список портов: contitool can ports)",
                "Specify CAN adapter port via --port (list available ports with: contitool can ports)",
            )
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
                recovery_mode=bool(getattr(args, "recovery", False)),
                interface=args.interface,
                via_gateway=via_gw,
                sw_profile=sw_prof,
                session_dir=s_dir,
                reporter=rep,
            )
        else:
            raise ValueError(
                tr(f"Неподдерживаемое действие mrr: {action}", f"Unsupported mrr action: {action}")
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
            tr(
                f"{flag}: нужен 16-байтный ключ (32 hex-символа)",
                f"{flag}: a 16-byte key (32 hex digits) is required",
            )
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
                tr(
                    "Для ars4b inspect укажите --cflash (образ приложения)",
                    "ars4b inspect requires --cflash (application image)",
                )
            )
        raw_in = clean_user_path(args.cflash).read_bytes()
        app_in = extract_ars4b_odx_app_image(raw_in)["app_image"] if is_ars4b_odx_or_frf_bytes(raw_in) else raw_in
        report = inspect_app_patch(app_in)
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0

    if action == "patch":
        if not args.cflash or not args.output:
            raise ValueError(
                tr(
                    "Для ars4b patch укажите --cflash ВХОДНОЙ.bin/.odx/.frf и -o / --output ВЫХОДНОЙ.bin",
                    "ars4b patch requires --cflash INPUT.bin/.odx/.frf and -o / --output OUTPUT.bin",
                )
            )
        src_p = clean_user_path(args.cflash)
        out_p = clean_user_path(args.output)
        if src_p.resolve() == out_p.resolve():
            raise ValueError(tr("Отказ перезаписывать исходный дамп", "Refusing to overwrite input dump"))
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
            tr(
                f"Команда ars4b {action} меняет ключи или прошивку радара. Для подтверждения добавьте флаг --yes.",
                f"ars4b {action} changes radar keys or firmware. Pass --yes to confirm.",
            )
        )

    if not args.port and args.interface not in ("j2534", "dpdu"):
        raise ValueError(
            tr(
                "Укажите порт CAN-адаптера через --port (список портов: contitool can ports)",
                "Specify CAN adapter port via --port (list available ports with: contitool can ports)",
            )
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
                    tr(
                        "Для произвольного диапазона ars4b read-mem укажите оба параметра: --address и --length.",
                        "Custom range for ars4b read-mem requires both --address and --length.",
                    )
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
                    tr(
                        "Для ars4b read-app укажите --output-dir (чтение приложения должно сохраняться на диск)",
                        "ars4b read-app requires --output-dir (the application dump must be saved to disk)",
                    )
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
                    tr(
                        "Для ars4b auto-patch укажите --output-dir",
                        "ars4b auto-patch requires --output-dir",
                    )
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
                    tr(
                        "Для ars4b write-keys укажите --current-ika (32 hex)",
                        "ars4b write-keys requires --current-ika (32 hex)",
                    )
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
                raise ValueError(tr("Для ars4b flash-app укажите --image", "ars4b flash-app requires --image"))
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
                tr(f"Неподдерживаемое действие ars4b: {action}", f"Unsupported ars4b action: {action}")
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
            tr(
                "Укажите либо --pflash, либо --seed10 (не оба одновременно)",
                "Specify either --pflash or --seed10 (not both)",
            )
        )
    if pflash_arg:
        eff_seed10 = elv_extract_seed10_from_pflash(clean_user_path(pflash_arg).read_bytes())
    elif seed10_arg:
        eff_seed10 = _norm_hex_bytes(seed10_arg, 10, "--seed10")

    # ── Offline DFLASH workflows ──
    if action == "inspect":
        if not args.dflash:
            raise ValueError(tr("Для elv inspect укажите --dflash ПУТЬ_К_ДАМПУ.bin", "elv inspect requires --dflash PATH.bin"))
        df_p = clean_user_path(args.dflash)
        raw_df = df_p.read_bytes()
        force_spc = str(getattr(args, "variant", "auto") or "auto") == "spc560d"
        if not force_spc and elv_is_dflash_bytes(raw_df):
            info = elv_parse_dflash(raw_df, seed10=eff_seed10)
            if not getattr(args, "records", False):
                info = {k: v for k, v in info.items() if k != "records"}
        elif elv_is_spc_dflash_bytes(raw_df, filename=df_p.name) or (force_spc and len(raw_df) == ELV_SPC_DFLASH_SIZE):
            info = elv_spc_analyze_dflash(raw_df)
            if not getattr(args, "records", False):
                info = {k: v for k, v in info.items() if k != "eee_records"}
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
                tr(
                    "Для elv virginize-dflash укажите --dflash ВХОДНОЙ.bin и -o / --output ВЫХОДНОЙ.bin",
                    "elv virginize-dflash requires --dflash INPUT.bin and -o / --output OUTPUT.bin",
                )
            )
        in_p = clean_user_path(args.dflash)
        out_p = clean_user_path(args.output)
        if in_p.resolve() == out_p.resolve():
            raise ValueError(tr("Отказ перезаписывать исходный дамп", "Refusing to overwrite input dump"))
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
                tr(
                    "Для elv adapt-dflash укажите --dflash ВХОДНОЙ.bin и -o / --output ВЫХОДНОЙ.bin",
                    "elv adapt-dflash requires --dflash INPUT.bin and -o / --output OUTPUT.bin",
                )
            )
        in_p = clean_user_path(args.dflash)
        out_p = clean_user_path(args.output)
        if in_p.resolve() == out_p.resolve():
            raise ValueError(tr("Отказ перезаписывать исходный дамп", "Refusing to overwrite input dump"))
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
                    tr(
                        "Контрольная сумма CRC-32 ключа Slot A (K_5) в дампе приборной панели FPK_E не совпадает с EEL 0x68 — "
                        "адаптация дампа ELV отменена во избежание записи повреждённого ключа.",
                        "Slot A (K_5) key in the FPK_E cluster dump failed CRC-32 verification against EEL 0x68 — "
                        "ELV dump adaptation aborted to avoid writing a corrupted key.",
                    )
                )
            vin = vin or mat["vin"]
            k5 = k5 or mat["slot_a_hex"]
            if pc is None:
                pc = mat["power_class"]
            if idac is None and getattr(args, "lock_cluster_idac", False):
                idac = mat["cluster_mac_id"] or None
        if not (vin and k5 and pc is not None):
            raise ValueError(
                tr(
                    "Укажите --cluster-dflash или все три параметра: --vin, --k5 и --power-class",
                    "Specify --cluster-dflash or all three parameters: --vin, --k5, and --power-class",
                )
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

    # ── Online CAN workflows ──

    needs_confirm = (
        action in ("adapt", "virginize", "reset-idac", "clear-dtc")
        or (action == "check-bootloader" and bool(getattr(args, "enter_programming", False)))
        or (
            action == "read-idp"
            and (bool(getattr(args, "reset_idac", False)) or bool(getattr(args, "lock_cluster_idac", False)))
        )
    )
    if needs_confirm and not getattr(args, "yes", False):
        if action == "check-bootloader":
            raise ValueError(
                tr(
                    "Команда elv check-bootloader --enter-programming переводит 2B ELV в загрузчик (10 02) "
                    "и выполняет сброс (11 01). Для подтверждения добавьте флаг --yes.",
                    "elv check-bootloader --enter-programming switches 2B ELV into bootloader mode (10 02) "
                    "and resets it (11 01). Pass --yes to confirm.",
                )
            )
        if action == "read-idp":
            raise ValueError(
                tr(
                    "Команда elv read-idp с флагом --reset-idac / --lock-cluster-idac изменяет привязку IDac "
                    "в блоке 2B ELV. Для подтверждения добавьте флаг --yes.",
                    "elv read-idp with --reset-idac / --lock-cluster-idac modifies cluster IDac pairing "
                    "in the 2B ELV module. Pass --yes to confirm.",
                )
            )
        raise ValueError(
            tr(
                f"Команда elv {action} изменяет данные в блоке 2B ELV. Для подтверждения добавьте флаг --yes.",
                f"elv {action} modifies live state in the 2B ELV module. Pass --yes to confirm.",
            )
        )

    if not args.port and args.interface not in ("j2534", "dpdu"):
        raise ValueError(
            tr(
                "Укажите порт CAN-адаптера через --port (список портов: contitool can ports)",
                "Specify CAN adapter port via --port (list available ports with: contitool can ports)",
            )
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
                    tr(
                        "Контрольная сумма CRC-32 ключа Slot A (K_5) в дампе приборной панели FPK_E не совпадает с EEL 0x68 — "
                        "адаптация ELV отменена во избежание записи повреждённого ключа.",
                        "Slot A (K_5) key in the FPK_E cluster dump failed CRC-32 verification against EEL 0x68 — "
                        "ELV adaptation aborted to avoid writing a corrupted key.",
                    )
                )
            adapt_vin = adapt_vin or adapt_cluster_mat.get("vin") or None
            adapt_k5 = adapt_k5 or adapt_cluster_mat.get("slot_a_hex") or None
            if adapt_pc is None:
                adapt_pc = adapt_cluster_mat.get("power_class")
        if not (adapt_vin and adapt_k5 and adapt_pc is not None):
            raise ValueError(
                tr(
                    "Для elv adapt укажите --cluster-dflash или --vin, --k5 и --power-class",
                    "elv adapt requires --cluster-dflash or --vin, --k5, and --power-class",
                )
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
            s_dir = default_session_dir(base_out, "elv_dflash_spc")
            res = can_elv_read_dflash_spc(
                port,
                out_dir=s_dir,
                variant=str(getattr(args, "variant", "auto") or "auto"),
                interface=args.interface,
                via_gateway=via_gw,
                gateway_bridge=via_gw,
                gateway_channel=gw_ch,
                reporter=rep,
            )
            res = {k: v for k, v in res.items() if k != "dflash_bytes"}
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
        else:
            raise ValueError(tr(f"Неподдерживаемое действие elv: {action}", f"Unsupported elv action: {action}"))
    finally:
        disp.finish()

    out_txt = json.dumps(res, ensure_ascii=False, indent=2)
    print(out_txt)
    if getattr(args, "output", None):
        out_p = clean_user_path(args.output)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(out_txt + "\n", encoding="utf-8")
    return 0


def build_arg_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="contitool",
        description=tr(
            f"ContiTool v{__version__} — Графическая студия и CLI для шлюзов Continental VAG MQB J533 (RH850/F1L)",
            f"ContiTool v{__version__} — Desktop GUI Studio & CLI for Continental VAG MQB Gateway J533 (RH850/F1L)",
        ),
    )
    ap.add_argument("--version", action="version", version=f"ContiTool v{__version__}")
    ap.add_argument("-l", "--lang", type=_cli_lang_type, choices=("ru", "en"), help=tr("Язык: ru / en", "Language: ru / en"))
    ap.add_argument("--no-color", action="store_true", help=tr("Отключить ANSI-цвета", "Disable ANSI colors"))

    sub_common = argparse.ArgumentParser(add_help=False)
    sub_common.add_argument("-l", "--lang", type=_cli_lang_type, choices=("ru", "en"), default=argparse.SUPPRESS)
    sub_common.add_argument("--no-color", action="store_true", default=argparse.SUPPRESS)

    sub = ap.add_subparsers(dest="cmd", required=False)

    def _add(name: str, desc: str) -> argparse.ArgumentParser:
        return sub.add_parser(name, parents=[sub_common], help=desc, description=desc)

    p_gui = _add("gui", tr("Запустить графическую программу ContiTool (по умолчанию без аргументов)", "Launch ContiTool Desktop GUI (default when run without arguments)"))
    p_gui.set_defaults(func=cmd_gui)

    p_wiz = _add("wizard", tr("Псевдоним для запуска графического интерфейса ContiTool", "Alias to launch ContiTool Desktop GUI"))
    p_wiz.set_defaults(func=cmd_gui)

    p_bnk = _add("banks", tr("Показать справочник всех 12 банков CP и адресов DataFlash", "Show reference table of all 12 CP banks & DataFlash offsets"))
    p_bnk.set_defaults(func=cmd_banks)

    p_gde = _add("guide", tr("Показать краткую памятку (программатор 64 КБ, распиновка T20, ключи IKA)", "Show bench reference guide (64 KB programmer rule, T20 pinout, IKA keys)"))
    p_gde.set_defaults(func=cmd_guide)

    p_ins = _add("inspect", tr("Проверить дампы CodeFlash, DataFlash, Uflash, внешней EEPROM M95640 и/или OPBT", "Inspect CodeFlash, DataFlash, Uflash, external M95640 EEPROM, and/or OPBT dumps"))
    p_ins.add_argument("--cflash", help=tr("Путь к CodeFlash.bin (1.5 МБ) или FD_0DATA", "Path to CodeFlash.bin (1.5 MB) or FD_0DATA"))
    p_ins.add_argument("--dflash", help=tr("Путь к DataFlash.bin (64 КБ)", "Path to DataFlash.bin (64 KB)"))
    p_ins.add_argument("--uflash", help=tr("Путь к Uflash.bin (32 КБ)", "Path to Uflash.bin (32 KB)"))
    p_ins.add_argument("--eeprom", help=tr("Путь к Eeprom.bin / m95640.bin (8 КБ SPI EEPROM)", "Path to Eeprom.bin / m95640.bin (8 KB SPI EEPROM)"))
    p_ins.add_argument("--opbt", help=tr("Путь к Opbt.bin (32/36 Б) или ExtraArea.bin (256 Б)", "Path to Opbt.bin (32/36 B) or ExtraArea.bin (256 B)"))
    p_ins.set_defaults(func=cmd_inspect)

    p_bcp = _add("bind-cp", tr("Под ключ: пропатчить CodeFlash + записать 16Б ключи IKA в DataFlash", "Turnkey: patch CodeFlash + write 16B IKA keys into DataFlash"))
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

    p_pat = _add("patch-cflash", tr("Установить гибридный патч KSCHUTZ и пересчитать App CRC-16", "Install hybrid KSCHUTZ CP patch and recalculate App CRC-16"))
    p_pat.add_argument("-i", "--input", required=True)
    p_pat.add_argument("-o", "--output", required=True)
    mgrp = p_pat.add_mutually_exclusive_group()
    mgrp.add_argument("--global-plain", action="store_true")
    mgrp.add_argument("--restore-stock", action="store_true")
    p_pat.add_argument("--cave-vaddr", type=lambda x: int(x, 0), default=DEFAULT_CAVE_VADDR)
    p_pat.add_argument("--bypass-eeprom-mask", action="store_true")
    p_pat.add_argument("--ignore-input-crc", action="store_true")
    p_pat.set_defaults(func=cmd_patch_cflash)

    p_key = _add("set-cp-key", tr("Записать 16-байтный открытый ключ IKA в банк(и) 1..12 DataFlash.bin", "Write 16-byte plaintext IKA key into bank(s) 1..12 of DataFlash.bin"))
    p_key.add_argument("-i", "--input", required=True)
    p_key.add_argument("-o", "--output", required=True)
    p_key.add_argument("-b", "-s", "--bank", "--slot", dest="bank")
    p_key.add_argument("-k", "--key")
    p_key.add_argument("--set", dest="set_pairs", action="append", metavar="BANK=KEY")
    p_key.add_argument("--force-master", action="store_true")
    p_key.add_argument("--allow-suspicious-key", action="store_true")
    p_key.set_defaults(func=cmd_set_cp_key)

    p_clr = _add("clear-cp-key", tr("Очистить выбранные банки CP в DataFlash.bin (FF..FF)", "Clear selected CP banks in DataFlash.bin back to FF..FF"))
    p_clr.add_argument("-i", "--input", required=True)
    p_clr.add_argument("-o", "--output", required=True)
    p_clr.add_argument("-b", "-s", "--bank", "--slot", dest="banks", nargs="+", required=True)
    p_clr.add_argument("--force-master", action="store_true")
    p_clr.set_defaults(func=cmd_clear_cp_key)

    p_eng = _add("patch-engineering", tr("Инженерный режим (RSA-Free Uflash и/или Feature 0x80/81/83 + CCP в CodeFlash)", "Engineering Mode (RSA-Free Uflash and/or Feature 0x80/81/83 + CCP in CodeFlash)"))
    p_eng.add_argument("-i", "--cflash-in", dest="cflash_in")
    p_eng.add_argument("-o", "--cflash-out", dest="cflash_out")
    p_eng.add_argument("--uflash-in")
    p_eng.add_argument("--uflash-out")
    p_eng.add_argument("--restore-stock", action="store_true")
    p_eng.add_argument("--ignore-input-crc", action="store_true")
    p_eng.set_defaults(func=cmd_patch_engineering)

    p_asw = _add(
        "activate-swap",
        tr(
            "Прямая активация/деактивация функций SWaP FeC в DataFlash (Multi-FSC, без ключей RSA и без патча CodeFlash)",
            "Directly activate/deactivate SWaP FeC features in DataFlash (Multi-FSC, no RSA keys or CodeFlash edits)",
        ),
    )
    p_asw.add_argument("-i", "--input", required=True, help=tr("Путь к входному DataFlash.bin (64 КБ)", "Input DataFlash.bin path (64 KB)"))
    p_asw.add_argument("-o", "--output", required=True, help=tr("Путь к выходному DataFlash.bin", "Output DataFlash.bin path"))
    p_asw.add_argument(
        "-f",
        "--fec",
        "--enable",
        dest="enable_fecs",
        nargs="+",
        help=tr("Коды FeC для активации (напр. 10000100 10000300 10001100)", "FeC codes to enable (e.g. 10000100 10000300 10001100)"),
    )
    p_asw.add_argument(
        "--disable",
        dest="disable_fecs",
        nargs="+",
        help=tr("Коды FeC для отключения", "FeC codes to disable"),
    )
    p_asw.add_argument(
        "--all-supported",
        action="store_true",
        help=tr("Включить все функции FeC, поддерживаемые текущим датасетом ZDC", "Enable all FeCs supported by current ZDC dataset"),
    )
    p_asw.add_argument(
        "--all-gateway",
        action="store_true",
        help=tr("Включить все 13 стандартных функций шлюза J533", "Enable all 13 standard J533 Gateway FeCs"),
    )
    p_asw.add_argument(
        "--replace",
        action="store_true",
        help=tr("Отключить ранее активные FeC, не вошедшие в список включения", "Deactivate previously active FeCs not in the enabled set"),
    )
    vin_asw = p_asw.add_mutually_exclusive_group()
    vin_asw.add_argument("--vin", help=tr("Переопределить 17-символьный VIN в слотах FSC", "Override 17-char VIN in FSC slots"))
    vin_asw.add_argument("--no-vin", action="store_true", help=tr("Не привязывать слоты FSC к VIN (00..00)", "Leave VIN empty (00..00) in FSC slots"))
    p_asw.add_argument("--timestamp", type=lambda x: int(x, 0), default=None, help=tr("Unix-время для слотов FSC", "Unix timestamp for FSC slots"))
    p_asw.add_argument(
        "--auto-parameterize",
        action="store_true",
        help=tr("Автоматически параметрировать ZDC #1 / ZDC #4 под включаемые функции FeC", "Auto-parameterize ZDC #1 / ZDC #4 for enabled FeC features"),
    )
    p_asw.add_argument("--fpa-preset", choices=("surgical", "fwd", "fwd_dcc", "awd", "awd_dcc"))
    p_asw.add_argument("--button-mode", choices=("keep", "console", "both", "mfl"))
    p_asw.add_argument("--mfl-key", type=lambda x: int(x, 0))
    p_asw.add_argument("--kl15-memory", action="store_true", help=tr("Оставлять выбранный профиль после выключения зажигания", "Keep the selected profile after the ignition is off"))
    p_asw.set_defaults(func=cmd_activate_swap)

    p_par = _add(
        "parameterize",
        tr(
            "Редактирование параметрии ZDC в DataFlash (FPA профили, кнопки MODE+MFL, память Kl.15, MKE, Старт-Стоп, BEM, паспорт)",
            "Edit ZDC parameterization in DataFlash (FPA profiles, MODE+MFL buttons, Kl.15 memory, MKE, Start-Stop, BEM, passport)",
        ),
    )
    p_par.add_argument("-i", "--input", required=True, help=tr("Входной DataFlash.bin (64 КБ)", "Input DataFlash.bin (64 KB)"))
    p_par.add_argument("-o", "--output", help=tr("Выходной DataFlash.bin", "Output DataFlash.bin"))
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

    p_grk = _add("gen-rsa-key", tr("Сгенерировать ключевую пару RSA-1024 (e = 3) в .json + .pem", "Generate RSA-1024 (e = 3) keypair (.json + .pem)"))
    p_grk.add_argument("-o", "--output", required=True)
    p_grk.set_defaults(func=cmd_gen_rsa_key)

    p_srk = _add("set-rsa-key", tr("Вшить модуль RSA-1024 (e = 3) в CodeFlash и/или DataFlash NvM 0x7C", "Embed RSA-1024 (e = 3) public modulus into CodeFlash and/or DataFlash NvM 0x7C"))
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

    p_fsc = _add("sign-fsc", tr("Подписать 171-байтный сертификат SWaP FSC v2 (RIPEMD-160 + RSA-1024)", "Sign 171-byte SWaP FSC v2 certificate (RIPEMD-160 + RSA-1024)"))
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

    p_odx = _add("sign-odx", tr("Подписать прошивку CodeFlash / FD_0DATA для ODX (<FW-SIGNATURE>)", "Sign CodeFlash / FD_0DATA for ODX (<FW-SIGNATURE>)"))
    p_odx.add_argument("-i", "--input", required=True)
    p_odx.add_argument("-k", "--key", required=True)
    p_odx.add_argument("-o", "--output")
    p_odx.add_argument("--ignore-input-crc", action="store_true")
    p_odx.set_defaults(func=cmd_sign_odx)

    iface_choices = tuple(code for code, _, _ in SUPPORTED_CAN_INTERFACES)
    p_can = _add("can", tr("Работа со шлюзом по Diagnosis CAN (500 кбит/с, нужен CAN-терминатор или резистор 120 Ом)", "Live Diagnosis CAN operations (500 kbit/s, CAN termination or a 120 Ohm resistor required)"))
    p_can.add_argument(
        "can_action",
        choices=("ports", "scan", "verify", "backup", "read-mem", "read-eeprom", "read-opbt", "write-uflash", "write-dflash", "write-cflash", "zdc-upload", "learn-mfl", "health", "turnkey"),
    )
    p_can.add_argument("--port", help=tr("Порт адаптера (напр. COM4 или /dev/cu.usbmodem...)", "Adapter port (e.g. COM4 or /dev/cu.usbmodem...)"))
    p_can.add_argument("--interface", choices=iface_choices, default="slcan")
    p_can.add_argument(
        "--target",
        choices=("all", "j533", "fpke", "kombi", "bcm", "mrr", "ars4b", "elv"),
        default="all",
        help=tr("Целевой блок для can scan (all, j533, fpke, kombi, bcm, mrr, elv)", "Target ECU for can scan (all, j533, fpke, kombi, bcm, mrr, elv)"),
    )
    p_can.add_argument(
        "-i",
        "--input",
        "--dflash",
        "--cflash",
        "--uflash",
        dest="input",
        help=tr("Входной дамп для write-uflash / write-dflash / write-cflash", "Input dump for write-uflash / write-dflash / write-cflash"),
    )
    p_can.add_argument("-o", "--output-dir", help=tr("Папка для сохранения бэкапов и отчётов (по умолчанию contitool_runs рядом с программой)", "Base output directory (default: contitool_runs next to the program)"))
    p_can.add_argument("--address", type=lambda x: int(x, 0), help=tr("Начальный адрес для read-mem (напр. 0xFF200000)", "Start address for read-mem (e.g. 0xFF200000)"))
    p_can.add_argument("--length", type=lambda x: int(x, 0), help=tr("Длина в байтах для read-mem (напр. 0x10000)", "Byte length for read-mem (e.g. 0x10000)"))
    p_can.add_argument("--out-file", help=tr("Путь к выходному файлу для read-mem / read-eeprom / read-opbt", "Output file path for read-mem / read-eeprom / read-opbt"))
    p_can.add_argument("--no-extras", action="store_true", help=tr("Не читать внешнюю EEPROM M95640 и OPBT при полном backup", "Skip external M95640 EEPROM and OPBT during full backup"))
    p_can.add_argument("--restore-stock", action="store_true", help=tr("Вернуть заводскую проверку RSA в write-uflash", "Restore stock RSA check in write-uflash"))
    p_can.add_argument("--raw-image", action="store_true", help=tr("Записать входной Uflash без автопатча", "Write raw Uflash image without auto-patching"))
    p_can.add_argument("--full-rewrite", action="store_true", help=tr("Перезаписать все пользовательские блоки DataFlash (для write-dflash)", "Rewrite all user DataFlash blocks (for write-dflash)"))
    p_can.add_argument("--allow-icus-tail", action="store_true", help=tr("Разрешить запись в область 0xF800..0xFFFF (только при явной необходимости)", "Allow writing DataFlash tail 0xF800..0xFFFF"))
    p_can.add_argument("--raw-faci", action="store_true", help=tr("Записать все изменённые блоки CodeFlash напрямую через FACI без UDS", "Write all changed CodeFlash blocks directly via FACI without UDS"))
    p_can.add_argument("--overwrite-selfid", action="store_true", help=tr("Не сохранять родной SELFID процессора при записи бут-сектора 0xAB00", "Allow overwriting MCU SELFID at 0x0000AB00"))
    p_can.add_argument("--ignore-input-crc", action="store_true")
    p_can.add_argument("--set", dest="set_pairs", action="append", metavar="BANK=KEY", help=tr("Прописать ключи IKA в DataFlash по CAN (для turnkey)", "Bind IKA keys into DataFlash over CAN (for turnkey)"))
    p_can.add_argument("--force-master", action="store_true")
    p_can.add_argument("--allow-suspicious-key", action="store_true")
    p_can.add_argument("--clear-dtc", action="store_true", help=tr("Очистить ошибки DTC (для health / turnkey)", "Clear DTCs (for health / turnkey)"))
    p_can.add_argument("--bypass-eeprom-mask", action="store_true", help=tr("Включить обход маски 95640 (для turnkey)", "Enable 95640 mask bypass (for turnkey)"))
    p_can.add_argument("--no-cp-patch", action="store_true", help=tr("Не патчить KSCHUTZ CP в turnkey", "Skip KSCHUTZ CP patch in turnkey"))
    p_can.add_argument("--no-engineering-patch", action="store_true", help=tr("Не патчить Engineering Mode в CodeFlash в turnkey", "Skip CodeFlash Engineering patch in turnkey"))
    p_can.add_argument("--yes", action="store_true", help=tr("Подтвердить запись во Flash и включённый CAN-терминатор", "Confirm flash erase/write and CAN termination"))
    p_can.add_argument(
        "--allow-dpdu-driver",
        action="store_true",
        help=tr("Разрешить установленный драйвер D-PDU непроверенной версии (он перепрошьёт VCI под себя)",
                "Allow an unverified installed D-PDU driver version (it reflashes the VCI to its own version)"),
    )
    p_can.set_defaults(func=cmd_can)

    p_canhacker = _add(
        "canhacker",
        tr(
            "Адаптер CAN Hacker 3.x (canhacker.ru): информация и встроенный терминатор 120 Ом",
            "CAN Hacker 3.x adapter (canhacker.ru): info and the built-in 120 Ω terminator",
        ),
    )
    p_canhacker.add_argument(
        "canhacker_action",
        choices=("info", "terminator"),
        help=tr("Действие: info, terminator", "Action: info, terminator"),
    )
    p_canhacker.add_argument("--port", help=tr("Порт адаптера (напр. COM7)", "Adapter port (e.g. COM7)"))
    p_canhacker.add_argument("-c", "--channel", type=int, default=None, help=tr("Канал адаптера (1/2)", "Adapter channel (1/2)"))
    term_grp = p_canhacker.add_mutually_exclusive_group()
    term_grp.add_argument("--on", action="store_true", help=tr("Включить терминатор 120 Ом", "Enable 120 Ω terminator"))
    term_grp.add_argument("--off", action="store_true", help=tr("Выключить терминатор 120 Ом", "Disable 120 Ω terminator"))
    p_canhacker.set_defaults(func=cmd_canhacker)

    p_fpke = _add(
        "fpke",
        tr(
            "Работа с приборной панелью VAG FPK_E (Audi 83A920700E SW 83A, VW/Škoda 5E0920790A SW 1703/1711, RH850/D1L): чтение/запись по нативному CAN и разбор EEL T01",
            "VAG FPK_E (Audi 83A920700E SW 83A, VW/Škoda 5E0920790A SW 1703/1711, RH850/D1L) instrument cluster: native CAN read/write & EEL T01 analysis",
        ),
    )
    p_fpke.add_argument(
        "fpke_action",
        choices=("check", "inspect", "read", "write-dflash", "export-immo", "compare-immo", "plan-transfer"),
        help=tr(
            "Действие: check, inspect, read, write-dflash, export-immo, compare-immo, plan-transfer",
            "Action: check, inspect, read, write-dflash, export-immo, compare-immo, plan-transfer",
        ),
    )
    p_fpke.add_argument("--port", help=tr("Порт CAN-адаптера (CANable / SLCAN / candleLight; для dpdu с --via-gateway можно не указывать)", "CAN adapter port (CANable / SLCAN / candleLight; optional for dpdu with --via-gateway)"))
    p_fpke.add_argument("--interface", choices=(*FPKE_NATIVE_INTERFACES, "dpdu"), default="slcan")
    p_fpke.add_argument(
        "--mode",
        choices=("report", "dflash", "cflash", "extra", "uflash", "bflash", "direct", "known-key"),
        default="report",
        help=tr("Режим чтения по CAN (по умолчанию report: Extra Area + IDAUTH + DFlash + секреты)", "CAN read mode (default report: Extra Area + IDAUTH + DFlash + secrets)"),
    )
    p_fpke.add_argument("-i", "--dflash", "--donor-dflash", dest="dflash", help=tr("Путь к Dflash.bin (64 КБ) / Донор A", "Path to Dflash.bin (64 KB) / Donor A"))
    p_fpke.add_argument("--base-dflash", help=tr("Опциональный исходный Dflash.bin для вычисления дельты записей EEL", "Optional original Dflash.bin to compute EEL record delta"))
    p_fpke.add_argument("--full-rewrite", action="store_true", help=tr("Полная перезапись всех изменённых блоков 64 КБ DataFlash", "Full differential rewrite of all 64 KB DataFlash blocks"))
    p_fpke.add_argument("--allow-foreign", action="store_true", help=tr("Разрешить запись дампа с отличающимся идентификатором FD11", "Allow writing a dump with a different FD11 identifier"))
    p_fpke.add_argument("--no-reset", action="store_true", help=tr("Не выполнять аппаратный сброс SWRESA после записи", "Skip SWRESA hardware reset after write"))
    p_fpke.add_argument("-y", "--yes", action="store_true", help=tr("Подтвердить запись в DataFlash по CAN", "Confirm CAN DataFlash write"))
    p_fpke.add_argument("--dflash-b", "--recipient-dflash", dest="dflash_b", help=tr("Второй дамп Dflash.bin / Реципиент B (для compare-immo / plan-transfer)", "Second Dflash.bin / Recipient B (for compare-immo / plan-transfer)"))
    p_fpke.add_argument("--extra", help=tr("Путь к ExtraArea.bin (256 Б) для inspect", "Path to ExtraArea.bin (256 B) for inspect"))
    p_fpke.add_argument("--cflash", "--donor-cflash", dest="cflash", help=tr("Опциональный путь к Cflash.bin (2 МБ) / Донор A", "Optional Cflash.bin (2 MB) / Donor A"))
    p_fpke.add_argument("--cflash-b", "--recipient-cflash", dest="cflash_b", help=tr("Опциональный путь к Cflash.bin Реципиента B", "Optional Cflash.bin for Recipient B"))
    p_fpke.add_argument("--source", type=lambda x: int(x, 0), help=tr("Переопределить адрес чтения (напр. 0xFF200000)", "Override source address (e.g. 0xFF200000)"))
    p_fpke.add_argument("--length", type=lambda x: int(x, 0), help=tr("Переопределить длину чтения в байтах", "Override read length in bytes"))
    p_fpke.add_argument("--chunk", type=lambda x: int(x, 0), default=500, help=tr("Размер блока UDS 0x23 (1..500, по умолчанию 500)", "UDS 0x23 chunk size (1..500, default 500)"))
    p_fpke.add_argument("--frame-delay", type=float, default=FPKE_DEFAULT_FRAME_DELAY, help=tr("Пауза между кадрами потока (с, по умолчанию 0.00035)", "Inter-frame delay for block stream (s, default 0.00035)"))
    p_fpke.add_argument("--wake-seconds", type=float, default=4.0, help=tr("Время пробуждения панели приборов CAN-посылками (по умолчанию 4.0 с)", "CAN keepalive wake duration (default 4.0 s)"))
    p_fpke.add_argument("--stream", action="store_true", help=tr("Использовать быстрый поток RSCAN0 TM17 (0x6F1) с авто-откатом на UDS 0x23", "Use fast RSCAN0 TM17 (0x6F1) stream with auto-fallback to UDS 0x23"))
    p_fpke.add_argument("--no-blank-check", action="store_true", help=tr("Пропустить аппаратный FACI Blank-Check (0x71) при чтении DataFlash (сохранит сырой CPU-дамп с шумом в стёртых ячейках)", "Skip hardware FACI Blank-Check (0x71) when reading DataFlash (saves raw CPU dump with noise in erased cells)"))
    p_fpke.add_argument("--read-uflash", action="store_true", help=tr("В режиме report также считать UFlash (32 КБ)", "Also read UFlash (32 KB) in report mode"))
    p_fpke.add_argument("--read-bflash", action="store_true", help=tr("В режиме report также считать BFlash (96 КБ)", "Also read BFlash (96 KB) in report mode"))
    p_fpke.add_argument("--read-cflash", action="store_true", help=tr("В режиме report также считать CodeFlash (2 МБ)", "Also read CodeFlash (2 MB) in report mode"))
    p_fpke.add_argument("--idcode", help=tr("Опциональный 16-байтный IDCODE (32 hex) для проверки IDAUTH", "Optional 16-byte IDCODE (32 hex) for IDAUTH verification"))
    p_fpke.add_argument("--fd11-key", help=tr("Известный 16-байтный ключ FD11 (32 hex) для режима known-key", "Known 16-byte FD11 key (32 hex) for known-key mode"))
    p_fpke.add_argument(
        "--sw-profile",
        choices=tuple(FPKE_PROFILES),
        help=tr(
            "Явно указать профиль ПО FPK_E для восстановления панели с повреждённым DID F189 (напр. 4192, 4320, 5400, 83a)",
            "Explicitly override FPK_E SW profile for recovering a cluster with wiped DID F189 (e.g. 4192, 4320, 5400, 83a)",
        ),
    )
    p_fpke.add_argument("--via-gateway", action="store_true", help=tr("Работать с панелью приборов через диагностический CAN шлюза J533 (прозрачный RAM-мост ch3 ↔ ch0)", "Access cluster through J533 gateway Diagnosis CAN (transparent RAM-Bridge ch3 ↔ ch0)"))
    p_fpke.add_argument("--gateway-channel", type=int, default=0, help=tr("Канал RSCAN0 шлюза J533 (по умолчанию 0 — Komfort CAN)", "J533 RSCAN0 sub-bus channel (default 0 — Komfort CAN)"))
    p_fpke.add_argument("-o", "--output", help=tr("Путь к выходному файлу .bin", "Output .bin file path"))
    p_fpke.add_argument("--output-dir", help=tr("Папка для сохранения сессии", "Base output directory for session"))
    p_fpke.add_argument(
        "--allow-dpdu-driver",
        action="store_true",
        help=tr("Разрешить установленный драйвер D-PDU непроверенной версии (он перепрошьёт VCI под себя)",
                "Allow an unverified installed D-PDU driver version (it reflashes the VCI to its own version)"),
    )
    p_fpke.set_defaults(func=cmd_fpke)

    p_kombi = _add(
        "kombi",
        tr(
            "Работа с приборной панелью 17 Kombi VDD (5NA 920 740 B SW 0310, V850E2/Dx4, EV_DashBoardVDDMQBAB): получение SL 7, чтение/запись всех 132 блоков EEL DataFlash по UDS 0x23/0x3D",
            "17 Kombi VDD instrument cluster (5NA 920 740 B SW 0310, V850E2/Dx4, EV_DashBoardVDDMQBAB): SL 7 access, read/write all 132 EEL DataFlash records over UDS 0x23/0x3D",
        ),
    )
    p_kombi.add_argument(
        "kombi_action",
        choices=("inspect", "read", "write-dflash", "export-immo", "compare-immo", "plan-transfer"),
        help=tr(
            "Действие: inspect, read, write-dflash, export-immo, compare-immo, plan-transfer",
            "Action: inspect, read, write-dflash, export-immo, compare-immo, plan-transfer",
        ),
    )
    p_kombi.add_argument("--port", help=tr("Порт CAN-адаптера", "CAN adapter port"))
    p_kombi.add_argument("--interface", choices=iface_choices, default="slcan")
    p_kombi.add_argument("-i", "--dflash", "--donor-dflash", dest="dflash", help=tr("Путь к Dflash.bin (64 КБ) или EelLogical.bin (9,533 Б) / Донор A", "Path to Dflash.bin (64 KB) or EelLogical.bin (9,533 B) / Donor A"))
    p_kombi.add_argument("--base-dflash", help=tr("Опциональный исходный Dflash.bin для вычисления дельты записей EEL", "Optional original Dflash.bin to compute EEL record delta"))
    p_kombi.add_argument("--allow-foreign", action="store_true", help=tr("Разрешить запись дампа с отличающимся идентификатором FD11", "Allow writing a dump with a different FD11 identifier"))
    p_kombi.add_argument("--no-reset", action="store_true", help=tr("Не выполнять сброс 11 02 после записи", "Skip 11 02 reset after write"))
    p_kombi.add_argument("-y", "--yes", action="store_true", help=tr("Подтвердить запись в EEL DataFlash по CAN", "Confirm CAN EEL DataFlash write"))
    p_kombi.add_argument("--dflash-b", "--recipient-dflash", dest="dflash_b", help=tr("Второй дамп Dflash.bin / Реципиент B (для compare-immo / plan-transfer)", "Second Dflash.bin / Recipient B (for compare-immo / plan-transfer)"))
    p_kombi.add_argument("--cflash", "--donor-cflash", dest="cflash", help=tr("Опциональный путь к Cflash.bin / Донор A", "Optional Cflash.bin / Donor A"))
    p_kombi.add_argument("--cflash-b", "--recipient-cflash", dest="cflash_b", help=tr("Опциональный путь к Cflash.bin Реципиента B", "Optional Cflash.bin for Recipient B"))
    p_kombi.add_argument("--wake-seconds", type=float, default=1.0, help=tr("Время пробуждения панели приборов CAN-посылками (по умолчанию 1.0 с)", "CAN keepalive wake duration (default 1.0 s)"))
    p_kombi.add_argument("--via-gateway", action="store_true", help=tr("Работать с панелью 17 Kombi через диагностический CAN шлюза J533", "Access 17 Kombi cluster through J533 gateway Diagnosis CAN"))
    p_kombi.add_argument("--gateway-channel", type=int, default=0, help=tr("Канал RSCAN0 шлюза J533 (по умолчанию 0 — Komfort CAN)", "J533 RSCAN0 sub-bus channel (default 0 — Komfort CAN)"))
    p_kombi.add_argument("-o", "--output", help=tr("Путь к выходному файлу (.bin или .json)", "Output file path (.bin or .json)"))
    p_kombi.add_argument("--output-dir", help=tr("Папка для сохранения сессии", "Base output directory for session"))
    p_kombi.add_argument(
        "--allow-dpdu-driver",
        action="store_true",
        help=tr("Разрешить установленный драйвер D-PDU непроверенной версии (он перепрошьёт VCI под себя)",
                "Allow an unverified installed D-PDU driver version (it reflashes the VCI to its own version)"),
    )
    p_kombi.set_defaults(func=cmd_kombi)

    p_bcm = _add(
        "bcm",
        tr(
            "Работа с блоком бортовой сети 09 BCM / J519 (5Q0 937 084 / 086, MPC5607B): чтение/запись IKA и GFA, адаптация радиоключей FFB (WFS Ch 3)",
            "09 BCM / J519 Central Electrics (5Q0 937 084 / 086, MPC5607B): read/write IKA & GFA, FFB remote key adaptation (WFS Ch 3)",
        ),
    )
    p_bcm.add_argument(
        "bcm_action",
        choices=("status", "read-gfa", "read-keys", "write-keys", "adapt-ffb"),
        help=tr(
            "Действие: status, read-gfa, read-keys, write-keys, adapt-ffb",
            "Action: status, read-gfa, read-keys, write-keys, adapt-ffb",
        ),
    )
    p_bcm.add_argument("--port", help=tr("Порт CAN-адаптера (для dpdu / j2534 можно не указывать)", "CAN adapter port (optional for dpdu / j2534)"))
    p_bcm.add_argument("--interface", choices=iface_choices, default="slcan")
    p_bcm.add_argument("--via-gateway", action="store_true", help=tr("Работать через диагностический CAN шлюза J533 (RAM-мост ch3 ↔ ch0 для XCP/WFS)", "Access BCM through J533 gateway Diagnosis CAN (RAM-Bridge ch3 ↔ ch0 for XCP/WFS)"))
    p_bcm.add_argument("--gateway-channel", type=int, default=0, help=tr("Канал RSCAN0 шлюза J533 (по умолчанию 0 — Komfort CAN)", "J533 RSCAN0 sub-bus channel (default 0 — Komfort CAN)"))
    p_bcm.add_argument(
        "--profile",
        choices=("ea_0511", "dg_0312", "dd_0273", "bq_0212", "bl_0175", "ac_0137", "s_0112"),
        help=tr(
            "Явный профиль адресов ОЗУ BCM (ea_0511, dg_0312, dd_0273, bq_0212, bl_0175, ac_0137 или s_0112)",
            "Explicit BCM RAM profile (ea_0511, dg_0312, dd_0273, bq_0212, bl_0175, ac_0137, or s_0112)",
        ),
    )
    p_bcm.add_argument("--current-ika", help=tr("Текущий 16-байтный IKA блока BCM (32 hex) для write-keys", "Current 16-byte BCM IKA (32 hex) for write-keys"))
    p_bcm.add_argument("--new-ika", help=tr("Новый 16-байтный IKA (32 hex) для записи в DID 0x00BE", "New 16-byte IKA (32 hex) to write to DID 0x00BE"))
    p_bcm.add_argument("--new-gfa", "--gfa", dest="new_gfa", help=tr("16-байтный групповой ключ GFA (32 hex) для write-keys (0x00BD) или adapt-ffb", "16-byte vehicle group key GFA (32 hex) for write-keys (0x00BD) or adapt-ffb"))
    p_bcm.add_argument("--no-reset", action="store_true", help=tr("Не отправлять 11 01 HardReset после write-keys", "Skip 11 01 HardReset after write-keys"))
    p_bcm.add_argument("--kc", help=tr("16-байтный мастер-ключ иммо K_c панели приборов (32 hex) для adapt-ffb", "16-byte cluster immobilizer master key K_c (32 hex) for adapt-ffb"))
    p_bcm.add_argument("--k-ffb", dest="k_ffb", help=tr("16-байтный производный секрет радиоканала K_ffb (32 hex)", "16-byte derived FFB secret K_ffb (32 hex)"))
    p_bcm.add_argument("--cluster-dflash", help=tr("Путь к Dflash.bin (64 КБ) панели приборов 17 FPK_E для adapt-ffb", "Path to 17 FPK_E cluster Dflash.bin (64 KB) for adapt-ffb"))
    p_bcm.add_argument("--from-live-cluster", action="store_true", help=tr("Считать панель приборов 17 FPK_E по CAN и адаптировать радиоключи FFB в 09 BCM", "Read 17 FPK_E cluster over CAN and adapt FFB remote keys in 09 BCM"))
    p_bcm.add_argument("--sync-gfa", action="store_true", help=tr("Записать GFA (/1) панели приборов в 09 BCM (2E 00BD) перед адаптацией FFB", "Write cluster GFA (/1) to 09 BCM (2E 00BD) before FFB adaptation"))
    p_bcm.add_argument("--key", dest="ffb_keys", action="append", metavar="SERIAL[:COUNTER]", help=tr("Серийный ID радиоключа 8 hex (опционально :COUNTER) для adapt-ffb", "FFB key Serial ID 8 hex (optionally :COUNTER) for adapt-ffb"))
    p_bcm.add_argument("--freq", type=lambda x: int(x, 0), help=tr("Код частоты DID 0x0A65 (0x00=нет, 0x01=315 МГц, 0x02=433.92 МГц, 0x03=434.42 МГц)", "DID 0x0A65 frequency code (0x00=No RF, 0x01=315MHz, 0x02=433.92MHz, 0x03=434.42MHz)"))
    p_bcm.add_argument("--clear-all", action="store_true", help=tr("Очистить все слоты радиоключей FFB (80 02 00)", "Clear all FFB remote key slots (80 02 00)"))
    p_bcm.add_argument("-y", "--yes", action="store_true", help=tr("Подтвердить запись в NvM блока 09 BCM (write-keys / adapt-ffb)", "Confirm live 09 BCM NvM write (write-keys / adapt-ffb)"))
    p_bcm.add_argument("-o", "--output", help=tr("Путь к выходному JSON-файлу", "Output JSON file path"))
    p_bcm.add_argument("--output-dir", help=tr("Корневая папка для сохранения отчётов сессии 09 BCM (bcm_report.txt / .json)", "Root folder for automatic 09 BCM session reports (bcm_report.txt / .json)"))
    p_bcm.add_argument(
        "--allow-dpdu-driver",
        action="store_true",
        help=tr("Разрешить установленный драйвер D-PDU непроверенной версии (он перепрошьёт VCI под себя)",
                "Allow an unverified installed D-PDU driver version (it reflashes the VCI to its own version)"),
    )
    p_bcm.set_defaults(func=cmd_bcm)

    p_mrr = _add(
        "mrr",
        tr(
            "Работа с радаром 13 ACC / MRRevo14F Gen1 & Gen2 (3Q0 / 5Q0 / 3QF, MPC5674K/MPC5675K): чтение памяти по XCP/0x77E, деактивация CP, активация SWaP/FSC, чтение и запись IKA/GFA",
            "13 ACC Radar / MRRevo14F Gen1 & Gen2 (3Q0 / 5Q0 / 3QF, MPC5674K/MPC5675K): XCP/0x77E memory read, CP deactivation, SWaP/FSC activation, read/write IKA & GFA",
        ),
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
            "cp-off",
            "cp-restore",
            "swap-on",
            "swap-restore",
            "reset-cp-counter",
            "inspect",
            "patch-cp",
            "patch-swap",
        ),
        help=tr(
            "Действие: status, swap-status, read-keys, write-keys, read-mem, flash-frf, cp-off, cp-restore, swap-on, swap-restore, reset-cp-counter, inspect, patch-cp, patch-swap",
            "Action: status, swap-status, read-keys, write-keys, read-mem, flash-frf, cp-off, cp-restore, swap-on, swap-restore, reset-cp-counter, inspect, patch-cp, patch-swap",
        ),
    )
    p_mrr.add_argument("--port", help=tr("Порт CAN-адаптера", "CAN adapter port"))
    p_mrr.add_argument("--interface", choices=iface_choices, default="slcan")
    p_mrr.add_argument("--via-gateway", action="store_true", help=tr("Работать через диагностический CAN шлюза J533 (RAM-мост ch3 ↔ ch2 Extended CAN)", "Access MRR through J533 gateway Diagnosis CAN (RAM-Bridge ch3 ↔ ch2 Extended CAN)"))
    p_mrr.add_argument("--gateway-channel", type=int, default=2, help=tr("Канал RSCAN0 шлюза J533 (по умолчанию 2 — Extended CAN)", "J533 RSCAN0 sub-bus channel (default 2 — Extended CAN)"))
    p_mrr.add_argument("--profile", type=str.upper, choices=("0130", "0192", "0194", "0196", "0682", "X720", "0771", "0780"), help=tr("Явный профиль ПО радара", "Explicit radar firmware profile"))
    p_mrr.add_argument("--region", choices=("dflash", "boot", "app", "cflash", "sram", "all"), default="dflash", help=tr("Область памяти для read-mem", "Memory region for read-mem"))
    p_mrr.add_argument("--address", type=lambda x: int(x, 0), help=tr("Произвольный адрес для read-mem", "Custom start address for read-mem"))
    p_mrr.add_argument("--length", type=lambda x: int(x, 0), help=tr("Произвольная длина в байтах для read-mem", "Custom byte length for read-mem"))
    p_mrr.add_argument("--slow", action="store_true", help=tr("Использовать стандартный XCP SHORT_UPLOAD вместо быстрого драйвера 0x77E", "Use standard XCP SHORT_UPLOAD instead of fast 0x77E burst driver"))
    p_mrr.add_argument("--current-ika", help=tr("Текущий 16-байтный IKA радара (32 hex) для write-keys (если не указан — считывается по XCP)", "Current 16-byte radar IKA (32 hex) for write-keys (auto-read via XCP if omitted)"))
    p_mrr.add_argument("--new-ika", help=tr("Новый 16-байтный IKA (32 hex) для записи в DID 0x00BE", "New 16-byte IKA (32 hex) to write to DID 0x00BE"))
    p_mrr.add_argument("--new-gfa", "--gfa", dest="new_gfa", help=tr("16-байтный групповой ключ GFA (32 hex) для записи в DID 0x00BD", "16-byte vehicle group key GFA (32 hex) to write to DID 0x00BD"))
    p_mrr.add_argument("--no-reset", action="store_true", help=tr("Не отправлять 11 02 Reset после операции", "Skip 11 02 Reset after operation"))
    p_mrr.add_argument("--dflash", help=tr("Путь к Dflash.bin (64 КБ) для inspect", "Path to Dflash.bin (64 KB) for inspect"))
    p_mrr.add_argument("--cflash", "--app", dest="cflash", help=tr("Путь к CodeFlash.bin / Application.bin для inspect, patch-cp, patch-swap, cp-off, cp-restore, swap-on, swap-restore", "Path to CodeFlash.bin / Application.bin for inspect, patch-cp, patch-swap, cp-off, cp-restore, swap-on, swap-restore"))
    p_mrr.add_argument("--frf", "--odx", dest="frf", help=tr("Путь к заводскому файлу ODIS .frf / .odx для flash-frf или inspect", "Path to factory ODIS .frf / .odx container for flash-frf or inspect"))
    p_mrr.add_argument("--allow-mismatch", action="store_true", help=tr("Разрешить кросс-прошивку другого номера детали того же МК (flash-frf)", "Allow cross-flashing a different part number on the same MCU (flash-frf)"))
    p_mrr.add_argument("--recovery", action="store_true", help=tr("Режим восстановления из загрузчика FBLv (если приложение уже стёрто)", "Bootloader recovery mode from FBLv (if application is already erased)"))
    p_mrr.add_argument("--restore-stock", action="store_true", help=tr("Вернуть заводскую проверку CP / SWaP в patch-cp / patch-swap", "Restore stock CP / SWaP check in patch-cp / patch-swap"))
    p_mrr.add_argument("--swap-package", type=int, default=6, choices=(0, 1, 2, 4, 5, 6), help=tr("Индекс пакета SWaP Поколения 1 (0130..0196: 6=0x10003800 ACC High Stop&Go, 5=0x10003700 ACC High FTS, 4=0x10003600 ACC High Basis, 2=0x10003300 ACC Low Stop&Go, 1=0x10003200 ACC Low FTS, 0=0x10003100 ACC Low Basis)", "Gen 1 SWaP package index (0130..0196: 6=0x10003800 ACC High Stop&Go, 5=0x10003700 ACC High FTS, 4=0x10003600 ACC High Basis, 2=0x10003300 ACC Low Stop&Go, 1=0x10003200 ACC Low FTS, 0=0x10003100 ACC Low Basis)"))
    p_mrr.add_argument("--swap-groups", default="8,3,4,7", help=tr("Варианты 4 групп SWaP Поколения 2 g0,g1,g2,g3 (0682/X720/0771/0780; по умолчанию 8,3,4,7)", "Gen 2 SWaP 4-group variants g0,g1,g2,g3 (0682/X720/0771/0780; default 8,3,4,7)"))
    p_mrr.add_argument("--force", action="store_true", help=tr("Принудительно перепрошить секторы даже при совпадении SHA-256", "Force sector reflash even if SHA-256 already matches"))
    p_mrr.add_argument("-y", "--yes", action="store_true", help=tr("Подтвердить запись во Flash / NvM (cp-off / cp-restore / swap-on / swap-restore / write-keys / reset-cp-counter)", "Confirm live Flash / NvM write (cp-off / cp-restore / swap-on / swap-restore / write-keys / reset-cp-counter)"))
    p_mrr.add_argument("-o", "--output", help=tr("Путь к выходному файлу (.bin или .json)", "Output file path (.bin or .json)"))
    p_mrr.add_argument("--output-dir", help=tr("Базовая папка сессии", "Base session output directory"))
    p_mrr.add_argument(
        "--allow-dpdu-driver",
        action="store_true",
        help=tr("Разрешить установленный драйвер D-PDU непроверенной версии (он перепрошьёт VCI под себя)",
                "Allow an unverified installed D-PDU driver version (it reflashes the VCI to its own version)"),
    )
    p_mrr.set_defaults(func=cmd_mrr)

    p_ars4b = _add(
        "ars4b",
        tr(
            "Радар 13 ACC Continental ARS4B (2Q0 907 572, NXP S32R274): чтение памяти по XCP, состояние CP/SWaP, чтение и запись IKA/GFA, запись образа приложения через загрузчик VFBL, офлайн-патч CP/SWaP",
            "Continental ARS4B 13 ACC radar (2Q0 907 572, NXP S32R274): XCP memory read, CP/SWaP state, IKA/GFA read and write, application image write through the VFBL bootloader, offline CP/SWaP patch",
        ),
    )
    p_ars4b.add_argument(
        "ars4b_action",
        choices=("status", "read-keys", "read-mem", "read-app", "write-keys", "flash-app", "auto-patch", "inspect", "patch"),
        help=tr(
            "Действие: status, read-keys, read-mem, read-app, write-keys, flash-app, auto-patch, inspect, patch",
            "Action: status, read-keys, read-mem, read-app, write-keys, flash-app, auto-patch, inspect, patch",
        ),
    )
    p_ars4b.add_argument("--port", help=tr("Порт CAN-адаптера", "CAN adapter port"))
    p_ars4b.add_argument("--interface", choices=iface_choices, default="slcan")
    p_ars4b.add_argument(
        "--via-gateway",
        action="store_true",
        help=tr(
            "Работать через диагностический CAN шлюза J533 (RAM-мост ch3 ↔ ch2 Extended CAN)",
            "Access ARS4B through J533 gateway Diagnosis CAN (RAM-Bridge ch3 ↔ ch2 Extended CAN)",
        ),
    )
    p_ars4b.add_argument(
        "--gateway-channel",
        type=int,
        default=2,
        help=tr(
            "Канал RSCAN0 шлюза J533 (по умолчанию 2 — Extended CAN)",
            "J533 RSCAN0 sub-bus channel (default 2 — Extended CAN)",
        ),
    )
    p_ars4b.add_argument("--region", choices=("app", "dflash", "vfbl", "bres"), default="app", help=tr("Область памяти для read-mem", "Memory region for read-mem"))
    p_ars4b.add_argument("--address", type=lambda x: int(x, 0), help=tr("Произвольный адрес для read-mem", "Custom start address for read-mem"))
    p_ars4b.add_argument("--length", type=lambda x: int(x, 0), help=tr("Произвольная длина в байтах для read-mem", "Custom byte length for read-mem"))
    p_ars4b.add_argument("--current-ika", help=tr("Текущий 16-байтный IKA радара (32 hex) для write-keys", "Current 16-byte radar IKA (32 hex) for write-keys"))
    p_ars4b.add_argument("--new-ika", help=tr("Новый 16-байтный IKA (32 hex) для записи в DID 0x00BE", "New 16-byte IKA (32 hex) to write to DID 0x00BE"))
    p_ars4b.add_argument("--new-gfa", "--gfa", dest="new_gfa", help=tr("16-байтный групповой ключ GFA (32 hex) для записи в DID 0x00BD", "16-byte vehicle group key GFA (32 hex) to write to DID 0x00BD"))
    p_ars4b.add_argument("--no-reset", action="store_true", help=tr("Не отправлять 11 02 Reset после записи ключей", "Skip 11 02 Reset after writing keys"))
    p_ars4b.add_argument("--cflash", "--app", dest="cflash", help=tr("Образ приложения для inspect и patch", "Application image for inspect and patch"))
    p_ars4b.add_argument("--image", help=tr("Образ приложения для flash-app", "Application image for flash-app"))
    p_ars4b.add_argument("--driver", help=tr("Образ драйвера флеши DB_30 для flash-app", "DB_30 flash driver image for flash-app"))
    p_ars4b.add_argument("--check-payload", help=tr("Полезная нагрузка CheckMemory (31 01 02 02) для flash-app", "CheckMemory payload (31 01 02 02) for flash-app"))
    p_ars4b.add_argument("--no-launch-gate", action="store_true", help=tr("Не ставить задание NvM-блока 6 после записи", "Do not queue the NvM block 6 job after writing"))
    p_ars4b.add_argument("--swap-groups", help=tr("4 группы FeC/SWaP g0,g1,g2,g3 (1000900x..1000930x, напр. 8,3,5,7 или 8,0,5,0)", "4 FeC/SWaP groups g0,g1,g2,g3 (1000900x..1000930x, e.g. 8,3,5,7 or 8,0,5,0)"))
    p_ars4b.add_argument("--swap-level", type=int, default=3, help=tr("Единый уровень SWaP для patch (устаревший режим, если не задан --swap-groups)", "Uniform SWaP level for patch (legacy mode when --swap-groups is not set)"))
    p_ars4b.add_argument("--no-dflash", action="store_true", help=tr("Не считывать DataFlash при read-app / auto-patch", "Do not read DataFlash in read-app / auto-patch"))
    p_ars4b.add_argument("--no-swap", action="store_true", help=tr("Не менять уровень SWaP в auto-patch", "Do not change the SWaP level in auto-patch"))
    p_ars4b.add_argument("--suppress-cp-errors", action="store_true", help=tr("Погасить ошибки автомата CP (U110000, U110100, U111400 и связанные) в patch / auto-patch", "Suppress CP automaton fault codes (U110000, U110100, U111400 and related) in patch / auto-patch"))
    p_ars4b.add_argument("--no-cp", action="store_true", help=tr("Не отключать защиту компонентов в patch", "Do not disable component protection in patch"))
    p_ars4b.add_argument("--no-self-check", action="store_true", help=tr("Не обходить самопроверку CRC приложения в patch", "Do not bypass the application CRC self-check in patch"))
    p_ars4b.add_argument("-y", "--yes", action="store_true", help=tr("Подтвердить запись ключей / прошивки", "Confirm live key / firmware write"))
    p_ars4b.add_argument("-o", "--output", help=tr("Путь к выходному файлу (.bin или .json)", "Output file path (.bin or .json)"))
    p_ars4b.add_argument("--output-dir", help=tr("Базовая папка сессии", "Base session output directory"))
    p_ars4b.add_argument(
        "--allow-dpdu-driver",
        action="store_true",
        help=tr("Разрешить установленный драйвер D-PDU непроверенной версии (он перепрошьёт VCI под себя)",
                "Allow an unverified installed D-PDU driver version (it reflashes the VCI to its own version)"),
    )
    p_ars4b.set_defaults(func=cmd_ars4b)

    p_elv = _add(
        "elv",
        tr(
            "Работа с блокиратором руля 2B ELV / J764: Marquardt 3Q0 905 861 (Renesas V850) — чтение 32 КБ Data Flash по CAN, адаптация WFS5 (2E 02E2), сброс в Virgin, сброс IDac (2E 02E1), офлайн-правка DFLASH 32/64 КБ; Marquardt EV_ELVMarqMQBA0 (ST SPC560D) — чтение 64 КБ Data Flash по CAN (read-dflash-spc)",
            "2B ELV / J764 Steering Column Lock: Marquardt 3Q0 905 861 (Renesas V850) — CAN 32 KB Data Flash read, WFS5 adaptation (2E 02E2), Virgin reset, IDac reset (2E 02E1), offline 32/64 KB DFLASH tools; Marquardt EV_ELVMarqMQBA0 (ST SPC560D) — CAN 64 KB Data Flash read (read-dflash-spc)",
        ),
    )
    p_elv.add_argument(
        "elv_action",
        choices=(
            "status",
            "read-dflash",
            "read-dflash-spc",
            "read-idp",
            "adapt",
            "virginize",
            "reset-idac",
            "check-bootloader",
            "clear-dtc",
            "inspect",
            "virginize-dflash",
            "adapt-dflash",
        ),
        help=tr(
            "Действие: status, read-dflash, read-dflash-spc, read-idp, adapt, virginize, reset-idac, check-bootloader, clear-dtc, inspect, virginize-dflash, adapt-dflash",
            "Action: status, read-dflash, read-dflash-spc, read-idp, adapt, virginize, reset-idac, check-bootloader, clear-dtc, inspect, virginize-dflash, adapt-dflash",
        ),
    )
    p_elv.add_argument("--port", help=tr("Порт CAN-адаптера", "CAN adapter port"))
    p_elv.add_argument("--interface", choices=iface_choices, default="slcan")
    p_elv.add_argument("--via-gateway", action="store_true", help=tr("Работать через диагностический CAN шлюза J533 (RAM-мост ch3 ↔ ch0 Komfort CAN)", "Access ELV through J533 gateway Diagnosis CAN (RAM-Bridge ch3 ↔ ch0 Komfort CAN)"))
    p_elv.add_argument("--gateway-channel", type=int, default=0, help=tr("Канал RSCAN0 шлюза J533 (по умолчанию 0 — Komfort CAN)", "J533 RSCAN0 sub-bus channel (default 0 — Komfort CAN)"))
    p_elv.add_argument("--dflash", help=tr("Путь к дампу Data Flash ELV (32 КБ или 64 КБ) для inspect / virginize-dflash / adapt-dflash", "Path to ELV Data Flash dump (32 KB or 64 KB) for inspect / virginize-dflash / adapt-dflash"))
    p_elv.add_argument("--pflash", help=tr("Опциональный путь к PFLASH ELV (256 КБ или сектор 0x3FC00..0x3FFFF 1 КБ) для расчёта нестандартного seed10", "Optional path to ELV PFLASH (256 KB or 1 KB 0x3FC00..0x3FFFF sector) to derive a custom seed10"))
    p_elv.add_argument("--seed10", help=tr("Опциональный 10-байтный ключ seed10 EEH (20 hex) для нестандартной шифрации Data Flash", "Optional 10-byte EEH seed10 key (20 hex) for custom Data Flash encryption"))
    p_elv.add_argument("--cluster-dflash", help=tr("Путь к Dflash.bin (64 КБ) панели приборов 17 FPK_E для автозаполнения VIN / Slot A / PowerClass", "Path to 17 FPK_E cluster Dflash.bin (64 KB) to extract VIN / Slot A / PowerClass"))
    p_elv.add_argument("--cluster-cflash", help=tr("Опциональный Cflash.bin панели приборов 17 FPK_E", "Optional 17 FPK_E cluster Cflash.bin"))
    p_elv.add_argument("--vin", help=tr("Целевой 17-символьный VIN автомобиля", "Target 17-character vehicle VIN"))
    p_elv.add_argument("--k5", "--slot-a", dest="k5", help=tr("Новый 16-байтный ключ WFS5 K_5 / Slot A (32 hex)", "New 16-byte WFS5 K_5 / Slot A key (32 hex)"))
    p_elv.add_argument("--current-k5", help=tr("Текущий 16-байтный ключ K_5 защёлки (32 hex; если не указан — считывается автоматически из Data Flash по CAN)", "Current 16-byte ELV K_5 key (32 hex; auto-read from CAN Data Flash if omitted)"))
    p_elv.add_argument("--virgin-k5", help=tr("Опциональный 16-байтный транспортный ключ K_5 для Virgin (по умолчанию сохраняется текущий)", "Optional 16-byte Virgin transport K_5 key (keeps current key by default)"))
    p_elv.add_argument("--power-class", type=_parse_u8_hex, help=tr("Байт PowerClass автомобиля в hex (например 6F или 0x76)", "Vehicle PowerClass byte in hex (e.g. 6F or 0x76)"))
    p_elv.add_argument("--idac", "--cluster-idac", dest="idac", help=tr("Опциональный 2-байтный IDac приборной панели (4 hex; read-only чтение IDp в read-dflash / read-idp; в adapt-dflash без указания — автообучение 0x00)", "Optional 2-byte instrument cluster IDac (4 hex; read-only IDp probe in read-dflash / read-idp; omit in adapt-dflash for auto-learn 0x00)"))
    p_elv.add_argument("--reset-idac", action="store_true", help=tr("В read-idp разрешить сброс IDac (2E 02E1) → чтение IDp → возврат в автообучение 0x00 (требует --yes)", "In read-idp allow resetting IDac (2E 02E1) → read IDp → restore auto-learn 0x00 (requires --yes)"))
    p_elv.add_argument("--lock-cluster-idac", action="store_true", help=tr("В adapt-dflash / read-idp сразу залочить (0xAA) указанный IDac вместо автообучения 0x00", "In adapt-dflash / read-idp lock (0xAA) the supplied cluster IDac instead of restoring auto-learn 0x00"))
    p_elv.add_argument("--cfg", type=_parse_u8_hex, help=tr("Байт конфигурации WFS5 в hex (например 80 или 0x80, по умолчанию 0x80)", "WFS5 config byte in hex (e.g. 80 or 0x80, default 0x80)"))
    p_elv.add_argument("--brand", type=_parse_u8_hex, help=tr("Байт бренда WFS5 в hex (например 01 или 0x01, по умолчанию 0x01)", "WFS5 brand byte in hex (e.g. 01 or 0x01, default 0x01)"))
    p_elv.add_argument(
        "--variant",
        choices=("auto", "spc560d"),
        default="auto",
        help=tr(
            "Вариант блока для read-dflash-spc: auto — требовать подтверждения SPC560D по идентификации; spc560d — принудительно (если паспорт не читается или неоднозначен)",
            "Unit variant for read-dflash-spc: auto — require SPC560D confirmation from identification; spc560d — force it (when the passport is unreadable or ambiguous)",
        ),
    )
    p_elv.add_argument("--no-verify-02f9", action="store_true", help=tr("Пропустить онлайн-проверку криптоподписи 22 02F9 после read-dflash", "Skip live 22 02F9 MAC check after read-dflash"))
    p_elv.add_argument("--enter-programming", action="store_true", help=tr("В check-bootloader войти в 10 02 и проверить SecurityAccess 27 11/12 (затем 11 01 Reset)", "In check-bootloader enter 10 02 and test SecurityAccess 27 11/12 (then 11 01 Reset)"))
    p_elv.add_argument("--records", action="store_true", help=tr("Включить полный список всех 47 записей EEELib в вывод JSON", "Include full list of all 47 EEELib records in JSON output"))
    p_elv.add_argument("-y", "--yes", action="store_true", help=tr("Подтвердить запись/сброс в блоке 2B ELV (adapt / virginize / reset-idac / clear-dtc / check-bootloader --enter-programming)", "Confirm live write/reset on 2B ELV (adapt / virginize / reset-idac / clear-dtc / check-bootloader --enter-programming)"))
    p_elv.add_argument("-o", "--output", help=tr("Путь к выходному файлу (.bin или .json)", "Output file path (.bin or .json)"))
    p_elv.add_argument("--output-dir", help=tr("Базовая папка сессии", "Base session output directory"))
    p_elv.add_argument(
        "--allow-dpdu-driver",
        action="store_true",
        help=tr("Разрешить установленный драйвер D-PDU непроверенной версии (он перепрошьёт VCI под себя)",
                "Allow an unverified installed D-PDU driver version (it reflashes the VCI to its own version)"),
    )
    p_elv.set_defaults(func=cmd_elv)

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
    try:
        err_color = (not getattr(args, "no_color", False)) and sys.stderr.isatty() and ("NO_COLOR" not in os.environ)
        print(format_startup_banner(Style(err_color)), file=sys.stderr)
        return args.func(args)
    except (ValueError, RuntimeError, OSError) as exc:
        print(f"\n✗ {tr('Ошибка', 'Error')}: {exc}", file=sys.stderr)
        print(_issue_hint(), file=sys.stderr)
        return 1
    except Exception:  # noqa: BLE001 - an unexpected error: keep the traceback, point at the issue tracker
        traceback.print_exc()
        print(_issue_hint(), file=sys.stderr)
        return 1


def _issue_hint() -> str:
    from contitool.report import ISSUES_PAGE

    return tr(
        f"Если причина непонятна — опишите проблему в GitHub Issues: {ISSUES_PAGE}\n"
        "Приложите журналы операции из папки contitool_runs (без дампов *.bin). В личные сообщения автору не пишите.",
        f"If the cause is unclear, open an issue on GitHub: {ISSUES_PAGE}\n"
        "Attach the operation logs from the contitool_runs folder (not the *.bin dumps). Please do not message the author.",
    )


if __name__ == "__main__":
    sys.exit(main())
