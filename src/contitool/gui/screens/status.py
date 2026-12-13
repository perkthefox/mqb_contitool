"""Turns raw dump analysis into the short state lines shown on the ECU screen."""

from __future__ import annotations

import dataclasses
import functools
from pathlib import Path

from contitool.core import (
    KNOWN_GATEWAY_FECS,
    STOCK_FBL_MODULUS,
    STOCK_SWAP_MODULUS,
    check_fec_dataset_support,
    format_chip_id,
    format_idcode,
)
from contitool.can.workflows import SWAP_STATUS_ACTIVE
from contitool.core.analyzer import analyze_dflash_swap
from contitool.gui.workspace import Workspace
from contitool.i18n import localized, source_pair, tr


@dataclasses.dataclass
class State:
    """One feature's state: a short label, its tone, and a sentence of context."""

    text: str
    tone: str
    detail: str = ""
    known: bool = True
    key: str = ""  # language-independent id: stock | modified | on | off | partial | open | custom | unknown


UNKNOWN = "—"


def _unknown(need: str) -> State:
    return State(UNKNOWN, "muted", tr("ui.status.requires_need_dump", need=need), known=False, key="unknown")


def component_protection(ws: Workspace) -> State:
    """Which ECUs this gateway accepts: factory-paired only, or also ones bound with a key."""
    inf = ws.info("cflash")
    if inf is None or inf.cflash_info is None:
        return _unknown("CodeFlash")
    mode = inf.cflash_info.hook_mode
    slots = ws.info("dflash")
    bound = (
        sum(1 for s in (slots.dflash_slots or []) if s.spec.slot > 0 and not s.empty and s.kind == "PLAIN")
        if slots
        else 0
    )
    if mode == "STOCK":
        return State(
            tr("ui.status.factory"),
            "ok",
            tr("ui.status.gateway_only_works_vehicles_factory_paired_modules"),
            key="stock",
        )
    if mode in ("HYBRID", "GLOBAL_PLAIN"):
        detail = (
            tr("ui.status.factory_modules_untouched_bound_bound_key", bound=bound)
            if mode == "HYBRID"
            else tr("ui.status.all_modules_checked_against_plaintext_key")
        )
        return State(tr("ui.status.modified"), "info", detail, key="modified")
    return State(
        tr("ui.status.unrecognised"),
        "warn",
        tr("ui.status.firmware_contains_unknown_modification_mode", mode=mode),
        key="unknown",
    )


def engineering(ws: Workspace) -> State:
    """Extended diagnostic services in the application firmware."""
    inf = ws.info("cflash")
    if inf is None or inf.cflash_info is None:
        return _unknown("CodeFlash")
    c = inf.cflash_info
    parts = [c.eng_gate_unlocked, c.ccp_blacklist_bypassed, c.a167_branch_bypassed]
    names = ("Feature 0x80/81/83", "ASAM CCP", "RAM-Loader 0x6F0")
    if all(parts):
        return State(tr("ui.status.value"), "info", ", ".join(names) + ".", key="on")
    if not any(parts):
        return State(
            tr("ui.status.off"),
            "ok",
            tr("ui.status.factory_state_engineering_services_off"),
            key="off",
        )
    on = ", ".join(n for n, p in zip(names, parts, strict=True) if p)
    return State(tr("common.partial"), "warn", tr("ui.status.enabled", on=on), key="partial")


def bootloader(ws: Workspace) -> State:
    """Whether the bootloader requires VAG's signature on firmware it accepts."""
    inf = ws.info("uflash")
    if inf is None or inf.uflash_info is None:
        return _unknown("Uflash")
    u = inf.uflash_info
    if not u.signature_found:
        return State(
            tr("ui.status.unrecognised_2"),
            "warn",
            tr("ui.status.bootloader_signature_not_known_address"),
            key="unknown",
        )
    if u.rsa_bypassed:
        return State(
            tr("ui.status.engineering"),
            "info",
            tr("ui.status.vag_signature_not_checked_modified_codeflash_can"),
            key="open",
        )
    return State(
        tr("common.factory"),
        "ok",
        tr("ui.status.only_codeflash_signed_vag_accepted"),
        key="stock",
    )


def _key(ws: Workspace, which: str) -> State:
    inf = ws.info("cflash")
    if inf is None or inf.cflash_info is None:
        return _unknown("CodeFlash")
    c = inf.cflash_info
    mod, stock = (c.swap_rsa_mod, STOCK_SWAP_MODULUS) if which == "swap" else (c.fbl_rsa_mod, STOCK_FBL_MODULUS)
    if not mod or mod == stock:
        return State(tr("common.factory_vag"), "ok", key="stock")
    return State(tr("ui.status.custom"), "info", tr(
        "ui.status.modulus_mod",
        mod=mod[:6].hex().upper(),
    ), key="custom")


def swap_key(ws: Workspace) -> State:
    """Whose key the gateway trusts for feature certificates."""
    return _key(ws, "swap")


def fbl_key(ws: Workspace) -> State:
    """Whose key the bootloader trusts for firmware signatures."""
    return _key(ws, "fbl")


def active_features(ws: Workspace) -> list[tuple[str, str, bool]]:
    """(FEC code, feature name, factory certificate?) for every active certificate in DataFlash."""
    return [(code_hex, name, factory) for _, code_hex, name, factory, _ in active_features_detailed(ws)]


def fec_name(code: int) -> str:
    ru, en = KNOWN_GATEWAY_FECS.get(code, source_pair("labels.status.unknown_feature"))
    return localized(ru, en).replace(f" (0x{code:08X})", "")


def active_features_detailed(ws: Workspace) -> list[tuple[int, str, str, bool, bool]]:
    """(fec_int, code_hex, feature_name, factory_eol, dataset_supported) for every active FSC in DataFlash."""
    inf = ws.info("dflash")
    sw = inf.dflash_swap if inf else None
    ds = inf.dflash_datasets if inf else None
    rows: list[tuple[int, str, str, bool, bool]] = []
    for f in sw.active_fscs if sw else []:
        ds_ok = check_fec_dataset_support(ds, f.fec_code).supported if ds is not None else False
        rows.append((f.fec_code, f"{f.fec_code:08X}", fec_name(f.fec_code), f.factory_eol, ds_ok))
    return rows


def foreign_features_detailed(ws: Workspace) -> list[tuple[int, str, str, str, str]]:
    """(fec_int, code_hex, feature_name, donor_vcrn_hex, donor_vin) for FSC slots whose VCRN != this gateway."""
    inf = ws.info("dflash")
    sw = inf.dflash_swap if inf else None
    rows: list[tuple[int, str, str, str, str]] = []
    for f in sw.foreign_fscs if sw else []:
        rows.append((f.fec_code, f"{f.fec_code:08X}", fec_name(f.fec_code), f.vcrn_hex.upper(), f.vin))
    return rows


# Status bits of one feature in UDS 22 3C 00 (VW SWaP): 0xFF = active, 0xB0 = supported but no certificate
_SWAP_CHECKS = (
    (0x02, *source_pair("labels.core.mrr.cancelled")),
    (0x04, *source_pair("labels.status.certificate_another_ecu_vcrn")),
    (0x08, *source_pair("labels.status.expired_its_validity_condition_not_met")),
    (0x10, *source_pair("labels.status.does_not_fit_ecu_configuration")),
    (0x20, *source_pair("labels.status.firmware_has_no_such_feature")),
    (0x40, *source_pair("labels.status.certificate_signature_check_failed")),
)


def swap_live_state(st: int) -> State:
    """What the gateway's own status byte for one feature means; `detail` lists the failed checks."""
    if st & SWAP_STATUS_ACTIVE == SWAP_STATUS_ACTIVE:  # the gateway's own test (IsFecActive)
        return State(tr("common.active"), "ok", key="on")
    if not st & 0x01:
        return State(tr("labels.core.mrr.not_activated"), "muted", key="off")
    why = "; ".join(localized(ru, en) for bit, ru, en in _SWAP_CHECKS if not st & bit)
    return State(tr("labels.core.mrr.rejected"), "err", why, key="err")


def swap_live_summary(features: list[dict], ws: Workspace) -> State:
    """One line over the gateway's answer, compared with the certificates in the loaded DataFlash."""
    active = {f["fsid"] for f in features if swap_live_state(f["status"]).key == "on"}
    rejected = [f["fsid"] for f in features if swap_live_state(f["status"]).key == "err"]
    inf = ws.info("dflash")
    expected = {f.fec_code for f in inf.dflash_swap.active_fscs} if inf and inf.dflash_swap else set()
    missing = rejected + sorted(expected - active - set(rejected))
    if missing:
        names = ", ".join(fec_name(c) for c in missing)
        return State(tr("ui.status.ecu_did_not_accept_names", names=names), "err", key="err")
    if not active:
        return State(tr("ui.status.no_features_active_ecu"), "muted", key="off")
    text = tr("ui.status.active_ecu_active_count", active_count=len(active))
    if expected:
        text += tr("ui.status.everything_dataflash_was_accepted")
    return State(text, "ok", key="on")


def _is_profile_fec(code: int) -> bool:
    return (code & 0xFFFFF0FF) == 0x10001000


def _active_fecs_in(path: Path | None) -> set[int]:
    try:
        return set(_active_fecs_cached(str(path), path.stat().st_mtime_ns)) if path else set()
    except OSError:
        return set()


@functools.lru_cache(maxsize=8)
def _active_fecs_cached(path: str, _mtime_ns: int) -> frozenset[int]:
    """The original dump's FeCs; read once per file version, not on every refresh of the screen."""
    try:
        return frozenset(f.fec_code for f in analyze_dflash_swap(Path(path).read_bytes()).active_fscs)
    except (OSError, ValueError):
        return frozenset()


def unsupported_active_fecs(ws: Workspace) -> list[int]:
    """Active FeCs the dataset has no data for. A driving-profile FeC counts only if it was switched on after the dump
    was opened: a profile taken out of the menu keeps its FeC, and the gateway then simply does not offer it."""
    rows = [fec for fec, _, _, _, ds_ok in active_features_detailed(ws) if not ds_ok]
    if any(_is_profile_fec(c) for c in rows):
        before = _active_fecs_in(ws.original.get("dflash"))
        rows = [c for c in rows if not _is_profile_fec(c) or c not in before]
    return rows


def dataset_state(ws: Workspace) -> State:
    """Summary of the ZDC parameterization dataset in DataFlash (0x0000..0x303F)."""
    inf = ws.info("dflash")
    if inf is None or inf.dflash_datasets is None:
        return _unknown("DataFlash")
    ds = inf.dflash_datasets
    if not ds.has_any_valid_dataset:
        return State(
            tr("ui.status.dataset_empty"),
            "warn",
            tr("ui.status.no_zdc_dataset_flashed_dataflash"),
            key="off",
        )
    label = ds.dataset_pn or ds.maingw_tag or tr("ui.status.dataset_ok")
    return State(
        label,
        "ok",
        tr("ui.status.supported_fecs_count_fecs_supported", supported_fecs_count=len(ds.supported_fecs)),
        key="on",
    )


def parameterization(ws: Workspace) -> State:
    """Navigation pill state for the Parameterization (`zdc`) page."""
    inf = ws.info("dflash")
    if inf is None or inf.dflash_datasets is None:
        return _unknown("DataFlash")
    ds = inf.dflash_datasets
    valid_cnt = sum(1 for b in ds.blocks if b.crc_ok)
    if not ds.has_any_valid_dataset:
        return State(
            tr("ui.status.not_set_up"),
            "warn",
            tr("ui.status.dump_has_no_settings_yet_select_section"),
            key="off",
        )
    unsup = unsupported_active_fecs(ws)
    if unsup:
        return State(
            tr("ui.status.needs_setup"),
            "warn",
            tr("ui.status.parameterization_has_no_data_some_enabled_fecs", unsup_count=len(unsup)),
            key="warn",
        )
    label = ds.dataset_pn or tr("ui.status.configured")
    return State(
        label,
        "ok",
        tr("ui.status.configured_parameterization_sections_valid_cnt_7", valid_cnt=valid_cnt),
        key="on",
    )


def swap_features(ws: Workspace) -> State:
    """Feature certificates stored in DataFlash."""
    inf = ws.info("dflash")
    if inf is None or inf.dflash_swap is None:
        return _unknown("DataFlash")
    sw = inf.dflash_swap
    if not sw.initialized:
        return State(
            tr("ui.status.not_set_up_2"),
            "muted",
            tr("ui.status.swap_area_dataflash_empty"),
            key="off",
        )
    active = len(sw.active_fscs)
    if not active:
        if sw.foreign_fscs:
            n = len(sw.foreign_fscs)
            return State(
                tr("ui.status.foreign_vcrn_n", n=n),
                "warn",
                tr("ui.status.dataflash_has_n_certificate_s_another_ecu", n=n),
                key="warn",
            )
        return State(
            tr("common.none_active"),
            "muted",
            tr("ui.status.free_slots_free_slots", free_slots=sw.free_slots),
            key="off",
        )
    return State(tr("ui.status.active_active", active=active), "info", key="on")


def passport_rows(ws: Workspace) -> list[tuple[str, str, str]]:
    """Atomic (label, value, tone) columns for the ECU identity bar — one field per column, zero middle dots."""
    rows: list[tuple[str, str, str]] = []
    cf = ws.info("cflash")
    ee = ws.info("eeprom")
    e = ee.eeprom_info if ee else None
    if cf and cf.cflash_info:
        c = cf.cflash_info
        sw_pn = c.sw_pn or (e.part_number if e and c.sw_ver and e.sw_version == c.sw_ver else "")
        if sw_pn:
            rows.append((tr("ui.status.sw_part"), sw_pn, "muted"))
        if c.sw_ver:
            rows.append((tr("ui.status.software"), c.sw_ver, "muted"))
        if sw_pn and c.hw_pn:
            rows.append((tr("ui.status.hw_part"), c.hw_pn, "muted"))
        if c.hw_ver:
            rows.append((tr("ui.status.hardware"), c.hw_ver, "muted"))
        rows.append(
            (
                tr("ui.status.checksum"),
                tr("ui.status.valid") if c.crc_ok else tr("ui.status.mismatch") if c.crc_range_count
                else tr("ui.status.no_crc_table_application_erased_damaged"),
                "ok" if c.crc_ok else "err",
            )
        )
        if c.fazit:
            rows.append(("FAZIT", c.fazit.strip(), "muted"))
    df = ws.info("dflash")
    if df and df.dflash_swap:
        sw = df.dflash_swap
        if sw.vin:
            rows.append(("VIN", sw.vin, "muted"))
        if sw.vcrn:
            rows.append(("VCRN", sw.vcrn.hex().upper(), "muted"))
    if e:
        if not any(lbl == "VIN" for lbl, _, _ in rows) and e.vin:
            rows.append(("VIN", e.vin, "muted"))
        if not cf:
            if e.part_number:
                rows.append((tr("ui.status.sw_part_eeprom"), e.part_number, "muted"))
            if e.sw_version:
                rows.append((tr("ui.status.software_eeprom"), e.sw_version, "muted"))
    idcode = getattr(ws, "idcode", b"") or (cf.cflash_info.idcode if cf and cf.cflash_info else b"")
    if idcode:
        rows.append(("IDCODE", format_idcode(idcode), "muted"))
    chip_id = getattr(ws, "chip_id", b"")
    if chip_id:
        rows.append(("CHIP ID", format_chip_id(chip_id, include_lot=True), "muted"))
    return rows


def hardware_extras(ws: Workspace) -> State:
    """Navigation pill state for the Read-Only Hardware Extras (`hw`: M95640 EEPROM & RH850 OPBT) page."""
    has_ee = ws.info("eeprom") is not None
    has_op = ws.info("opbt") is not None
    warns = ws.read_warnings
    if warns and not (has_ee and has_op):
        return State(
            tr("ui.status.warning"),
            "warn",
            " ".join(warns.values()),
            key="warn",
        )
    if has_ee and has_op:
        return State(
            tr("ui.status.eeprom_opbt"),
            "ok",
            tr("ui.status.external_m95640_eeprom_8_kb_opbt0_opbt8"),
            key="on",
        )
    if has_ee:
        return State(
            "EEPROM",
            "ok",
            tr("ui.status.external_m95640_spi_eeprom_8_kb_loaded"),
            key="partial",
        )
    if has_op:
        return State(
            "OPBT",
            "ok",
            tr("ui.status.rh850_option_bytes_opbt_loaded"),
            key="partial",
        )
    return State(
        UNKNOWN,
        "muted",
        tr("ui.status.eeprom_bin_opbt_bin_not_loaded_yet"),
        known=False,
        key="unknown",
    )
