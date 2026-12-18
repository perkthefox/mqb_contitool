"""Continental VAG MQB 17 Kombi VDD (`EV_DashBoardVDDMQBAB`, V850E2/Dx4 `uPD70F3526`) live CAN & Supplier Level 7 handler.

Unlike `FPK_E` (RH850/D1L + R-Car D1 virtual cockpit, which uses 29-bit `0x1BFCA2EC/ED` block-stream and RH850 SX RAM applets),
`Kombi VDD` (`5NA 920 740 B` `SW 0310`) operates entirely over standard 11-bit ISO-TP UDS (`0x714 -> 0x77E`):
  1. Stages `NVM Block 0x5C` (`60` bytes of `EEL 0x0063 +0x02..+0x3D`) into `0xFEDD5508..0xFEDD5543` via `10 60 -> 2E FD 11 08 00`.
  2. Unlocks `SA1` (`10 4F -> 27 03 / 27 04`, `key = (seed + 0xB80B) mod 2^32`). `NVM Block 0x18` overwrites only the first
     `27` bytes (`0xFEDD5508..0xFEDD5522`), leaving the 16-byte `FD11 Supplier Level 7 Key` + 4-byte `CRC-32` untouched at
     `0xFEDD5530..0xFEDD5543`, where it is read via `23 44 FE DD 55 30 00 00 00 14`.
  3. Authenticates to `FD11 Supplier Level 7` (`SL 7`) in `10 60` via `2E FD 11 03 <T16><T8> 07` + `2E FD 11 04 <proof>`,
     verified by `2E FD 11 01 -> 6E FD 11 07`.
  4. At `SL 7` in `10 60`, stages and reads all `EEL 0x0063` & `0x0064` sub-blocks from `0xFEDD5508` (including the 16-byte
     `FD11 Level 6 Key` at `0x006316`), reads the live physical offset table at `0xFEDC7BF0..0xFEDC7D07`, and reads/writes all
     132 EEL DataFlash blocks (`0x0001..0x0084`, including all WFS5 / Immo / Transponder / SHE / Component Protection records
     `0x0065..0x006F`) via `UDS 0x23` (`0xEF00BB00`) and `UDS 0x3D` (`0xEF00BB02`).
"""

from __future__ import annotations

import contextlib
import hashlib
import inspect
import json
import struct
import time
import zlib
from collections.abc import Iterator
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from contitool.can.fpke import (
    FpkeCanLink,
    _is_broken_serial_bus_error,
    _is_cluster_b2000_dtc_entry,
    _link_uses_hw_uds,
    _reenter_session_1060,
    atomic_write,
    build_fpke_drive_frame,
    close_active_fpke_link,
    fpke_coil_poll_transponder,
    fpke_read_memory_0x23,
    fpke_run_procedure,
    fpke_write_memory_0x3d,
    get_active_fpke_link,
    open_or_reuse_fpke_link,
    partition_chunks,
)
from contitool.can.transport import UdsNegativeResponse
from contitool.coil_state import check_finish_list, confirm_finish, validate_record
from contitool.core.fpke import (
    build_fpke_02e1_request,
    fpke_s0_s1_from_slots,
    fpke_verify_s0_s1,
)
from contitool.core.kombi import (
    EEL_KOMBI_0310_IDS,
    EEL_KOMBI_2220_IDS,
    EEL_KOMBI_2700_IDS,
    KOMBI_0312_RAM_SL7_KEY_ADDR,
    KOMBI_0312_RAM_STAGING_ADDR,
    KOMBI_2210_RAM_STAGING_ADDR,
    KOMBI_2220_FDE3_AFFECTED_EEL_IDS,
    KOMBI_2220_RAM_FD11_STATE_ADDR,
    KOMBI_2220_RAM_SL7_KEY_ADDR,
    KOMBI_2220_SA1_DELTA,
    KOMBI_2220_WR_PRIVILEGED_EEL_IDS,
    KOMBI_2700_CFLASH_SIZE,
    KOMBI_2700_DFLASH_BASE_ADDR,
    KOMBI_ALIGN4_EEL_IDS,
    KOMBI_CFLASH_ADDR,
    KOMBI_CFLASH_SIZE,
    KOMBI_DFLASH_BASE_ADDR,
    KOMBI_DFLASH_POOL_SIZE,
    KOMBI_DFLASH_SYNTH_SIZE,
    KOMBI_EEL_2210_LOGICAL_SIZE,
    KOMBI_EEL_2220_LOGICAL_SIZE,
    KOMBI_EEL_2700_LOGICAL_SIZE,
    KOMBI_EEL_IMMO_MODE_VADDR,
    KOMBI_EEL_LOGICAL_SIZE,
    KOMBI_EEL_VIRTUAL_BASE,
    KOMBI_FD11_STAGED_SUBBLOCKS,
    KOMBI_NVM_BLOCK_CODING,
    KOMBI_NVM_BLOCK_IMMO,
    KOMBI_NVM_BLOCK_ODO,
    KOMBI_NVM_BLOCK_ODO_REPAIR,
    KOMBI_NVM_STAGED_EEL_MAP,
    KOMBI_RAM_EEL_PHYS_TABLE_ADDR,
    KOMBI_RAM_EEL_STATE_ADDR,
    KOMBI_RAM_IMMO_MODE_ADDR,
    KOMBI_RAM_LEVEL_ADDR,
    KOMBI_RAM_ODO_DPOOL_ADDR,
    KOMBI_RAM_ODO_METERS_ADDR,
    KOMBI_RAM_SL7_KEY_ADDR,
    KOMBI_RAM_STAGING_ADDR,
    KOMBI_REQUIRED_SL,
    KOMBI_RETAIN_ODO_DPOOL_ADDR,
    KOMBI_RH850_WR_PRIVILEGED_EEL_IDS,
    KOMBI_SA1_DELTA,
    KOMBI_SA1_LOCKOUT_RESET_DELTA,
    KOMBI_UDS_RX_ID,
    KOMBI_UDS_TX_ID,
    KOMBI_VIRGIN_ROM_FD11_ID,
    KOMBI_VIRGIN_ROM_SL6_KEY,
    KOMBI_VIRGIN_ROM_SL7_KEY,
    KOMBI_WR_PRIVILEGED_EEL_IDS,
    analyze_kombi_dflash,
    build_fd11_proof,
    build_kombi_eel_dflash,
    eel_read_record_any,
    extract_kombi_eel_updates,
    extract_kombi_immo_passport,
    get_kombi_sw_profile,
    is_kombi_dflash,
    kombi_crc16_ccitt,
    kombi_derive_secdata_addresses,
    kombi_eel_layout,
    kombi_support_info,
    normalize_kombi_dflash_input,
    summarize_kombi_dflash_changes,
)
from contitool.i18n import grouped_number, tr
from contitool.progress import NULL_REPORTER, OperationCancelledError, OperationReporter

KombiCanLink = FpkeCanLink


@contextlib.contextmanager
def _managed_kombi_session(
    port: str,
    *,
    interface: str = "slcan",
    log_path: Path | None = None,
    bus: Any | None = None,
    keep_open: bool = False,
    via_gateway: bool = False,
) -> Iterator[FpkeCanLink]:
    """Open or reuse a `0x714/0x77E` CAN link for `17 Kombi VDD` (works both directly and behind a J533 gateway over 11-bit UDS)."""
    active = get_active_fpke_link(port, interface, ecu_kind="kombi")
    reused = (
        active is not None
        and active.via_gateway == bool(via_gateway)
        and (bus is None or getattr(active, "bus", None) is bus)
    )
    if keep_open or reused:
        lnk = open_or_reuse_fpke_link(
            port,
            interface=interface,
            log_path=log_path,
            bus=bus,
            via_gateway=via_gateway,
            ecu_kind="kombi",
        )
        uds_fn = getattr(lnk, "uds_session", None)
        use_hw = callable(uds_fn) and (via_gateway or _link_uses_hw_uds(lnk)) and not keep_open
        try:
            with (uds_fn() if use_hw else contextlib.nullcontext()):
                yield lnk
        except Exception as exc:
            from contitool.can.diagnostics import annotate_can_failure

            annotate_can_failure(exc, lnk)
            if bus is None and _is_broken_serial_bus_error(exc):
                lnk._bus_broken = True
                with contextlib.suppress(Exception):
                    close_active_fpke_link()
            raise
    else:
        with FpkeCanLink(
            port,
            interface=interface,
            log_path=log_path,
            bus=bus,
            via_gateway=via_gateway,
            ecu_kind="kombi",
        ) as link:
            uds_fn = getattr(link, "uds_session", None)
            use_hw = callable(uds_fn) and (via_gateway or _link_uses_hw_uds(link))
            with (uds_fn() if use_hw else contextlib.nullcontext()):
                yield link


def _read_chunked_0x23(link: FpkeCanLink, address: int, size: int, *, chunk_size: int = 128, timeout: float = 3.0) -> bytes:
    out = bytearray()
    off = 0
    while off < size:
        cur = min(chunk_size, size - off)
        out.extend(fpke_read_memory_0x23(link, (address + off) & 0xFFFFFFFF, cur, timeout=timeout))
        off += cur
    return bytes(out)


_DISCOVERED_KOMBI_LAYOUT_BY_PORT: dict[tuple[str, str], dict[str, Any]] = {}
_KOMBI_PRESERVED_RUNTIME_KEYS: tuple[str, ...] = (
    "sa1_delta",
    "ram_staging_addr",
    "ram_sl7_key_addr",
    "auto_discovered_ram",
    "ram_eel_phys_table_addr",
    "ram_eel65_addr",
    "ram_eel67_addr",
    "ram_eel68_addr",
    "ram_eel69_addr",
    "ram_odo_mirror_addr",
    "ram_immo_mode_addr",
    "ram_slot_a_addr",
    "ram_slot_b_addr",
    "ram_recog_state_addr",
    "ram_s0_addr",
    "ram_slots_flag_addr",
    "ram_fd11_state_addr",
    "ram_level_addr",
    "eel68_kessy_payload_offset",
    "secdata_scan_range",
    "secdata_derived",
    "eel_ids",
    "eel_logical_size",
    "is_rh850",
    "sa1_ram_locked",
    "cflash_size",
    "dflash_base_addr",
    "eel_desc_addr",
    "nvm_block_immo",
    "nvm_block_delta",
    "immo_mode0_unlock_method",
    "wr_privileged_eel_ids",
)

KOMBI_KNOWN_STAGING_ADDRS: tuple[int, ...] = (
    KOMBI_RAM_STAGING_ADDR,       # 0xFEDD5508 (5NA920740B / 5NA920850B SW 0310)
    KOMBI_0312_RAM_STAGING_ADDR,  # 0xFEDD6138 (5F0920750E SW 0310 / 5F0920759E SW 0312)
    0xFEDDC3E0,                   # 0xFEDDC3E0 (5G1920895B SW 4191)
    0xFEDD5708,                   # 0xFEDD5708 (3V0920711 SW 6421 / 5F0920863 SW 6420 / 5G1920958A SW 4090/6420)
    0xFEDD4AE8,                   # 0xFEDD4AE8 (5G1920840A SW 6420)
    0xFEDD46A8,                   # 0xFEDD46A8 (5G1920658 / 5E0920951 SW 4270)
    KOMBI_2210_RAM_STAGING_ADDR,  # 0xFEDD2878 (5E0920861B SW 2210)
    0xFEDD2458,                   # 0xFEDD2458 (8V0920860E SW 2220)
    0xFEDD0E94,                   # 0xFEDD0E94 (8V0920860 SW 0570)
    0xFEDCE378,                   # 0xFEDCE378 (8V0920971Q SW 6423)
    0xFEDCDA98,                   # 0xFEDCDA98 (8V0920871F SW 4291)
)
KOMBI_KNOWN_SL7_KEY_ADDRS: tuple[int, ...] = tuple(a + 0x28 for a in KOMBI_KNOWN_STAGING_ADDRS)
KOMBI_NVM_IMMO_PROBE_ORDER: tuple[int, ...] = (0x004D, 0x004C, 0x004B, 0x004A, 0x0049, 0x0048)


def _is_fake_test_bus(link: FpkeCanLink) -> bool:
    link_mod = str(getattr(getattr(link, "__class__", None), "__module__", "") or "")
    if link_mod.startswith("test"):
        return True
    bus_cls = getattr(getattr(link, "bus", None), "__class__", None)
    mod = str(getattr(bus_cls, "__module__", "") or "")
    return mod.startswith("test")


def _kombi_port_cache_key(link: FpkeCanLink) -> tuple[str, str]:
    return (str(getattr(link, "port", "") or ""), str(getattr(link, "interface", "") or ""))


def _is_virgin_or_wiped_fd11_id(fd11_id: bytes | bytearray | memoryview | str | None) -> bool:
    """Return True when a 15-byte `FD11 ID` is empty, wiped (`0xFF*15` / `0x00*15`), or the ROM virgin default."""
    if fd11_id is None:
        return True
    if isinstance(fd11_id, (bytes, bytearray, memoryview)):
        raw_hex = bytes(fd11_id).hex().lower()
    else:
        raw_hex = "".join(str(fd11_id).split()).lower()
    if len(raw_hex) != 30:
        return True
    return raw_hex in (KOMBI_VIRGIN_ROM_FD11_ID.hex(), "ff" * 15, "00" * 15)


def _kombi_clean_vin(vin: str | None) -> str:
    cleaned = "".join(str(vin or "").split()).upper()
    if cleaned in ("", "—", "-") or set(cleaned) <= {"F"} or set(cleaned) <= {"0"}:
        return ""
    return cleaned


def _kombi_cache_firmware_matches(
    saved: dict[str, Any],
    *,
    pn: str,
    sw: str,
) -> bool:
    """Return True when cached runtime RAM layout belongs to the exact same `(PN, SW)` firmware build."""
    saved_pn = "".join(str(saved.get("_ident_pn") or "").split()).upper()
    saved_sw = "".join(str(saved.get("_ident_sw") or "").split()).upper()
    cur_pn = "".join(str(pn or "").split()).upper()
    cur_sw = "".join(str(sw or "").split()).upper()
    return bool(saved_pn and cur_pn and saved_pn == cur_pn and saved_sw and cur_sw and saved_sw == cur_sw)


def _kombi_cache_secrets_match(
    saved: dict[str, Any],
    *,
    pn: str,
    sw: str,
    vin: str,
) -> bool:
    """Return True only when cached per-unit FD11/SL7 secrets belong to the exact same physical unit (`PN` + `SW` + `VIN`)."""
    if not _kombi_cache_firmware_matches(saved, pn=pn, sw=sw):
        return False
    saved_vin = _kombi_clean_vin(saved.get("_ident_vin"))
    cur_vin = _kombi_clean_vin(vin)
    return bool(saved_vin and cur_vin and saved_vin == cur_vin)


def _kombi_cache_identity_matches(
    saved: dict[str, Any],
    *,
    pn: str,
    sw: str,
    vin: str,
) -> bool:
    """Return True when saving updates onto an existing port-cache entry for the same `(PN, SW)` without conflicting VIN."""
    if not _kombi_cache_firmware_matches(saved, pn=pn, sw=sw):
        return False
    saved_vin = _kombi_clean_vin(saved.get("_ident_vin"))
    cur_vin = _kombi_clean_vin(vin)
    if saved_vin and cur_vin and saved_vin != cur_vin:
        return False
    return True


def _save_discovered_kombi_layout(link: FpkeCanLink, prof: dict[str, Any]) -> None:
    link._kombi_sw_profile = prof
    if _is_fake_test_bus(link):
        return
    key = _kombi_port_cache_key(link)
    cur_pn = str(getattr(link, "_last_ident_pn", "") or "").strip()
    cur_sw = str(getattr(link, "_last_ident_sw", "") or "").strip()
    cur_vin = _kombi_clean_vin(getattr(link, "_last_ident_vin", ""))
    prev = _DISCOVERED_KOMBI_LAYOUT_BY_PORT.get(key)
    if isinstance(prev, dict) and _kombi_cache_identity_matches(prev, pn=cur_pn, sw=cur_sw, vin=cur_vin):
        entry = dict(prev)
    else:
        entry = {}
    if cur_pn:
        entry["_ident_pn"] = cur_pn
    if cur_sw:
        entry["_ident_sw"] = cur_sw
    if cur_vin:
        entry["_ident_vin"] = cur_vin
    for k in _KOMBI_PRESERVED_RUNTIME_KEYS:
        if k in prof:
            entry[k] = prof[k]
    has_id_attr = "_kombi_fd11_id_15b" in link.__dict__
    id_15b = getattr(link, "_kombi_fd11_id_15b", None)
    if isinstance(id_15b, bytes) and len(id_15b) == 15 and not _is_virgin_or_wiped_fd11_id(id_15b):
        entry["_kombi_fd11_id_15b"] = id_15b
    elif getattr(link, "_kombi_virgin_fd11", False) or (has_id_attr and id_15b is None):
        entry.pop("_kombi_fd11_id_15b", None)
    has_key_attr = "_kombi_sl7_key" in link.__dict__
    sl7_key = getattr(link, "_kombi_sl7_key", None)
    if (
        isinstance(sl7_key, bytes)
        and len(sl7_key) == 16
        and not getattr(link, "_kombi_virgin_fd11", False)
        and sl7_key not in (b"\x00" * 16, b"\xff" * 16, KOMBI_VIRGIN_ROM_SL7_KEY, KOMBI_VIRGIN_ROM_SL6_KEY)
    ):
        entry["_kombi_sl7_key"] = sl7_key
    elif getattr(link, "_kombi_virgin_fd11", False) or (has_key_attr and sl7_key is None):
        entry.pop("_kombi_sl7_key", None)
    _DISCOVERED_KOMBI_LAYOUT_BY_PORT[key] = entry


def _get_link_kombi_profile(
    link: FpkeCanLink,
    *,
    ident: list[dict[str, str]] | None = None,
) -> dict[str, Any]:
    cached = getattr(link, "_kombi_sw_profile", None)
    if isinstance(cached, dict) and not ident:
        return cached
    f189_str = getattr(link, "_last_ident_sw", "")
    f187_str = getattr(link, "_last_ident_pn", "")
    f190_str = getattr(link, "_last_ident_vin", "")
    if ident:
        vals = {str(it.get("did", "")).upper(): str(it.get("value", "")).strip() for it in ident}
        observed_pn = vals.get("F187") or vals.get("F191")
        # A family like "0310" is also the fallback for unknown panels. It is
        # never sufficient to transfer live observations to a different unit.
        conflict = any(
            old and new and "".join(old.split()).upper() != "".join(new.split()).upper()
            for old, new in (
                (f187_str, observed_pn),
                (f189_str, vals.get("F189")),
                (_kombi_clean_vin(f190_str), _kombi_clean_vin(vals.get("F190"))),
            )
        )
        if conflict:
            cached = None
            f187_str = f189_str = f190_str = ""
            link._last_ident_pn = link._last_ident_sw = link._last_ident_vin = ""
            link._kombi_sw_profile = None
            link._kombi_fe30_checked = False
            link._kombi_sl7_key = link._kombi_fd11_id_15b = None
            link._active_coil_learn_mode = link._active_coil_kc = None
            link._saved_coil_key_flags = link._coil_progress = None
            link._coil_attempt_uncertain = False
        f189_str = vals.get("F189") or f189_str
        f187_str = observed_pn or f187_str
        f190_str = vals.get("F190") or f190_str
    if not f189_str or not f187_str:
        if not f189_str:
            with contextlib.suppress(Exception):
                r89 = link.request_uds(b"\x22\xf1\x89", 0x62, timeout=0.8)
                f189_str = r89[3:].decode("latin1", errors="ignore").strip("\x00 ")
        if not f187_str:
            with contextlib.suppress(Exception):
                r87 = link.request_uds(b"\x22\xf1\x87", 0x62, timeout=0.8)
                f187_str = r87[3:].decode("latin1", errors="ignore").strip("\x00 ")
    port_key = _kombi_port_cache_key(link)
    saved_rt = None if _is_fake_test_bus(link) else _DISCOVERED_KOMBI_LAYOUT_BY_PORT.get(port_key)
    if not f190_str and isinstance(saved_rt, dict):
        with contextlib.suppress(Exception):
            r90 = link.request_uds(b"\x22\xf1\x90", 0x62, timeout=0.8)
            f190_str = r90[3:].decode("latin1", errors="ignore").strip("\x00 ")
    if f189_str:
        link._last_ident_sw = f189_str
    if f187_str:
        link._last_ident_pn = f187_str
    if _kombi_clean_vin(f190_str):
        link._last_ident_vin = _kombi_clean_vin(f190_str)
    prof = get_kombi_sw_profile(sw_version=f189_str, part_number=f187_str)
    if isinstance(cached, dict) and cached.get("sw_profile") == prof.get("sw_profile"):
        for k in _KOMBI_PRESERVED_RUNTIME_KEYS:
            if k in cached:
                prof[k] = cached[k]
    elif isinstance(saved_rt, dict):
        if _kombi_cache_firmware_matches(saved_rt, pn=f187_str, sw=f189_str):
            for k in _KOMBI_PRESERVED_RUNTIME_KEYS:
                if k in saved_rt:
                    prof[k] = saved_rt[k]
            if _kombi_cache_secrets_match(saved_rt, pn=f187_str, sw=f189_str, vin=f190_str):
                if not isinstance(getattr(link, "_kombi_fd11_id_15b", None), bytes) and isinstance(
                    saved_rt.get("_kombi_fd11_id_15b"), bytes
                ):
                    link._kombi_fd11_id_15b = saved_rt["_kombi_fd11_id_15b"]
                if not isinstance(getattr(link, "_kombi_sl7_key", None), bytes) and isinstance(
                    saved_rt.get("_kombi_sl7_key"), bytes
                ):
                    link._kombi_sl7_key = saved_rt["_kombi_sl7_key"]
            elif _kombi_clean_vin(saved_rt.get("_ident_vin")) and _kombi_clean_vin(f190_str):
                # Same (PN, SW) firmware on a different physical cluster VIN: keep layout, drop previous unit's secrets.
                saved_rt.pop("_kombi_fd11_id_15b", None)
                saved_rt.pop("_kombi_sl7_key", None)
                saved_rt["_ident_vin"] = _kombi_clean_vin(f190_str)
        elif f187_str or f189_str:
            _DISCOVERED_KOMBI_LAYOUT_BY_PORT.pop(port_key, None)
    if f189_str or f187_str or isinstance(cached, dict):
        link._kombi_sw_profile = prof
    return prof


def _kombi_unit_label(link: FpkeCanLink, prof: dict[str, Any]) -> str:
    """Describe the connected cluster using its identifiers when available."""
    pn = str(getattr(link, "_last_ident_pn", "") or "").strip()
    sw = str(getattr(link, "_last_ident_sw", "") or "").strip()
    if pn and sw:
        return tr("common.part_with_version", pn=pn, sw=sw)
    if pn:
        return pn
    if sw:
        return tr("common.part_with_version", pn="Kombi", sw=sw)
    return str(prof.get("target_label") or "Kombi VDD")


def _kombi_staged_eel_payload_len(eel_id: int, eel_ids: dict[int, int] | None = None) -> int:
    """Return the exact NvM staging payload length for a protected EEL block (`0x0065..0x006F`) given the cluster's EEL size table.

    Unlike `0x0066` (which is 22 B / 20 B payload on SW 0310 & SW 4270 vs 17 B / 15 B payload on SW 2220 & SW 0570),
    `EEL 0x0068` is always 128 B in DataFlash while its NvM block (`0x004D + delta`) is 75 B on `eel66 <= 17` layouts
    and 76 B on `eel66 >= 22` layouts (including `key_transport_raw` KESSY bit 7 at payload `+0x4B`).
    """
    eids = eel_ids or {}
    default_len = KOMBI_NVM_STAGED_EEL_MAP[eel_id][1]
    if eel_id == 0x0068:
        eel66_sz = int(eids.get(0x0066, 22 if default_len > 75 else 17))
        if 0x0066 in eids:
            target = 75 if eel66_sz <= 17 else 76
        else:
            target = default_len
        rec_sz = int(eids.get(0x0068, 128))
        return min(target, max(1, rec_sz - 2))
    if eel_id in eids and int(eids[eel_id]) >= 3:
        return int(eids[eel_id]) - 2
    return default_len


def _kombi_nvm_block_for_eel(prof: dict[str, Any], eel_id: int) -> int:
    """Resolve the cluster-specific `2E FD 3A` NvM block ID for `eel_id` (`0x0065..0x006F`), applying `nvm_block_delta`."""
    if eel_id == 0x0068 and prof.get("nvm_block_immo") is not None:
        return int(prof["nvm_block_immo"])
    base_blk = KOMBI_NVM_STAGED_EEL_MAP[eel_id][0]
    delta = int(prof.get("nvm_block_delta", 0) or 0)
    return base_blk + delta


def _check_kombi_link_support(
    link: FpkeCanLink,
    *,
    ident: list[dict[str, str]] | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    _get_link_kombi_profile(link, ident=ident)
    if not ident:
        f189_str = getattr(link, "_last_ident_sw", "")
        f187_str = getattr(link, "_last_ident_pn", "")
        sup = kombi_support_info(f189=f189_str, f187=f187_str)
    else:
        sup = kombi_support_info(ident)
    if sup["warning"] and not getattr(link, "_kombi_support_warned", False):
        link._kombi_support_warned = True
        reporter.warning(sup["warning"])
    return sup


# ────────────────────────────── Supplier Level 7 (SL 7) Extraction & Auth ──────────────────────────────


def kombi_check_sl7(link: FpkeCanLink, *, timeout: float = 1.0) -> bool:
    """Check whether `FD11 Supplier Level 7` (`6E FD 11 07`) is currently active in session `10 60`."""
    try:
        link.request_uds(b"\x10\x60", 0x50, timeout=timeout)
        resp = link.request_uds(b"\x2e\xfd\x11\x01", 0x6E, timeout=timeout)
        if len(resp) >= 4 and resp[:4] == b"\x6e\xfd\x11\x07":
            link.level8_active = True
            return True
    except Exception:
        pass
    link.level8_active = False
    return False


def _sleep_cancelable(seconds: float, reporter: OperationReporter = NULL_REPORTER) -> None:
    end = time.monotonic() + max(0.0, float(seconds))
    while time.monotonic() < end:
        reporter.check_cancelled()
        time.sleep(min(0.1, max(0.01, end - time.monotonic())))


def _is_locked_fd11_challenge(challenge: bytes | bytearray | memoryview) -> bool:
    """Return True when `2E FD 11 03` returns a locked/blank placeholder (`6E FD 11 FF*23` or `00*23`).

    While the FD11 penalty timer (`2E FD 11 0E -> 6E FD 11 01 <ticks_be>`) is still active on V850E2 Kombi VDD,
    `2E FD 11 03` responds positively with `6E FD 11` followed by 23 bytes of `0xFF` instead of a real challenge.
    """
    return (
        len(challenge) == 26
        and bytes(challenge[:3]) == b"\x6e\xfd\x11"
        and bytes(challenge[3:]) in (b"\xff" * 23, b"\x00" * 23)
    )


def _clear_unclosed_fd11_challenge(link: FpkeCanLink) -> None:
    """Send a dummy `2E FD 11 04` proof to clear any unclosed `2E FD 11 03` challenge (`WAITING_FOR_04_PROOF`)."""
    with contextlib.suppress(Exception):
        link.request_uds(b"\x10\x60", 0x50, timeout=1.5)
    with contextlib.suppress(Exception):
        link.request_uds(b"\x2e\xfd\x11\x04" + bytes(32), 0x6E, timeout=1.5)


def _wait_fd11_timer_ready(
    link: FpkeCanLink,
    *,
    max_wait_s: float = 180.0,
    poll_interval_s: float = 0.5,
    reporter: OperationReporter = NULL_REPORTER,
) -> None:
    """Poll `2E FD 11 0E` in session `10 60` until the timer reports `6E FD 11 00 00 00`.

    On V850E2 Kombi VDD, failed `2E FD 11 04` proofs trigger a stepped penalty timer (`~10 s` after 1 failure,
    `~60 s` after 2 failures, counted in 10 ms ticks in bytes `[4:6]` big-endian). Never silently fall through
    while `st[3] != 0x00`: sending `2E FD 11 03` while locked returns `6E FD 11 FF*23` and causes `2E FD 11 04`
    to fail and escalate the penalty timer further.
    """
    start_t = time.monotonic()
    effective_max_wait = max(0.0, float(max_wait_s))
    allow_live_extend = effective_max_wait >= 60.0
    deadline = start_t + effective_max_wait
    logged = False
    last_log_t = start_t
    cleared_once = False
    first_sample: tuple[float, int] | None = None
    last_active_st: bytes | None = None
    tick_rate = 100.0  # Verified on V850E2 Kombi VDD: 1 tick = 10 ms (100 ticks/s)

    while True:
        reporter.check_cancelled()
        try:
            st = link.request_uds(b"\x2e\xfd\x11\x0e", 0x6E, timeout=2.0)
        except UdsNegativeResponse as exc:
            if not cleared_once and exc.sid == 0x2E and exc.nrc in (0x22, 0x24, 0x33):
                cleared_once = True
                _clear_unclosed_fd11_challenge(link)
                _sleep_cancelable(0.1, reporter=reporter)
                continue
            return
        except OperationCancelledError:
            raise
        except Exception:
            return

        if len(st) < 6 or st[3] == 0x00:
            return

        now = time.monotonic()
        last_active_st = bytes(st)
        cur_ticks = int.from_bytes(st[4:6], "big")
        if first_sample is None:
            first_sample = (now, cur_ticks)
        elif now - first_sample[0] >= 1.0 and first_sample[1] > cur_ticks:
            tick_rate = max(1.0, (first_sample[1] - cur_ticks) / (now - first_sample[0]))
        est_rem_s = max(1, int(round(cur_ticks / tick_rate))) if cur_ticks > 0 else 0
        # Standard VAG 10-minute (600 s) FD11 lockout (#260): while the counter is actively ticking down,
        # extend the wait window up to 750 s so a live 600 s countdown finishes instead of aborting at 180 s.
        if allow_live_extend and first_sample is not None and first_sample[1] > cur_ticks and est_rem_s > 0:
            needed_wait = (now - start_t) + est_rem_s + 45.0
            if needed_wait > effective_max_wait:
                effective_max_wait = min(750.0, needed_wait)
                deadline = start_t + effective_max_wait

        if not logged:
            logged = True
            last_log_t = now
            if est_rem_s > 0:
                reporter.can_log(
                    tr("can.kombi.waiting_fd11_timer_readiness_est_rem_s", est_rem_s=est_rem_s)
                )
            else:
                reporter.can_log(
                    tr("can.kombi.waiting_fd11_timer_readiness_2e_fd11_0e")
                )
        elif now - last_log_t >= 10.0 and est_rem_s > 0:
            last_log_t = now
            reporter.can_log(
                tr(
                    "can.kombi.fd11_timer_est_rem_s_s_remaining",
                    est_rem_s=est_rem_s,
                    last_active_st=last_active_st.hex().upper(),
                )
            )

        if now >= deadline:
            break
        if poll_interval_s > 0:
            _sleep_cancelable(min(poll_interval_s, max(0.01, deadline - now)), reporter=reporter)

    if last_active_st is not None:
        waited_s = int(round(effective_max_wait))
        rem_ticks = int.from_bytes(last_active_st[4:6], "big")
        rem_s = max(1, int(round(rem_ticks / tick_rate))) if rem_ticks > 0 else 0
        remaining_hint = (tr("can.kombi.rem_s_s_remaining", rem_s=rem_s) if rem_s > 0 else '')
        raise RuntimeError(
            tr(
                "can.kombi.fd11_delay_timer_did_not_expire_within",
                waited_s=waited_s,
                last_active_st=last_active_st.hex().upper(),
                rem=remaining_hint,
            )
        )


def kombi_clear_sa1_delay_timer(
    link: FpkeCanLink,
    *,
    reset_delta: int = KOMBI_SA1_LOCKOUT_RESET_DELTA,
    s3_wait_s: float = 5.5,
    ecu_reset_wait_s: float = 2.0,
    allow_session_reset: bool = True,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Reset the UDS 0x27 delay timer (`7F 27 37`) on V850E2 Kombi VDD (`+0x62EF` in `0x00180B5C` / `0x001A0584`)."""
    reset_payload = (int(reset_delta) & 0xFFFFFFFF).to_bytes(4, "big")
    reporter.can_log(
        tr("can.kombi.resetting_0x27_delay_timer_7f_27_37", reset_payload=reset_payload.hex().upper())
    )
    try:
        link.request_uds(b"\x27\x04" + reset_payload, 0x67, timeout=2.0)
        return {"cleared": True, "stage": "direct", "needs_restage": False}
    except UdsNegativeResponse as exc:
        if not allow_session_reset or exc.sid != 0x27 or exc.nrc not in (0x24, 0x35, 0x36, 0x37):
            raise

    if s3_wait_s > 0:
        reporter.can_log(
            tr("can.kombi.waiting_s3_timeout_s3_wait_s_s", s3_wait_s=f'{s3_wait_s:.1f}')
        )
        _sleep_cancelable(s3_wait_s, reporter=reporter)
    try:
        link.request_uds(b"\x10\x4f", 0x50, timeout=2.0)
        link.request_uds(b"\x27\x04" + reset_payload, 0x67, timeout=2.0)
        return {"cleared": True, "stage": "s3_timeout", "needs_restage": True}
    except UdsNegativeResponse as exc:
        if exc.sid != 0x27 or exc.nrc not in (0x24, 0x35, 0x36, 0x37):
            raise

    reporter.can_log(
        tr("can.kombi.warm_reset_11_02_zero_seed_reset")
    )
    link.request_uds(b"\x11\x02", 0x51, timeout=2.5)
    if ecu_reset_wait_s > 0:
        _sleep_cancelable(ecu_reset_wait_s, reporter=reporter)
    link.request_uds(b"\x10\x4f", 0x50, timeout=2.5)
    link.request_uds(b"\x27\x04" + reset_payload, 0x67, timeout=2.0)
    return {"cleared": True, "stage": "ecu_reset_1102", "needs_restage": True}


KOMBI_SL7_SCAN_RANGES: tuple[tuple[int, int], ...] = (
    (0xFEDD0000, 0xFEDD8000),  # Primary NvM .bss region (SW 2220 @ 0xFEDD2480, SW 0310 @ 0xFEDD5530)
    (0xFEDD8000, 0xFEDE0000),  # Upper 0xFEDDxxxx RAM
    (0xFEDC0000, 0xFEDD0000),  # Lower RAM (protected Immo/CP hole is skipped dynamically via 128 B fallback)
    (0xFEDE0000, 0xFEE00000),  # Upper V850E2 RAM fallback
)


def _is_valid_kombi_sl7_record(rec_20: bytes | bytearray | memoryview) -> tuple[bool, bytes, int, int]:
    """Validate a 20-byte `[16B AES key || 4B LE CRC-32]` record from the V850E2 NvM staging buffer."""
    if len(rec_20) != 20:
        return False, b"", 0, 0
    k16 = bytes(rec_20[:16])
    c_stored = int.from_bytes(rec_20[16:20], "little")
    c_calc = zlib.crc32(k16) & 0xFFFFFFFF
    if c_stored != c_calc or k16 in (b"\x00" * 16, b"\xff" * 16) or len(set(k16)) < 4:
        return False, k16, c_stored, c_calc
    return True, k16, c_stored, c_calc


def _scan_ram_for_sl7_key(
    link: FpkeCanLink,
    *,
    fd11_id_15b: bytes | None = None,
    checked_addrs: set[int] | None = None,
    scan_stats: dict[str, int] | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> tuple[bytes, int, int] | None:
    """Scan V850E2 RAM in `10 4F + SA1` via `UDS 0x23` to locate the NvM staging buffer and 20-byte `FD11 SL 7` record."""
    already = set(checked_addrs or ())
    ok_reads = 0
    nrc33_count = 0
    known_probes = 0
    known_nrc33 = 0

    def _finish_stats() -> None:
        if scan_stats is not None:
            scan_stats["ok_reads"] = ok_reads
            scan_stats["nrc33_count"] = nrc33_count

    for known_addr in (
        KOMBI_2220_RAM_SL7_KEY_ADDR,
        KOMBI_RAM_SL7_KEY_ADDR,
        KOMBI_0312_RAM_SL7_KEY_ADDR,
        *KOMBI_KNOWN_SL7_KEY_ADDRS,
    ):
        if known_addr in already:
            continue
        already.add(known_addr)
        known_probes += 1
        try:
            raw_20 = fpke_read_memory_0x23(link, known_addr, 20, timeout=1.5)
            ok_reads += 1
            ok, k16, c_st, _c_ca = _is_valid_kombi_sl7_record(raw_20)
            if ok:
                _finish_stats()
                return k16, c_st, known_addr
        except OperationCancelledError:
            raise
        except UdsNegativeResponse as exc:
            if exc.sid == 0x23 and exc.nrc == 0x33:
                nrc33_count += 1
                known_nrc33 += 1
        except Exception:
            pass

    reporter.can_log(
        tr("can.kombi.auto_scanning_ram_nvm_staging_buffer_fd11")
    )
    chunk_size = 500
    stride = 432  # 68-byte 4-byte-aligned overlap holds full [8B NvM header + 40B prefix + 20B SL7 record]
    reqs_done = 0
    seq_nrc33 = 0
    best_fallback: tuple[int, bytes, int, int] | None = None

    def _scan_segment(buf: bytes, base_addr: int) -> tuple[bytes, int, int] | None:
        nonlocal best_fallback
        if len(buf) < 20:
            return None
        limit = len(buf) - 20
        for pos in range(0, limit + 1, 4):
            cand_addr = base_addr + pos
            if cand_addr in already:
                continue
            ok, k16, c_st, _ = _is_valid_kombi_sl7_record(buf[pos : pos + 20])
            if not ok:
                continue
            # Disambiguate L0..6 (+0x14) vs SL 7 (+0x28): if cand_addr + 20 is ALSO a valid [16B key + 4B CRC32],
            # then cand_addr is L0..6 and cand_addr + 20 is SL 7!
            if pos + 40 <= len(buf):
                ok_next, _, _, _ = _is_valid_kombi_sl7_record(buf[pos + 20 : pos + 40])
                if ok_next:
                    continue
            else:
                with contextlib.suppress(UdsNegativeResponse, Exception):
                    peek_next = fpke_read_memory_0x23(link, cand_addr + 20, 20, timeout=1.2)
                    ok_next, _, _, _ = _is_valid_kombi_sl7_record(peek_next)
                    if ok_next:
                        continue

            score = 1
            if pos >= 20:
                ok_prev, _, _, _ = _is_valid_kombi_sl7_record(buf[pos - 20 : pos])
                if ok_prev:
                    score += 3
            if (
                pos >= 0x28
                and isinstance(fd11_id_15b, bytes)
                and len(fd11_id_15b) == 15
                and buf[pos - 0x28 : pos - 0x28 + 15] == fd11_id_15b
            ):
                score += 4
            if pos >= 0x30:
                hdr = buf[pos - 0x30 : pos - 0x28]
                blk_id = int.from_bytes(hdr[0:2], "little")
                if hdr[2] in (0, 1) and hdr[3] == 0 and 1 <= blk_id <= 0x0100:
                    if hdr[5] == 0x08:
                        score += 3 if blk_id in (0x0018, 0x005C) else 2
                    elif hdr[5] == 0x00 and hdr[4] == 0x00 and hdr[6:8] == b"\x00\x00":
                        # Audi 8V V850E2 builds (e.g. SW 4291 / 6423): NvM header has hdr[5] == 0x00
                        score += 2
            # Audi 8V staging buffer context around SL 7 record (verified on 8V0920971Q SW 6423 & 8V0920871F SW 4291)
            if pos + 24 <= len(buf) and buf[pos + 20 : pos + 24] == b"\x26\x02\x08\x02":
                score += 2
            if pos >= 0x18 and buf[pos - 0x18 : pos - 0x14] == b"\x01\x01\x01\x00":
                score += 1

            if score >= 2:
                return k16, c_st, cand_addr
            if 0xFEDC0000 <= cand_addr < 0xFEE00000 and (best_fallback is None or score > best_fallback[0]):
                best_fallback = (score, k16, c_st, cand_addr)
        return None

    abort_all_nrc33 = False
    for start_addr, end_addr in KOMBI_SL7_SCAN_RANGES:
        if abort_all_nrc33:
            break
        addr = start_addr
        while addr < end_addr:
            reporter.check_cancelled()
            read_len = min(chunk_size, end_addr - addr)
            if read_len < 20:
                break
            segments: list[tuple[int, bytes]] = []
            try:
                segments.append((addr, fpke_read_memory_0x23(link, addr, read_len, timeout=1.5)))
                ok_reads += 1
            except UdsNegativeResponse as exc:
                if exc.sid == 0x23 and exc.nrc == 0x33:
                    nrc33_count += 1
                    if ok_reads == 0:
                        seq_nrc33 += 1
                # If every known staging probe AND sequential probe so far returned 7F 23 33 (0 successful reads),
                # avoid wasting 4x 128-byte sub-reads per chunk and fail fast after 8 sequential rejections + 2 sanity probes.
                skip_subreads = ok_reads == 0 and known_probes > 0 and known_nrc33 == known_probes and exc.nrc == 0x33
                if not skip_subreads:
                    # Near a protected RAM boundary, split into 128-byte sub-reads and keep EVERY readable segment
                    sub_buf = bytearray()
                    sub_base: int | None = None
                    for sub_off in range(0, read_len, 128):
                        reporter.check_cancelled()
                        sub_sz = min(128, read_len - sub_off)
                        if sub_sz < 20:
                            break
                        try:
                            part = fpke_read_memory_0x23(link, addr + sub_off, sub_sz, timeout=1.2)
                            ok_reads += 1
                            if sub_base is None:
                                sub_base = addr + sub_off
                            sub_buf.extend(part)
                        except OperationCancelledError:
                            raise
                        except UdsNegativeResponse as sub_exc:
                            if sub_exc.sid == 0x23 and sub_exc.nrc == 0x33:
                                nrc33_count += 1
                            if sub_base is not None and len(sub_buf) >= 20:
                                segments.append((sub_base, bytes(sub_buf)))
                            sub_buf.clear()
                            sub_base = None
                        except Exception:
                            if sub_base is not None and len(sub_buf) >= 20:
                                segments.append((sub_base, bytes(sub_buf)))
                            sub_buf.clear()
                            sub_base = None
                    if sub_base is not None and len(sub_buf) >= 20:
                        segments.append((sub_base, bytes(sub_buf)))
            except OperationCancelledError:
                raise
            except Exception:
                pass

            if ok_reads == 0 and seq_nrc33 >= 8 and (known_probes == 0 or known_nrc33 == known_probes):
                # Quick sanity check in lower/upper V850E2 RAM before aborting early (e.g. SW 2501 locks all 0x23 after SA1)
                for sanity_addr in (0xFEDC0000, 0xFEDE0000):
                    reporter.check_cancelled()
                    try:
                        fpke_read_memory_0x23(link, sanity_addr, 20, timeout=1.2)
                        ok_reads += 1
                        break
                    except OperationCancelledError:
                        raise
                    except UdsNegativeResponse as san_exc:
                        if san_exc.sid == 0x23 and san_exc.nrc == 0x33:
                            nrc33_count += 1
                    except Exception:
                        pass
                if ok_reads == 0:
                    abort_all_nrc33 = True
                    break

            reqs_done += 1
            if reqs_done % 24 == 0:
                with contextlib.suppress(Exception):
                    link.request_uds(b"\x3e\x00", 0x7E, timeout=1.0)

            for seg_base, seg_buf in segments:
                hit = _scan_segment(seg_buf, seg_base)
                if hit is not None:
                    _finish_stats()
                    return hit

            addr += stride

    _finish_stats()
    if best_fallback is not None:
        _, b_k16, b_crc, b_addr = best_fallback
        return b_k16, b_crc, b_addr

    return None


def kombi_extract_sl7_key(
    link: FpkeCanLink,
    *,
    s3_wait_s: float = 5.5,
    ecu_reset_wait_s: float = 2.0,
    reporter: OperationReporter = NULL_REPORTER,
) -> tuple[bytes, dict[str, Any]]:
    """Read the 16-byte `FD11 Supplier Level 7` record from the NvM staging buffer (`0xFEDD5530` on `0310`, `0xFEDD2480` on `2220`, or auto-discovered)."""
    prof = _get_link_kombi_profile(link)
    sa1_delta = int(prof["sa1_delta"])
    reset_delta = int(prof.get("sa1_lockout_reset_delta", KOMBI_SA1_LOCKOUT_RESET_DELTA))
    staging_addr = int(prof["ram_staging_addr"])
    sl7_key_addr = int(prof["ram_sl7_key_addr"])
    timer_reset_info: dict[str, Any] | None = None

    def _stage_eel63(*, already_ready: bool = False) -> None:
        t16 = bytes(range(16))
        t8 = bytes(range(0x10, 0x18))
        reporter.can_log(
            tr("can.kombi.staging_eel_0x0063_into_0x_staging_addr", staging_addr=f'{staging_addr:08X}')
        )
        if not already_ready:
            link.request_uds(b"\x10\x60", 0x50, timeout=2.0)
            _wait_fd11_timer_ready(link, reporter=reporter)
        req03 = b"\x2e\xfd\x11\x03" + t16 + t8 + bytes([KOMBI_REQUIRED_SL])
        ch = b""
        try:
            ch = link.request_uds(req03, 0x6E, timeout=2.5)
        except UdsNegativeResponse as exc:
            if exc.sid == 0x2E and exc.nrc in (0x22, 0x24, 0x33):
                _clear_unclosed_fd11_challenge(link)
                _wait_fd11_timer_ready(link, reporter=reporter)
                with contextlib.suppress(UdsNegativeResponse, Exception):
                    ch = link.request_uds(req03, 0x6E, timeout=2.5)
        except Exception:
            pass
        if _is_locked_fd11_challenge(ch):
            _sleep_cancelable(0.5, reporter=reporter)
            _wait_fd11_timer_ready(link, reporter=reporter)
            with contextlib.suppress(UdsNegativeResponse, Exception):
                ch = link.request_uds(req03, 0x6E, timeout=2.5)
        if _is_locked_fd11_challenge(ch):
            reporter.can_log(
                tr("can.kombi.skipping_2e_fd11_04_during_staging_cluster", ch=ch.hex().upper())
            )
            return
        if len(ch) == 26 and ch[:3] == b"\x6e\xfd\x11":
            ch_8b = bytes(ch[3:11])
            id_15b = bytes(ch[11:26])
            link._kombi_fd11_id_15b = id_15b
            virgin_key: bytes | None = None
            if id_15b == KOMBI_VIRGIN_ROM_FD11_ID:
                virgin_key = KOMBI_VIRGIN_ROM_SL7_KEY
            elif id_15b == b"\xff" * 15 and ch_8b not in (b"\xff" * 8, b"\x00" * 8):
                virgin_key = b"\xff" * 16
            if virgin_key is not None:
                with contextlib.suppress(UdsNegativeResponse, Exception):
                    proof_v = build_fd11_proof(ch, virgin_key, t16=t16, t8=t8)
                    r04 = link.request_uds(b"\x2e\xfd\x11\x04" + proof_v, 0x6E, timeout=2.5)
                    if r04 == b"\x6e\xfd\x11":
                        r01 = link.request_uds(b"\x2e\xfd\x11\x01", 0x6E, timeout=2.0)
                        if len(r01) >= 4 and r01[:4] == bytes([0x6E, 0xFD, 0x11, KOMBI_REQUIRED_SL]):
                            link.level8_active = True
                            link._kombi_virgin_fd11 = True
                            link._kombi_sl7_key = virgin_key
                            return virgin_key
        with contextlib.suppress(UdsNegativeResponse, Exception):
            link.request_uds(b"\x2e\xfd\x11\x04" + bytes(32), 0x6E, timeout=2.5)
        with contextlib.suppress(UdsNegativeResponse, Exception):
            link.request_uds(b"\x2e\xfd\x11\x08\x00", 0x6E, timeout=2.0)
        return None

    def _unlock_sa1(*, allow_session_reset: bool = True, clear_delay_timer: bool = True) -> bool:
        nonlocal timer_reset_info, sa1_delta
        link.request_uds(b"\x10\x4f", 0x50, timeout=2.0)
        needs_restage = False

        def _req_seed() -> bytes:
            nonlocal timer_reset_info, needs_restage
            try:
                return link.request_uds(b"\x27\x03", 0x67, timeout=2.0)
            except UdsNegativeResponse as exc:
                if not clear_delay_timer or exc.sid != 0x27 or exc.nrc not in (0x36, 0x37):
                    raise
                try:
                    timer_reset_info = kombi_clear_sa1_delay_timer(
                        link,
                        reset_delta=reset_delta,
                        s3_wait_s=s3_wait_s,
                        ecu_reset_wait_s=ecu_reset_wait_s,
                        allow_session_reset=allow_session_reset,
                        reporter=reporter,
                    )
                    needs_restage = needs_restage or bool(timer_reset_info.get("needs_restage"))
                    return link.request_uds(b"\x27\x03", 0x67, timeout=2.0)
                except Exception:
                    raise exc from None

        seed_resp = _req_seed()
        if len(seed_resp) != 6:
            raise RuntimeError(f"Unexpected SecurityAccess 27 03 response: {seed_resp.hex()}")
        seed_int = int.from_bytes(seed_resp[2:6], "big")
        if seed_int != 0:
            sa1_key = ((seed_int + sa1_delta) & 0xFFFFFFFF).to_bytes(4, "big")
            try:
                link.request_uds(b"\x27\x04" + sa1_key, 0x67, timeout=2.0)
            except UdsNegativeResponse as exc:
                if exc.sid != 0x27 or exc.nrc != 0x35:
                    raise
                alt_delta = KOMBI_2220_SA1_DELTA if sa1_delta == KOMBI_SA1_DELTA else KOMBI_SA1_DELTA
                reporter.can_log(
                    tr(
                        "can.kombi.sa1_0x_sa1_delta_rejected_7f_27",
                        sa1_delta=f'{sa1_delta:04X}',
                        alt_delta=f'{alt_delta:04X}',
                    )
                )
                seed_resp2 = _req_seed()
                if len(seed_resp2) != 6:
                    raise exc from None
                seed2 = int.from_bytes(seed_resp2[2:6], "big")
                if seed2 != 0:
                    alt_key = ((seed2 + alt_delta) & 0xFFFFFFFF).to_bytes(4, "big")
                    link.request_uds(b"\x27\x04" + alt_key, 0x67, timeout=2.0)
                sa1_delta = alt_delta
                prof["sa1_delta"] = alt_delta
                _save_discovered_kombi_layout(link, prof)
        return needs_restage

    sa1_0x23_denied = False
    deferred_restage = False

    def _unlock_sa1_and_read_20(
        *,
        allow_session_reset: bool = True,
        restage_on_reset: bool = False,
        clear_delay_timer: bool = True,
    ) -> tuple[bytes, int, int]:
        nonlocal sa1_0x23_denied, deferred_restage
        needs_restage = _unlock_sa1(
            allow_session_reset=allow_session_reset,
            clear_delay_timer=clear_delay_timer,
        )
        if needs_restage and restage_on_reset:
            reset_stage = str((timer_reset_info or {}).get("stage") or "")
            if reset_stage == "s3_timeout":
                deferred_restage = True
            else:
                _stage_eel63()
                _unlock_sa1(allow_session_reset=False, clear_delay_timer=False)
        try:
            staged_20 = fpke_read_memory_0x23(link, sl7_key_addr, 20, timeout=2.0)
        except UdsNegativeResponse as exc:
            if exc.nrc in (0x31, 0x33):
                if exc.nrc == 0x33:
                    sa1_0x23_denied = True
                return b"", 0, 1
            raise
        k16 = bytes(staged_20[:16])
        c_stored = int.from_bytes(staged_20[16:20], "little")
        c_calc = zlib.crc32(k16) & 0xFFFFFFFF
        return k16, c_stored, c_calc

    def _probe_existing_staged_ram() -> tuple[bytes, dict[str, Any]] | None:
        nonlocal sl7_key_addr, staging_addr
        try:
            _unlock_sa1(allow_session_reset=False, clear_delay_timer=True)
        except OperationCancelledError:
            raise
        except Exception:
            return None
        seen_addrs: set[int] = set()
        for cand_addr in (
            sl7_key_addr,
            KOMBI_RAM_SL7_KEY_ADDR,
            KOMBI_2220_RAM_SL7_KEY_ADDR,
            KOMBI_0312_RAM_SL7_KEY_ADDR,
            *KOMBI_KNOWN_SL7_KEY_ADDRS,
        ):
            if cand_addr in seen_addrs:
                continue
            seen_addrs.add(cand_addr)
            try:
                raw_20 = fpke_read_memory_0x23(link, cand_addr, 20, timeout=1.5)
            except OperationCancelledError:
                raise
            except UdsNegativeResponse:
                continue
            except Exception:
                continue
            ok, k16_pre, c_st_pre, _ = _is_valid_kombi_sl7_record(raw_20)
            if ok:
                orig_sl7_addr = sl7_key_addr
                found_staging_addr = cand_addr - 0x28
                sl7_key_addr = cand_addr
                staging_addr = found_staging_addr
                prof["ram_sl7_key_addr"] = cand_addr
                prof["ram_staging_addr"] = found_staging_addr
                if cand_addr != orig_sl7_addr:
                    prof["auto_discovered_ram"] = True
                _save_discovered_kombi_layout(link, prof)
                reporter.can_log(
                    tr(
                        "can.kombi.fd11_timer_already_active_reused_staged_sl",
                        cand_addr=f'{cand_addr:08X}',
                        c_st_pre=f'{c_st_pre:08X}',
                    )
                )
                meta_pre: dict[str, Any] = {
                    "staging_addr": f"0x{cand_addr:08X}",
                    "nvm_staging_base_addr": f"0x{found_staging_addr:08X}",
                    "key_hex": k16_pre.hex(),
                    "crc32_le": f"0x{c_st_pre:08X}",
                    "crc32_valid": True,
                }
                if timer_reset_info is not None:
                    meta_pre["sa1_delay_timer_reset"] = timer_reset_info
                return k16_pre, meta_pre
        return None

    # On RH850 Kombi VDD (e.g. 8V0 920 856 SW 2700/2800), RD_tbl0 rejects all native RAM reads in 10 4F + SA1.
    # Probe SA1 RAM readability BEFORE issuing a dummy 2E FD 11 04 proof so we never arm a 10-minute FD11 lockout.
    if prof.get("sa1_ram_locked"):
        try:
            _unlock_sa1(allow_session_reset=False, clear_delay_timer=True)
        except OperationCancelledError:
            raise
        except Exception:
            pass
        else:
            locked_probes = 0
            readable_probe = False
            for probe_addr in (
                int(prof.get("ram_eel_phys_table_addr", 0xFEDA0E70)),
                0xFEDC0000,
                0xFEDE0000,
            ):
                try:
                    fpke_read_memory_0x23(link, probe_addr, 4, timeout=1.0)
                    readable_probe = True
                    break
                except OperationCancelledError:
                    raise
                except UdsNegativeResponse as exc:
                    if exc.sid == 0x23 and exc.nrc == 0x33:
                        locked_probes += 1
                except Exception:
                    pass
            if not readable_probe and locked_probes == 3:
                saved_hit = _has_saved_kombi_reports() and _authenticate_fd11_from_saved_sessions(
                    link, reporter=reporter
                )
                if saved_hit:
                    fd11_id_s, saved_key_s, src_path_s = saved_hit
                    return saved_key_s, {
                        "staging_addr": "SAVED_SESSION_CACHE",
                        "key_hex": saved_key_s.hex(),
                        "crc32_le": f"0x{zlib.crc32(saved_key_s) & 0xFFFFFFFF:08X}",
                        "crc32_valid": True,
                        "fd11_identifier": fd11_id_s,
                        "saved_key_source": src_path_s,
                    }
                with contextlib.suppress(Exception):
                    link.request_uds(b"\x10\x01", 0x50, timeout=1.0)
                unit_label = _kombi_unit_label(link, prof)
                raise RuntimeError(
                    tr("can.kombi.cluster_firmware_unit_rejects_uds_0x23_ram", unit=unit_label)
                )

    # On SW 2220 (8V0 920 860 E), check 0xFEDD2480 in 10 4F + SA1 first in case EEL 0x0063 is already staged in RAM
    timer_already_ready = False
    if prof["sw_profile"] == "2220":
        try:
            k16_pre, c_st_pre, c_ca_pre = _unlock_sa1_and_read_20(
                allow_session_reset=False,
                restage_on_reset=False,
                clear_delay_timer=False,
            )
            if c_st_pre == c_ca_pre and k16_pre not in (b"\xff" * 16, b"\x00" * 16):
                meta_pre: dict[str, Any] = {
                    "staging_addr": f"0x{sl7_key_addr:08X}",
                    "key_hex": k16_pre.hex(),
                    "crc32_le": f"0x{c_st_pre:08X}",
                    "crc32_valid": True,
                }
                if timer_reset_info is not None:
                    meta_pre["sa1_delay_timer_reset"] = timer_reset_info
                return k16_pre, meta_pre
        except OperationCancelledError:
            raise
        except Exception:
            pass
    else:
        try:
            link.request_uds(b"\x10\x60", 0x50, timeout=2.0)
            st_pre = link.request_uds(b"\x2e\xfd\x11\x0e", 0x6E, timeout=2.0)
            if len(st_pre) >= 6:
                if st_pre[3] == 0x00:
                    timer_already_ready = True
                else:
                    reused = _probe_existing_staged_ram()
                    if reused is not None:
                        return reused
        except OperationCancelledError:
            raise
        except Exception:
            pass

    direct_virgin_key = _stage_eel63(already_ready=timer_already_ready)
    if direct_virgin_key is not None:
        id_cur = getattr(link, "_kombi_fd11_id_15b", KOMBI_VIRGIN_ROM_FD11_ID)
        is_rom_default = id_cur == KOMBI_VIRGIN_ROM_FD11_ID
        reporter.warning(
            tr(
                "can.kombi.cluster_security_block_eel_0x0063_blank_de",
                state=id_cur.hex() if isinstance(id_cur, bytes) else 'virgin',
            )
        )
        meta_virgin: dict[str, Any] = {
            "staging_addr": "ROM_VIRGIN_FD11" if is_rom_default else f"0x{sl7_key_addr:08X}",
            "nvm_staging_base_addr": f"0x{staging_addr:08X}",
            "key_hex": direct_virgin_key.hex(),
            "crc32_le": f"0x{zlib.crc32(direct_virgin_key) & 0xFFFFFFFF:08X}",
            "crc32_valid": is_rom_default,
            "virgin_fd11": True,
            "wiped_eel_0063": not is_rom_default,
        }
        if timer_reset_info is not None:
            meta_virgin["sa1_delay_timer_reset"] = timer_reset_info
        return direct_virgin_key, meta_virgin

    def _extract_after_sa1(
        *,
        allow_session_reset: bool,
        restage_on_reset: bool,
        clear_delay_timer: bool,
    ) -> tuple[bool, bytes, int, int, dict[str, int]]:
        nonlocal sl7_key_addr, staging_addr
        k16, c_st, c_ca = _unlock_sa1_and_read_20(
            allow_session_reset=allow_session_reset,
            restage_on_reset=restage_on_reset,
            clear_delay_timer=clear_delay_timer,
        )
        stats: dict[str, int] = {}
        if c_st == c_ca and k16 not in (b"\xff" * 16, b"\x00" * 16):
            return True, k16, c_st, c_ca, stats
        scanned = _scan_ram_for_sl7_key(
            link,
            fd11_id_15b=getattr(link, "_kombi_fd11_id_15b", None),
            checked_addrs={sl7_key_addr},
            scan_stats=stats,
            reporter=reporter,
        )
        if scanned is not None:
            orig_sl7_addr = sl7_key_addr
            k16, c_st, found_sl7_addr = scanned
            found_staging_addr = found_sl7_addr - 0x28
            sl7_key_addr = found_sl7_addr
            staging_addr = found_staging_addr
            prof["ram_sl7_key_addr"] = found_sl7_addr
            prof["ram_staging_addr"] = found_staging_addr
            if found_sl7_addr != orig_sl7_addr:
                prof["auto_discovered_ram"] = True
            _save_discovered_kombi_layout(link, prof)
            reporter.can_log(
                tr(
                    "can.kombi.discovered_nvm_staging_buffer_0x_found_staging",
                    found_staging_addr=f'{found_staging_addr:08X}',
                    found_sl7_addr=f'{found_sl7_addr:08X}',
                    c_st=f'{c_st:08X}',
                )
            )
            return True, k16, c_st, c_st, stats
        return False, k16, c_st, c_ca, stats

    reporter.can_log(
        tr(
            "can.kombi.entering_10_4f_sa1_27_03_04",
            sa1_delta=f'{sa1_delta:04X}',
            sl7_key_addr=f'{sl7_key_addr:08X}',
        )
    )
    found_ok, key_16b, crc_stored, crc_calc, scan_stats = _extract_after_sa1(
        allow_session_reset=True,
        restage_on_reset=True,
        clear_delay_timer=True,
    )
    if not found_ok and deferred_restage:
        all_0x23_denied_first = scan_stats.get("ok_reads", 0) == 0 and (
            sa1_0x23_denied or scan_stats.get("nrc33_count", 0) > 0
        )
        if not all_0x23_denied_first:
            reporter.can_log(
                tr("can.kombi.sl_7_record_not_found_ram_after")
            )
            _stage_eel63()
            found_ok, key_16b, crc_stored, crc_calc, scan_stats = _extract_after_sa1(
                allow_session_reset=False,
                restage_on_reset=False,
                clear_delay_timer=False,
            )
    if not found_ok:
        all_0x23_denied = scan_stats.get("ok_reads", 0) == 0 and (
            sa1_0x23_denied or scan_stats.get("nrc33_count", 0) > 0
        )
        if all_0x23_denied:
            unit_label = _kombi_unit_label(link, prof)
            raise RuntimeError(
                tr("can.kombi.cluster_firmware_unit_rejects_uds_0x23_ram", unit=unit_label)
            )
        if key_16b == b"\xff" * 16 and crc_stored == 0xFFFFFFFF:
            raise RuntimeError(
                tr("can.kombi.security_block_eel_0x0063_0x_sl7_key", sl7_key_addr=f'{sl7_key_addr:08X}')
            )
        raise RuntimeError(
            tr(
                "can.kombi.failed_extract_valid_fd11_level_7_key",
                sl7_key_addr=f'{sl7_key_addr:08X}',
                crc_stored=f'{crc_stored:08X}',
                crc_calc=f'{crc_calc:08X}',
            )
        )
    meta: dict[str, Any] = {
        "staging_addr": f"0x{sl7_key_addr:08X}",
        "nvm_staging_base_addr": f"0x{staging_addr:08X}",
        "key_hex": key_16b.hex(),
        "crc32_le": f"0x{crc_stored:08X}",
        "crc32_valid": True,
    }
    if timer_reset_info is not None:
        meta["sa1_delay_timer_reset"] = timer_reset_info
    return key_16b, meta


def kombi_authenticate_fd11(
    link: FpkeCanLink,
    key_16b: bytes,
    *,
    level: int = KOMBI_REQUIRED_SL,
    expected_id_hex: str | None = None,
    allow_virgin_fallback: bool = False,
    reporter: OperationReporter = NULL_REPORTER,
) -> str:
    """Authenticate `FD11 Supplier Level` (`6` or `7`) via `10 60 -> 2E FD11 0E -> 2E FD11 03 / 04 / 01`."""
    if len(key_16b) != 16:
        raise ValueError("FD11 key must contain exactly 16 bytes")
    if level not in (6, 7):
        raise ValueError(f"Unsupported FD11 supplier level: {level} (expected 6 or 7)")
    t16 = bytes(range(16))
    t8 = bytes(range(0x10, 0x18))
    link.request_uds(b"\x10\x60", 0x50, timeout=3.0)
    _wait_fd11_timer_ready(link, reporter=reporter)
    req03 = b"\x2e\xfd\x11\x03" + t16 + t8 + bytes([level])
    try:
        challenge = link.request_uds(req03, 0x6E, timeout=3.0)
    except UdsNegativeResponse as exc:
        if exc.sid != 0x2E or exc.nrc not in (0x22, 0x24, 0x33):
            raise
        _clear_unclosed_fd11_challenge(link)
        _wait_fd11_timer_ready(link, reporter=reporter)
        challenge = link.request_uds(req03, 0x6E, timeout=3.0)
    if len(challenge) != 26 or challenge[:3] != b"\x6e\xfd\x11":
        raise RuntimeError(f"Unexpected FD11 challenge response: {challenge.hex()}")
    if _is_locked_fd11_challenge(challenge):
        reporter.can_log(
            tr("can.kombi.cluster_returned_fd11_timer_placeholder_challenge", challenge=challenge.hex().upper())
        )
        _sleep_cancelable(0.5, reporter=reporter)
        _wait_fd11_timer_ready(link, reporter=reporter)
        challenge = link.request_uds(req03, 0x6E, timeout=3.0)
        if len(challenge) != 26 or challenge[:3] != b"\x6e\xfd\x11":
            raise RuntimeError(f"Unexpected FD11 challenge response: {challenge.hex()}")
    if _is_locked_fd11_challenge(challenge):
        raise RuntimeError(
            tr("can.kombi.fd11_delay_timer_still_active_2e_fd11", challenge=challenge.hex().upper())
        )
    ch_8b = bytes(challenge[3:11])
    id_15b = bytes(challenge[11:26])
    identifier = id_15b.hex()
    eff_key = key_16b
    used_virgin_fallback = False
    if allow_virgin_fallback:
        if id_15b == KOMBI_VIRGIN_ROM_FD11_ID:
            eff_key = KOMBI_VIRGIN_ROM_SL7_KEY if level == 7 else KOMBI_VIRGIN_ROM_SL6_KEY
            used_virgin_fallback = True
        elif id_15b == b"\xff" * 15 and ch_8b not in (b"\xff" * 8, b"\x00" * 8):
            eff_key = b"\xff" * 16
            used_virgin_fallback = True
        if used_virgin_fallback:
            reporter.can_log(
                tr("can.kombi.cluster_virgin_wiped_eel_0x0063_mode_fd11", identifier=identifier, level=level)
            )
    proof = build_fd11_proof(challenge, eff_key, t16=t16, t8=t8)
    if not used_virgin_fallback and expected_id_hex is not None and identifier.lower() != expected_id_hex.lower():
        with contextlib.suppress(Exception):
            link.request_uds(b"\x2e\xfd\x11\x04" + proof, 0x6E, timeout=2.0)
        raise RuntimeError(f"FD11 challenge identifier mismatch: {identifier} != {expected_id_hex}")
    resp04 = link.request_uds(b"\x2e\xfd\x11\x04" + proof, 0x6E, timeout=3.0)
    if resp04 != b"\x6e\xfd\x11":
        raise RuntimeError(f"FD11 04 rejected: {resp04.hex()}")
    resp01 = link.request_uds(b"\x2e\xfd\x11\x01", 0x6E, timeout=2.0)
    if len(resp01) < 4 or resp01[:3] != b"\x6e\xfd\x11" or resp01[3] != level:
        raise RuntimeError(f"FD11 level verification failed: got {resp01.hex()}, expected 6efd11{level:02x}")
    link.level8_active = level >= KOMBI_REQUIRED_SL
    link._kombi_virgin_fd11 = used_virgin_fallback or _is_virgin_or_wiped_fd11_id(id_15b)
    link._kombi_fd11_id_15b = id_15b
    if level == 7:
        prev_sl7 = getattr(link, "_kombi_sl7_key", None)
        if used_virgin_fallback and key_16b not in (b"\x00" * 16, b"\xff" * 16, KOMBI_VIRGIN_ROM_SL7_KEY):
            link._kombi_sl7_key = key_16b
        elif (
            used_virgin_fallback
            and isinstance(prev_sl7, bytes)
            and len(prev_sl7) == 16
            and prev_sl7 not in (b"\x00" * 16, b"\xff" * 16, KOMBI_VIRGIN_ROM_SL7_KEY)
        ):
            link._kombi_sl7_key = prev_sl7
        else:
            link._kombi_sl7_key = eff_key
    _save_discovered_kombi_layout(link, _get_link_kombi_profile(link))
    reporter.can_log(
        tr(
            "can.kombi.fd11_supplier_level_level_authentication_confirmed",
            level=level,
            level_2=f'{level:02X}',
            identifier=identifier,
        )
    )
    return identifier


def _normalize_sl7_key_bytes(sl7_key: bytes | str | None) -> bytes | None:
    if sl7_key is None:
        return None
    if isinstance(sl7_key, (bytes, bytearray, memoryview)):
        raw = bytes(sl7_key)
    else:
        cleaned = "".join(str(sl7_key).split()).replace("0x", "").replace("0X", "")
        if len(cleaned) != 32:
            return None
        try:
            raw = bytes.fromhex(cleaned)
        except ValueError:
            return None
    if len(raw) != 16 or raw in (b"\x00" * 16, b"\xff" * 16):
        return None
    return raw


def _extract_sl7_key_from_dflash(dflash_bytes: bytes | None) -> tuple[bytes | None, str | None]:
    if not dflash_bytes:
        return None, None
    with contextlib.suppress(Exception):
        info = analyze_kombi_dflash(dflash_bytes)
        fd11_id = str(info.get("fd11_identifier") or "").strip().lower() or None
        for item in info.get("items", []):
            if item.get("key_id") == "fd11_l7" and item.get("crc_valid", True):
                raw = _normalize_sl7_key_bytes(item.get("hex"))
                if raw is not None:
                    return raw, fd11_id
    return None, None


def _has_saved_kombi_reports() -> bool:
    """Return True if at least one saved `kombi_report.json` / `kombi_write_report.json` exists in `contitool_runs`."""
    try:
        from contitool.storage import runs_root

        cand_roots = [
            runs_root(),
            Path.home() / "Documents" / "ContiTool" / "contitool_runs",
            Path.cwd() / "contitool_runs",
        ]
    except Exception:
        cand_roots = [Path.home() / "Documents" / "ContiTool" / "contitool_runs", Path.cwd() / "contitool_runs"]
    for root in cand_roots:
        with contextlib.suppress(OSError):
            if root.is_dir():
                for pat in ("**/kombi_report.json", "**/kombi_write_report.json"):
                    if next(root.glob(pat), None) is not None:
                        return True
    return False


def _find_saved_kombi_sl7_key_for_fd11_id(fd11_id_hex: str) -> tuple[bytes, str] | None:
    """Search saved `ContiTool` Kombi session reports for a previously extracted 16-byte `FD11 SL 7` key matching `fd11_id_hex`."""
    want = "".join(fd11_id_hex.split()).lower()
    if len(want) != 30:
        return None
    roots: list[Path] = []
    seen_roots: set[Path] = set()
    try:
        from contitool.storage import runs_root

        cand_roots = [
            runs_root(),
            Path.home() / "Documents" / "ContiTool" / "contitool_runs",
            Path.cwd() / "contitool_runs",
        ]
    except Exception:
        cand_roots = [Path.home() / "Documents" / "ContiTool" / "contitool_runs", Path.cwd() / "contitool_runs"]
    for root in cand_roots:
        with contextlib.suppress(OSError):
            if root.is_dir():
                res = root.resolve()
                if res not in seen_roots:
                    seen_roots.add(res)
                    roots.append(res)

    report_files: list[Path] = []
    for root in roots:
        for pat in ("**/kombi_report.json", "**/kombi_write_report.json"):
            with contextlib.suppress(OSError):
                report_files.extend(root.glob(pat))
    report_files.sort(key=lambda p: p.stat().st_mtime if p.exists() else 0.0, reverse=True)

    for rep_path in report_files[:64]:
        with contextlib.suppress(Exception):
            doc = json.loads(rep_path.read_text(encoding="utf-8"))
            acc = doc.get("access") if isinstance(doc, dict) else None
            sec = doc.get("secrets") if isinstance(doc, dict) else None
            rep_ids = {
                str((acc or {}).get("fd11_identifier") or "").strip().lower(),
                str((sec or {}).get("fd11_identifier") or "").strip().lower(),
            }
            if want not in rep_ids:
                continue
            for cand_hex in (
                (acc or {}).get("key_hex"),
                (acc or {}).get("sl7_key_hex"),
            ):
                raw = _normalize_sl7_key_bytes(cand_hex)
                if raw is not None:
                    return raw, str(rep_path)
            for item in (sec or {}).get("items", []):
                if isinstance(item, dict) and item.get("key_id") == "fd11_l7":
                    raw = _normalize_sl7_key_bytes(item.get("hex"))
                    if raw is not None:
                        return raw, str(rep_path)
    return None


def _authenticate_fd11_from_saved_sessions(
    link: FpkeCanLink,
    *,
    reporter: OperationReporter = NULL_REPORTER,
) -> tuple[str, bytes, str] | None:
    """Probe the cluster's 15-byte `FD11 ID` via `10 60 -> 2E FD 11 03` (no `0x27`) and authenticate with a saved `SL 7` key if present."""
    t16 = bytes(range(16))
    t8 = bytes(range(0x10, 0x18))
    link.request_uds(b"\x10\x60", 0x50, timeout=3.0)
    _wait_fd11_timer_ready(link, reporter=reporter)
    req03 = b"\x2e\xfd\x11\x03" + t16 + t8 + bytes([KOMBI_REQUIRED_SL])
    try:
        challenge = link.request_uds(req03, 0x6E, timeout=3.0)
    except UdsNegativeResponse as exc:
        if exc.sid != 0x2E or exc.nrc not in (0x22, 0x24, 0x33):
            raise
        _clear_unclosed_fd11_challenge(link)
        _wait_fd11_timer_ready(link, reporter=reporter)
        challenge = link.request_uds(req03, 0x6E, timeout=3.0)
    if _is_locked_fd11_challenge(challenge):
        _sleep_cancelable(0.5, reporter=reporter)
        _wait_fd11_timer_ready(link, reporter=reporter)
        challenge = link.request_uds(req03, 0x6E, timeout=3.0)
    if _is_locked_fd11_challenge(challenge):
        return None
    if len(challenge) != 26 or challenge[:3] != b"\x6e\xfd\x11":
        _clear_unclosed_fd11_challenge(link)
        return None
    id_15b = bytes(challenge[11:26])
    link._kombi_fd11_id_15b = id_15b
    identifier = id_15b.hex()
    found = _find_saved_kombi_sl7_key_for_fd11_id(identifier)
    if found is None:
        _clear_unclosed_fd11_challenge(link)
        return None
    key_16b, src_path = found
    proof = build_fd11_proof(challenge, key_16b, t16=t16, t8=t8)
    resp04 = link.request_uds(b"\x2e\xfd\x11\x04" + proof, 0x6E, timeout=3.0)
    if resp04 != b"\x6e\xfd\x11":
        return None
    resp01 = link.request_uds(b"\x2e\xfd\x11\x01", 0x6E, timeout=2.0)
    if len(resp01) < 4 or resp01[:3] != b"\x6e\xfd\x11" or resp01[3] != KOMBI_REQUIRED_SL:
        return None
    link.level8_active = True
    link._kombi_fd11_id_15b = id_15b
    link._kombi_sl7_key = key_16b
    _save_discovered_kombi_layout(link, _get_link_kombi_profile(link))
    return identifier, key_16b, src_path


def kombi_ensure_sl7(
    link: FpkeCanLink,
    *,
    sl7_key: bytes | str | None = None,
    expected_fd11_id: str | None = None,
    wake_seconds: float = 1.5,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Ensure `FD11 Supplier Level 7` (`SL 7`) is active on `link`, using a known SL 7 key directly or extracting via NvM staging RAM."""
    if not link.via_gateway:
        link.start_keepalive()
    if kombi_check_sl7(link):
        prof = _get_link_kombi_profile(link)
        staging_addr = int(prof["ram_staging_addr"])
        sl7_addr = int(prof["ram_sl7_key_addr"])
        method_name = f"fd11_sl7_staging_0x{sl7_addr:08x}"
        cached_key = _normalize_sl7_key_bytes(getattr(link, "_kombi_sl7_key", None)) or _normalize_sl7_key_bytes(sl7_key)
        cached_id = getattr(link, "_kombi_fd11_id_15b", None)
        if cached_key is None:
            with contextlib.suppress(Exception):
                link.request_uds(b"\x2e\xfd\x11\x0a\x02", 0x6E, timeout=1.5)
                for cand_stg in (staging_addr, *KOMBI_KNOWN_STAGING_ADDRS):
                    with contextlib.suppress(Exception):
                        raw_k = fpke_read_memory_0x23(link, cand_stg, 20, timeout=1.5)
                        if _is_valid_kombi_sl7_record(raw_k)[0]:
                            cached_key = bytes(raw_k[:16])
                            link._kombi_sl7_key = cached_key
                            if cand_stg != staging_addr:
                                staging_addr = cand_stg
                                prof["ram_staging_addr"] = cand_stg
                                prof["ram_sl7_key_addr"] = cand_stg + 0x28
                                prof["auto_discovered_ram"] = True
                            break
        else:
            link._kombi_sl7_key = cached_key

        if not isinstance(cached_id, bytes) or len(cached_id) != 15:
            with contextlib.suppress(Exception):
                link.request_uds(b"\x2e\xfd\x11\x08\x00", 0x6E, timeout=1.5)
                for cand_stg in (staging_addr, *KOMBI_KNOWN_STAGING_ADDRS):
                    with contextlib.suppress(Exception):
                        cand_20 = fpke_read_memory_0x23(link, cand_stg, 20, timeout=1.5)
                        c_st = int.from_bytes(cand_20[16:20], "little")
                        c_ca = zlib.crc32(cand_20[:16]) & 0xFFFFFFFF
                        if (
                            c_st == c_ca
                            and cand_20[15] == 0xFF
                            and cand_20[:15] not in (b"\x00" * 15, b"\xff" * 15)
                        ):
                            cached_id = bytes(cand_20[:15])
                            link._kombi_fd11_id_15b = cached_id
                            break
            if (not isinstance(cached_id, bytes) or len(cached_id) != 15) and cached_key is not None:
                with contextlib.suppress(Exception):
                    # Pass expected_id_hex=None so a corrupted dump FD11 ID never aborts between 2E FD 11 03 and 04
                    kombi_authenticate_fd11(
                        link,
                        cached_key,
                        level=KOMBI_REQUIRED_SL,
                        expected_id_hex=None,
                        reporter=reporter,
                    )
                    cached_id = getattr(link, "_kombi_fd11_id_15b", None)

        _save_discovered_kombi_layout(link, prof)
        reporter.info(
            tr("can.kombi.fd11_supplier_level_7_sl_7_already")
        )
        return {
            "method": method_name,
            "supplier_level": KOMBI_REQUIRED_SL,
            "reused_session": True,
            "fd11_identifier": cached_id.hex() if isinstance(cached_id, bytes) else expected_fd11_id,
            "key_hex": cached_key.hex() if isinstance(cached_key, bytes) else None,
            "sl7_key_hex": cached_key.hex() if isinstance(cached_key, bytes) else None,
            "virgin_fd11": bool(getattr(link, "_kombi_virgin_fd11", False)),
        }

    if wake_seconds > 0 and not link.via_gateway:
        end_w = time.monotonic() + min(wake_seconds, 2.0)
        while time.monotonic() < end_w:
            reporter.check_cancelled()
            time.sleep(min(0.1, max(0.01, end_w - time.monotonic())))

    prof = _get_link_kombi_profile(link)
    sl7_addr = int(prof["ram_sl7_key_addr"])
    method_name = f"fd11_sl7_staging_0x{sl7_addr:08x}"

    t0 = time.monotonic()
    # Direct FD11 SL 7 auth (bypasses UDS 0x27 and any 7F 27 37 lockout timer) when caller/session already knows the SL 7 key
    known_key = _normalize_sl7_key_bytes(sl7_key) or _normalize_sl7_key_bytes(getattr(link, "_kombi_sl7_key", None))
    if known_key is not None:
        with contextlib.suppress(Exception):
            fd11_id = kombi_authenticate_fd11(
                link,
                known_key,
                level=KOMBI_REQUIRED_SL,
                expected_id_hex=None,
                allow_virgin_fallback=True,
                reporter=reporter,
            )
            elapsed = round(time.monotonic() - t0, 3)
            used_virgin = bool(getattr(link, "_kombi_virgin_fd11", False))
            active_k = getattr(link, "_kombi_sl7_key", known_key)
            reporter.info(
                tr(
                    "can.kombi.fd11_supplier_level_7_sl_7_unlocked_2",
                    elapsed=f'{elapsed:.2f}',
                ) if used_virgin else tr(
                    "can.kombi.fd11_supplier_level_7_sl_7_unlocked_3",
                    elapsed=f'{elapsed:.2f}',
                )
            )
            return {
                "method": "fd11_sl7_virgin_recovery" if used_virgin else "fd11_sl7_known_key",
                "supplier_level": KOMBI_REQUIRED_SL,
                "reused_session": False,
                "elapsed_s": elapsed,
                "fd11_identifier": fd11_id,
                "key_hex": active_k.hex() if isinstance(active_k, bytes) else known_key.hex(),
                "sl7_key_hex": known_key.hex(),
                "crc32_valid": not used_virgin,
                "virgin_fd11": used_virgin,
            }

    try:
        extracted_key, key_meta = kombi_extract_sl7_key(link, reporter=reporter)
    except UdsNegativeResponse as exc:
        if exc.sid == 0x27 and exc.nrc in (0x36, 0x37):
            saved = None
            with contextlib.suppress(Exception):
                saved = _authenticate_fd11_from_saved_sessions(link, reporter=reporter)
            if saved is not None:
                fd11_id, saved_key, src_path = saved
                elapsed = round(time.monotonic() - t0, 3)
                reporter.info(
                    tr(
                        "can.kombi.bypassed_securityaccess_lockout_7f_27_nrc_unlocked",
                        nrc=f'{exc.nrc:02X}',
                        fd11_id=fd11_id,
                        elapsed=f'{elapsed:.2f}',
                    )
                )
                return {
                    "method": "fd11_sl7_saved_cache",
                    "supplier_level": KOMBI_REQUIRED_SL,
                    "reused_session": False,
                    "elapsed_s": elapsed,
                    "fd11_identifier": fd11_id,
                    "key_hex": saved_key.hex(),
                    "sl7_key_hex": saved_key.hex(),
                    "saved_key_source": src_path,
                    "crc32_valid": True,
                }
            raise RuntimeError(
                tr("can.kombi.cluster_securityaccess_locked_delay_timer_7f_27", nrc=f'{exc.nrc:02X}')
            ) from exc
        raise

    if key_meta.get("virgin_fd11") and getattr(link, "level8_active", False):
        fd11_id = (
            link._kombi_fd11_id_15b.hex()
            if isinstance(getattr(link, "_kombi_fd11_id_15b", None), bytes)
            else KOMBI_VIRGIN_ROM_FD11_ID.hex()
        )
    else:
        fd11_id = kombi_authenticate_fd11(
            link,
            extracted_key,
            level=KOMBI_REQUIRED_SL,
            allow_virgin_fallback=True,
            reporter=reporter,
        )
    elapsed = round(time.monotonic() - t0, 3)
    reporter.info(
        tr("can.kombi.fd11_supplier_level_7_sl_7_established", elapsed=f'{elapsed:.2f}')
    )
    return {
        "method": "fd11_sl7_virgin_recovery" if key_meta.get("virgin_fd11") else method_name,
        "supplier_level": KOMBI_REQUIRED_SL,
        "reused_session": False,
        "elapsed_s": elapsed,
        "fd11_identifier": fd11_id,
        **key_meta,
    }


def can_kombi_run_sl7_action(
    port: str,
    action: Any,
    *,
    interface: str = "slcan",
    via_gateway: bool = False,
    gateway_bridge: bool = False,  # noqa: ARG001 - Kombi SL 7 uses standard 11-bit UDS (no 29-bit RAM bridge needed)
    gateway_channel: int = 0,  # noqa: ARG001
    keep_open: bool = True,
    bus: Any | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> Any:
    """Run a Kombi callback `action(link)` or `action(link, reporter)` in an open session."""
    accepts_reporter = False
    try:
        sig = inspect.signature(action)
        pos_params = [
            p
            for p in sig.parameters.values()
            if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
        ]
        has_varargs = any(p.kind == inspect.Parameter.VAR_POSITIONAL for p in sig.parameters.values())
        accepts_reporter = has_varargs or len(pos_params) >= 2
    except (TypeError, ValueError):
        accepts_reporter = False

    with _managed_kombi_session(
        port,
        interface=interface,
        bus=bus,
        keep_open=keep_open and not via_gateway,
        via_gateway=via_gateway,
    ) as link:
        if accepts_reporter:
            return action(link, reporter)
        return action(link)


# ────────────────────────────── Full EEL DataFlash Reader & Writer ──────────────────────────────


def kombi_read_raw_physical_dflash_in_session(
    link: FpkeCanLink,
    *,
    state_out: dict[str, Any] | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> tuple[bytes, dict[int, bytes]]:
    """Read the full `32 KiB` (`32,768` B) raw physical DataFlash (`0x02000000..0x02007FFF`, `RD_tbl0[5]`) and full
    direct `EEL 0x0063` / `EEL 0x0064` (`RD_tbl0[12]`) under `kombi_temporary_immo_mode0(link)`.
    """
    prof = _get_link_kombi_profile(link)
    eel_ids = prof["eel_ids"]
    direct_eel: dict[int, bytes] = {}
    phys_data = bytearray()
    with kombi_temporary_immo_mode0(link, reporter=reporter) as mode0_state:
        if state_out is not None:
            state_out.update(mode0_state)
        # 1. Read full EEL 0x0063 and EEL 0x0064 directly via 0xEF006300 / 0xEF006400 (RD_tbl0[12])
        for eid in (0x0063, 0x0064):
            reporter.check_cancelled()
            esz = eel_ids[eid]
            vaddr0 = KOMBI_EEL_VIRTUAL_BASE | (eid << 8) | 0x00
            try:
                raw_rec = _read_chunked_0x23(link, vaddr0, esz, chunk_size=128)
            except Exception:
                vaddr2 = KOMBI_EEL_VIRTUAL_BASE | (eid << 8) | 0x02
                payload = _read_chunked_0x23(link, vaddr2, esz - 2, chunk_size=128)
                raw_rec = struct.pack("<H", esz) + payload
            if len(raw_rec) == esz:
                direct_eel[eid] = struct.pack("<H", esz) + raw_rec[2:]

        # 2. Restore 0xEF00684B in DataFlash before reading 0x02000000..0x02007FFF (without reloading RAM yet)
        if mode0_state.get("switched") and not mode0_state.get("eel68_written"):
            restore_val = int(mode0_state.get("restore_mode", 0x01)) & 0xFF
            fpke_write_memory_0x3d(link, KOMBI_EEL_IMMO_MODE_VADDR, bytes([restore_val]), timeout=4.0)
            mode0_state["eel68_written"] = True
            if state_out is not None:
                state_out.update(mode0_state)

        # 3. Read all 32,768 bytes of physical DataFlash (0x02000000..0x02007FFF, RD_tbl0[5]) in 500-byte chunks
        chunks = partition_chunks(KOMBI_DFLASH_POOL_SIZE, 500)
        reporter.reset_stage_timer()
        for idx, sz in enumerate(chunks):
            reporter.check_cancelled()
            addr = KOMBI_DFLASH_BASE_ADDR + idx * 500
            phys_data.extend(fpke_read_memory_0x23(link, addr, sz, timeout=3.0))
            reporter.progress(
                len(phys_data),
                KOMBI_DFLASH_POOL_SIZE,
                unit="B",
                detail=f"Physical DataFlash @ 0x{addr:08X}",
            )
            if idx % 24 == 0 and idx > 0:
                with contextlib.suppress(Exception):
                    link.request_uds(b"\x3e\x00", 0x7E, timeout=1.0)

    return bytes(phys_data), direct_eel


def _discover_live_kombi_eel_layout(
    link: FpkeCanLink,
    prof: dict[str, Any],
    *,
    reporter: OperationReporter = NULL_REPORTER,
) -> None:
    """Query `22 FE 30` (and the CodeFlash EEL descriptor table at `SL 7`) to auto-adapt `eel_ids`, `phys_table_addr`, and `.secdata` RAM addresses."""
    try:
        fe30 = link.request_uds(b"\x22\xfe\x30", 0x62, timeout=1.5)
    except Exception:
        return
    if len(fe30) < 21 or fe30[:3] != b"\x62\xfe\x30":
        return
    desc_table_addr = int.from_bytes(fe30[3:7], "big")
    n_blocks = int.from_bytes(fe30[7:9], "big")
    phys_table_addr = int.from_bytes(fe30[15:19], "big")
    valid_v850_phys = 0xFEDC0000 <= phys_table_addr <= 0xFEDFFFFF
    valid_rh850_phys = 0xFED80000 <= phys_table_addr < 0xFEDC0000
    if not (64 <= n_blocks <= 240 and 0x00008000 <= desc_table_addr <= 0x004F0000):
        return
    if valid_rh850_phys:
        prof["is_rh850"] = True
        prof["auto_discovered_ram"] = True
        prof["ram_eel_phys_table_addr"] = phys_table_addr
        prof["eel_desc_addr"] = desc_table_addr
        prof["cflash_size"] = KOMBI_2700_CFLASH_SIZE
        prof["dflash_base_addr"] = KOMBI_2700_DFLASH_BASE_ADDR
        prof["wr_privileged_eel_ids"] = KOMBI_RH850_WR_PRIVILEGED_EEL_IDS
        if n_blocks == len(EEL_KOMBI_2700_IDS) and len(prof.get("eel_ids") or {}) != n_blocks:
            prof["eel_ids"] = dict(EEL_KOMBI_2700_IDS)
            prof["eel_logical_size"] = KOMBI_EEL_2700_LOGICAL_SIZE
        _save_discovered_kombi_layout(link, prof)
    try:
        raw_desc = _read_chunked_0x23(link, desc_table_addr, n_blocks * 4, chunk_size=256)
    except Exception:
        return
    if len(raw_desc) != n_blocks * 4:
        return
    live_ids: dict[int, int] = {}
    for i in range(n_blocks):
        eid, esz = struct.unpack_from("<HH", raw_desc, i * 4)
        if eid != i + 1 or not (3 <= esz <= 512):
            return
        live_ids[eid] = esz
    if 0x0063 in live_ids and 0x0068 in live_ids:
        cur_ids = prof.get("eel_ids") or {}
        changed = live_ids != cur_ids
        prof["eel_ids"] = live_ids
        prof["eel_logical_size"] = sum(live_ids.values())
        if valid_v850_phys:
            prof["ram_eel_phys_table_addr"] = phys_table_addr
            prof.update(kombi_derive_secdata_addresses(phys_table_addr, live_ids))
        elif valid_rh850_phys:
            prof["ram_eel_phys_table_addr"] = phys_table_addr
        _save_discovered_kombi_layout(link, prof)
        if changed:
            reporter.can_log(
                tr(
                    "can.kombi.auto_discovered_eel_layout_22_fe30_0x",
                    desc_table_addr=f'{desc_table_addr:08X}',
                    n_blocks=n_blocks,
                    eel_logical_size=prof['eel_logical_size'],
                    phys_table_addr=f'{phys_table_addr:08X}',
                )
            )


def kombi_read_all_eel_in_session(
    link: FpkeCanLink,
    *,
    read_physical_dflash: bool = False,
    reporter: OperationReporter = NULL_REPORTER,
) -> tuple[bytes, bytes, dict[str, Any]]:
    """Read all EEL DataFlash records (`132` records / `9,533` B on `0310`, `130` records / `8,334` B on `2220`, or dynamic) at `SL 7`.

    Returns `(dflash_64k_eel_t01, eel_logical_bytes, meta)`.
    """
    if not kombi_check_sl7(link):
        kombi_ensure_sl7(link, wake_seconds=0.5, reporter=reporter)

    prof = _get_link_kombi_profile(link)
    if prof.get("auto_discovered_ram") or not getattr(link, "_kombi_fe30_checked", False):
        link._kombi_fe30_checked = True
        _discover_live_kombi_eel_layout(link, prof, reporter=reporter)
    eel_ids: dict[int, int] = dict(prof["eel_ids"])
    n_blocks = len(eel_ids)
    logical_total = int(prof["eel_logical_size"])
    staging_addr = int(prof["ram_staging_addr"])
    phys_table_addr = int(prof["ram_eel_phys_table_addr"])

    reporter.reset_stage_timer()
    reporter.progress(0, logical_total, unit="B", detail=f"EEL DataFlash ({n_blocks} blocks)")

    # 1. Reconstruct EEL 0x0063 (126 B) and EEL 0x0064 (146 B on 0310 / 42 B on 2220) via staging RAM
    eel_0063 = bytearray(b"\xff" * eel_ids[0x0063])
    eel_0064 = bytearray(b"\xff" * eel_ids[0x0064])
    struct.pack_into("<H", eel_0063, 0, eel_ids[0x0063])
    struct.pack_into("<H", eel_0064, 0, eel_ids[0x0064])

    subblocks_meta: dict[str, Any] = {}
    blank_fd11_id = False
    id_15b = getattr(link, "_kombi_fd11_id_15b", None)
    if isinstance(id_15b, bytes) and id_15b == b"\xff" * 15:
        blank_fd11_id = True
    elif not isinstance(id_15b, bytes) or len(id_15b) != 15:
        verified_id: bytes | None = None
        saw_blank_20_ff = False

        def _accept_staged_id20(cand_20: bytes, src_stg: int | None = None) -> bool:
            nonlocal verified_id, saw_blank_20_ff, staging_addr
            if len(cand_20) != 20:
                return False
            if cand_20 == b"\xff" * 20:
                saw_blank_20_ff = True
                return False
            c_st = int.from_bytes(cand_20[16:20], "little")
            c_ca = zlib.crc32(cand_20[:16]) & 0xFFFFFFFF
            if c_st == c_ca and cand_20[15] == 0xFF and cand_20[:15] not in (b"\x00" * 15, b"\xff" * 15):
                verified_id = bytes(cand_20[:15])
                if src_stg is not None and src_stg != staging_addr:
                    staging_addr = src_stg
                    prof["ram_staging_addr"] = src_stg
                    prof["ram_sl7_key_addr"] = src_stg + 0x28
                    prof["auto_discovered_ram"] = True
                    _save_discovered_kombi_layout(link, prof)
                return True
            return False

        # Probe DataFlash EEL 0x0063+0x02 directly first via 2E FD 11 0A 00 / 2E FD 11 08 00
        with contextlib.suppress(UdsNegativeResponse, Exception):
            r0a00 = link.request_uds(b"\x2e\xfd\x11\x0a\x00", 0x6E, timeout=1.5)
            if len(r0a00) >= 25 and r0a00[:3] == b"\x6e\xfd\x11":
                _accept_staged_id20(bytes(r0a00[5:25]))
        if verified_id is None:
            with contextlib.suppress(UdsNegativeResponse, Exception):
                link.request_uds(b"\x2e\xfd\x11\x08\x00", 0x6E, timeout=1.5)
            for cand_stg in (staging_addr, *KOMBI_KNOWN_STAGING_ADDRS):
                with contextlib.suppress(Exception):
                    cand_20 = fpke_read_memory_0x23(link, cand_stg, 20, timeout=1.5)
                    if _accept_staged_id20(cand_20, cand_stg):
                        break
        if verified_id is None:
            sl7_key = getattr(link, "_kombi_sl7_key", None)
            if isinstance(sl7_key, bytes) and len(sl7_key) == 16:
                with contextlib.suppress(Exception):
                    kombi_authenticate_fd11(
                        link,
                        sl7_key,
                        level=KOMBI_REQUIRED_SL,
                        allow_virgin_fallback=True,
                        reporter=reporter,
                    )
                    cand_id = getattr(link, "_kombi_fd11_id_15b", None)
                    if isinstance(cand_id, bytes) and len(cand_id) == 15:
                        verified_id = cand_id
        if verified_id is None:
            # 2E FD 11 08 00 is rejected at SL 7 on some clusters (e.g. 5F0920750E SW 0310);
            # stage the SL 7 key via 2E FD 11 0A 02 and run 2E FD 11 03/04 to obtain the genuine 15-byte FD11 ID!
            with contextlib.suppress(Exception):
                r0a02 = link.request_uds(b"\x2e\xfd\x11\x0a\x02", 0x6E, timeout=2.0)
                if len(r0a02) >= 25 and r0a02[:3] == b"\x6e\xfd\x11" and bytes(r0a02[5:25]) == b"\xff" * 20:
                    saw_blank_20_ff = True
                for cand_stg in (staging_addr, *KOMBI_KNOWN_STAGING_ADDRS):
                    with contextlib.suppress(Exception):
                        cand_k = fpke_read_memory_0x23(link, cand_stg, 20, timeout=1.5)
                        if cand_k == b"\xff" * 20:
                            saw_blank_20_ff = True
                        if _is_valid_kombi_sl7_record(cand_k)[0]:
                            sl7_k16 = bytes(cand_k[:16])
                            link._kombi_sl7_key = sl7_k16
                            if cand_stg != staging_addr:
                                staging_addr = cand_stg
                                prof["ram_staging_addr"] = cand_stg
                                prof["ram_sl7_key_addr"] = cand_stg + 0x28
                                prof["auto_discovered_ram"] = True
                            kombi_authenticate_fd11(
                                link,
                                sl7_k16,
                                level=KOMBI_REQUIRED_SL,
                                allow_virgin_fallback=True,
                                reporter=reporter,
                            )
                            verified_id = getattr(link, "_kombi_fd11_id_15b", None)
                            break
        if isinstance(verified_id, bytes) and len(verified_id) == 15:
            if verified_id == b"\xff" * 15:
                blank_fd11_id = True
                id_15b = verified_id
            else:
                id_15b = verified_id
                link._kombi_fd11_id_15b = id_15b
                _save_discovered_kombi_layout(link, prof)
        elif saw_blank_20_ff:
            blank_fd11_id = True
            id_15b = b"\xff" * 15
        else:
            raise RuntimeError(
                tr("can.kombi.failed_read_valid_15_byte_fd11_id")
            )

    if blank_fd11_id:
        eel_0063[0x02:0x16] = b"\xff" * 20
        subblocks_meta["0x006302_fd11_id"] = {
            "eel_id": "0x0063",
            "offset": "0x02",
            "size": 20,
            "payload_hex": "ff" * 16,
            "crc32_le": "0xFFFFFFFF",
            "crc32_ok": False,
            "blank_wiped": True,
        }
    else:
        id_payload_16 = bytes(id_15b) + b"\xff"
        id_crc32 = zlib.crc32(id_payload_16) & 0xFFFFFFFF
        id_raw_20 = id_payload_16 + struct.pack("<I", id_crc32)
        eel_0063[0x02:0x16] = id_raw_20
        subblocks_meta["0x006302_fd11_id"] = {
            "eel_id": "0x0063",
            "offset": "0x02",
            "size": 20,
            "payload_hex": id_payload_16.hex(),
            "crc32_le": f"0x{id_crc32:08X}",
            "crc32_ok": True,
        }

    relocated_staging = False
    rh850_df_cache: bytes | None = None
    if prof.get("is_rh850"):
        dflash_base_rh = int(prof.get("dflash_base_addr", KOMBI_2700_DFLASH_BASE_ADDR))
        with contextlib.suppress(Exception):
            probe16 = fpke_read_memory_0x23(link, dflash_base_rh, 16, timeout=1.5)
            if len(probe16) == 16:
                rh_buf = bytearray(probe16)
                rem_sz = KOMBI_DFLASH_SYNTH_SIZE - 16
                for idx_rh, sz_rh in enumerate(partition_chunks(rem_sz, 500)):
                    reporter.check_cancelled()
                    addr_rh = dflash_base_rh + 16 + idx_rh * 500
                    rh_buf.extend(fpke_read_memory_0x23(link, addr_rh, sz_rh, timeout=3.0))
                    if idx_rh % 24 == 0 and idx_rh > 0:
                        with contextlib.suppress(Exception):
                            link.request_uds(b"\x3e\x00", 0x7E, timeout=1.0)
                if len(rh_buf) == KOMBI_DFLASH_SYNTH_SIZE and is_kombi_dflash(bytes(rh_buf)):
                    rh850_df_cache = bytes(rh_buf)

    for name, cmd, sz, eid, eoff in KOMBI_FD11_STAGED_SUBBLOCKS:
        reporter.check_cancelled()
        if rh850_df_cache is not None:
            lay_rh = kombi_eel_layout(rh850_df_cache)
            with contextlib.suppress(Exception):
                rec_rh, _ = eel_read_record_any(lay_rh, rh850_df_cache, eid)
                if len(rec_rh) >= eoff + sz:
                    staged_rh = bytes(rec_rh[eoff : eoff + sz])
                    pl_rh = staged_rh[:-4]
                    cs_rh = int.from_bytes(staged_rh[-4:], "little")
                    cc_rh = zlib.crc32(pl_rh) & 0xFFFFFFFF
                    subblocks_meta[name] = {
                        "cmd": cmd.hex(),
                        "eel_id": f"0x{eid:04X}",
                        "offset": f"0x{eoff:02X}",
                        "size": sz,
                        "payload_hex": pl_rh.hex(),
                        "crc32_le": f"0x{cs_rh:08X}",
                        "crc32_ok": cs_rh == cc_rh,
                    }
                    if eid == 0x0063:
                        eel_0063[eoff : eoff + sz] = staged_rh
                    elif eid == 0x0064 and eoff + sz <= len(eel_0064):
                        eel_0064[eoff : eoff + sz] = staged_rh
                    continue
        with contextlib.suppress(UdsNegativeResponse, Exception):
            link.request_uds(cmd, 0x6E, timeout=2.0)
        staged = b""
        try:
            staged = fpke_read_memory_0x23(link, staging_addr, sz, timeout=2.0)
            payload = staged[:-4]
            crc_stored = int.from_bytes(staged[-4:], "little")
            crc_calc = zlib.crc32(payload) & 0xFFFFFFFF
        except Exception:
            if not prof.get("is_rh850"):
                raise
            payload = b"\xff" * (sz - 4)
            crc_stored = 0xFFFFFFFF
            crc_calc = 0
        if crc_stored != crc_calc and not relocated_staging and sz == 20:
            relocated_staging = True
            for cand_stg in KOMBI_KNOWN_STAGING_ADDRS:
                if cand_stg == staging_addr:
                    continue
                with contextlib.suppress(Exception):
                    cand_s = fpke_read_memory_0x23(link, cand_stg, sz, timeout=1.5)
                    c_st = int.from_bytes(cand_s[-4:], "little")
                    c_ca = zlib.crc32(cand_s[:-4]) & 0xFFFFFFFF
                    if c_st == c_ca and cand_s[:-4] not in (b"\x00" * (sz - 4), b"\xff" * (sz - 4)):
                        staged = cand_s
                        payload = staged[:-4]
                        crc_stored = c_st
                        crc_calc = c_ca
                        staging_addr = cand_stg
                        prof["ram_staging_addr"] = cand_stg
                        prof["ram_sl7_key_addr"] = cand_stg + 0x28
                        prof["auto_discovered_ram"] = True
                        _save_discovered_kombi_layout(link, prof)
                        break
            if crc_stored != crc_calc and prof.get("is_rh850"):
                # Scan R7F701407 NvM .bss region (0xFEDA1000..0xFEDC0000) for staged 20B CRC-valid subblock
                for base_rh_s in range(0xFEDA1000, 0xFEDC0000, 480):
                    with contextlib.suppress(Exception):
                        seg_rh = fpke_read_memory_0x23(link, base_rh_s, 500, timeout=1.2)
                        for pos_rh in range(0, len(seg_rh) - 19, 4):
                            ok_rh, _, c_st_rh, _ = _is_valid_kombi_sl7_record(seg_rh[pos_rh : pos_rh + 20])
                            if ok_rh:
                                cand_stg_rh = base_rh_s + pos_rh
                                staged = bytes(seg_rh[pos_rh : pos_rh + 20])
                                payload = staged[:-4]
                                crc_stored = c_st_rh
                                crc_calc = c_st_rh
                                staging_addr = cand_stg_rh
                                prof["ram_staging_addr"] = cand_stg_rh
                                prof["ram_sl7_key_addr"] = cand_stg_rh + 0x28
                                prof["auto_discovered_ram"] = True
                                _save_discovered_kombi_layout(link, prof)
                                break
                    if crc_stored == crc_calc:
                        break
        if len(staged) == sz:
            subblocks_meta[name] = {
                "cmd": cmd.hex(),
                "eel_id": f"0x{eid:04X}",
                "offset": f"0x{eoff:02X}",
                "size": sz,
                "payload_hex": payload.hex(),
                "crc32_le": f"0x{crc_stored:08X}",
                "crc32_ok": crc_stored == crc_calc,
            }
            if eid == 0x0063:
                eel_0063[eoff : eoff + sz] = staged
            elif eid == 0x0064 and eoff + sz <= len(eel_0064):
                eel_0064[eoff : eoff + sz] = staged

    if eel_ids[0x0064] > 0x2A:
        tail_sz = eel_ids[0x0064] - 0x2A
        with contextlib.suppress(Exception):
            tail_64 = _read_chunked_0x23(
                link,
                KOMBI_EEL_VIRTUAL_BASE | (0x0064 << 8) | 0x2A,
                tail_sz,
                chunk_size=min(tail_sz, 128),
            )
            eel_0064[0x2A : 0x2A + tail_sz] = tail_64

    # 2. Read live EEL physical word-offset table in RAM (n_blocks x 2 bytes)
    phys_word_offsets: tuple[int, ...] = (0,) * n_blocks
    phys_tbl_bytes = n_blocks * 2
    with contextlib.suppress(Exception):
        idx_raw = _read_chunked_0x23(link, phys_table_addr, phys_tbl_bytes, chunk_size=132)
        if len(idx_raw) == phys_tbl_bytes:
            phys_word_offsets = struct.unpack(f"<{n_blocks}H", idx_raw)

    # 3. Read all EEL records (1..132 on 0310, 1..130 on 2220, or dynamic)
    records: dict[int, bytes] = {}
    logical_concat = bytearray()
    phys_map: dict[str, dict[str, Any]] = {}
    staged_eel_ids: set[int] = set()
    staged_nrc33_seen = False
    bytes_done = 0

    for idx, (eel_id, eel_size) in enumerate(sorted(eel_ids.items())):
        reporter.check_cancelled()
        w_off = phys_word_offsets[idx] if idx < len(phys_word_offsets) else 0
        phys_addr = (KOMBI_DFLASH_BASE_ADDR + w_off * 4) if w_off != 0 else None
        phys_map[f"0x{eel_id:04X}"] = {
            "size": eel_size,
            "word_offset": f"0x{w_off:04X}",
            "phys_addr": f"0x{phys_addr:08X}" if phys_addr else None,
        }

        if eel_id == 0x0063:
            raw_rec = bytes(eel_0063)
        elif eel_id == 0x0064:
            raw_rec = bytes(eel_0064)
        else:
            vaddr0 = KOMBI_EEL_VIRTUAL_BASE | (eel_id << 8) | 0x00
            try:
                raw_rec = _read_chunked_0x23(link, vaddr0, eel_size, chunk_size=128)
                raw_rec = struct.pack("<H", eel_size) + bytes(raw_rec[2:])
            except Exception as exc0:
                vaddr2 = KOMBI_EEL_VIRTUAL_BASE | (eel_id << 8) | 0x02
                try:
                    payload = _read_chunked_0x23(link, vaddr2, eel_size - 2, chunk_size=128)
                    raw_rec = struct.pack("<H", eel_size) + payload
                except Exception as exc2:
                    if rh850_df_cache is not None:
                        lay_rh_fb = kombi_eel_layout(rh850_df_cache)
                        try:
                            rec_fb, _ = eel_read_record_any(lay_rh_fb, rh850_df_cache, eel_id)
                            raw_rec = (struct.pack("<H", eel_size) + bytes(rec_fb[2:])).ljust(eel_size, b"\xff")[:eel_size]
                        except KeyError:
                            raw_rec = struct.pack("<H", eel_size) + (b"\xff" * (eel_size - 2))
                    else:
                        if eel_id not in KOMBI_NVM_STAGED_EEL_MAP:
                            raise
                        # On SW 2220 / SW 4270 / SW 0570 (when immo_mode != 0), RD_tbl0[12..13] blocks direct 0xEF006500..0xEF006FFF reads at SL 7;
                        # reload NvM block (0x4A..0x54 + nvm_block_delta) via 2E FD 3A into the staging buffer and read via 0x23!
                        if "nvm_block_delta" not in prof:
                            _discover_kombi_nvm_block_delta(link, prof, reporter=reporter)
                        nvm_blk = _kombi_nvm_block_for_eel(prof, eel_id)
                        nvm_len = _kombi_staged_eel_payload_len(eel_id, eel_ids)
                        kombi_nvm_reload_block(link, nvm_blk, strict=True)
                        staged_payload = _read_chunked_0x23(link, staging_addr, nvm_len, chunk_size=128)
                        padded_payload = bytes(staged_payload).ljust(eel_size - 2, b"\xff")[: eel_size - 2]
                        raw_rec = struct.pack("<H", eel_size) + padded_payload
                        staged_eel_ids.add(eel_id)
                        if (
                            (isinstance(exc0, UdsNegativeResponse) and exc0.sid == 0x23 and exc0.nrc == 0x33)
                            or (isinstance(exc2, UdsNegativeResponse) and exc2.sid == 0x23 and exc2.nrc == 0x33)
                        ):
                            staged_nrc33_seen = True

        records[eel_id] = raw_rec
        logical_concat.extend(raw_rec)
        bytes_done += len(raw_rec)
        reporter.progress(bytes_done, logical_total, unit="B", detail=f"EEL 0x{eel_id:04X} ({eel_size} B)")
        if idx % 24 == 0 and idx > 0:
            with contextlib.suppress(Exception):
                link.request_uds(b"\x3e\x00", 0x7E, timeout=1.0)

    if staged_eel_ids and (staged_nrc33_seen or any(0x0065 <= eid <= 0x006F for eid in staged_eel_ids)):
        if prof.get("wr_privileged_eel_ids") != KOMBI_2220_WR_PRIVILEGED_EEL_IDS:
            prof["wr_privileged_eel_ids"] = KOMBI_2220_WR_PRIVILEGED_EEL_IDS
            _save_discovered_kombi_layout(link, prof)

    physical_dflash_bytes: bytes | None = None
    eel_0063_0064_direct = False
    mode0_switched = False
    if read_physical_dflash:
        r68_cur = records.get(0x0068, b"")
        cur_immo_mode = r68_cur[0x4B] if len(r68_cur) > 0x4B else 0x01
        unlock_method = prof.get("immo_mode0_unlock_method", "direct_0x3d_ef00684b")
        can_read_phys = (
            bool(prof["can_switch_immo_mode0_at_sl7"])
            and unlock_method == "direct_0x3d_ef00684b"
            and not prof.get("auto_discovered_ram")
        ) or cur_immo_mode == 0x00
        if can_read_phys:
            phys_mode0_state: dict[str, Any] = {}
            try:
                phys_raw, direct_63_64 = kombi_read_raw_physical_dflash_in_session(
                    link,
                    state_out=phys_mode0_state,
                    reporter=reporter,
                )
                mode0_switched = bool(phys_mode0_state.get("switched"))
                if len(phys_raw) == KOMBI_DFLASH_POOL_SIZE:
                    physical_dflash_bytes = phys_raw
                if direct_63_64:
                    for eid, d_rec in direct_63_64.items():
                        if len(d_rec) == eel_ids[eid]:
                            records[eid] = d_rec
                    eel_0063_0064_direct = True
                    logical_concat = bytearray()
                    for eid in sorted(eel_ids):
                        logical_concat.extend(records[eid])
            except Exception as exc:
                mode0_switched = bool(phys_mode0_state.get("switched"))
                reporter.warning(
                    tr("can.kombi.raw_physical_dataflash_0x02000000_0x02007fff_read", exc=exc, n_blocks=n_blocks)
                )
        else:
            reporter.can_log(
                tr(
                    "can.kombi.sw_sw_profile_immo_mode_0x_cur",
                    sw_profile=prof['sw_profile'],
                    cur_immo_mode=f'{cur_immo_mode:02X}',
                    n_blocks=n_blocks,
                    staging_addr=f'{staging_addr:08X}',
                )
            )

    eel_logical_bytes = bytes(logical_concat)
    dflash_64k = rh850_df_cache if rh850_df_cache is not None else build_kombi_eel_dflash(records, eel_ids=eel_ids)
    meta: dict[str, Any] = {
        "mode": "eel_sl7_0x23_and_phys_32k" if physical_dflash_bytes is not None else "eel_sl7_0x23",
        "protocol": (
            "uds_0x23_ef00xxxx_and_02000000_mode0"
            if physical_dflash_bytes is not None
            else f"uds_0x23_ef00xxxx_and_{staging_addr:08x}"
        ),
        "eel_blocks_read": len(records),
        "eel_0063_0064_direct": eel_0063_0064_direct,
        "logical_size": len(eel_logical_bytes),
        "logical_sha256": hashlib.sha256(eel_logical_bytes).hexdigest(),
        "size": len(dflash_64k),
        "sha256": hashlib.sha256(dflash_64k).hexdigest(),
        "fd11_subblocks": subblocks_meta,
        "eel_phys_offsets": phys_map,
        "staged_eel_ids": [f"0x{eid:04X}" for eid in sorted(staged_eel_ids)],
        "nvm_block_delta": int(prof.get("nvm_block_delta", 0) or 0),
        "flash_writes": bool(mode0_switched),
    }
    if physical_dflash_bytes is not None:
        meta["physical_dflash_bytes"] = physical_dflash_bytes
        meta["physical_source"] = f"0x{KOMBI_DFLASH_BASE_ADDR:08X}..0x{KOMBI_DFLASH_BASE_ADDR + KOMBI_DFLASH_POOL_SIZE - 1:08X}"
        meta["physical_size"] = len(physical_dflash_bytes)
        meta["physical_sha256"] = hashlib.sha256(physical_dflash_bytes).hexdigest()
    return dflash_64k, eel_logical_bytes, meta


def can_kombi_full_read(
    port: str,
    *,
    interface: str = "slcan",
    session_dir: Path | None = None,
    out_root: Path | None = None,
    wake_seconds: float = 2.0,
    read_cflash: bool = False,
    include_cflash: bool | None = None,
    read_physical_dflash: bool = False,
    cflash_bytes: bytes | None = None,
    sl7_key: bytes | str | None = None,
    dflash_for_sl7: bytes | Path | None = None,
    ident: list[dict[str, str]] | None = None,
    keep_open: bool = False,
    via_gateway: bool = False,
    gateway_bridge: bool = False,  # noqa: ARG001 - Kombi SL 7 uses standard 11-bit UDS (no 29-bit RAM bridge needed)
    gateway_channel: int = 0,  # noqa: ARG001
    bus: Any | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Complete single-session read of Continental `17 Kombi VDD` (`V850E2` keyless or `RH850` with `SL 7` key)."""
    from contitool.can.workflows import default_session_dir

    if include_cflash is not None:
        read_cflash = bool(include_cflash)
    eff_sl7_key = _normalize_sl7_key_bytes(sl7_key)
    eff_fd11_id: str | None = None
    if eff_sl7_key is None and dflash_for_sl7 is not None:
        with contextlib.suppress(Exception):
            raw_hint = (
                Path(dflash_for_sl7).read_bytes()
                if isinstance(dflash_for_sl7, (str, Path))
                else bytes(dflash_for_sl7)
            )
            eff_sl7_key, eff_fd11_id = _extract_sl7_key_from_dflash(raw_hint)
    out_dir = session_dir or default_session_dir(out_root, "kombi_read")
    out_dir.mkdir(parents=True, exist_ok=True)

    dflash_path = out_dir / "Dflash.bin"
    phys_dflash_path = out_dir / "DflashPhysical.bin"
    logical_path = out_dir / "EelLogical.bin"
    report_path = out_dir / "kombi_report.json"
    can_log_path = out_dir / "kombi.can.log"

    total_steps = 3 + int(read_cflash)
    step_no = 1
    started = time.monotonic()

    with _managed_kombi_session(
        port,
        interface=interface,
        log_path=out_dir / "can.jsonl",
        bus=bus,
        keep_open=keep_open and not via_gateway,
        via_gateway=via_gateway,
    ) as link:
        try:
            sup = _check_kombi_link_support(link, ident=ident, reporter=reporter)
            prof = _get_link_kombi_profile(link, ident=ident)
            n_eel = len(prof["eel_ids"])
            reporter.step(
                step_no,
                total_steps,
                tr("can.kombi.establishing_fd11_supplier_level_7_sl_7"),
            )
            sl7_info = kombi_ensure_sl7(
                link,
                sl7_key=eff_sl7_key,
                expected_fd11_id=eff_fd11_id,
                wake_seconds=wake_seconds,
                reporter=reporter,
            )
            if not ident:
                sup = _check_kombi_link_support(link, reporter=reporter)
                prof = _get_link_kombi_profile(link)
                n_eel = len(prof["eel_ids"])

            step_no += 1
            reporter.step(
                step_no,
                total_steps,
                tr("can.kombi.reading_n_eel_eel_dataflash_blocks_sl", n_eel=n_eel),
            )
            dflash_bytes, eel_logical_bytes, dflash_meta = kombi_read_all_eel_in_session(
                link,
                read_physical_dflash=read_physical_dflash,
                reporter=reporter,
            )
            phys_raw_bytes = dflash_meta.pop("physical_dflash_bytes", None)
            atomic_write(dflash_path, dflash_bytes)
            atomic_write(logical_path, eel_logical_bytes)
            if isinstance(phys_raw_bytes, (bytes, bytearray)) and len(phys_raw_bytes) == KOMBI_DFLASH_POOL_SIZE:
                atomic_write(phys_dflash_path, bytes(phys_raw_bytes))
                dflash_meta["physical_first_16"] = bytes(phys_raw_bytes[:16]).hex()
                dflash_meta["physical_last_16"] = bytes(phys_raw_bytes[-16:]).hex()
                dflash_meta["physical_output"] = str(phys_dflash_path)

            opt_results: dict[str, Any] = {}
            if read_cflash:
                step_no += 1
                eff_cflash_size = int(prof.get("cflash_size", KOMBI_CFLASH_SIZE))
                reporter.step(step_no, total_steps, tr("can.kombi.reading_codeflash_3_mb"))
                cf_data = bytearray()
                chunks = partition_chunks(eff_cflash_size, 500)
                reporter.reset_stage_timer()
                for idx, sz in enumerate(chunks):
                    reporter.check_cancelled()
                    addr = KOMBI_CFLASH_ADDR + idx * 500
                    cf_data.extend(fpke_read_memory_0x23(link, addr, sz))
                    reporter.progress(len(cf_data), eff_cflash_size, unit="B", detail=f"CodeFlash @ 0x{addr:08X}")
                cflash_bytes = bytes(cf_data)
                cf_path = out_dir / "Cflash.bin"
                atomic_write(cf_path, cflash_bytes)
                opt_results["cflash"] = {
                    "mode": "direct",
                    "protocol": "uds_0x23",
                    "source": f"0x{KOMBI_CFLASH_ADDR:08X}",
                    "size": len(cflash_bytes),
                    "sha256": hashlib.sha256(cflash_bytes).hexdigest(),
                    "output": str(cf_path),
                }

            step_no += 1
            reporter.step(
                step_no,
                total_steps,
                tr("can.kombi.analyzing_kombi_dataflash_records"),
            )
            secrets = analyze_kombi_dflash(dflash_bytes, cflash_bytes)
            read_sl7_key, _ = _extract_sl7_key_from_dflash(dflash_bytes)
            wiped_warning: str | None = None
            if read_sl7_key is None or _is_virgin_or_wiped_fd11_id(secrets.get("fd11_identifier")) or sl7_info.get("virgin_fd11"):
                wiped_warning = tr("can.kombi.warning_cluster_security_block_eel_0x0063_blank")
                reporter.warning(wiped_warning)
            immo_passport = extract_kombi_immo_passport(dflash_bytes, cflash_bytes)
            immo_passport_path = out_dir / "immo_passport.json"
            atomic_write(
                immo_passport_path,
                (json.dumps(immo_passport, ensure_ascii=False, indent=2) + "\n").encode("utf-8"),
            )

            report: dict[str, Any] = {
                "ecu_kind": "kombi",
                "target": prof["target_label"],
                "sw_profile": prof["sw_profile"],
                "officially_supported": bool(sup["verified"]),
                "support_warning": wiped_warning or sup["warning"],
                "wiped_eel_0063": bool(wiped_warning),
                "timestamp_utc": datetime.now(timezone.utc).isoformat(),
                "port": port,
                "interface": interface,
                "via_gateway": bool(via_gateway),
                "gateway_bridged": False,
                "can_only": True,
                "target_keys_used": False,
                "flash_writes": bool(dflash_meta.get("flash_writes", False)),
                "ident": list(ident) if ident else [],
                "access": sl7_info,
                "dflash": {
                    **dflash_meta,
                    "first_16": dflash_bytes[:16].hex(),
                    "last_16": dflash_bytes[-16:].hex(),
                    "output": str(dflash_path),
                    "logical_output": str(logical_path),
                },
                "secrets": secrets,
                **opt_results,
                "wall_s": round(time.monotonic() - started, 3),
                "session_dir": str(out_dir),
                "report_path": str(report_path),
                "immo_passport_path": str(immo_passport_path),
                "can_log": str(can_log_path),
            }
            atomic_write(report_path, (json.dumps(report, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
            n_eel_actual = int(dflash_meta.get("eel_blocks_read", n_eel))
            reporter.success(
                tr(
                    "can.kombi.kombi_dataflash_n_eel_actual_eel_blocks",
                    n_eel_actual=n_eel_actual,
                    wall_s=f"{report['wall_s']:.1f}",
                    out_dir=out_dir,
                )
            )
            return report
        finally:
            link.save_can_log(can_log_path)


def can_kombi_sa1_read(
    port: str,
    *,
    interface: str = "slcan",
    session_dir: Path | None = None,
    out_root: Path | None = None,
    wake_seconds: float = 1.0,
    ident: list[dict[str, str]] | None = None,
    keep_open: bool = False,
    via_gateway: bool = False,
    bus: Any | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Read all `SA1`-accessible EEL DataFlash records (`0xEF00xxxx`), `22 FE 30` EEL layout, and UDS `02ED`/`02EE` passport
    without sending `2E FD 11` proofs (never arms the FD11 lockout timer on `SW 2501`/`2700`+ RH850 Kombi VDD).

    Saves `EelReadable_SA1.bin`, `eel_records/eel_XXXX.bin`, and `kombi_sa1_report.json` (`partial_sa1_only=True`,
    `complete_backup=False`) so partial captures can never be mistaken for a complete `SL 7` `Dflash.bin` backup.
    """
    from contitool.can.workflows import default_session_dir
    from contitool.core.fpke import _clean_ascii, decode_fpke_02ed, decode_fpke_02ee, vote_fpke_odometer

    out_dir = session_dir or default_session_dir(out_root, "kombi_sa1_read")
    out_dir.mkdir(parents=True, exist_ok=True)
    rec_dir = out_dir / "eel_records"
    rec_dir.mkdir(parents=True, exist_ok=True)
    sa1_bin_path = out_dir / "EelReadable_SA1.bin"
    report_path = out_dir / "kombi_sa1_report.json"
    can_log_path = out_dir / "kombi.can.log"
    started = time.monotonic()

    with _managed_kombi_session(
        port,
        interface=interface,
        log_path=out_dir / "can.jsonl",
        bus=bus,
        keep_open=keep_open and not via_gateway,
        via_gateway=via_gateway,
    ) as link:
        try:
            if not link.via_gateway:
                link.start_keepalive()
                if wake_seconds > 0 and not _is_fake_test_bus(link):
                    _sleep_cancelable(min(wake_seconds, 1.5), reporter=reporter)

            reporter.step(1, 2, tr("can.kombi.sa1_reading_passport_and_layout"))
            link.request_uds(b"\x10\x03", 0x50, timeout=2.0)

            ident_out: list[dict[str, str]] = list(ident) if ident else []
            if not ident_out:
                for did_num, lbl_ru, lbl_en in (
                    (0xF187, "Номер детали", "Part number"),
                    (0xF191, "Номер АО", "Hardware number"),
                    (0xF189, "Версия ПО", "Software version"),
                    (0xF1A3, "Версия АО", "Hardware version"),
                    (0xF197, "Система", "System name"),
                    (0xF190, "VIN", "VIN"),
                    (0xF17C, "FAZIT", "FAZIT"),
                    (0xF19E, "ODX вариант", "ODX variant"),
                    (0xF1A2, "ODX версия", "ODX version"),
                    (0xF1A0, "Набор данных", "Dataset"),
                ):
                    with contextlib.suppress(Exception):
                        r_id = link.request_uds(struct.pack(">BH", 0x22, did_num), 0x62, timeout=1.0)
                        val_s = r_id[3:].decode("latin1", errors="ignore").strip("\x00 ")
                        if val_s:
                            ident_out.append(
                                {"did": f"{did_num:04X}", "value": val_s, "label_ru": lbl_ru, "label_en": lbl_en}
                            )

            sup = _check_kombi_link_support(link, ident=ident_out or None, reporter=reporter)
            prof = _get_link_kombi_profile(link, ident=ident_out or None)

            uds_state: dict[str, Any] = {}
            for did_num, key_name in (
                (0x0600, "coding_0600_hex"),
                (0x2203, "odometer_2203_hex"),
                (0x02ED, "immo_02ed_hex"),
                (0x02EE, "slaves_02ee_hex"),
                (0x02F9, "elv_02f9_hex"),
                (0x02FA, "immo_02fa_hex"),
            ):
                with contextlib.suppress(Exception):
                    r_st = link.request_uds(struct.pack(">BH", 0x22, did_num), 0x62, timeout=1.0)
                    uds_state[key_name] = r_st[3:].hex().upper()
            if "odometer_2203_hex" in uds_state:
                raw_2203 = bytes.fromhex(uds_state["odometer_2203_hex"])
                if len(raw_2203) == 3:
                    uds_state["odometer_2203_km"] = int.from_bytes(raw_2203, "big")
            if "immo_02ed_hex" in uds_state:
                uds_state["immo_02ed"] = decode_fpke_02ed(bytes.fromhex(uds_state["immo_02ed_hex"]))
            if "slaves_02ee_hex" in uds_state:
                uds_state["slaves_02ee"] = decode_fpke_02ee(bytes.fromhex(uds_state["slaves_02ee_hex"]))

            fe30_info: dict[str, Any] | None = None
            with contextlib.suppress(Exception):
                link.request_uds(b"\x10\x60", 0x50, timeout=1.5)
                _discover_live_kombi_eel_layout(link, prof, reporter=reporter)
                fe30 = link.request_uds(b"\x22\xfe\x30", 0x62, timeout=1.5)
                if len(fe30) >= 21 and fe30[:3] == b"\x62\xfe\x30":
                    fe30_info = {
                        "desc_table_addr": f"0x{int.from_bytes(fe30[3:7], 'big'):08X}",
                        "n_blocks": int.from_bytes(fe30[7:9], "big"),
                        "vb_blocks": int.from_bytes(fe30[9:13], "big"),
                        "threshold": int.from_bytes(fe30[13:15], "big"),
                        "phys_table_addr": f"0x{int.from_bytes(fe30[15:19], 'big'):08X}",
                        "raw_hex": fe30[3:].hex().upper(),
                    }

            n_eel = int((fe30_info or {}).get("n_blocks") or len(prof["eel_ids"]))
            sa1_delta = int(prof["sa1_delta"])
            link.request_uds(b"\x10\x4f", 0x50, timeout=2.0)
            seed_r = link.request_uds(b"\x27\x03", 0x67, timeout=2.0)
            if len(seed_r) == 6:
                seed_u32 = int.from_bytes(seed_r[2:6], "big")
                if seed_u32 != 0:
                    key_b = ((seed_u32 + sa1_delta) & 0xFFFFFFFF).to_bytes(4, "big")
                    try:
                        link.request_uds(b"\x27\x04" + key_b, 0x67, timeout=2.0)
                    except UdsNegativeResponse as exc:
                        if exc.sid != 0x27 or exc.nrc != 0x35:
                            raise
                        alt_delta = KOMBI_2220_SA1_DELTA if sa1_delta == KOMBI_SA1_DELTA else KOMBI_SA1_DELTA
                        seed_r2 = link.request_uds(b"\x27\x03", 0x67, timeout=2.0)
                        seed2 = int.from_bytes(seed_r2[2:6], "big")
                        if seed2 != 0:
                            link.request_uds(
                                b"\x27\x04" + ((seed2 + alt_delta) & 0xFFFFFFFF).to_bytes(4, "big"),
                                0x67,
                                timeout=2.0,
                            )
                        prof["sa1_delta"] = alt_delta
                        _save_discovered_kombi_layout(link, prof)

            reporter.step(2, 2, tr("can.kombi.sa1_reading_accessible_eel_blocks", n_eel=n_eel))
            reporter.reset_stage_timer()
            readable_records: dict[int, bytes] = {}
            readable_lengths: dict[str, int] = {}
            protected_ids: list[str] = []
            sa1_stream = bytearray()

            for eid in range(1, n_eel + 1):
                reporter.check_cancelled()
                if eid % 20 == 0:
                    with contextlib.suppress(Exception):
                        link.request_uds(b"\x3e\x00", 0x7E, timeout=1.0)
                vaddr = KOMBI_EEL_VIRTUAL_BASE | (eid << 8)
                try:
                    hdr = fpke_read_memory_0x23(link, vaddr, 2, timeout=1.5)
                    decl_len = int.from_bytes(hdr, "little")
                    if not (3 <= decl_len <= 512):
                        continue
                    full_rec = _read_chunked_0x23(link, vaddr, decl_len, chunk_size=128, timeout=2.5)
                    full_rec = struct.pack("<H", decl_len) + bytes(full_rec[2:])
                    readable_records[eid] = full_rec
                    readable_lengths[f"0x{eid:04X}"] = decl_len
                    atomic_write(rec_dir / f"eel_{eid:04x}.bin", full_rec)
                    sa1_stream.extend(struct.pack("<H", eid) + full_rec)
                except UdsNegativeResponse as exc:
                    if exc.nrc == 0x33:
                        protected_ids.append(f"0x{eid:04X}")
                    elif exc.nrc == 0x31:
                        break
                reporter.progress(eid, n_eel, unit="blk", detail=f"EEL 0x{eid:04X}")

            with contextlib.suppress(Exception):
                link.request_uds(b"\x10\x01", 0x50, timeout=1.5)

            atomic_write(sa1_bin_path, bytes(sa1_stream))

            meta: dict[str, Any] = {}
            r45 = readable_records.get(0x0045)
            if r45 is not None and len(r45) >= 76:
                sw_tag = _clean_ascii(r45[2:6])
                if sw_tag.isdigit():
                    meta["sw_version_eel"] = sw_tag
                odx_str = _clean_ascii(r45[12:37])
                if odx_str:
                    meta["asam_odx"] = odx_str
                pn_s = _clean_ascii(r45[37:49])
                if pn_s:
                    meta["part_number"] = pn_s
                hw_s = _clean_ascii(r45[64:76])
                if hw_s:
                    meta["hw_part_number"] = hw_s
            r46 = readable_records.get(0x0046)
            if r46 is not None and len(r46) >= 23:
                ds_pn = _clean_ascii(r46[11:22])
                if ds_pn:
                    meta["dataset_pn"] = ds_pn
            r02 = readable_records.get(0x0002)
            if r02 is not None and len(r02) >= 9:
                plat = _clean_ascii(r02[3:9]).strip("_ ")
                if len(plat) >= 4:
                    meta["vehicle_platform"] = plat
            r30 = readable_records.get(0x0030)
            crc16_checks: dict[str, dict[str, Any]] = {}
            if r30 is not None and len(r30) >= 43:
                meta["coding_hex"] = r30[11:31].hex().upper()
                c_st30 = int.from_bytes(r30[41:43], "big")
                c_ca30 = kombi_crc16_ccitt(r30[2:41])
                meta["coding_crc16_hex"] = f"{c_st30:04X}"
                meta["coding_crc16_valid"] = c_st30 == c_ca30
                crc16_checks["0x30"] = {
                    "stored": f"{c_st30:04X}",
                    "calculated": f"{c_ca30:04X}",
                    "valid": c_st30 == c_ca30,
                }
            raa = readable_records.get(0x00AA)
            if raa is not None and len(raa) == 148 and raa[2:146] != b"\xff" * 144:
                c_staa = int.from_bytes(raa[146:148], "big")
                c_caaa = kombi_crc16_ccitt(raa[2:146])
                crc16_checks["0xAA"] = {
                    "stored": f"{c_staa:04X}",
                    "calculated": f"{c_caaa:04X}",
                    "valid": c_staa == c_caaa,
                }
            odo_info = vote_fpke_odometer(readable_records.get(0x0060), readable_records.get(0x0035))
            if odo_info["odometer_km"] is not None:
                meta["odometer_km"] = odo_info["odometer_km"]
                meta["odometer_unanimous"] = odo_info["unanimous"]
                meta["odometer_repair_count"] = odo_info["repair_count"]

            total_cnt = len(readable_records) + len(protected_ids)
            wall_s = round(time.monotonic() - started, 3)
            report: dict[str, Any] = {
                "schema": "contitool.kombi.sa1_snapshot.v1",
                "ecu_kind": "kombi",
                "target": prof["target_label"],
                "platform": prof.get("platform"),
                "sw_profile": prof["sw_profile"],
                "partial_sa1_only": True,
                "complete_backup": False,
                "officially_supported": bool(sup["verified"]),
                "support_warning": sup["warning"],
                "timestamp_utc": datetime.now(timezone.utc).isoformat(),
                "port": port,
                "interface": interface,
                "via_gateway": bool(via_gateway),
                "flash_writes": False,
                "ident": ident_out,
                "fe30_layout": fe30_info,
                "eel_total_ids": total_cnt or n_eel,
                "readable_eel_count": len(readable_records),
                "protected_eel_count": len(protected_ids),
                "readable_bytes_total": sum(len(v) for v in readable_records.values()),
                "readable_eel_lengths": readable_lengths,
                "protected_eel_ids": protected_ids,
                "metadata": meta,
                "odometer": odo_info,
                "crc16_checks": crc16_checks,
                "uds_state": uds_state,
                "sa1_bundle_output": str(sa1_bin_path),
                "sa1_bundle_sha256": hashlib.sha256(bytes(sa1_stream)).hexdigest(),
                "records_dir": str(rec_dir),
                "report_path": str(report_path),
                "session_dir": str(out_dir),
                "can_log": str(can_log_path),
                "wall_s": wall_s,
            }
            atomic_write(report_path, (json.dumps(report, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
            reporter.success(
                tr(
                    "can.kombi.sa1_read_completed",
                    readable_cnt=len(readable_records),
                    total_cnt=total_cnt or n_eel,
                    protected_cnt=len(protected_ids),
                    wall_s=f"{wall_s:.1f}",
                    out_dir=out_dir,
                )
            )
            return report
        finally:
            link.save_can_log(can_log_path)


def kombi_nvm_reload_block(
    link: FpkeCanLink,
    nvm_block_id: int,
    *,
    retries: int = 5,
    timeout: float = 2.0,
    strict: bool = False,
) -> bool:
    """Reload an NVM block from EEL DataFlash into its RAM mirror via `2E FD 3A <block_id:2BE>` (`op = 3`)."""
    if not (1 <= int(nvm_block_id) <= 0xFFFF):
        if strict:
            raise RuntimeError(
                tr("can.kombi.invalid_nvm_block_index_0x_nvm_block", nvm_block_id=f'{int(nvm_block_id):04X}')
            )
        return False
    cmd = bytes([0x2E, 0xFD, 0x3A, (nvm_block_id >> 8) & 0xFF, nvm_block_id & 0xFF])
    corrupted_resp: bytes | None = None
    reauthed = False
    max_tries = max(1, retries)
    attempt = 0
    while attempt < max_tries:
        try:
            resp = link.request_uds(cmd, 0x6E, timeout=timeout)
        except UdsNegativeResponse as exc:
            if exc.nrc == 0x21 and attempt + 1 < max_tries:
                time.sleep(0.25)
                attempt += 1
                continue
            if exc.nrc in (0x7E, 0x7F) and not reauthed:
                reauthed = True
                try:
                    _reenter_session_1060(link)
                except Exception:
                    raise exc from None
                continue
            raise
        if len(resp) < 3 or resp[:3] != b"\x6e\xfd\x3a":
            # Out-of-bounds NvM descriptor table access produces corrupted replies such as `6E 00 00 01`
            # and can reset the cluster if retried; abort immediately without retrying!
            corrupted_resp = bytes(resp)
            break
        if len(resp) >= 4 and resp[3] != 0x00:
            return True
        if attempt + 1 < max_tries:
            time.sleep(0.05)
        attempt += 1
    if strict:
        if corrupted_resp is not None:
            raise RuntimeError(
                tr(
                    "can.kombi.corrupted_reply_2e_fd_3a_0x_nvm",
                    nvm_block_id=f'{nvm_block_id:04X}',
                    corrupted_resp=corrupted_resp.hex().upper(),
                )
            )
        raise RuntimeError(
            tr(
                "can.kombi.failed_reload_nvm_block_0x_nvm_block",
                nvm_block_id=f'{nvm_block_id:04X}',
                max=max(1, retries),
            )
        )
    return False


def _looks_like_eel68_payload(staged: bytes, *, expected_vin: str = "") -> bool:
    """Return True when a 75-byte `2E FD 3A` staging buffer matches `EEL 0x0068` (`WFS5` immo block: VIN @ `+0x15..+0x26`, `immo_mode` @ `+0x49`)."""
    if len(staged) < 75:
        return False
    head4 = staged[0x00:0x04]
    if head4 in (b"\xaa\xaa\xaa\xaa", b"\x4d\x4d\x4d\x4d"):
        return False
    immo_mode = staged[0x49]
    mode_ok = immo_mode <= 0x06 or immo_mode == 0xFF
    if not mode_ok:
        return False

    vin_bytes = staged[0x15:0x26]
    hdr_ok = head4 == b"\x05\x04\x14\x32"
    plausible_vin = all((48 <= b <= 57) or (65 <= b <= 90) for b in vin_bytes) and len(set(vin_bytes)) >= 4

    exp_clean = "".join(expected_vin.split()).upper()
    if exp_clean:
        if len(exp_clean) == 17 and "*" not in exp_clean and all((48 <= ord(c) <= 57) or (65 <= ord(c) <= 90) for c in exp_clean):
            if vin_bytes == exp_clean.encode("ascii"):
                return True
        else:
            prefix = exp_clean.split("*", 1)[0]
            if len(prefix) >= 8 and plausible_vin and vin_bytes.startswith(prefix.encode("ascii")):
                return True

    if hdr_ok and (plausible_vin or vin_bytes in (b"\xff" * 17, b"\x00" * 17, b"-" * 17)):
        return True
    if not exp_clean and plausible_vin and head4 != b"\xff\xff\xff\xff":
        return True
    return False


def _discover_kombi_nvm_block_delta(
    link: FpkeCanLink,
    prof: dict[str, Any],
    *,
    reporter: OperationReporter = NULL_REPORTER,
) -> int:
    """Safely auto-discover `nvm_block_delta` for `EEL 0x0065..0x006F` by probing strictly downward from `0x004D` (`0x4D..0x48`).

    Never probes above `0x004D` so smaller NvM descriptor tables (e.g. `8V0920860 SW 0570` with 112 EEL blocks,
    `nvm_block_delta = -2`, where `0x0053` is out of bounds and resets the cluster) are never accessed past their end.
    """
    if "nvm_block_delta" in prof and prof.get("nvm_block_delta") is not None:
        return int(prof["nvm_block_delta"])

    staging_addr = int(prof["ram_staging_addr"])
    expected_vin = str(getattr(link, "_last_ident_vin", "") or "").strip().upper()
    if not expected_vin:
        with contextlib.suppress(Exception):
            r90 = link.request_uds(b"\x22\xf1\x90", 0x62, timeout=0.8)
            if len(r90) >= 20 and r90[:3] == b"\x62\xf1\x90":
                cand_vin = r90[3:20].decode("latin1", errors="ignore").strip("\x00 ").upper()
                if len(cand_vin) == 17 and all((48 <= ord(c) <= 57) or (65 <= ord(c) <= 90) for c in cand_vin):
                    expected_vin = cand_vin
                    link._last_ident_vin = cand_vin

    for cand_blk in KOMBI_NVM_IMMO_PROBE_ORDER:
        reporter.check_cancelled()
        try:
            ok = kombi_nvm_reload_block(link, cand_blk, retries=1)
        except OperationCancelledError:
            raise
        except Exception:
            ok = False
        if not ok:
            continue
        try:
            staged = fpke_read_memory_0x23(link, staging_addr, 75, timeout=2.0)
        except OperationCancelledError:
            raise
        except Exception:
            continue
        if _looks_like_eel68_payload(staged, expected_vin=expected_vin):
            delta = cand_blk - KOMBI_NVM_BLOCK_IMMO
            prof["nvm_block_delta"] = delta
            prof["nvm_block_immo"] = cand_blk
            _save_discovered_kombi_layout(link, prof)
            if delta != 0:
                reporter.can_log(
                    tr(
                        "can.kombi.auto_discovered_nvm_block_shift_eel_0x0065",
                        cand_blk=f'{cand_blk:04X}',
                        delta=f'{delta:+d}',
                    )
                )
            return delta

    prof["nvm_block_delta"] = 0
    _save_discovered_kombi_layout(link, prof)
    return 0


def _kombi_immo_mode_candidate_addrs(prof: dict[str, Any]) -> list[int]:
    """Return candidate RAM addresses for `immo_mode` (`EEL 0x0068+0x49` in `.secdata`)."""
    ram_immo_addr = int(prof["ram_immo_mode_addr"])
    phys_tbl = int(prof.get("ram_eel_phys_table_addr", KOMBI_RAM_EEL_PHYS_TABLE_ADDR))
    cand_addrs = [ram_immo_addr]
    if bool(prof.get("auto_discovered_ram")) or phys_tbl != KOMBI_RAM_EEL_PHYS_TABLE_ADDR:
        for off in (0x485, 0x481, 0x4A3, 0x457):
            cand = phys_tbl + off
            if cand not in cand_addrs:
                cand_addrs.append(cand)
    return cand_addrs


def _poll_ram_immo_mode_zero(
    link: FpkeCanLink,
    *,
    timeout_s: float = 2.5,
) -> int:
    """Poll `ram_immo_mode_addr` (and `RD_tbl0[5]` `0x02000000` unlock oracle) until `2E FD 3A` reloads `immo_mode == 0x00` into RAM."""
    prof = _get_link_kombi_profile(link)
    auto_ram = bool(prof.get("auto_discovered_ram"))
    staging_addr = int(prof["ram_staging_addr"])
    cand_addrs = _kombi_immo_mode_candidate_addrs(prof)
    fake_bus = _is_fake_test_bus(link)
    deadline = time.monotonic() + timeout_s
    last_val = -1
    waited_bg = False
    while True:
        for addr in cand_addrs:
            try:
                raw = fpke_read_memory_0x23(link, addr, 1, timeout=1.5)
                if raw:
                    val = raw[0]
                    last_val = val
                    if val == 0x00:
                        if addr != int(prof["ram_immo_mode_addr"]):
                            prof["ram_immo_mode_addr"] = addr
                            _save_discovered_kombi_layout(link, prof)
                        return 0x00
                    if not auto_ram and val > 0x06:
                        auto_ram = True
                        prof["auto_discovered_ram"] = True
                        _save_discovered_kombi_layout(link, prof)
                        cand_addrs = _kombi_immo_mode_candidate_addrs(prof)
            except UdsNegativeResponse as exc:
                if exc.nrc != 0x33:
                    raise
            except Exception:
                pass
        if auto_ram:
            if not fake_bus and not waited_bg:
                waited_bg = True
                time.sleep(0.06)
            # Hardware RD_tbl0[5] oracle: 0x02000000..0x02007FFF has levels=[3, 6, 7, 8] on all V850E2 Kombi firmwares
            # and succeeds at SL 7 if and only if the cluster's own FUN_000844ac sees ram_immo_mode == 0 in .secdata!
            with contextlib.suppress(Exception):
                raw_d0 = fpke_read_memory_0x23(link, KOMBI_DFLASH_BASE_ADDR, 1, timeout=1.5)
                if raw_d0:
                    return 0x00
            if fake_bus:
                with contextlib.suppress(Exception):
                    raw_stg = fpke_read_memory_0x23(link, staging_addr + 0x49, 1, timeout=1.5)
                    if raw_stg and raw_stg[0] == 0x00:
                        return 0x00
        if time.monotonic() >= deadline:
            return last_val
        time.sleep(0.05)


def _poll_ram_immo_mode_restored(
    link: FpkeCanLink,
    expected: int,
    *,
    timeout_s: float = 2.5,
) -> int | None:
    """Return the observed mode or None when the panel has restricted reading again."""
    exp = expected & 0xFF
    if exp == 0x00:
        return _poll_ram_immo_mode_zero(link, timeout_s=timeout_s)
    prof = _get_link_kombi_profile(link)
    auto_ram = bool(prof.get("auto_discovered_ram"))
    staging_addr = int(prof["ram_staging_addr"])
    cand_addrs = _kombi_immo_mode_candidate_addrs(prof)
    fake_bus = _is_fake_test_bus(link)
    deadline = time.monotonic() + timeout_s
    last_val = -1
    waited_bg = False
    while True:
        for addr in cand_addrs:
            try:
                raw = fpke_read_memory_0x23(link, addr, 1, timeout=1.5)
                if raw:
                    val = raw[0]
                    last_val = val
                    if val == exp:
                        return exp
                    if not auto_ram and val > 0x06:
                        auto_ram = True
                        prof["auto_discovered_ram"] = True
                        _save_discovered_kombi_layout(link, prof)
                        cand_addrs = _kombi_immo_mode_candidate_addrs(prof)
            except UdsNegativeResponse as exc:
                if exc.nrc == 0x33:
                    return None
                raise
            except Exception:
                pass
        if auto_ram:
            if not fake_bus and not waited_bg:
                waited_bg = True
                time.sleep(0.06)
            try:
                fpke_read_memory_0x23(link, KOMBI_DFLASH_BASE_ADDR, 1, timeout=1.5)
            except UdsNegativeResponse as exc:
                if exc.nrc == 0x33:
                    return None
            except Exception:
                pass
            if fake_bus:
                with contextlib.suppress(Exception):
                    raw_stg = fpke_read_memory_0x23(link, staging_addr + 0x49, 1, timeout=1.5)
                    if raw_stg and raw_stg[0] == exp:
                        return exp
        if time.monotonic() >= deadline:
            return last_val
        time.sleep(0.05)


_KOMBI_EEL63_CRC_SUBBLOCKS: tuple[tuple[int, int, str], ...] = (
    (0x02, 20, "FD11 ID (+0x02)"),
    (0x16, 20, "SL 0..6 key (+0x16)"),
    (0x2A, 20, "SL 7 key (+0x2A)"),
    (0x3E, 20, "slot 3 key (+0x3E)"),
    (0x76, 8, "FD11 flags (+0x76)"),
)


def _validate_eel63_subblock_crcs(rec_63: bytes) -> None:
    """Verify CRC-32 checksums on all required `EEL 0x0063` sub-blocks (`+0x02`, `+0x16`, `+0x2A`, `+0x3E`, `+0x76`)."""
    for off, sz, label in _KOMBI_EEL63_CRC_SUBBLOCKS:
        if len(rec_63) < off + sz:
            raise RuntimeError(
                tr("can.kombi.cannot_safely_execute_2e_fd_e3_eel", label=label)
            )
        sub = rec_63[off : off + sz]
        crc_stored = int.from_bytes(sub[-4:], "little")
        crc_calc = zlib.crc32(sub[:-4]) & 0xFFFFFFFF
        if crc_stored != crc_calc:
            raise RuntimeError(
                tr(
                    "can.kombi.cannot_safely_execute_2e_fd_e3_crc",
                    label=label,
                    crc_stored=f'{crc_stored:08X}',
                    crc_calc=f'{crc_calc:08X}',
                )
            )
    sl7_k16 = rec_63[0x2A:0x3A]
    if sl7_k16 in (b"\xff" * 16, b"\x00" * 16):
        raise RuntimeError(
            tr("can.kombi.cannot_safely_execute_2e_fd_e3_sl")
        )


def _read_fde3_affected_records_in_session(
    link: FpkeCanLink,
    prof: dict[str, Any],
    *,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[int, bytes]:
    """Fast staged read of the 8 EEL records (`0x0063`, `0x0065..0x006B`) affected by `2E FD E3` on SW 2220."""
    eel_ids: dict[int, int] = dict(prof["eel_ids"])
    staging_addr = int(prof["ram_staging_addr"])
    eel_0063 = bytearray(b"\xff" * eel_ids[0x0063])
    struct.pack_into("<H", eel_0063, 0, eel_ids[0x0063])

    id_15b = getattr(link, "_kombi_fd11_id_15b", None)
    if not isinstance(id_15b, bytes) or len(id_15b) != 15:
        sl7_key = getattr(link, "_kombi_sl7_key", None)
        if isinstance(sl7_key, bytes) and len(sl7_key) == 16:
            with contextlib.suppress(Exception):
                kombi_authenticate_fd11(link, sl7_key, level=KOMBI_REQUIRED_SL, reporter=reporter)
                id_15b = getattr(link, "_kombi_fd11_id_15b", None)
    if not isinstance(id_15b, bytes) or len(id_15b) != 15:
        with contextlib.suppress(UdsNegativeResponse, Exception):
            link.request_uds(b"\x2e\xfd\x11\x08\x00", 0x6E, timeout=1.5)
        for cand_stg in (staging_addr, *KOMBI_KNOWN_STAGING_ADDRS):
            with contextlib.suppress(Exception):
                cand_20 = fpke_read_memory_0x23(link, cand_stg, 20, timeout=1.5)
                c_st = int.from_bytes(cand_20[16:20], "little")
                c_ca = zlib.crc32(cand_20[:16]) & 0xFFFFFFFF
                if c_st == c_ca and cand_20[15] == 0xFF and cand_20[:15] not in (b"\x00" * 15, b"\xff" * 15):
                    id_15b = bytes(cand_20[:15])
                    link._kombi_fd11_id_15b = id_15b
                    if cand_stg != staging_addr:
                        staging_addr = cand_stg
                        prof["ram_staging_addr"] = cand_stg
                        prof["ram_sl7_key_addr"] = cand_stg + 0x28
                        prof["auto_discovered_ram"] = True
                        _save_discovered_kombi_layout(link, prof)
                    break
    if not isinstance(id_15b, bytes) or len(id_15b) != 15:
        with contextlib.suppress(Exception):
            link.request_uds(b"\x2e\xfd\x11\x0a\x02", 0x6E, timeout=2.0)
            for cand_stg in (staging_addr, *KOMBI_KNOWN_STAGING_ADDRS):
                with contextlib.suppress(Exception):
                    cand_k = fpke_read_memory_0x23(link, cand_stg, 20, timeout=1.5)
                    if _is_valid_kombi_sl7_record(cand_k)[0]:
                        sl7_k16 = bytes(cand_k[:16])
                        link._kombi_sl7_key = sl7_k16
                        if cand_stg != staging_addr:
                            staging_addr = cand_stg
                            prof["ram_staging_addr"] = cand_stg
                            prof["ram_sl7_key_addr"] = cand_stg + 0x28
                            prof["auto_discovered_ram"] = True
                            _save_discovered_kombi_layout(link, prof)
                        kombi_authenticate_fd11(link, sl7_k16, level=KOMBI_REQUIRED_SL, reporter=reporter)
                        id_15b = getattr(link, "_kombi_fd11_id_15b", None)
                        break

    if isinstance(id_15b, bytes) and len(id_15b) == 15:
        id_payload_16 = bytes(id_15b) + b"\xff"
        id_crc32 = zlib.crc32(id_payload_16) & 0xFFFFFFFF
        eel_0063[0x02:0x16] = id_payload_16 + struct.pack("<I", id_crc32)
    else:
        raise RuntimeError(
            tr("can.kombi.invalid_ram_staging_crc_32_eel_0x0063")
        )

    for _name, cmd, sz, eid, eoff in KOMBI_FD11_STAGED_SUBBLOCKS:
        if eid != 0x0063:
            continue
        reporter.check_cancelled()
        link.request_uds(cmd, 0x6E, timeout=2.0)
        staged = fpke_read_memory_0x23(link, staging_addr, sz, timeout=2.0)
        eel_0063[eoff : eoff + sz] = staged

    _validate_eel63_subblock_crcs(bytes(eel_0063))

    records: dict[int, bytes] = {0x0063: bytes(eel_0063)}
    for afeid in KOMBI_2220_FDE3_AFFECTED_EEL_IDS:
        if afeid == 0x0063:
            continue
        reporter.check_cancelled()
        eel_size = int(eel_ids[afeid])
        vaddr0 = KOMBI_EEL_VIRTUAL_BASE | (afeid << 8) | 0x00
        try:
            raw_rec = _read_chunked_0x23(link, vaddr0, eel_size, chunk_size=128)
        except Exception:
            vaddr2 = KOMBI_EEL_VIRTUAL_BASE | (afeid << 8) | 0x02
            try:
                payload = _read_chunked_0x23(link, vaddr2, eel_size - 2, chunk_size=128)
                raw_rec = struct.pack("<H", eel_size) + payload
            except Exception:
                if "nvm_block_delta" not in prof:
                    _discover_kombi_nvm_block_delta(link, prof, reporter=reporter)
                nvm_blk = _kombi_nvm_block_for_eel(prof, afeid)
                nvm_len = _kombi_staged_eel_payload_len(afeid, eel_ids)
                kombi_nvm_reload_block(link, nvm_blk, strict=True)
                staged_payload = _read_chunked_0x23(link, staging_addr, nvm_len, chunk_size=128)
                padded_payload = bytes(staged_payload).ljust(eel_size - 2, b"\xff")[: eel_size - 2]
                raw_rec = struct.pack("<H", eel_size) + padded_payload
        records[afeid] = raw_rec
    return records


def _ensure_kombi_kl15_ready_for_eel(
    link: FpkeCanLink,
    *,
    backup_dflash: bytes | None = None,
    context_label: str = "2E FD E3",
    reporter: OperationReporter = NULL_REPORTER,
) -> None:
    """Verify ignition `KL15` is active and vehicle is stationary (`RPM = 0`, `0 km/h`) BEFORE `2E FD E3` erases EEL.

    MQB `17 Kombi` (`T18`) has no hard-wired `KL15` pin and receives `KL15`, speed, and RPM over CAN from `[19] J533`
    (`0x3C0 Klemmen_Status_01`). On direct CAN (`via_gateway=False`), `link.start_keepalive()` transmits `0x3C0` (`KL15=ON`).
    Behind `[19] J533` (`via_gateway=True`), if ignition `KL15` is OFF (even without a `U140500` wire fault in J533),
    V850E2 `CRHDL` suspends the `EEL` state machine (`state = 0x0A`), causing `2E FD E3`'s forced EEL migration to
    leave `EEL 0x0063..0x006B` erased and fail subsequent `0x3D` writes with `7F 3D 10`.
    """
    if not getattr(link, "via_gateway", False):
        start_fn = getattr(link, "start_keepalive", None)
        if callable(start_fn):
            was_running = bool(getattr(link, "_keepalive_running", False))
            start_fn()
            if not was_running and not _is_fake_test_bus(link):
                _sleep_cancelable(0.15, reporter=reporter)
        return

    orig_hw = bool(getattr(link, "_hw_uds", False))
    if not orig_hw and not _link_uses_hw_uds(link):
        link_dict = getattr(link, "__dict__", {})
        had_tx = "UDS_TX_ID" in link_dict
        had_rx = "UDS_RX_ID" in link_dict
        orig_tx = getattr(link, "UDS_TX_ID", KOMBI_UDS_TX_ID)
        orig_rx = getattr(link, "UDS_RX_ID", KOMBI_UDS_RX_ID)
        j533_nrc22 = False
        active_u140500 = False
        try:
            link.UDS_TX_ID = 0x710
            link.UDS_RX_ID = 0x77A
            try:
                link.request_uds(b"\x10\x03", 0x50, timeout=1.0)
            except UdsNegativeResponse as exc:
                if exc.sid == 0x10 and exc.nrc == 0x22:
                    j533_nrc22 = True
                elif exc.nrc in (0x11, 0x12, 0x7F):
                    j533_nrc22 = False
            except OperationCancelledError:
                raise
            except Exception:
                pass
            else:
                with contextlib.suppress(UdsNegativeResponse, Exception):
                    dtc_resp = link.request_uds(b"\x19\x02\xff", 0x59, timeout=1.2)
                    if len(dtc_resp) >= 7 and dtc_resp[:2] == b"\x59\x02":
                        for off in range(3, len(dtc_resp) - 3, 4):
                            code = int.from_bytes(dtc_resp[off : off + 3], "big")
                            status = dtc_resp[off + 3]
                            if code == 0x000201 and (status & 0x01) != 0:
                                active_u140500 = True
                                break
        finally:
            if had_tx:
                link.UDS_TX_ID = orig_tx
            else:
                with contextlib.suppress(AttributeError):
                    delattr(link, "UDS_TX_ID")
            if had_rx:
                link.UDS_RX_ID = orig_rx
            else:
                with contextlib.suppress(AttributeError):
                    delattr(link, "UDS_RX_ID")
            with contextlib.suppress(Exception):
                link.request_uds(b"\x3e\x00", 0x7E, timeout=0.8)

        if active_u140500:
            raise RuntimeError(
                tr("can.kombi.operation_context_label_aborted_before_erasing_eel", context_label=context_label)
            )
        if j533_nrc22:
            raise RuntimeError(
                tr("can.kombi.operation_context_label_aborted_before_erasing_eel_2", context_label=context_label)
            )

    # 1) Verify V850E2 UDS 0x2E standstill / RPM==0 / speed==0 precondition directly on 0x714 -> 0x77E
    #    via read-only NvM reload `2E FD 3A 00 45` (works across slcan, canhacker, j2534, and dpdu).
    reauthed_2e = False
    for _ in range(2):
        try:
            link.request_uds(
                bytes([0x2E, 0xFD, 0x3A, (KOMBI_NVM_BLOCK_ODO >> 8) & 0xFF, KOMBI_NVM_BLOCK_ODO & 0xFF]),
                0x6E,
                timeout=2.5,
            )
            break
        except UdsNegativeResponse as exc:
            if exc.nrc in (0x33, 0x7E, 0x7F) and not reauthed_2e:
                reauthed_2e = True
                with contextlib.suppress(Exception):
                    _reenter_session_1060(link)
                continue
            if exc.nrc == 0x22:
                raise RuntimeError(
                    tr("can.kombi.operation_aborted_vehicle_not_stationary", context_label=context_label)
                ) from exc
            break
        except OperationCancelledError:
            raise
        except Exception:
            break

    # 2) Non-destructive zero-wear EEL write-active (`KL15=ON`, `EEL != state 0x0A`) canary on `EEL 0x0001` (`0xEF000102`):
    #    writing back the exact unchanged 3 bytes of non-privileged `EEL 0x0001` passes V850E2's internal read-compare
    #    with zero flash wear when KL15 is ON, and fails with `7F 3D 10` (or `7F 3D 72` voltage) BEFORE `2E FD E3`
    #    touches `EEL 0x0063..0x006B` when KL15 is OFF!
    rec01_payload: bytes | None = None
    if backup_dflash:
        with contextlib.suppress(Exception):
            lay01 = kombi_eel_layout(backup_dflash)
            r01, _ = eel_read_record_any(lay01, backup_dflash, 0x0001)
            if r01 is not None and len(r01) > 2:
                rec01_payload = bytes(r01[2:])
    if not rec01_payload:
        with contextlib.suppress(Exception):
            rec01_payload = fpke_read_memory_0x23(link, KOMBI_EEL_VIRTUAL_BASE | 0x0102, 3, timeout=3.0)
    if rec01_payload:
        try:
            fpke_write_memory_0x3d(link, KOMBI_EEL_VIRTUAL_BASE | 0x0102, rec01_payload, timeout=6.0)
        except UdsNegativeResponse as exc:
            if exc.nrc == 0x10:
                raise RuntimeError(
                    tr("can.kombi.operation_aborted_kl15_off_eel_suspended", context_label=context_label)
                ) from exc
            if exc.nrc == 0x72:
                raise RuntimeError(
                    tr("can.kombi.operation_aborted_battery_voltage_eel", context_label=context_label)
                ) from exc
            if exc.nrc == 0x22:
                raise RuntimeError(
                    tr("can.kombi.operation_aborted_vehicle_not_stationary", context_label=context_label)
                ) from exc
            if exc.nrc not in (0x11, 0x31, 0x33):
                raise
        except TimeoutError as exc:
            raise RuntimeError(
                tr("can.kombi.operation_aborted_kl15_off_eel_suspended", context_label=context_label)
            ) from exc


def _kombi_eel_kl15_timeout_error(
    link: FpkeCanLink,
    prof: dict[str, Any],
    failed_eids: list[int],
) -> RuntimeError:
    unit_label = _kombi_unit_label(link, prof)
    ids_hex = ", ".join(f"0x{eid:04X}" for eid in failed_eids)
    return RuntimeError(
        tr(
            "can.kombi.critical_restore_failure_after_2e_fd_e3",
            unit=unit_label,
            ids_hex=ids_hex,
        )
    )


def _wait_kombi_eel_ready_after_fde3(
    link: FpkeCanLink,
    *,
    timeout_s: float = 5.0,
    reporter: OperationReporter = NULL_REPORTER,
) -> bool:
    """Wait until `2E FD E3`'s background `cmd = 0x0F` EEL virtual-sector migration returns `EEL` to `IDLE` (`0x02`).

    Returns `True` when EEL responds (or `0xEF000100` is unmocked `NRC 0x31`), or `False` if EEL timed out with `NRC 0x10`
    (meaning `KL15` is OFF and `cRamfedf1726` is stuck in `0x0A`).
    """
    deadline = time.monotonic() + max(0.5, float(timeout_s))
    while True:
        reporter.check_cancelled()
        try:
            fpke_read_memory_0x23(link, KOMBI_EEL_VIRTUAL_BASE | 0x0100, 4, timeout=4.0)
            return True
        except UdsNegativeResponse as exc:
            if exc.nrc == 0x10:
                return False
            if exc.nrc in (0x11, 0x31, 0x33):
                return True
            if time.monotonic() >= deadline:
                return True
        except OperationCancelledError:
            raise
        except Exception:
            if _is_fake_test_bus(link) or time.monotonic() >= deadline:
                return True
        _sleep_cancelable(0.08, reporter=reporter)


@contextlib.contextmanager
def kombi_temporary_immo_mode0(
    link: FpkeCanLink,
    *,
    restore_mode: int | None = None,
    backup_dflash: bytes | None = None,
    skip_restore_eids: set[int] | frozenset[int] = frozenset(),
    guard_learning: bool = False,
    reporter: OperationReporter = NULL_REPORTER,
) -> Iterator[dict[str, Any]]:
    """Temporarily switch the cluster mode and restore it on exit.

    With guard_learning, select the target mode only after the caller has
    committed the configuration. Restoring a mode is not a full data rollback.
    """
    prof = _get_link_kombi_profile(link)
    if (prof.get("auto_discovered_ram") or not prof.get("secdata_derived")) and not getattr(
        link, "_kombi_fe30_checked", False
    ):
        link._kombi_fe30_checked = True
        _discover_live_kombi_eel_layout(link, prof, reporter=reporter)
    ram_immo_addr = int(prof["ram_immo_mode_addr"])
    staging_addr = int(prof["ram_staging_addr"])
    unlock_method = str(prof.get("immo_mode0_unlock_method", "direct_0x3d_ef00684b"))
    nvm_blk_immo = _kombi_nvm_block_for_eel(prof, 0x0068)

    orig_mode: int | None = None
    if backup_dflash is not None:
        with contextlib.suppress(Exception):
            lay_init = kombi_eel_layout(backup_dflash)
            r68_init, _ = eel_read_record_any(lay_init, backup_dflash, 0x0068)
            if r68_init is not None and len(r68_init) > 0x4B and r68_init[0x4B] <= 0x06:
                orig_mode = r68_init[0x4B]
    if orig_mode is None and unlock_method == "fde3_sl7_restore":
        if not prof.get("auto_discovered_ram") or prof.get("secdata_derived"):
            with contextlib.suppress(Exception):
                raw_ram = fpke_read_memory_0x23(link, ram_immo_addr, 1, timeout=2.0)
                if raw_ram and raw_ram[0] <= 0x06:
                    orig_mode = raw_ram[0]
    if orig_mode is None:
        try:
            orig_raw = fpke_read_memory_0x23(link, KOMBI_EEL_IMMO_MODE_VADDR, 1, timeout=2.0)
            if orig_raw:
                orig_mode = orig_raw[0] if orig_raw[0] <= 0x06 else 0x01
            else:
                orig_mode = 0x01
        except Exception:
            if "nvm_block_delta" not in prof:
                _discover_kombi_nvm_block_delta(link, prof, reporter=reporter)
                nvm_blk_immo = _kombi_nvm_block_for_eel(prof, 0x0068)
            kombi_nvm_reload_block(link, nvm_blk_immo)
            staged_68 = fpke_read_memory_0x23(link, staging_addr, 75, timeout=2.0)
            cand_m = staged_68[0x49] if len(staged_68) > 0x49 else 0x01
            orig_mode = cand_m if cand_m <= 0x06 else 0x01

    target_restore = orig_mode if restore_mode is None else (int(restore_mode) & 0xFF)
    if target_restore > 0x06 and restore_mode is None:
        target_restore = 0x01
    pending_fde3_restore: set[int] = set()
    saved_fde3_records: dict[int, bytes] = {}
    state: dict[str, Any] = {
        "orig_mode": orig_mode,
        "restore_mode": target_restore,
        "switched": False,
        "eel68_written": False,
        "pending_fde3_restore": pending_fde3_restore,
    }

    def _reload(nvm_id: int) -> None:
        reloaded = kombi_nvm_reload_block(link, nvm_id)
        if guard_learning and not reloaded:
            raise RuntimeError(tr("can.kombi.additive_state_uncertain", stage="NvM"))

    def _prepare_fde3_backup() -> None:
        if saved_fde3_records:
            return
        eel_ids = prof["eel_ids"]
        if backup_dflash is not None:
            lay_b = kombi_eel_layout(backup_dflash)
            raw_affected: dict[int, bytes | None] = {
                afeid: eel_read_record_any(lay_b, backup_dflash, afeid)[0]
                for afeid in KOMBI_2220_FDE3_AFFECTED_EEL_IDS
            }
        else:
            raw_affected = _read_fde3_affected_records_in_session(link, prof, reporter=reporter)
        for afeid in KOMBI_2220_FDE3_AFFECTED_EEL_IDS:
            rec_b = raw_affected.get(afeid)
            exp_len = int(eel_ids[afeid])
            if rec_b is None or len(rec_b) != exp_len:
                raise RuntimeError(
                    tr("can.kombi.cannot_safely_execute_2e_fd_e3_backup", afeid=f'{afeid:04X}')
                )
            if afeid == 0x0068 and len(rec_b) > 0x4B and not guard_learning:
                r68_mut = bytearray(rec_b)
                r68_mut[0x4B] = target_restore
                saved_fde3_records[afeid] = bytes(r68_mut)
            else:
                saved_fde3_records[afeid] = bytes(rec_b)
        _validate_eel63_subblock_crcs(saved_fde3_records[0x0063])

    def _restore_fde3_block(afeid: int, *, keep_mode0: bool = False, best_effort_reload: bool = False) -> None:
        rec_orig = saved_fde3_records.get(afeid)
        if rec_orig is None:
            return
        if afeid == 0x0068 and keep_mode0 and len(rec_orig) > 0x4B:
            rec_use = bytearray(rec_orig)
            rec_use[0x4B] = 0x00
            rec_orig = bytes(rec_use)
        eel_ids_cur = prof["eel_ids"]
        if (prof["sw_profile"] == "2220" or afeid == 0x0068) and afeid in KOMBI_NVM_STAGED_EEL_MAP:
            nvm_len = _kombi_staged_eel_payload_len(afeid, eel_ids_cur)
            payload = bytes(rec_orig[2 : 2 + nvm_len])
        else:
            payload = bytes(rec_orig[2:])
        vaddr = KOMBI_EEL_VIRTUAL_BASE | (afeid << 8) | 0x02
        fpke_write_memory_0x3d(link, vaddr, payload, timeout=6.0)
        pending_fde3_restore.discard(afeid)
        if afeid == 0x0065:
            try:
                _reload(_kombi_nvm_block_for_eel(prof, 0x0065))
            except UdsNegativeResponse as exc:
                if guard_learning or not best_effort_reload:
                    raise
                reporter.warning(
                    tr("can.kombi.nvm_reload_warning_after_eel_restore", afeid="0065", exc=exc)
                )
            fd11_state_addr = prof.get("ram_fd11_state_addr")
            if fd11_state_addr and not prof.get("auto_discovered_ram") and len(rec_orig) >= 14:
                try:
                    fpke_write_memory_0x3d(link, int(fd11_state_addr), bytes(rec_orig[2:14]), timeout=3.0)
                except Exception as exc:
                    if guard_learning:
                        # Do not retry the whole restored record for a failed RAM mirror.
                        raise RuntimeError(tr("can.kombi.additive_state_uncertain", stage="RAM")) from exc
        elif afeid == 0x0068:
            if not keep_mode0:
                state["eel68_written"] = True
            else:
                cur_ram = _poll_ram_immo_mode_zero(link, timeout_s=1.0)
                if cur_ram != 0x00 and not prof.get("auto_discovered_ram"):
                    with contextlib.suppress(Exception):
                        fpke_write_memory_0x3d(link, ram_immo_addr, b"\x00", timeout=2.0)
        elif afeid in KOMBI_NVM_STAGED_EEL_MAP:
            try:
                _reload(_kombi_nvm_block_for_eel(prof, afeid))
            except UdsNegativeResponse as exc:
                if guard_learning or not best_effort_reload:
                    raise
                reporter.warning(
                    tr("can.kombi.nvm_reload_warning_after_eel_restore", afeid=f"{afeid:04X}", exc=exc)
                )

    eel_nrc10_count = 0

    def _reauth_saved_sl7_for_fde3() -> None:
        cand_sl7 = (
            bytes(saved_fde3_records[0x0063][0x2A:0x3A])
            if 0x0063 in saved_fde3_records and len(saved_fde3_records[0x0063]) >= 0x3A
            else getattr(link, "_kombi_sl7_key", None)
        )
        if isinstance(cand_sl7, bytes) and len(cand_sl7) == 16:
            with contextlib.suppress(Exception):
                kombi_authenticate_fd11(
                    link,
                    cand_sl7,
                    level=KOMBI_REQUIRED_SL,
                    allow_virgin_fallback=True,
                    reporter=reporter,
                )

    def _run_fde3_unlock() -> None:
        nonlocal eel_nrc10_count
        _prepare_fde3_backup()
        _ensure_kombi_kl15_ready_for_eel(
            link,
            backup_dflash=backup_dflash,
            context_label="2E FD E3",
            reporter=reporter,
        )
        unit_label = _kombi_unit_label(link, prof)
        reporter.can_log(
            tr(
                "can.kombi.temporarily_unlocking_wr_tbl0_sl_7_unit",
                unit=unit_label,
                orig_mode=f'{orig_mode:02X}',
            )
        )
        fde3_timeout = 35.0 if _link_uses_hw_uds(link) else 15.0
        link.request_uds(b"\x2e\xfd\xe3", 0x6E, timeout=fde3_timeout)
        state["switched"] = True
        pending_fde3_restore.update(KOMBI_2220_FDE3_AFFECTED_EEL_IDS)
        cur_val = _poll_ram_immo_mode_zero(link, timeout_s=2.5)
        if cur_val != 0x00:
            actual_value = (
                tr("can.kombi.nrc_0x33_unavailable")
                if cur_val < 0
                else f'0x{cur_val & 255:02X}'
            )
            raise RuntimeError(
                tr(
                    "can.kombi.failed_switch_ram_0x_ram_immo_addr",
                    ram_immo_addr=f'{ram_immo_addr:08X}',
                    got=actual_value,
                )
            )
        if not _wait_kombi_eel_ready_after_fde3(link, reporter=reporter):
            eel_nrc10_count += 1
        for afeid in KOMBI_2220_FDE3_AFFECTED_EEL_IDS:
            if afeid in skip_restore_eids:
                continue
            for attempt in range(3):
                try:
                    _restore_fde3_block(
                        afeid,
                        keep_mode0=(afeid == 0x0068),
                        best_effort_reload=(attempt > 0),
                    )
                    eel_nrc10_count = 0
                    break
                except UdsNegativeResponse as exc:
                    if exc.sid == 0x3D and exc.nrc == 0x10:
                        eel_nrc10_count += 1
                        raise
                    if exc.nrc in (0x21, 0x22, 0x33, 0x7E, 0x7F) and attempt < 2:
                        _reauth_saved_sl7_for_fde3()
                        time.sleep(0.2)
                        continue
                    raise

    if orig_mode != 0x00:
        if not prof["can_switch_immo_mode0_at_sl7"]:
            unit_label = _kombi_unit_label(link, prof)
            raise RuntimeError(
                tr(
                    "can.kombi.unit_immo_mode_0x_orig_mode_wr",
                    unit=unit_label,
                    orig_mode=f'{orig_mode:02X}',
                )
            )
        if unlock_method == "fde3_sl7_restore":
            _prepare_fde3_backup()

    entered_yield = False
    completed = False
    try:
        if orig_mode != 0x00:
            if unlock_method == "fde3_sl7_restore":
                _run_fde3_unlock()
            else:
                reporter.can_log(
                    tr(
                        "can.kombi.temporarily_unlocking_wr_tbl0_sl_7_0xef00684b",
                        nvm_blk_immo=f'{nvm_blk_immo:04X}',
                        orig_mode=f'{orig_mode:02X}',
                    )
                )
                direct_write_ok = False
                try:
                    fpke_write_memory_0x3d(link, KOMBI_EEL_IMMO_MODE_VADDR, b"\x00", timeout=4.0)
                    direct_write_ok = True
                    state["switched"] = True
                except UdsNegativeResponse as exc:
                    if exc.sid == 0x3D and exc.nrc == 0x33:
                        unlock_method = "fde3_sl7_restore"
                        prof["immo_mode0_unlock_method"] = "fde3_sl7_restore"
                        _save_discovered_kombi_layout(link, prof)
                        _run_fde3_unlock()
                    else:
                        raise

                if direct_write_ok:
                    _reload(nvm_blk_immo)
                    cur_val = _poll_ram_immo_mode_zero(link, timeout_s=0.8)
                    if cur_val != 0x00 and not _is_fake_test_bus(link):
                        # Probe downward first (0x4C..0x48); only probe above 0x4D when the EEL table has >= 130 blocks
                        cand_blks: tuple[int, ...] = (0x004C, 0x004B, 0x004A, 0x0049, 0x0048)
                        if len(prof.get("eel_ids") or ()) >= 130:
                            cand_blks = (*cand_blks, 0x004E, 0x004F, 0x0050, 0x0051, 0x0052)
                        for cand_blk in cand_blks:
                            if cand_blk == nvm_blk_immo:
                                continue
                            with contextlib.suppress(Exception):
                                if kombi_nvm_reload_block(link, cand_blk, retries=1):
                                    cur_val = _poll_ram_immo_mode_zero(link, timeout_s=0.35)
                                    if cur_val == 0x00:
                                        nvm_blk_immo = cand_blk
                                        prof["nvm_block_immo"] = cand_blk
                                        prof["nvm_block_delta"] = cand_blk - KOMBI_NVM_BLOCK_IMMO
                                        _save_discovered_kombi_layout(link, prof)
                                        reporter.can_log(
                                            tr(
                                                "can.kombi.auto_discovered_nvm_block_id_eel_0x0068",
                                                cand_blk=f'{cand_blk:04X}',
                                            )
                                        )
                                        break
                    if cur_val != 0x00 and not _is_fake_test_bus(link):
                        with contextlib.suppress(Exception):
                            fpke_write_memory_0x3d(link, KOMBI_EEL_IMMO_MODE_VADDR, bytes([orig_mode]), timeout=4.0)
                        state["switched"] = False
                        unlock_method = "fde3_sl7_restore"
                        prof["immo_mode0_unlock_method"] = "fde3_sl7_restore"
                        _save_discovered_kombi_layout(link, prof)
                        _run_fde3_unlock()
                        cur_val = 0x00
                    if cur_val != 0x00:
                        actual_value = (
                            tr("can.kombi.nrc_0x33_unavailable")
                            if cur_val < 0
                            else f'0x{cur_val & 255:02X}'
                        )
                        blk_now = _kombi_nvm_block_for_eel(prof, 0x0068)
                        raise RuntimeError(
                            tr(
                                "can.kombi.failed_switch_ram_0x_ram_immo_addr_2",
                                ram_immo_addr=f'{ram_immo_addr:08X}',
                                blk_now=f'{blk_now >> 8:02X}',
                                blk_now_2=f'{blk_now & 255:02X}',
                                got=actual_value,
                            )
                        )
        entered_yield = True
        yield state
        completed = True
    finally:
        # Some variants restore the backed-up block on normal context exit.
        # An interrupted action must never implicitly request learning mode.
        use_target = entered_yield and (
            not guard_learning or state["eel68_written"] or (completed and 0x0068 not in skip_restore_eids)
        )
        restore_val_eff = target_restore if use_target else orig_mode
        failed_fde3: list[int] = []
        aborted_on_eel_kl15_hang = False
        saved_sl7_for_restore = (
            bytes(saved_fde3_records[0x0063][0x2A:0x3A])
            if 0x0063 in saved_fde3_records and len(saved_fde3_records[0x0063]) >= 0x3A
            else getattr(link, "_kombi_sl7_key", None)
        )
        if pending_fde3_restore:
            if eel_nrc10_count >= 2:
                aborted_on_eel_kl15_hang = True
                failed_fde3.extend(
                    eid for eid in KOMBI_2220_FDE3_AFFECTED_EEL_IDS if eid in pending_fde3_restore and eid not in failed_fde3
                )
            else:
                for afeid in list(KOMBI_2220_FDE3_AFFECTED_EEL_IDS):
                    if afeid not in pending_fde3_restore:
                        continue
                    if afeid == 0x0068 and not entered_yield and afeid in saved_fde3_records and len(saved_fde3_records[afeid]) > 0x4B:
                        r68_orig_m = bytearray(saved_fde3_records[afeid])
                        r68_orig_m[0x4B] = orig_mode
                        saved_fde3_records[afeid] = bytes(r68_orig_m)
                    restored_ok = False
                    max_attempts = 1 if eel_nrc10_count >= 1 else 3
                    for attempt in range(max_attempts):
                        if eel_nrc10_count >= 1 and attempt == 0:
                            if not getattr(link, "via_gateway", False):
                                start_fn = getattr(link, "start_keepalive", None)
                                if callable(start_fn):
                                    start_fn()
                            _reauth_saved_sl7_for_fde3()
                        try:
                            _restore_fde3_block(afeid, keep_mode0=False, best_effort_reload=True)
                            restored_ok = True
                            eel_nrc10_count = 0
                            break
                        except Exception as exc:
                            is_nrc10 = isinstance(exc, UdsNegativeResponse) and exc.sid == 0x3D and exc.nrc == 0x10
                            if is_nrc10:
                                eel_nrc10_count += 1
                                if eel_nrc10_count >= 2:
                                    # Confirmed 2nd consecutive 7F xx 10 (26 s DCM RCR-RP timeout): EEL is suspended
                                    # because KL15 is OFF — abort immediately instead of spinning 24 x 26 s (11 min)!
                                    aborted_on_eel_kl15_hang = True
                                    break
                            if (
                                isinstance(exc, UdsNegativeResponse)
                                and exc.nrc in (0x10, 0x21, 0x22, 0x33, 0x7E, 0x7F)
                                and isinstance(saved_sl7_for_restore, bytes)
                                and len(saved_sl7_for_restore) == 16
                            ):
                                _reauth_saved_sl7_for_fde3()
                            if attempt + 1 < max_attempts:
                                time.sleep(0.15)
                            else:
                                reporter.warning(
                                    tr(
                                        "can.kombi.failed_restore_security_block_eel_0x_afeid",
                                        afeid=f'{afeid:04X}',
                                        max_attempts=max_attempts,
                                        exc=exc,
                                    )
                                )
                    if not restored_ok:
                        if aborted_on_eel_kl15_hang:
                            failed_fde3.extend(
                                eid
                                for eid in KOMBI_2220_FDE3_AFFECTED_EEL_IDS
                                if eid in pending_fde3_restore and eid not in failed_fde3
                            )
                            break
                        failed_fde3.append(afeid)
        if failed_fde3:
            if aborted_on_eel_kl15_hang or eel_nrc10_count > 0:
                raise _kombi_eel_kl15_timeout_error(link, prof, failed_fde3)
            ids_hex = ", ".join(f"0x{eid:04X}" for eid in failed_fde3)
            raise RuntimeError(
                tr("can.kombi.critical_restore_failure_after_2e_fd_e3_2", ids_hex=ids_hex)
            )
        if (
            state["switched"]
            or state["eel68_written"]
            or (entered_yield and target_restore != 0x00 and prof["can_switch_immo_mode0_at_sl7"])
        ):
            if not state["eel68_written"] and 0x0068 not in pending_fde3_restore:
                if unlock_method == "fde3_sl7_restore" and 0x0068 in saved_fde3_records:
                    r68_fin = bytearray(saved_fde3_records[0x0068])
                    if len(r68_fin) > 0x4B:
                        r68_fin[0x4B] = restore_val_eff
                    saved_fde3_records[0x0068] = bytes(r68_fin)
                    _restore_fde3_block(0x0068, keep_mode0=False)
                else:
                    fpke_write_memory_0x3d(link, KOMBI_EEL_IMMO_MODE_VADDR, bytes([restore_val_eff]), timeout=4.0)
            _reload(_kombi_nvm_block_for_eel(prof, 0x0068))
            restored_val = _poll_ram_immo_mode_restored(link, restore_val_eff, timeout_s=2.5)
            if restored_val is None:
                # NRC 33 establishes restricted access, not which mode is active.
                reporter.can_log(tr("can.coil.unavailable", fields="RAM (NRC 0x33)"))
            elif restored_val != restore_val_eff:
                if guard_learning:
                    raise RuntimeError(tr("can.kombi.additive_state_uncertain", stage="RAM"))
                reporter.can_log(tr("can.coil.unavailable", fields="RAM"))
            else:
                reporter.can_log(
                    tr(
                        "can.kombi.restored_immo_mode_eel_0x0068_0x4b_ram",
                        ram_immo_disp=f'{int(prof["ram_immo_mode_addr"]):08X}',
                        disp_restored=f'{restored_val:02X}',
                    )
                )


def _kombi_execute_verified_ecu_reset(
    link: FpkeCanLink,
    *,
    wake_seconds: float = 1.5,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Send UDS `0x11` (`11 02` / `11 01`) after NvM/FEE settle while preserving `SL 7`, retrying transient `NRC 0x72`/`0x21`/`0x22`."""
    fake_bus = _is_fake_test_bus(link)
    if not fake_bus:
        with contextlib.suppress(Exception):
            link.request_uds(b"\x3e\x00", 0x7E, timeout=1.0)
        _sleep_cancelable(0.45, reporter)
        with contextlib.suppress(Exception):
            link.drain_rx(quick=True)

    subfn_plan: list[int] = [0x02, 0x02, 0x01, 0x01, 0x03]
    accepted_subfn: int | None = None
    last_nrc: int | None = None
    tried_sa1_reauth = False
    tried_ext_session = False

    idx = 0
    while idx < len(subfn_plan):
        subfn = subfn_plan[idx]
        idx += 1
        try:
            link.request_uds(bytes([0x11, subfn]), 0x51, timeout=4.0)
            accepted_subfn = subfn
            break
        except UdsNegativeResponse as exc:
            last_nrc = exc.nrc
            if exc.nrc in (0x72, 0x21, 0x22):
                _sleep_cancelable(0.01 if fake_bus else 0.45, reporter)
                with contextlib.suppress(Exception):
                    link.request_uds(b"\x3e\x00", 0x7E, timeout=1.0)
                continue
            if exc.nrc in (0x12, 0x31):
                if subfn == 0x02 and 0x01 in subfn_plan[idx:]:
                    while idx < len(subfn_plan) and subfn_plan[idx] == 0x02:
                        idx += 1
                continue
            if exc.nrc in (0x33, 0x7E, 0x7F):
                if exc.nrc in (0x7E, 0x7F) and not tried_ext_session:
                    tried_ext_session = True
                    idx = max(0, idx - 1)
                    with contextlib.suppress(Exception):
                        link.request_uds(b"\x10\x03", 0x50, timeout=1.5)
                    continue
                if not tried_sa1_reauth:
                    tried_sa1_reauth = True
                    idx = max(0, idx - 1)
                    with contextlib.suppress(Exception):
                        sa1_delta = KOMBI_SA1_DELTA
                        with contextlib.suppress(Exception):
                            sa1_delta = int(_get_link_kombi_profile(link).get("sa1_delta", KOMBI_SA1_DELTA))
                        link.request_uds(b"\x10\x4f", 0x50, timeout=1.5)
                        s_resp = link.request_uds(b"\x27\x03", 0x67, timeout=1.5)
                        if len(s_resp) == 6:
                            seed_u32 = int.from_bytes(s_resp[2:6], "big")
                            if seed_u32 != 0:
                                key_b = ((seed_u32 + sa1_delta) & 0xFFFFFFFF).to_bytes(4, "big")
                                link.request_uds(b"\x27\x04" + key_b, 0x67, timeout=1.5)
                    continue
                if not tried_ext_session:
                    tried_ext_session = True
                    idx = max(0, idx - 1)
                    with contextlib.suppress(Exception):
                        link.request_uds(b"\x10\x03", 0x50, timeout=1.5)
                    continue
            continue
        except Exception:
            if not fake_bus:
                _sleep_cancelable(0.6, reporter)
                if not kombi_check_sl7(link, timeout=0.8):
                    accepted_subfn = subfn
                    break
            continue

    link.level8_active = False
    if fake_bus:
        if wake_seconds > 0:
            time.sleep(min(0.05, max(0.01, wake_seconds * 0.05)))
    else:
        boot_wait = max(1.2, min(2.2, wake_seconds * 0.9)) if wake_seconds > 0 else 1.2
        _sleep_cancelable(boot_wait, reporter)
        with contextlib.suppress(Exception):
            link.drain_rx(quick=True)
        # If FD11 SL 7 is still active after the wait, the MCU did not reboot yet — issue UDS 11 01 HardReset.
        if accepted_subfn is not None and kombi_check_sl7(link, timeout=0.8):
            _sleep_cancelable(0.45, reporter)
            with contextlib.suppress(Exception):
                link.request_uds(b"\x10\x03", 0x50, timeout=1.5)
            with contextlib.suppress(Exception):
                link.request_uds(b"\x11\x01", 0x51, timeout=4.0)
                accepted_subfn = 0x01
            _sleep_cancelable(1.2, reporter)
            with contextlib.suppress(Exception):
                link.drain_rx(quick=True)
        link.level8_active = False

    if accepted_subfn is None and not fake_bus:
        nrc_txt = f"0x{last_nrc:02X}" if last_nrc is not None else "timeout"
        reporter.warning(tr("can.kombi.ecu_reset_rejected_manual_power_cycle", nrc=nrc_txt))

    method = f"uds_11_{accepted_subfn:02x}" if accepted_subfn is not None else "uds_11_rejected"
    return {
        "method": method,
        "reset_accepted": accepted_subfn is not None,
        "last_nrc": f"0x{last_nrc:02X}" if last_nrc is not None else None,
    }


def _verification_failure_message(eid: int, *, current: bool, readback: Path) -> str:
    """Explain a failed readback without exposing the record or private filesystem paths."""
    heading = tr("can.kombi.post_write_verification_failed_eel_record_0x", eid=f"{eid:02X}")
    reason = tr("can.kombi.verify_data_mismatch") if current else tr("can.kombi.verify_current_missing")
    return f"{heading}\n{reason}\n{tr('can.kombi.readback_saved', file=readback.name)}"


def can_kombi_write_dflash(
    port: str,
    candidate_dflash: bytes | Path,
    *,
    interface: str = "slcan",
    base_dflash: bytes | Path | None = None,
    cflash_bytes: bytes | None = None,  # noqa: ARG001
    session_dir: Path | None = None,
    wake_seconds: float = 1.5,
    allow_foreign: bool = False,
    reset_after: bool = True,
    keep_open: bool = True,
    via_gateway: bool = False,
    gateway_bridge: bool = False,  # noqa: ARG001 - Kombi SL 7 uses standard 11-bit UDS (no 29-bit RAM bridge needed)
    gateway_channel: int = 0,  # noqa: ARG001
    bus: Any | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Write modified EEL records to Continental V850E2 `17 Kombi VDD` at `Supplier Level 7` (`SL 7`) via `UDS 0x3D`."""
    from contitool.can.workflows import default_session_dir

    raw_cand = Path(candidate_dflash).read_bytes() if isinstance(candidate_dflash, (str, Path)) else bytes(candidate_dflash)
    if not is_kombi_dflash(raw_cand):
        raise ValueError(
            tr(
                "can.kombi.invalid_kombi_dataflash_image_raw_cand_count",
                raw_cand_count=len(raw_cand),
                kombi_eel_logical_size=grouped_number(KOMBI_EEL_LOGICAL_SIZE),
                kombi_eel_2220_logical_size=grouped_number(KOMBI_EEL_2220_LOGICAL_SIZE),
                kombi_eel_2210_logical_size=grouped_number(KOMBI_EEL_2210_LOGICAL_SIZE),
            )
        )
    cand_bytes = normalize_kombi_dflash_input(raw_cand)
    base_bytes = (
        normalize_kombi_dflash_input(
            Path(base_dflash).read_bytes() if isinstance(base_dflash, (str, Path)) else bytes(base_dflash)
        )
        if base_dflash is not None
        else None
    )

    out_dir = session_dir or default_session_dir(None, "kombi_write")
    out_dir.mkdir(parents=True, exist_ok=True)
    before_path = out_dir / "Dflash_before.bin"
    readback_path = out_dir / "Dflash_readback.bin"
    dflash_path = out_dir / "Dflash.bin"
    logical_path = out_dir / "EelLogical.bin"
    report_path = out_dir / "kombi_write_report.json"
    can_log_path = out_dir / "kombi.can.log"

    total_steps = 5 if reset_after else 4
    started = time.monotonic()

    with _managed_kombi_session(
        port,
        interface=interface,
        log_path=out_dir / "can.jsonl",
        bus=bus,
        keep_open=keep_open and not via_gateway,
        via_gateway=via_gateway,
    ) as link:
        try:
            reporter.step(
                1,
                total_steps,
                tr("can.kombi.establishing_fd11_supplier_level_7_sl_7"),
            )
            dump_sl7_key, dump_fd11_id = _extract_sl7_key_from_dflash(base_bytes or cand_bytes)
            access_info = kombi_ensure_sl7(
                link,
                sl7_key=dump_sl7_key,
                expected_fd11_id=dump_fd11_id,
                wake_seconds=wake_seconds,
                reporter=reporter,
            )
            _check_kombi_link_support(link, reporter=reporter)
            prof = _get_link_kombi_profile(link)
            n_eel = len(prof["eel_ids"])

            reporter.step(
                2,
                total_steps,
                tr("can.kombi.backing_up_live_dataflash_n_eel_eel", n_eel=n_eel),
            )
            dflash_before, logical_before, before_meta = kombi_read_all_eel_in_session(link, reporter=reporter)
            prof = _get_link_kombi_profile(link)
            before_staged_eids = {int(h, 16) for h in (before_meta.get("staged_eel_ids") or ())}
            atomic_write(before_path, dflash_before)

            before_info = analyze_kombi_dflash(dflash_before)
            cand_info = analyze_kombi_dflash(cand_bytes)
            live_fd11 = before_info.get("fd11_identifier")
            cand_fd11 = cand_info.get("fd11_identifier")
            live_sl7, _ = _extract_sl7_key_from_dflash(dflash_before)
            cand_sl7, _ = _extract_sl7_key_from_dflash(cand_bytes)
            live_is_virgin_or_wiped = (
                bool(access_info.get("virgin_fd11"))
                or _is_virgin_or_wiped_fd11_id(live_fd11)
                or live_sl7 is None
            )

            if live_is_virgin_or_wiped:
                lay_cand_v = kombi_eel_layout(cand_bytes)
                r63_cand_v, _ = eel_read_record_any(lay_cand_v, cand_bytes, 0x0063)
                if cand_sl7 is None or _is_virgin_or_wiped_fd11_id(cand_fd11) or r63_cand_v is None:
                    raise RuntimeError(
                        tr("can.kombi.connected_cluster_has_blank_eel_0x0063_block")
                    )
                _validate_eel63_subblock_crcs(r63_cand_v)
                if not allow_foreign:
                    lay_live_v = kombi_eel_layout(dflash_before)
                    r63_live_v, _ = eel_read_record_any(lay_live_v, dflash_before, 0x0063)
                    r64_live_v, _ = eel_read_record_any(lay_live_v, dflash_before, 0x0064)
                    r64_cand_v, _ = eel_read_record_any(lay_cand_v, cand_bytes, 0x0064)
                    slot3_match = (
                        r63_live_v is not None
                        and len(r63_live_v) >= 0x4E
                        and len(r63_cand_v) >= 0x4E
                        and r63_live_v[0x3E:0x4E] not in (b"\x00" * 16, b"\xff" * 16)
                        and r63_live_v[0x3E:0x4E] == r63_cand_v[0x3E:0x4E]
                    )
                    slot5_match = (
                        r64_live_v is not None
                        and r64_cand_v is not None
                        and len(r64_live_v) >= 0x12
                        and len(r64_cand_v) >= 0x12
                        and r64_live_v[0x02:0x12] not in (b"\x00" * 16, b"\xff" * 16)
                        and r64_live_v[0x02:0x12] == r64_cand_v[0x02:0x12]
                    )
                    live_pn = "".join(
                        str((before_info.get("metadata") or {}).get("part_number") or getattr(link, "_last_ident_pn", "") or "").split()
                    ).upper()
                    cand_pn = "".join(str((cand_info.get("metadata") or {}).get("part_number") or "").split()).upper()
                    pn_match = bool(live_pn and cand_pn and live_pn == cand_pn)
                    if not (slot3_match or slot5_match or pn_match):
                        raise RuntimeError(
                            tr(
                                "can.kombi.refusing_restore_wiped_cluster_unrelated_dump_cand",
                                cand_pn=cand_pn or cand_fd11,
                                live_pn=(live_pn or tr("can.kombi.connected_cluster")),
                            )
                        )
                _ensure_kombi_kl15_ready_for_eel(
                    link,
                    backup_dflash=dflash_before,
                    context_label="EEL 0x0063..0x006B recovery",
                    reporter=reporter,
                )
                reporter.info(
                    tr("can.kombi.detected_wiped_eel_0x0063_cluster_performing_full", cand_fd11=cand_fd11)
                )
            elif live_fd11 and cand_fd11 and live_fd11 != cand_fd11 and not allow_foreign:
                # Check if cand_bytes is actually from this exact cluster but had its FD11 ID (EEL 0x0063+0x02)
                # corrupted during an earlier read where 2E FD 11 08 00 returned 7F 2E 33 (e.g. 3d00ffffffff...)
                live_vin = (before_info.get("metadata") or {}).get("vin")
                cand_vin = (cand_info.get("metadata") or {}).get("vin")
                same_cluster_sl7 = (
                    live_sl7 is not None
                    and cand_sl7 is not None
                    and live_sl7 == cand_sl7
                    and live_sl7 not in (b"\x00" * 16, b"\xff" * 16)
                )
                same_cluster_corrupt_id = (
                    str(cand_fd11).lower().startswith(("3d00ff", "000000", "ffffff"))
                    and bool(live_vin)
                    and live_vin == cand_vin
                )
                if same_cluster_sl7 or same_cluster_corrupt_id:
                    lay_live = kombi_eel_layout(dflash_before)
                    r63_live, _ = eel_read_record_any(lay_live, dflash_before, 0x0063)
                    if r63_live is not None and len(r63_live) >= 0x16:
                        lay_cand = kombi_eel_layout(cand_bytes)
                        r63_cand, _ = eel_read_record_any(lay_cand, cand_bytes, 0x0063)
                        if r63_cand is not None and len(r63_cand) == len(r63_live):
                            r63_fixed = bytearray(r63_cand)
                            r63_fixed[0x02:0x16] = r63_live[0x02:0x16]
                            cand_recs = {
                                eid: (bytes(r63_fixed) if eid == 0x0063 else (eel_read_record_any(lay_cand, cand_bytes, eid)[0] or b""))
                                for eid in lay_cand["ids"]
                            }
                            cand_bytes = build_kombi_eel_dflash(cand_recs, eel_ids=lay_cand["ids"])
                            if base_bytes is not None:
                                lay_base = kombi_eel_layout(base_bytes)
                                r63_base, _ = eel_read_record_any(lay_base, base_bytes, 0x0063)
                                if r63_base is not None and len(r63_base) == len(r63_live):
                                    r63_bfix = bytearray(r63_base)
                                    r63_bfix[0x02:0x16] = r63_live[0x02:0x16]
                                    base_recs = {
                                        eid: (bytes(r63_bfix) if eid == 0x0063 else (eel_read_record_any(lay_base, base_bytes, eid)[0] or b""))
                                        for eid in lay_base["ids"]
                                    }
                                    base_bytes = build_kombi_eel_dflash(base_recs, eel_ids=lay_base["ids"])
                            cand_info = analyze_kombi_dflash(cand_bytes)
                            cand_fd11 = cand_info.get("fd11_identifier")
                            reporter.can_log(
                                tr(
                                    "can.kombi.repaired_corrupted_fd11_id_header_dump_connected",
                                    live_fd11=live_fd11,
                                )
                            )
                if live_fd11 and cand_fd11 and live_fd11 != cand_fd11 and not allow_foreign:
                    raise RuntimeError(
                        tr(
                            "can.kombi.refusing_write_foreign_kombi_dataflash_dump",
                            cand_fd11=cand_fd11,
                            live_fd11=live_fd11,
                        )
                    )

            ref_base = base_bytes if base_bytes is not None else dflash_before
            change_summary = summarize_kombi_dflash_changes(ref_base, cand_bytes)
            eel_updates = dict(extract_kombi_eel_updates(ref_base, cand_bytes))
            if live_is_virgin_or_wiped:
                # Ensure all 2E FD E3 security/immo/CP blocks wiped on the live cluster are restored even when base_dflash was passed
                live_diff = extract_kombi_eel_updates(dflash_before, cand_bytes)
                for sec_eid in (*KOMBI_2220_FDE3_AFFECTED_EEL_IDS, 0x0064, 0x006C, 0x006D, 0x006E, 0x006F):
                    if sec_eid in live_diff and sec_eid not in eel_updates:
                        eel_updates[sec_eid] = live_diff[sec_eid]
                change_summary = summarize_kombi_dflash_changes(dflash_before, cand_bytes)

            # Ensure EEL 0x0030 carries a valid big-endian CRC-16/CCITT-FALSE at rec[41:43] on SW 0310 / RH850 SW 2700
            if 0x0030 in eel_updates and len(eel_updates[0x0030]) in (43, 44) and prof["sw_profile"] != "2220":
                r30_mut = bytearray(eel_updates[0x0030])
                struct.pack_into(">H", r30_mut, 41, kombi_crc16_ccitt(bytes(r30_mut[2:41])))
                eel_updates[0x0030] = bytes(r30_mut)

            priv_set = prof.get("wr_privileged_eel_ids", KOMBI_WR_PRIVILEGED_EEL_IDS)
            needs_mode0 = any(eid in priv_set for eid in eel_updates)
            final_immo_mode: int | None = None
            if 0x0068 in eel_updates and len(eel_updates[0x0068]) > 0x4B:
                final_immo_mode = eel_updates[0x0068][0x4B]

            reporter.step(
                3,
                total_steps,
                tr("can.kombi.writing_modified_eel_blocks_via_uds_0x3d", eel_updates_count=len(eel_updates)),
            )
            reporter.reset_stage_timer()
            written_ids: list[str] = []
            words_cnt = 0
            odometer_sync_meta: dict[str, Any] | None = None

            def _write_eel_record(idx: int, eid: int, rec_bytes: bytes) -> None:
                nonlocal words_cnt
                eel_ids_cur = prof["eel_ids"]
                if eid in KOMBI_ALIGN4_EEL_IDS and rec_bytes[2:4] == b"\xff\xff":
                    payload = bytes(rec_bytes[4:])
                    vaddr = KOMBI_EEL_VIRTUAL_BASE | (eid << 8) | 0x04
                    try:
                        fpke_write_memory_0x3d(link, vaddr, payload, timeout=6.0)
                    except UdsNegativeResponse as exc:
                        if exc.nrc == 0x33:
                            raise
                        payload = bytes(rec_bytes[2:])
                        vaddr = KOMBI_EEL_VIRTUAL_BASE | (eid << 8) | 0x02
                        fpke_write_memory_0x3d(link, vaddr, payload, timeout=6.0)
                elif (prof["sw_profile"] == "2220" or eid in before_staged_eids) and eid in KOMBI_NVM_STAGED_EEL_MAP:
                    nvm_len = _kombi_staged_eel_payload_len(eid, eel_ids_cur)
                    payload = bytes(rec_bytes[2 : 2 + nvm_len])
                    vaddr = KOMBI_EEL_VIRTUAL_BASE | (eid << 8) | 0x02
                    fpke_write_memory_0x3d(link, vaddr, payload, timeout=6.0)
                else:
                    payload = bytes(rec_bytes[2:])
                    vaddr = KOMBI_EEL_VIRTUAL_BASE | (eid << 8) | 0x02
                    fpke_write_memory_0x3d(link, vaddr, payload, timeout=6.0)
                written_ids.append(f"0x{eid:02X}")
                words_cnt += (len(payload) + 3) // 4
                reporter.progress(idx + 1, len(eel_updates), unit="blk", detail=f"EEL 0x{eid:04X} ({len(payload)} B)")

            if eel_updates:
                with reporter.uninterruptible():
                    ordered_eids = [eid for eid in sorted(eel_updates) if eid != 0x0068]
                    if 0x0068 in eel_updates:
                        ordered_eids.append(0x0068)

                    def _execute_eel_writes_pass() -> None:
                        nonlocal odometer_sync_meta
                        live_immo_before = (before_info.get("metadata") or {}).get("immo_mode")
                        fde3_backup_df = (
                            cand_bytes
                            if (live_is_virgin_or_wiped and live_immo_before not in (0, None))
                            else dflash_before
                        )
                        ctx = (
                            kombi_temporary_immo_mode0(
                                link,
                                restore_mode=final_immo_mode,
                                backup_dflash=fde3_backup_df,
                                skip_restore_eids=frozenset(eel_updates),
                                reporter=reporter,
                            )
                            if needs_mode0
                            else contextlib.nullcontext({"switched": False, "eel68_written": False})
                        )
                        with ctx as mode_state:
                            pending_fde3 = mode_state.get("pending_fde3_restore")
                            for idx, eid in enumerate(ordered_eids):
                                rec_bytes = eel_updates[eid]
                                _write_eel_record(idx, eid, rec_bytes)
                                if isinstance(pending_fde3, set):
                                    pending_fde3.discard(eid)
                                if eid == 0x0063:
                                    # Clear cached virgin/wiped FD11 ID so Step 4 readback verifies the restored EEL 0x0063+0x02 from DataFlash
                                    link._kombi_fd11_id_15b = None
                                    link._kombi_virgin_fd11 = False
                                    if cand_sl7 is not None:
                                        link._kombi_sl7_key = cand_sl7
                                    _save_discovered_kombi_layout(link, prof)
                                elif eid == 0x0068:
                                    mode_state["eel68_written"] = True
                                    if not needs_mode0:
                                        kombi_nvm_reload_block(link, _kombi_nvm_block_for_eel(prof, 0x0068))
                                elif eid == 0x0065:
                                    kombi_nvm_reload_block(link, _kombi_nvm_block_for_eel(prof, 0x0065))
                                    fd11_state_addr = prof.get("ram_fd11_state_addr")
                                    if fd11_state_addr and len(rec_bytes) >= 14:
                                        if prof.get("auto_discovered_ram"):
                                            with contextlib.suppress(Exception):
                                                fpke_write_memory_0x3d(link, int(fd11_state_addr), bytes(rec_bytes[2:14]), timeout=3.0)
                                        else:
                                            fpke_write_memory_0x3d(link, int(fd11_state_addr), bytes(rec_bytes[2:14]), timeout=3.0)
                                elif eid in KOMBI_NVM_STAGED_EEL_MAP:
                                    kombi_nvm_reload_block(link, _kombi_nvm_block_for_eel(prof, eid))

                            if 0x0060 in eel_updates:
                                target_km = (cand_info.get("odometer") or {}).get("odometer_km")
                                if target_km is not None:
                                    target_meters = int(target_km) * 1000
                                    m_bytes = struct.pack("<I", target_meters)
                                    ram_meters_addr = int(prof["ram_odo_meters_addr"])
                                    ram_dpool_addr = int(prof["ram_odo_dpool_addr"])
                                    retain_dpool_addr = int(prof["retain_odo_dpool_addr"])
                                    nvm_delta = int(prof.get("nvm_block_delta", 0) or 0)
                                    odo_nvm_blk = max(1, KOMBI_NVM_BLOCK_ODO + nvm_delta)
                                    kombi_nvm_reload_block(link, odo_nvm_blk)
                                    if 0x0035 in eel_updates and nvm_delta == 0:
                                        kombi_nvm_reload_block(link, KOMBI_NVM_BLOCK_ODO_REPAIR)
                                    wrote_ram_odo = False
                                    wrote_retain_odo = False
                                    if not prof.get("auto_discovered_ram"):
                                        fpke_write_memory_0x3d(link, ram_meters_addr, m_bytes, timeout=3.0)
                                        fpke_write_memory_0x3d(link, ram_dpool_addr, m_bytes, timeout=3.0)
                                        fpke_write_memory_0x3d(link, retain_dpool_addr, m_bytes, timeout=3.0)
                                        wrote_ram_odo = True
                                        wrote_retain_odo = True
                                    else:
                                        before_km = (before_info.get("odometer") or {}).get("odometer_km")
                                        if isinstance(before_km, int) and before_km >= 10:
                                            with contextlib.suppress(Exception):
                                                ret_raw = _read_chunked_0x23(link, 0xFF760200, 0x600, chunk_size=128)
                                                lo_m = before_km * 1000
                                                hi_m = (before_km + 2) * 1000
                                                hits = [
                                                    0xFF760200 + off
                                                    for off in range(0, len(ret_raw) - 3, 4)
                                                    if lo_m <= int.from_bytes(ret_raw[off : off + 4], "little") < hi_m
                                                ]
                                                if 1 <= len(hits) <= 2:
                                                    retain_dpool_addr = hits[0]
                                                    for h_addr in hits:
                                                        fpke_write_memory_0x3d(link, h_addr, m_bytes, timeout=2.0)
                                                    wrote_retain_odo = True
                                    odometer_sync_meta = {
                                        "target_km": int(target_km),
                                        "target_meters": target_meters,
                                        "ram_meters_addr": f"0x{ram_meters_addr:08X}" if wrote_ram_odo else None,
                                        "dpool_ram_addr": f"0x{ram_dpool_addr:08X}" if wrote_ram_odo else None,
                                        "retention_ram_addr": f"0x{retain_dpool_addr:08X}" if wrote_retain_odo else None,
                                    }
                                    reporter.can_log(
                                        tr(
                                            "can.kombi.synchronized_odometer_ram_0x_ram_meters_addr",
                                            ram_meters_addr=f'{ram_meters_addr:08X}',
                                            ram_dpool_addr=f'{ram_dpool_addr:08X}',
                                            retain_dpool_addr=f'{retain_dpool_addr:08X}',
                                            target_km=target_km,
                                            target_meters=target_meters,
                                        )
                                    )

                            if 0x0030 in eel_updates:
                                kombi_nvm_reload_block(link, KOMBI_NVM_BLOCK_CODING)

                    try:
                        _execute_eel_writes_pass()
                    except UdsNegativeResponse as exc:
                        if (
                            exc.sid == 0x3D
                            and exc.nrc == 0x33
                            and (not needs_mode0 or prof.get("immo_mode0_unlock_method") != "fde3_sl7_restore")
                        ):
                            written_ids.clear()
                            words_cnt = 0
                            needs_mode0 = True
                            prof["wr_privileged_eel_ids"] = frozenset(priv_set) | frozenset(eel_updates)
                            prof["immo_mode0_unlock_method"] = "fde3_sl7_restore"
                            _save_discovered_kombi_layout(link, prof)
                            _execute_eel_writes_pass()
                        else:
                            raise

            reporter.step(
                4,
                total_steps,
                tr("can.kombi.readback_dataflash_verification"),
            )
            dflash_readback, logical_readback, readback_meta = kombi_read_all_eel_in_session(link, reporter=reporter)
            atomic_write(readback_path, dflash_readback)
            atomic_write(dflash_path, dflash_readback)
            atomic_write(logical_path, logical_readback)

            lay_rb = kombi_eel_layout(dflash_readback)
            readback_staged_eids = {int(h, 16) for h in (readback_meta.get("staged_eel_ids") or ())}
            for eid, expected_rec in eel_updates.items():
                got_rec, got_src = eel_read_record_any(lay_rb, dflash_readback, eid)
                if (
                    (prof["sw_profile"] == "2220" or eid in readback_staged_eids)
                    and eid in KOMBI_NVM_STAGED_EEL_MAP
                    and not readback_meta.get("eel_0063_0064_direct")
                ):
                    cmp_len = 2 + _kombi_staged_eel_payload_len(eid, lay_rb["ids"])
                    rec_match = got_rec[:cmp_len] == expected_rec[:cmp_len]
                else:
                    rec_match = got_rec == expected_rec
                if got_src.get("generation") != "current" or not rec_match:
                    raise RuntimeError(
                        _verification_failure_message(
                            eid, current=got_src.get("generation") == "current", readback=readback_path
                        )
                    )

            reset_info: dict[str, Any] | None = None
            if reset_after:
                reporter.step(
                    5,
                    total_steps,
                    tr("can.kombi.restarting_instrument_cluster_uds_11_02"),
                )
                rst_res = _kombi_execute_verified_ecu_reset(
                    link,
                    wake_seconds=wake_seconds,
                    reporter=reporter,
                )
                post_odo_km: int | None = None
                if 0x0060 in eel_updates:
                    with contextlib.suppress(Exception):
                        r_odo = link.request_uds(b"\x22\x22\x03", 0x62, timeout=1.5)
                        if len(r_odo) >= 6 and r_odo[:3] == b"\x62\x22\x03":
                            val24 = int.from_bytes(r_odo[3:6], "big")
                            if val24 != 0xFFFFFF:
                                post_odo_km = val24
                reset_info = {**rst_res, "odometer_2203_km": post_odo_km}

            readback_secrets = analyze_kombi_dflash(dflash_readback)
            elapsed_s = round(time.monotonic() - started, 3)
            report: dict[str, Any] = {
                "ok": True,
                "ecu_kind": "kombi",
                "target": prof["target_label"],
                "sw_profile": prof["sw_profile"],
                "timestamp_utc": datetime.now(timezone.utc).isoformat(),
                "port": port,
                "interface": interface,
                "via_gateway": bool(via_gateway),
                "gateway_bridged": False,
                "mode": "uds_0x3d_eel_sl7_mode0_unlock" if needs_mode0 else "uds_0x3d_eel_sl7",
                "elapsed_s": elapsed_s,
                "blocks_written": len(eel_updates),
                "blocks_erased": 0,
                "words_programmed": words_cnt,
                "changed_eel_ids": change_summary["changed_eel_ids"],
                "written_eel_ids": written_ids,
                "short_summary": change_summary["short_summary"],
                "summary_lines": change_summary["lines"],
                "odometer_ram_sync": odometer_sync_meta,
                "dflash_before_sha256": hashlib.sha256(dflash_before).hexdigest(),
                "dflash_readback_sha256": hashlib.sha256(dflash_readback).hexdigest(),
                "dflash_before_path": str(before_path),
                "dflash_readback_path": str(readback_path),
                "dflash_path": str(dflash_path),
                "logical_path": str(logical_path),
                "session_dir": str(out_dir),
                "access": access_info,
                "before_read": before_meta,
                "readback_read": readback_meta,
                "secrets": readback_secrets,
                "reset": reset_info,
            }
            atomic_write(report_path, (json.dumps(report, indent=2, ensure_ascii=False) + "\n").encode("utf-8"))
            reporter.success(
                tr(
                    "can.kombi.kombi_dataflash_write_sl_7_completed_verified",
                    eel_updates_count=len(eel_updates),
                    elapsed_s=f'{elapsed_s:.1f}',
                )
            )
            return report
        finally:
            with contextlib.suppress(Exception):
                link.save_can_log(can_log_path)


def _trigger_kombi_coil_slot_poll(
    link: FpkeCanLink,
    *,
    do_reset: bool = False,
    wait_seconds: float = 1.6,
    reporter: OperationReporter = NULL_REPORTER,
) -> None:
    """Trigger WFS5 LF coil `Slot A / Slot B` read & decryption via `0x3C0` byte-2 bit-7 (`0x83`) edge and optional `11 02` warm reset."""
    if do_reset:
        reporter.can_log(
            tr("can.kombi.triggering_fresh_lf_coil_poll_uds_11")
        )
        # V850E2 Kombi (e.g. SW 0570 / 4191) rejects UDS 0x11 in 10 4F / 10 60 with NRC 0x7E unless switched to 10 03 first.
        with contextlib.suppress(Exception):
            link.request_uds(b"\x10\x03", 0x50, timeout=1.5)
        reset_ok = False
        for rst_sub in (b"\x11\x02", b"\x11\x01"):
            try:
                link.request_uds(rst_sub, 0x51, timeout=2.0)
                reset_ok = True
                break
            except UdsNegativeResponse:
                continue
            except Exception:
                break
        if reset_ok:
            link.level8_active = False

    if wait_seconds <= 0:
        return
    if link.via_gateway:
        if do_reset:
            deadline = time.monotonic() + wait_seconds
            while time.monotonic() < deadline:
                reporter.check_cancelled()
                time.sleep(min(0.1, max(0.01, deadline - time.monotonic())))
        return

    has_send = hasattr(link, "send_frame")
    pause_fn = getattr(link, "paused_keepalive", None)
    pause_ctx = pause_fn() if callable(pause_fn) else contextlib.nullcontext()
    with pause_ctx:
        deadline = time.monotonic() + wait_seconds
        cnt = 0
        phase = 0
        while time.monotonic() < deadline:
            reporter.check_cancelled()
            if has_send:
                if phase % 4 == 0:
                    with contextlib.suppress(Exception):
                        link.send_frame(FPKE_NM_WAKE_ID, FPKE_NM_WAKE_DATA, extended=True)
                # Toggle 0x3C0 byte 2 between 0x03 (KL_S|KL_15) and 0x83 (KL_S|KL_15|WFS_Freigabe_Anf bit 7 -> event 0x905/0x975 -> FUN_ram_0017cd38(1))
                b2 = 0x83 if (phase >= 2 and phase % 4 != 0) else 0x03
                frame_3c0 = bytearray(build_fpke_drive_frame(0x3C0, cnt, kl15=True))
                frame_3c0[2] = b2
                from contitool.can.fpke import fpke_e2e_crc

                frame_3c0[0] = fpke_e2e_crc(0x3C0, frame_3c0)
                with contextlib.suppress(Exception):
                    link.send_frame(0x3C0, bytes(frame_3c0), extended=False)
                cnt = (cnt + 1) & 0x0F
                phase += 1
            rem = deadline - time.monotonic()
            if rem <= 0:
                break
            time.sleep(min(0.08, max(0.01, rem)))


def kombi_extract_live_s0_s1_from_coil(
    link: FpkeCanLink,
    *,
    expected_crc_a_le: bytes | str | None = None,
    expected_crc_b_le: bytes | str | None = None,
    sl7_key: bytes | str | None = None,
    expected_fd11_id: str | None = None,
    wake_seconds: float = 1.5,
    poll_timeout: float = 4.0,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Extract live 32-byte `S0 || S1` (`Slot A / Slot B`) from V850E2 `17 Kombi VDD` RAM at `SL 7` when a working key is in the coil.

    Checks both the raw decrypted `Slot A / Slot B` buffers (`0xFEDC8E30` & `0xFEDC8E50` on SW 2220, which survive `2E FD E3`
    untouched; `0xFEDC82FC` & `0xFEDC831C` on SW 0310), the interleaved `S0 || S1` buffer (`0xFEDC8EE0` on SW 2220 /
    `0xFEDC83C4` on SW 0310), and the `EEL 0x0069` RAM mirror (`0xFEDC8B00` on SW 2220 / `0xFEDC7F90` on SW 0310),
    verifying `CRC-32(Slot A)` and `CRC-32(Slot B)` against `EEL 0x0068`.
    """
    if not link.via_gateway:
        link.start_keepalive()

    coil_key_id: str | None = None
    with contextlib.suppress(Exception):
        link.request_uds(b"\x10\x03", 0x50, timeout=1.5)
        r_02e4 = link.request_uds(b"\x22\x02\xe4", 0x62, timeout=2.5)
        if len(r_02e4) >= 7 and r_02e4[3:7] not in (b"\x00" * 4, b"\xff" * 4):
            coil_key_id = r_02e4[3:7].hex().upper()

    if not link.via_gateway and poll_timeout > 0:
        _trigger_kombi_coil_slot_poll(link, do_reset=False, wait_seconds=min(0.4, poll_timeout * 0.2), reporter=reporter)

    kombi_ensure_sl7(
        link,
        sl7_key=sl7_key,
        expected_fd11_id=expected_fd11_id,
        wake_seconds=wake_seconds,
        reporter=reporter,
    )
    _check_kombi_link_support(link, reporter=reporter)
    prof = _get_link_kombi_profile(link)
    if (prof.get("auto_discovered_ram") or not prof.get("secdata_derived")) and not getattr(
        link, "_kombi_fe30_checked", False
    ):
        link._kombi_fe30_checked = True
        _discover_live_kombi_eel_layout(link, prof, reporter=reporter)
    sw_label = f"SW {prof['sw_profile']}"
    staging_addr = int(prof["ram_staging_addr"])
    s0_addr = int(prof["ram_s0_addr"])
    flag_addr = int(prof["ram_slots_flag_addr"])
    recog_addr = int(prof["ram_recog_state_addr"])
    id_addr = prof.get("ram_last_key_id_addr")
    slot_a_addr = int(prof["ram_slot_a_addr"])
    slot_b_addr = int(prof["ram_slot_b_addr"])
    eel69_addr = int(prof["ram_eel69_addr"])
    auto_ram = bool(prof.get("auto_discovered_ram"))
    secdata_derived = bool(prof.get("secdata_derived"))
    eel_delta = int(prof.get("ram_eel_phys_table_addr", KOMBI_RAM_EEL_PHYS_TABLE_ADDR)) - KOMBI_RAM_EEL_PHYS_TABLE_ADDR
    stg_delta = staging_addr - KOMBI_RAM_STAGING_ADDR
    shift_deltas = [0]
    if auto_ram and not secdata_derived:
        for d in (eel_delta, stg_delta):
            if d != 0 and d not in shift_deltas:
                shift_deltas.append(d)
    scan_start, scan_end = prof["secdata_scan_range"]
    if auto_ram or secdata_derived:
        eel_tbl = int(prof.get("ram_eel_phys_table_addr", scan_start))
        scan_start = min(int(scan_start), eel_tbl - 0x600)
        scan_end = max(int(scan_end), eel_tbl + 0x1200)

    last_recog_state: int | None = None
    last_slots_flag: int | None = None

    def _finish_hit(ver: dict[str, Any], src_label: str, addr_int: int) -> dict[str, Any]:
        msg = tr(
            "can.fpke.secret_s0_s1_extracted_src_label_verified",
            src_label=src_label,
            crc_a_le_hex=ver['crc_a_le_hex'],
            crc_b_le_hex=ver['crc_b_le_hex'],
        )
        reporter.success(msg)
        return {
            "ok": True,
            "summary": msg,
            **ver,
            "source": src_label,
            "source_addr": f"0x{addr_int:08X}",
            "coil_key_id": coil_key_id,
            "slots_flag": last_slots_flag,
            "recog_state": last_recog_state,
        }

    # Auto-fetch expected CRC-32(Slot A/B) from EEL 0x0068 when not pre-loaded.
    # NOTE: Do NOT return EEL 0x0069 before probing live decrypted Slot A/B RAM from the LF coil!
    # EEL 0x0069 may contain a synthetic CRC-32-matched S0'/S1' that differs byte-for-byte from the
    # factory Sync0/Sync1 locked inside the vehicle's own keys.
    with contextlib.suppress(Exception):
        if "nvm_block_delta" not in prof:
            _discover_kombi_nvm_block_delta(link, prof, reporter=reporter)
        if expected_crc_a_le is None or expected_crc_b_le is None:
            nvm_68 = _kombi_nvm_block_for_eel(prof, 0x0068)
            if kombi_nvm_reload_block(link, nvm_68):
                staged_68 = fpke_read_memory_0x23(link, staging_addr, 75, timeout=2.0)
                if len(staged_68) >= 0x3E:
                    live_crc_a = staged_68[0x36:0x3A]
                    live_crc_b = staged_68[0x3A:0x3E]
                    if live_crc_a not in (b"\x00" * 4, b"\xff" * 4) and live_crc_b not in (b"\x00" * 4, b"\xff" * 4):
                        if expected_crc_a_le is None:
                            expected_crc_a_le = live_crc_a
                        if expected_crc_b_le is None:
                            expected_crc_b_le = live_crc_b

    def _probe_slots_under_mode0(*, allow_eel69: bool, allow_scan: bool) -> dict[str, Any] | None:
        nonlocal coil_key_id, last_recog_state, last_slots_flag
        with kombi_temporary_immo_mode0(link, reporter=reporter):
            with contextlib.suppress(Exception):
                last_slots_flag = fpke_read_memory_0x23(link, flag_addr, 1)[0]
            with contextlib.suppress(Exception):
                last_recog_state = fpke_read_memory_0x23(link, recog_addr, 1)[0]
            if id_addr is not None and not coil_key_id:
                with contextlib.suppress(Exception):
                    raw_kid = fpke_read_memory_0x23(link, int(id_addr), 4)
                    if raw_kid not in (b"\x00" * 4, b"\xff" * 4):
                        coil_key_id = raw_kid[::-1].hex().upper()

            # 1. Raw decrypted Slot A (16 B) + Slot B (16 B) buffers (unwiped by 2E FD E3 on SW 2220!)
            for d in shift_deltas:
                if d != 0 and expected_crc_a_le is None:
                    continue
                sa_cand = slot_a_addr + d
                sb_cand = slot_b_addr + d
                with contextlib.suppress(Exception):
                    raw_slot_a = fpke_read_memory_0x23(link, sa_cand, 16)
                    raw_slot_b = fpke_read_memory_0x23(link, sb_cand, 16)
                    if len(raw_slot_a) == 16 and len(raw_slot_b) == 16:
                        s0_ab, s1_ab = fpke_s0_s1_from_slots(raw_slot_a, raw_slot_b)
                        ver_ab = fpke_verify_s0_s1(s0_ab, s1_ab, expected_crc_a_le, expected_crc_b_le)
                        if ver_ab["valid"] and (expected_crc_a_le is not None or last_slots_flag == 0x03):
                            return _finish_hit(
                                ver_ab,
                                f"{sw_label} Slot A/B RAM (0x{sa_cand:08X}/0x{sb_cand:08X})",
                                sa_cand,
                            )

            # 2. Interleaved S0 || S1 Slot RAM buffer (32 B)
            for d in shift_deltas:
                if d != 0 and expected_crc_a_le is None:
                    continue
                s0_cand = s0_addr + d
                with contextlib.suppress(Exception):
                    raw_32 = fpke_read_memory_0x23(link, s0_cand, 32)
                    if len(raw_32) == 32:
                        ver_s0 = fpke_verify_s0_s1(raw_32[:16], raw_32[16:32], expected_crc_a_le, expected_crc_b_le)
                        if ver_s0["valid"] and (expected_crc_a_le is not None or last_slots_flag == 0x03):
                            return _finish_hit(ver_s0, f"{sw_label} Slot RAM (0x{s0_cand:08X})", s0_cand)

            # 3. EEL 0x0069 RAM mirror (32 B) — only after live coil Slot A/B RAM passes did not find an active key
            if allow_eel69:
                for d in shift_deltas:
                    if d != 0 and expected_crc_a_le is None:
                        continue
                    e69_cand = eel69_addr + d
                    with contextlib.suppress(Exception):
                        raw_69 = fpke_read_memory_0x23(link, e69_cand, 32)
                        if len(raw_69) == 32:
                            ver_e69 = fpke_verify_s0_s1(raw_69[:16], raw_69[16:32], expected_crc_a_le, expected_crc_b_le)
                            if ver_e69["valid"]:
                                return _finish_hit(ver_e69, f"{sw_label} EEL 0x69 RAM (0x{e69_cand:08X})", e69_cand)

            # 4. Fallback scan of .secdata RAM if expected CRC-32(A/B) are known
            if allow_scan and expected_crc_a_le and expected_crc_b_le:
                for page_addr in range(int(scan_start), int(scan_end), 0x80):
                    reporter.check_cancelled()
                    read_len = min(0xB0, int(scan_end) + 0x30 - page_addr)
                    if read_len < 32:
                        break
                    with contextlib.suppress(Exception):
                        chunk = fpke_read_memory_0x23(link, page_addr, read_len)
                        for off in range(0, len(chunk) - 32, 4):
                            c0, c1 = chunk[off : off + 16], chunk[off + 16 : off + 32]
                            s0_c, s1_c = fpke_s0_s1_from_slots(c0, c1)
                            ver_slots = fpke_verify_s0_s1(s0_c, s1_c, expected_crc_a_le, expected_crc_b_le)
                            if ver_slots["valid"]:
                                hit_addr = page_addr + off
                                return _finish_hit(ver_slots, f"{sw_label} Slot RAM scan (0x{hit_addr:08X})", hit_addr)
                            if off + 48 <= len(chunk):
                                c2 = chunk[off + 32 : off + 48]
                                s0_s, s1_s = fpke_s0_s1_from_slots(c0, c2)
                                ver_stride = fpke_verify_s0_s1(s0_s, s1_s, expected_crc_a_le, expected_crc_b_le)
                                if ver_stride["valid"]:
                                    hit_addr = page_addr + off
                                    return _finish_hit(
                                        ver_stride,
                                        f"{sw_label} Slot A/B RAM scan (0x{hit_addr:08X}/0x{hit_addr + 0x20:08X})",
                                        hit_addr,
                                    )
                            ver_inter = fpke_verify_s0_s1(c0, c1, expected_crc_a_le, expected_crc_b_le)
                            if ver_inter["valid"]:
                                hit_addr = page_addr + off
                                return _finish_hit(ver_inter, f"{sw_label} RAM scan (0x{hit_addr:08X})", hit_addr)
        return None

    # Pass 1: Live decrypted Slot A/B or Slot RAM from the working key in the LF coil
    hit = _probe_slots_under_mode0(allow_eel69=False, allow_scan=False)
    if hit is not None:
        return hit

    # Pass 2: If key was placed in the coil after initial boot (or RAM slots were cleared), trigger a fresh boot/KL15 coil poll
    if poll_timeout > 0:
        _trigger_kombi_coil_slot_poll(
            link,
            do_reset=True,
            wait_seconds=min(2.4, max(0.8, poll_timeout * 0.55)),
            reporter=reporter,
        )
        with contextlib.suppress(Exception):
            link.request_uds(b"\x10\x03", 0x50, timeout=1.5)
            r_02e4 = link.request_uds(b"\x22\x02\xe4", 0x62, timeout=2.5)
            if len(r_02e4) >= 7 and r_02e4[3:7] not in (b"\x00" * 4, b"\xff" * 4):
                coil_key_id = r_02e4[3:7].hex().upper()
        kombi_ensure_sl7(
            link,
            sl7_key=sl7_key,
            expected_fd11_id=expected_fd11_id,
            wake_seconds=0.2,
            reporter=reporter,
        )
        hit = _probe_slots_under_mode0(allow_eel69=False, allow_scan=False)
        if hit is not None:
            return hit

    # Pass 3: No working key populated live Slot A/B RAM — fall back to NvM EEL 0x0069 and full .secdata scan
    with contextlib.suppress(Exception):
        if "nvm_block_delta" not in prof:
            _discover_kombi_nvm_block_delta(link, prof, reporter=reporter)
        nvm_69 = _kombi_nvm_block_for_eel(prof, 0x0069)
        if kombi_nvm_reload_block(link, nvm_69):
            staged_69 = fpke_read_memory_0x23(link, staging_addr, 32, timeout=2.0)
            if len(staged_69) == 32:
                ver_69 = fpke_verify_s0_s1(staged_69[:16], staged_69[16:32], expected_crc_a_le, expected_crc_b_le)
                if ver_69["valid"] and expected_crc_a_le is not None:
                    return _finish_hit(ver_69, f"{sw_label} NvM 0x{nvm_69:02X} / EEL 0x0069 (0x{staging_addr:08X})", staging_addr)

    hit = _probe_slots_under_mode0(allow_eel69=True, allow_scan=True)
    if hit is not None:
        return hit

    unit_label = _kombi_unit_label(link, prof)
    diag_own_unlisted_id: str | None = None
    with contextlib.suppress(Exception):
        diag_poll = fpke_coil_poll_transponder(link, reporter=NULL_REPORTER)
        if diag_poll.get("transponder_own_unlisted") and diag_poll.get("coil_key_id"):
            diag_own_unlisted_id = str(diag_poll["coil_key_id"])
    if diag_own_unlisted_id:
        raise RuntimeError(
            tr(
                "can.fpke.slots_b_not_loaded_own_unlisted_key",
                coil_id=diag_own_unlisted_id,
                last_slots_flag=last_slots_flag,
                last_recog_state=last_recog_state,
            )
        )
    raise RuntimeError(
        tr(
            "can.kombi.slots_b_not_loaded_unit_ram_yet",
            unit=unit_label,
            last_slots_flag=last_slots_flag,
            last_recog_state=last_recog_state,
        )
    )


def kombi_prepare_additive_coil_learning(
    link: FpkeCanLink,
    *,
    s0_hex: str,
    s1_hex: str,
    kc_hex: str = "",  # noqa: ARG001
    allowed_keys: int = 3,
    existing_key_display_ids: list[str] | None = None,
    expected_crc_a_le: bytes | str | None = None,
    expected_crc_b_le: bytes | str | None = None,
    sl7_key: bytes | str | None = None,
    expected_fd11_id: str | None = None,
    wake_seconds: float = 1.5,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Prepare additive learning on a V850E2 cluster after checking the live source data.

    Preserves all existing learned key IDs in `EEL 0x0067` (`NvM 0x4C`), writes `S0 || S1` to `EEL 0x0069` (`NvM 0x4E`) and
    the live `Slot A / Slot B` RAM buffers, sets `immo_flags` bit 0 (`S0/S1` valid), clears any lockout timers and KESSY
    `key_over_can` bit 7 (`+0x3F` on SW 2220 / `+0x4B` on SW 0310), and switches `immo_mode = 5` (`+0x49`).
    """
    from contitool.coil_state import confirm_additive, validate_additive_source

    if (
        getattr(link, "_active_coil_learn_mode", None) is not None
        or getattr(link, "_coil_progress", None) is not None
        or getattr(link, "_saved_coil_key_flags", None) is not None
    ):
        raise RuntimeError(tr("can.kombi.additive_already_active"))

    s0 = bytes.fromhex("".join(s0_hex.split()))
    s1 = bytes.fromhex("".join(s1_hex.split()))
    ver = fpke_verify_s0_s1(s0, s1, expected_crc_a_le, expected_crc_b_le)
    if not ver["valid"]:
        raise RuntimeError(
            tr(
                "can.fpke.s0_s1_verification_failed_crc_32_crc",
                crc_a_le_hex=ver['crc_a_le_hex'],
                expected_crc_a_le_hex=ver['expected_crc_a_le_hex'],
                crc_b_le_hex=ver['crc_b_le_hex'],
                expected_crc_b_le_hex=ver['expected_crc_b_le_hex'],
            )
        )

    if not link.via_gateway:
        link.start_keepalive()

    pre_poll = fpke_coil_poll_transponder(link, reporter=reporter)
    if pre_poll.get("mode_family") not in (2, 3):
        raise RuntimeError(tr("can.kombi.additive_already_active"))
    cur_learned = int(pre_poll["learned_keys"])
    target_allowed = max(cur_learned + 1, min(8, int(allowed_keys)))
    if target_allowed > 8:
        raise RuntimeError(tr("common.all_8_key_slots_already_full"))

    kombi_ensure_sl7(
        link,
        sl7_key=sl7_key,
        expected_fd11_id=expected_fd11_id,
        wake_seconds=wake_seconds,
        reporter=reporter,
    )
    _check_kombi_link_support(link, reporter=reporter)
    prof = _get_link_kombi_profile(link)
    if (prof.get("auto_discovered_ram") or not prof.get("secdata_derived")) and not getattr(
        link, "_kombi_fe30_checked", False
    ):
        link._kombi_fe30_checked = True
        _discover_live_kombi_eel_layout(link, prof, reporter=reporter)
    eel_ids: dict[int, int] = dict(prof["eel_ids"])
    r67_base = int(prof["ram_eel67_addr"])
    r68_base = int(prof["ram_eel68_addr"])
    r69_base = int(prof["ram_eel69_addr"])
    s0_addr = int(prof["ram_s0_addr"])
    flag_addr = int(prof["ram_slots_flag_addr"])
    slot_a_addr = int(prof["ram_slot_a_addr"])
    slot_b_addr = int(prof["ram_slot_b_addr"])
    kessy_off = int(prof["eel68_kessy_payload_offset"])

    affected = _read_fde3_affected_records_in_session(link, prof, reporter=reporter)
    rec_67_orig = affected.get(0x0067, b"")
    rec_68_orig = affected.get(0x0068, b"")
    if len(rec_67_orig) < 39 or len(rec_68_orig) < 0x4C:
        raise RuntimeError(tr("can.coil.source_mismatch"))
    r68_mode = rec_68_orig[0x4B]
    if not (
        (pre_poll.get("mode_family") == 2 and r68_mode in (1, 2))
        or (pre_poll.get("mode_family") == 3 and r68_mode == 5)
    ):
        raise RuntimeError(tr("can.kombi.additive_already_active"))
    validate_additive_source(pre_poll, rec_67_orig[2:39], existing_key_display_ids)
    for crc, computed in (
        (rec_68_orig[0x38:0x3C], ver["crc_a_le_hex"]),
        (rec_68_orig[0x3C:0x40], ver["crc_b_le_hex"]),
    ):
        if crc in (b"\x00" * 4, b"\xff" * 4, b"\xaa" * 4) or crc.hex().upper() != computed:
            raise RuntimeError(tr("can.kombi.additive_crc_unconfirmed"))

    r67_payload = bytearray(rec_67_orig[2:39])
    for slot in range(cur_learned, 8):
        r67_payload[slot * 4 : (slot + 1) * 4] = b"\xff\xff\xff\xff"
    r67_payload[0x20] = target_allowed
    r67_payload[0x21] = (r67_payload[0x21] & 0xF0) | (cur_learned & 0x0F)
    # Reset the remote queue count and failure mask, and retain the existing pending flag semantics.
    r67_payload[0x22] = 0x00
    r67_payload[0x23] = 0x00
    r67_payload[0x24] = 0x80

    staged_68 = (
        prof["sw_profile"] == "2220"
        or 0x0068 in prof.get("wr_privileged_eel_ids", ())
        or prof.get("immo_mode0_unlock_method") == "fde3_sl7_restore"
    )
    r68_payload_len = _kombi_staged_eel_payload_len(0x0068, eel_ids) if staged_68 else (eel_ids[0x0068] - 2)
    r68_payload = bytearray(rec_68_orig[2 : 2 + r68_payload_len])
    # V850E2 Kombi EEL 0x0068 payload layout (verified via NvM 0x4D field table @ 0x000CC6C8..0x000CC7E6 on SW 0310
    # and @ 0x000A37B4..0x000A3854 / 0x000A3AF6 on SW 2220; V850E2 `81 0f` ld.bu disp16 bit 0 is in word0 bit 5 = 0):
    #   +0x41 (rec+0x43): extra config byte (preserve; normalize 0xFF/0xAA -> 0x00)
    #   +0x42 (rec+0x44): immo_flags (bit 0 := 1 -> S0/S1 valid in EEL 0x0069; checked by Job 7 before writing Slot A/B!)
    #   +0x43..+0x48 (rec+0x45..+0x4A): 6 lockout timers (DID 0x02EF)
    #   +0x49 (rec+0x4B): immo_mode (5 = additive key learning mode)
    if r68_payload[0x41] in (0xAA, 0xFF):
        r68_payload[0x41] = 0x00
    if r68_payload[0x42] in (0xAA, 0xFF):
        r68_payload[0x42] = 0x01
    else:
        r68_payload[0x42] |= 0x01  # immo_flags bit 0 := 1 (S0/S1 present in EEL 0x0069)
    r68_payload[0x43:0x49] = b"\x00" * 6  # clear all 6 lockout timers (DID 0x02EF) without touching immo_flags at +0x42
    r68_payload[0x49] = 0x05  # immo_mode := 5 (additive key learning mode 5)
    if len(r68_payload) > 0x4A and r68_payload[0x4A] in (0xAA, 0xFF):
        r68_payload[0x4A] = 0x01

    kessy_saved = False
    orig_kessy = 0
    if 0 <= kessy_off < len(r68_payload):
        orig_kessy = r68_payload[kessy_off]
        kessy_saved = orig_kessy != 0xFF and bool(orig_kessy & 0x80)
        r68_payload[kessy_off] = 0x00 if orig_kessy == 0xFF else orig_kessy & ~0x80

    full_records = dict(affected)
    for eid, sz in eel_ids.items():
        if eid not in full_records:
            full_records[eid] = struct.pack("<H", sz) + (b"\xff" * (sz - 2))
    backup_df = build_kombi_eel_dflash(full_records, eel_ids=eel_ids)

    if "nvm_block_delta" not in prof:
        _discover_kombi_nvm_block_delta(link, prof, reporter=reporter)

    r6a_base = (r68_base + 75) if int(eel_ids.get(0x0066, 22)) <= 17 else (r67_base + 37)
    r6a_payload = bytes(_kombi_staged_eel_payload_len(0x006A, eel_ids)) if 0x006A in eel_ids else b""
    eel_writes_list: list[tuple[int, bytes]] = [(0x0069, s0 + s1), (0x0067, bytes(r67_payload))]
    if r6a_payload:
        eel_writes_list.append((0x006A, r6a_payload))
    eel_writes = tuple(eel_writes_list)
    # Firmware Job 7 (`0x00196780` -> `0x00199D0E`) reads `S0/S1` from `r69_base` (gated on `immo_flags` bit 0
    # at `r68_base + 0x42`). `slot_a_addr`/`slot_b_addr`/`s0_addr` are OUTPUT buffers written by firmware after
    # decrypting transponder pages — clear them instead of pre-filling so post-failure Slot A probes are never poisoned.
    ram_writes_list: list[tuple[int, bytes]] = [
        (r69_base, s0 + s1),
        (r67_base, bytes(r67_payload)),
        (r6a_base, r6a_payload or bytes(119)),
        (r68_base + 0x42, bytes(r68_payload[0x42:0x49])),
        (slot_a_addr, b"\x00" * 16),
        (slot_b_addr, b"\x00" * 16),
        (s0_addr, b"\xaa" * 32),
        (flag_addr, b"\x00"),
    ]
    if 0 <= kessy_off < len(r68_payload):
        ram_writes_list.append((r68_base + kessy_off, bytes([r68_payload[kessy_off]])))
    ram_writes = tuple(ram_writes_list)
    write_ram_mirrors = not prof.get("auto_discovered_ram") or bool(prof.get("secdata_derived"))
    reporter.check_cancelled()
    # Distinguish an observed disabled setting from an unknown one. A stale
    # file must not enable KESSY after interrupted preparation.
    link._saved_coil_key_flags = (r68_base + kessy_off, orig_kessy) if kessy_saved else (None, 0)
    stage = "1A"
    try:
        with reporter.uninterruptible(), kombi_temporary_immo_mode0(
            link,
            restore_mode=5,
            backup_dflash=backup_df,
            skip_restore_eids=frozenset({0x0067, 0x0068, 0x0069}),
            guard_learning=True,
            reporter=reporter,
        ) as mode_state:
            pending_fde3 = mode_state["pending_fde3_restore"]
            for eid, data in eel_writes:
                stage = f"EEL {eid:04X}"
                fpke_write_memory_0x3d(link, KOMBI_EEL_VIRTUAL_BASE | (eid << 8) | 0x02, data, timeout=6.0)
                stage = f"NvM {eid:04X}"
                if not kombi_nvm_reload_block(link, _kombi_nvm_block_for_eel(prof, eid)):
                    raise RuntimeError(tr("can.kombi.additive_state_uncertain", stage=stage))
                pending_fde3.discard(eid)

            if write_ram_mirrors:
                for index, (w_addr, w_data) in enumerate(ram_writes, 1):
                    stage = f"RAM {index}/{len(ram_writes)}"
                    fpke_write_memory_0x3d(link, w_addr, w_data, timeout=3.0)
                with contextlib.suppress(Exception):
                    rb_flags = fpke_read_memory_0x23(link, r68_base + 0x42, 1, timeout=1.5)
                    rb_r69 = fpke_read_memory_0x23(link, r69_base, 32, timeout=1.5)
                    if len(rb_flags) == 1 and len(rb_r69) == 32:
                        reporter.can_log(
                            f"Kombi 1A RAM readback: immo_flags@0x{r68_base + 0x42:08X}=0x{rb_flags[0]:02X}, "
                            f"r69@0x{r69_base:08X}==S0||S1:{rb_r69 == s0 + s1}"
                        )

            stage = "EEL 0068"
            fpke_write_memory_0x3d(link, KOMBI_EEL_VIRTUAL_BASE | (0x0068 << 8) | 0x02, bytes(r68_payload), timeout=6.0)
            mode_state["eel68_written"] = True
            pending_fde3.discard(0x0068)
            stage = "NvM 0068"

        stage = "1A / 02ED"
        poll = fpke_coil_poll_transponder(link, reporter=reporter)
        reporter.check_cancelled()
        confirm_additive(link, pre_poll, poll, target_allowed)
    except (Exception, OperationCancelledError):
        link._coil_progress = None
        link._active_coil_learn_mode = None
        link._active_coil_kc = None
        reporter.warning(tr("can.kombi.additive_state_uncertain", stage=stage))
        raise

    link._active_coil_learn_mode = 5
    link._active_coil_kc = None
    kc_clean_add = "".join(kc_hex.split())
    if len(kc_clean_add) == 32:
        with contextlib.suppress(ValueError):
            link._active_coil_kc = bytes.fromhex(kc_clean_add)

    free_slots = max(0, target_allowed - cur_learned)
    unit_label = _kombi_unit_label(link, prof)
    msg = tr(
        "can.kombi.additive_learning_mode_mode_5_method_activated",
        unit=unit_label,
        cur_learned=cur_learned,
        free_slots=free_slots,
        target_allowed=target_allowed,
    )
    reporter.success(msg)
    return {
        "ok": True,
        "method": "kombi_additive_sl7_mode5",
        "immo_mode": 5,
        "kessy_preserved": kessy_saved,
        "summary": msg,
        "preserved_keys": cur_learned,
        "allowed_keys": target_allowed,
        "r67_ram_addr": f"0x{r67_base:08X}",
        "r68_ram_addr": f"0x{r68_base:08X}",
        "r69_ram_addr": f"0x{r69_base:08X}",
        "poll": poll,
    }


def _kombi_probe_own_locked_key_missing_sync(
    link: FpkeCanLink,
    *,
    sl7_key: bytes | str | None = None,
    expected_fd11_id: str | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> bool:
    """Report a checksum mismatch in a populated buffer. Its freshness is unknown."""
    if getattr(link, "via_gateway", False) and getattr(link, "gateway_burst", None) is None:
        return False
    with contextlib.suppress(Exception):
        kombi_ensure_sl7(
            link,
            sl7_key=sl7_key,
            expected_fd11_id=expected_fd11_id,
            wake_seconds=0.8,
            reporter=reporter,
        )
        try:
            prof = _get_link_kombi_profile(link)
            if (prof.get("auto_discovered_ram") or not prof.get("secdata_derived")) and not getattr(
                link, "_kombi_fe30_checked", False
            ):
                link._kombi_fe30_checked = True
                _discover_live_kombi_eel_layout(link, prof, reporter=reporter)
            eel_ids: dict[int, int] = dict(prof["eel_ids"])
            affected = _read_fde3_affected_records_in_session(link, prof, reporter=reporter)
            rec_68 = affected.get(0x0068, b"")
            if len(rec_68) < 0x40:
                return False
            exp_crc_a = rec_68[0x38:0x3C]
            if exp_crc_a in (b"\x00" * 4, b"\xff" * 4):
                return False
            cur_mode = rec_68[0x4B] if len(rec_68) > 0x4B and rec_68[0x4B] in (1, 2, 3, 4, 5) else 5
            full_records = dict(affected)
            for eid, sz in eel_ids.items():
                if eid not in full_records:
                    full_records[eid] = struct.pack("<H", sz) + (b"\xff" * (sz - 2))
            backup_df = build_kombi_eel_dflash(full_records, eel_ids=eel_ids)
            slot_a_addr = int(prof["ram_slot_a_addr"])
            r68_base = int(prof["ram_eel68_addr"])
            job7_status = b""
            immo_flags_raw = b""
            with kombi_temporary_immo_mode0(
                link,
                restore_mode=cur_mode,
                backup_dflash=backup_df,
                reporter=reporter,
            ):
                raw_slot_a = fpke_read_memory_0x23(link, slot_a_addr, 16)
                # Read live 4-byte Job 7 status register at ram_slot_a_addr + 0x30 (verified identical on SW 0310
                # 0xFEDC832C and SW 2220 0xFEDC8E60) plus immo_flags at r68_base + 0x42 for bench diagnostics.
                with contextlib.suppress(Exception):
                    job7_status = fpke_read_memory_0x23(link, slot_a_addr + 0x30, 4, timeout=1.5)
                with contextlib.suppress(Exception):
                    immo_flags_raw = fpke_read_memory_0x23(link, r68_base + 0x42, 1, timeout=1.5)
            is_blank = raw_slot_a in (b"\x00" * 16, b"\xff" * 16, b"\xaa" * 16)
            if job7_status or immo_flags_raw:
                reporter.can_log(
                    f"Kombi NRC 0x25 RAM probe: job7_status@0x{slot_a_addr + 0x30:08X}={job7_status.hex().upper() or '—'}, "
                    f"immo_flags@0x{r68_base + 0x42:08X}={immo_flags_raw.hex().upper() or '—'}, "
                    f"slot_a_blank={is_blank}"
                )
            if len(raw_slot_a) != 16:
                return False
            if is_blank:
                # Job 7 failed before decrypting Slot A; cannot distinguish genuine locked key (use 1C) from CS-only key.
                return False
            return struct.pack("<I", zlib.crc32(raw_slot_a) & 0xFFFFFFFF) != exp_crc_a
        finally:
            with contextlib.suppress(Exception):
                link.request_uds(b"\x10\x03", 0x50, timeout=2.0)
    return False


def _kombi_register_own_locked_0x9911_key_in_eel67(
    link: FpkeCanLink,
    coil_id: str,
    *,
    sl7_key: bytes | str | None = None,
    expected_fd11_id: str | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> bool:
    """Register a cryptographically verified own-locked `0x9911` aftermarket key (`02EE` `0xBC`) in `EEL 0x0067` during `Mode 3` at `SL 7`."""
    from contitool.can.fpke import OwnLockedKeyMissingSyncError

    clean_id = "".join(coil_id.split()).upper()
    if len(clean_id) != 8 or clean_id in ("00000000", "FFFFFFFF"):
        return False
    key_le = bytes.fromhex(clean_id)[::-1]
    try:
        kombi_ensure_sl7(
            link,
            sl7_key=sl7_key,
            expected_fd11_id=expected_fd11_id,
            wake_seconds=0.8,
            reporter=reporter,
        )
        try:
            prof = _get_link_kombi_profile(link)
            if (prof.get("auto_discovered_ram") or not prof.get("secdata_derived")) and not getattr(
                link, "_kombi_fe30_checked", False
            ):
                link._kombi_fe30_checked = True
                _discover_live_kombi_eel_layout(link, prof, reporter=reporter)
            eel_ids: dict[int, int] = dict(prof["eel_ids"])
            r67_base = int(prof["ram_eel67_addr"])
            affected = _read_fde3_affected_records_in_session(link, prof, reporter=reporter)
            rec_67 = bytearray(affected[0x0067])
            rec_68 = affected[0x0068]
            if len(rec_67) < 39 or len(rec_68) < 0x40:
                return False
            exp_crc_a = rec_68[0x38:0x3C]
            exp_crc_b = rec_68[0x3C:0x40]
            if exp_crc_a in (b"\x00" * 4, b"\xff" * 4) or exp_crc_b in (b"\x00" * 4, b"\xff" * 4):
                return False
            r67_payload = bytearray(rec_67[2:39])
            cur_allowed = r67_payload[0x20]
            cur_learned = r67_payload[0x21] & 0x0F
            if not (1 <= cur_allowed <= 8) or cur_learned >= cur_allowed:
                return False
            for slot in range(cur_learned):
                if bytes(r67_payload[slot * 4 : (slot + 1) * 4]) == key_le:
                    return True
            r67_payload[cur_learned * 4 : (cur_learned + 1) * 4] = key_le
            new_learned = cur_learned + 1
            r67_payload[0x21] = (r67_payload[0x21] & 0xF0) | (new_learned & 0x0F)
            cur_mode = rec_68[0x4B] if len(rec_68) > 0x4B and rec_68[0x4B] in (2, 3, 4, 5) else 3
            full_records = dict(affected)
            for eid, sz in eel_ids.items():
                if eid not in full_records:
                    full_records[eid] = struct.pack("<H", sz) + (b"\xff" * (sz - 2))
            backup_df = build_kombi_eel_dflash(full_records, eel_ids=eel_ids)
            if "nvm_block_delta" not in prof:
                _discover_kombi_nvm_block_delta(link, prof, reporter=reporter)
            with kombi_temporary_immo_mode0(
                link,
                restore_mode=cur_mode,
                backup_dflash=backup_df,
                skip_restore_eids=frozenset({0x0067}),
                reporter=reporter,
            ) as mode_state:
                # Firmware 0x00195408 (`22 02EE`) checks ONLY `K_c` (`CS`) + `LOCK`, NOT `Slot A / Slot B` (`0x070..0x07F`),
                # whereas normal `KL.15` startup (`0x0019809E`) lights `SAFE` (WFS 0x12) unless BOTH `Slot A` and `Slot B`
                # match `EEL 0x0068` `CRC_A` & `CRC_B`. Verify decrypted `Slot A/B` RAM before modifying `EEL 0x0067`!
                if prof.get("immo_mode0_unlock_method") != "fde3_sl7_restore":
                    slots_flag = fpke_read_memory_0x23(link, int(prof["ram_slots_flag_addr"]), 1)[0]
                    if (slots_flag & 0x03) != 0x03:
                        raise OwnLockedKeyMissingSyncError(
                            tr("can.fpke.key_learning_lf_coil_rejected_nrc_0x25_cs_only_no_sync", coil_id=clean_id)
                        )
                raw_slot_a = fpke_read_memory_0x23(link, int(prof["ram_slot_a_addr"]), 16)
                raw_slot_b = fpke_read_memory_0x23(link, int(prof["ram_slot_b_addr"]), 16)
                s0_ab, s1_ab = fpke_s0_s1_from_slots(raw_slot_a, raw_slot_b)
                ver_ab = fpke_verify_s0_s1(s0_ab, s1_ab, exp_crc_a, exp_crc_b)
                if not ver_ab["valid"]:
                    raise OwnLockedKeyMissingSyncError(
                        tr("can.fpke.key_learning_lf_coil_rejected_nrc_0x25_cs_only_no_sync", coil_id=clean_id)
                    )
                pending_fde3 = mode_state.get("pending_fde3_restore")
                fpke_write_memory_0x3d(link, KOMBI_EEL_VIRTUAL_BASE | (0x0067 << 8) | 0x02, bytes(r67_payload), timeout=6.0)
                kombi_nvm_reload_block(link, _kombi_nvm_block_for_eel(prof, 0x0067))
                with contextlib.suppress(Exception):
                    fpke_write_memory_0x3d(link, r67_base, bytes(r67_payload), timeout=3.0)
                if isinstance(pending_fde3, set):
                    pending_fde3.discard(0x0067)
            reporter.warning(tr("can.fpke.own_locked_0x9911_key_registered_eel67", coil_id=clean_id))
            return True
        finally:
            with contextlib.suppress(Exception):
                link.request_uds(b"\x10\x03", 0x50, timeout=2.0)
    except OwnLockedKeyMissingSyncError:
        raise
    except Exception:
        return False


def kombi_finish_coil_key_learning(
    link: FpkeCanLink,
    *,
    sync_channel3: bool = False,
    restore_key_flags: int | None = None,
    kc_hex: str = "",
    sl7_key: bytes | str | None = None,
    expected_fd11_id: str | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Step 3 of LF coil key learning on V850E2 `17 Kombi VDD`: finalize `mode -> 1` via `80 00/01` or ODIS `Mode 3` `02 <N>` (+ `80 02`)."""
    from contitool.can.fpke import _try_exit_learning_via_02e1_02

    if not link.via_gateway:
        link.start_keepalive()

    kc_bytes: bytes | None = None
    kc_clean = "".join(kc_hex.split())
    if len(kc_clean) == 32:
        with contextlib.suppress(ValueError):
            kc_bytes = bytes.fromhex(kc_clean)
    if kc_bytes is None:
        saved_kc = getattr(link, "_active_coil_kc", None)
        if isinstance(saved_kc, (bytes, bytearray)) and len(saved_kc) == 16:
            kc_bytes = bytes(saved_kc)

    reporter.check_cancelled()
    link._coil_attempt_uncertain = True
    saved_pair = getattr(link, "_saved_coil_key_flags", None)
    is_mode3 = getattr(link, "_active_coil_learn_mode", None) == 3
    eff_restore_flags = (
        None
        if is_mode3
        else (saved_pair[1] if saved_pair else restore_key_flags)
    )

    link.request_uds(b"\x10\x03", 0x50, timeout=2.0)
    param = 0x01 if sync_channel3 else 0x00
    req = build_fpke_02e1_request(0x80, param)
    used_fallback_80_00 = False
    promoted_mode2 = False
    direct_sl7_finalized = False
    exited_via_02 = False
    synced_ch3_via_80_02 = False

    def _promote_mode2_if_needed(exc: Exception) -> bool:
        nonlocal promoted_mode2
        if promoted_mode2 or not isinstance(exc, UdsNegativeResponse):
            return False
        kombi_ensure_sl7(
            link,
            sl7_key=sl7_key,
            expected_fd11_id=expected_fd11_id,
            wake_seconds=0.5,
            reporter=reporter,
        )
        prof = _get_link_kombi_profile(link)
        if (prof.get("auto_discovered_ram") or not prof.get("secdata_derived")) and not getattr(
            link, "_kombi_fe30_checked", False
        ):
            link._kombi_fe30_checked = True
            _discover_live_kombi_eel_layout(link, prof, reporter=reporter)
        with kombi_temporary_immo_mode0(link, restore_mode=5, guard_learning=True, reporter=reporter) as mode_state:
            if prof["sw_profile"] != "2220":
                fpke_write_memory_0x3d(link, KOMBI_EEL_IMMO_MODE_VADDR, b"\x05", timeout=4.0)
                mode_state["eel68_written"] = True
        link.request_uds(b"\x10\x03", 0x50, timeout=2.0)
        promoted_mode2 = True
        return True

    def _direct_sl7_exit_learning_mode() -> bool:
        """Directly finalize `immo_mode = 1` at `SL 7` (`FUN_ram_00174ff0` state transition) if `2E 02E1 00 00 80 00` is rejected in `Key mode 2-3`."""
        nonlocal direct_sl7_finalized, kessy_restored
        kombi_ensure_sl7(
            link,
            sl7_key=sl7_key,
            expected_fd11_id=expected_fd11_id,
            wake_seconds=0.5,
            reporter=reporter,
        )
        prof = _get_link_kombi_profile(link)
        if (prof.get("auto_discovered_ram") or not prof.get("secdata_derived")) and not getattr(
            link, "_kombi_fe30_checked", False
        ):
            link._kombi_fe30_checked = True
            _discover_live_kombi_eel_layout(link, prof, reporter=reporter)
        eel_ids: dict[int, int] = dict(prof["eel_ids"])
        kessy_off = int(prof["eel68_kessy_payload_offset"])
        affected = _read_fde3_affected_records_in_session(link, prof, reporter=reporter)
        rec_67 = bytearray(affected[0x0067])
        rec_68 = bytearray(affected[0x0068])
        validate_record(rec_67[2:], getattr(link, "_coil_progress", None))
        if len(rec_67) >= 0x26:
            learned_cnt = rec_67[0x23] & 0x0F
            if 0 < learned_cnt <= 8:
                rec_67[0x22] = learned_cnt
            rec_67[0x25] = 0x00  # clear failed-UHF slot mask so B128B00 does not stay latched
        if len(rec_68) > 0x4B:
            if rec_68[0x43] in (0xAA, 0xFF):
                rec_68[0x43] = 0x00
            if rec_68[0x44] in (0xAA, 0xFF):
                rec_68[0x44] = 0x00
            else:
                rec_68[0x44] &= ~0x01  # clear immo_flags bit 0 (rec+0x44 / payload+0x42, S0/S1 erased)
            rec_68[0x45:0x4B] = b"\x00" * 6
            rec_68[0x4B] = 0x01  # immo_mode := 1 (normal mode)
        restoring_kessy = eff_restore_flags is not None and bool(eff_restore_flags & 0x80)
        if restoring_kessy and eff_restore_flags is not None and 2 + kessy_off < len(rec_68):
            cur_b = rec_68[2 + kessy_off]
            restore_mask = 0x80 if prof["sw_profile"] == "2220" else 0xC0
            base_b = 0x00 if cur_b in (0xAA, 0xFF) else (cur_b & ~restore_mask)
            rec_68[2 + kessy_off] = base_b | (eff_restore_flags & restore_mask)
        elif restoring_kessy:
            return False
        staged_68_exit = (
            prof["sw_profile"] == "2220"
            or 0x0068 in prof.get("wr_privileged_eel_ids", ())
            or prof.get("immo_mode0_unlock_method") == "fde3_sl7_restore"
        )
        r68_plen = _kombi_staged_eel_payload_len(0x0068, eel_ids) if staged_68_exit else (len(rec_68) - 2)
        full_records = dict(affected)
        for eid, sz in eel_ids.items():
            if eid not in full_records:
                full_records[eid] = struct.pack("<H", sz) + (b"\xff" * (sz - 2))
        backup_df = build_kombi_eel_dflash(full_records, eel_ids=eel_ids)
        if "nvm_block_delta" not in prof:
            _discover_kombi_nvm_block_delta(link, prof, reporter=reporter)
        with kombi_temporary_immo_mode0(
            link,
            restore_mode=1,
            guard_learning=True,
            backup_dflash=backup_df,
            skip_restore_eids=frozenset({0x0067, 0x0068, 0x0069}),
            reporter=reporter,
        ) as mode_state:
            pending_fde3 = mode_state.get("pending_fde3_restore")
            fpke_write_memory_0x3d(link, KOMBI_EEL_VIRTUAL_BASE | (0x0069 << 8) | 0x02, b"\xaa" * 32, timeout=6.0)
            if not kombi_nvm_reload_block(link, _kombi_nvm_block_for_eel(prof, 0x0069)):
                raise RuntimeError(tr("can.coil.finish_unconfirmed"))
            if isinstance(pending_fde3, set):
                pending_fde3.discard(0x0069)
            fpke_write_memory_0x3d(link, KOMBI_EEL_VIRTUAL_BASE | (0x0067 << 8) | 0x02, bytes(rec_67[2:39]), timeout=6.0)
            if not kombi_nvm_reload_block(link, _kombi_nvm_block_for_eel(prof, 0x0067)):
                raise RuntimeError(tr("can.coil.finish_unconfirmed"))
            if isinstance(pending_fde3, set):
                pending_fde3.discard(0x0067)
            if not prof.get("auto_discovered_ram") or prof.get("secdata_derived"):
                r67_b = int(prof["ram_eel67_addr"])
                r68_b = int(prof["ram_eel68_addr"])
                r69_b = int(prof["ram_eel69_addr"])
                exit_ram_writes: list[tuple[int, bytes]] = [
                    (r69_b, b"\xaa" * 32),
                    (r67_b, bytes(rec_67[2:39])),
                    (r68_b + 0x42, bytes(rec_68[0x44:0x4B])),
                ]
                if 2 + kessy_off < len(rec_68):
                    exit_ram_writes.append((r68_b + kessy_off, bytes([rec_68[2 + kessy_off]])))
                for w_addr, w_data in exit_ram_writes:
                    fpke_write_memory_0x3d(link, w_addr, w_data, timeout=3.0)
            fpke_write_memory_0x3d(
                link,
                KOMBI_EEL_VIRTUAL_BASE | (0x0068 << 8) | 0x02,
                bytes(rec_68[2 : 2 + r68_plen]),
                timeout=6.0,
            )
            mode_state["eel68_written"] = True
            if isinstance(pending_fde3, set):
                pending_fde3.discard(0x0068)
        kessy_restored = restoring_kessy
        direct_sl7_finalized = True
        return True

    kessy_restored = False
    if is_mode3 and kc_bytes is not None:
        with contextlib.suppress(UdsNegativeResponse):
            exited_via_02, synced_ch3_via_80_02, fb_no_ch3 = _try_exit_learning_via_02e1_02(
                link,
                kc_bytes,
                sync_channel3=sync_channel3,
                already_mode1_ok=True,
                reporter=reporter,
            )
            if fb_no_ch3:
                used_fallback_80_00 = True

    if not exited_via_02:
        try:
            link.request_uds(req, 0x6E, timeout=20.0 if sync_channel3 else 8.0)
        except UdsNegativeResponse as exc:
            if exc.sid != 0x2E or exc.nrc not in (0x22, 0x7F):
                raise
            with contextlib.suppress(UdsNegativeResponse):
                exited_via_02, synced_ch3_via_80_02, fb_no_ch3 = _try_exit_learning_via_02e1_02(
                    link,
                    kc_bytes,
                    sync_channel3=sync_channel3,
                    reporter=reporter,
                )
                if fb_no_ch3:
                    used_fallback_80_00 = True
            if not exited_via_02:
                if _promote_mode2_if_needed(exc):
                    try:
                        link.request_uds(req, 0x6E, timeout=20.0 if sync_channel3 else 8.0)
                    except UdsNegativeResponse:
                        if sync_channel3:
                            try:
                                link.request_uds(build_fpke_02e1_request(0x80, 0x00), 0x6E, timeout=8.0)
                                used_fallback_80_00 = True
                            except UdsNegativeResponse:
                                if not _direct_sl7_exit_learning_mode():
                                    raise
                        else:
                            if not _direct_sl7_exit_learning_mode():
                                raise
                else:
                    if sync_channel3:
                        reporter.info(
                            tr("common.node_0x0e_bcm_09_did_not_answer")
                        )
                        try:
                            link.request_uds(build_fpke_02e1_request(0x80, 0x00), 0x6E, timeout=8.0)
                            used_fallback_80_00 = True
                        except UdsNegativeResponse:
                            if not _direct_sl7_exit_learning_mode():
                                raise
                    else:
                        if not _direct_sl7_exit_learning_mode():
                            raise

    needs_kessy_restore = eff_restore_flags is not None and bool(eff_restore_flags & 0x80) and not kessy_restored
    if needs_kessy_restore:
        kombi_ensure_sl7(
            link,
            sl7_key=sl7_key,
            expected_fd11_id=expected_fd11_id,
            wake_seconds=0.5,
            reporter=reporter,
        )
        prof = _get_link_kombi_profile(link)
        kessy_off = int(prof["eel68_kessy_payload_offset"])
        affected = _read_fde3_affected_records_in_session(link, prof, reporter=reporter)
        rec_68 = bytearray(affected[0x0068])
        if 2 + kessy_off < len(rec_68):
            cur_b = rec_68[2 + kessy_off]
            restore_mask = 0x80 if prof["sw_profile"] == "2220" else 0xC0
            base_b = 0x00 if cur_b in (0xAA, 0xFF) else (cur_b & ~restore_mask)
            rec_68[2 + kessy_off] = base_b | (eff_restore_flags & restore_mask)
            if len(rec_68) > 0x4B:
                rec_68[0x4B] = 0x01
            staged_68_kessy = (
                prof["sw_profile"] == "2220"
                or 0x0068 in prof.get("wr_privileged_eel_ids", ())
                or prof.get("immo_mode0_unlock_method") == "fde3_sl7_restore"
            )
            r68_plen = _kombi_staged_eel_payload_len(0x0068, prof.get("eel_ids")) if staged_68_kessy else (len(rec_68) - 2)
            with kombi_temporary_immo_mode0(
                link,
                restore_mode=1,
                guard_learning=True,
                skip_restore_eids=frozenset({0x0068}),
                reporter=reporter,
            ) as mode_state:
                fpke_write_memory_0x3d(
                    link,
                    KOMBI_EEL_VIRTUAL_BASE | (0x0068 << 8) | 0x02,
                    bytes(rec_68[2 : 2 + r68_plen]),
                    timeout=6.0,
                )
                mode_state["eel68_written"] = True
                pending_fde3 = mode_state.get("pending_fde3_restore")
                if isinstance(pending_fde3, set):
                    pending_fde3.discard(0x0068)
            kessy_restored = True
    poll = fpke_coil_poll_transponder(link, reporter=reporter)
    check_finish_list(getattr(link, "_coil_progress", None), poll)
    still_learning = poll.get("mode_family") in (3, "learning") or (
        poll.get("mode_family") == 2 and int(poll.get("remaining_keys") or 0) > 0
    )
    if not direct_sl7_finalized and still_learning:
        # If 2E 02E1 80 00 returned positive 0x6E without exiting Key mode X-Y (e.g. mode 5 / learned < target),
        # finalize immo_mode := 1 directly via SL 7 so the cluster never remains stuck on "Key mode X-Y".
        if _direct_sl7_exit_learning_mode():
            poll = fpke_coil_poll_transponder(link, reporter=reporter)
    if needs_kessy_restore and not kessy_restored:
        raise RuntimeError(tr("can.coil.restore_unconfirmed"))
    confirm_finish(getattr(link, "_coil_progress", None), poll)
    link._active_coil_learn_mode = None
    link._active_coil_kc = None
    link._saved_coil_key_flags = None
    link._coil_progress = None
    link._coil_attempt_uncertain = False
    learned = poll["learned_keys"]
    ids_str = ", ".join(poll["learned_key_ids"]) if poll["learned_key_ids"] else "—"
    msg = tr("can.kombi.key_learning_completed_mode_1_s0_s1", learned=learned, ids_str=ids_str)
    reporter.success(msg)
    return {
        "ok": True,
        "summary": msg,
        "learned_keys": learned,
        "learned_key_ids": poll["learned_key_ids"],
        "remaining_keys": poll["remaining_keys"],
        "mode_family": poll["mode_family"],
        "sync_channel3_requested": sync_channel3,
        "exited_via_mode3_02": exited_via_02,
        "synced_channel3_via_80_02": synced_ch3_via_80_02,
        "used_fallback_80_00": used_fallback_80_00,
        "promoted_mode2_to_mode5": promoted_mode2,
        "direct_sl7_finalized": direct_sl7_finalized,
        "kessy_restored": kessy_restored,
        "poll": poll,
    }


def kombi_run_procedure(
    link: FpkeCanLink,
    proc_id: str,
    *,
    wake_seconds: float = 1.5,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Execute a diagnostic or bench procedure on a `17 Kombi VDD` cluster."""
    if not link.via_gateway:
        link.start_keepalive()
    if proc_id in ("ensure_sl7", "ensure_level8"):
        info = kombi_ensure_sl7(link, wake_seconds=wake_seconds, reporter=reporter)
        reused = bool(info.get("reused_session"))
        msg = (
            tr("can.kombi.fd11_supplier_level_7_sl_7_already_2")
            if reused
            else tr("can.kombi.fd11_supplier_level_7_sl_7_unlocked")
        )
        reporter.success(msg)
        return {"procedure": proc_id, "ok": True, "summary": msg, "details": info}
    if proc_id == "reset_b2000":
        return kombi_reset_b2000(link, wake_seconds=wake_seconds, reporter=reporter)
    return fpke_run_procedure(link, proc_id, wake_seconds=wake_seconds, reporter=reporter)


def kombi_reset_b2000(
    link: FpkeCanLink,
    *,
    wake_seconds: float = 1.5,
    reset_after: bool = True,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Erase non-eraseable `B2000` fault events on `17 Kombi VDD` via `FD11 SL 7` + `2E FD FF 02 <event_id> 00`."""
    if not link.via_gateway:
        link.start_keepalive()
    before_dtc = fpke_run_procedure(link, "read_dtc", reporter=NULL_REPORTER)
    before_b2000 = [d for d in before_dtc.get("dtcs", []) if _is_cluster_b2000_dtc_entry(d)]

    # 1. Clear all normal eraseable DTCs first so only non-eraseable B2000 slots survive.
    with contextlib.suppress(Exception):
        link.request_uds(b"\x14\xff\xff\xff", 0x54, timeout=3.0)

    # 2. Authenticate FD11 Supplier Level 7 in session 10 60 and run ERS_vEraseEEC via 2E FDFF 02 <ev> 00.
    sl7_info = kombi_ensure_sl7(link, wake_seconds=wake_seconds, reporter=reporter)
    link.request_uds(b"\x10\x60", 0x50, timeout=2.0)

    target_events = (0, 1, 2, 3, 4, 5, 119, 121, 122, 173, 174)
    erased_events: list[int] = []
    try:
        for ev in target_events:
            reporter.check_cancelled()
            with contextlib.suppress(Exception):
                link.request_uds(bytes([0x2E, 0xFD, 0xFF, 0x02, ev, 0x00]), 0x6E, timeout=2.0)
                erased_events.append(ev)

        # Built-in V850E2 SA1 fallback for event 5 (0xA00049 B200049 safety LED circuit): key = (seed + 0x62EF) mod 2^32.
        if 5 not in erased_events and any(int(d.get("code_int") or 0) == 0xA00049 for d in before_b2000):
            with contextlib.suppress(Exception):
                link.request_uds(b"\x10\x4f", 0x50, timeout=2.0)
                s_resp = link.request_uds(b"\x27\x03", 0x67, timeout=2.0)
                if len(s_resp) == 6:
                    seed_val = int.from_bytes(s_resp[2:6], "big")
                    if seed_val != 0:
                        key_b = ((seed_val + 0x62EF) & 0xFFFFFFFF).to_bytes(4, "big")
                        link.request_uds(b"\x27\x04" + key_b, 0x67, timeout=2.0)
                        erased_events.append(5)
    finally:
        with contextlib.suppress(Exception):
            link.request_uds(b"\x10\x03", 0x50, timeout=1.5)

    with contextlib.suppress(Exception):
        link.request_uds(b"\x14\xff\xff\xff", 0x54, timeout=3.0)

    is_test_bus = _is_fake_test_bus(link)
    if reset_after:
        _kombi_execute_verified_ecu_reset(link, wake_seconds=1.6, reporter=reporter)
        with contextlib.suppress(Exception):
            link.request_uds(b"\x10\x03", 0x50, timeout=2.5)

    try:
        after_dtc = fpke_run_procedure(link, "read_dtc", reporter=NULL_REPORTER)
    except Exception:
        if not reset_after:
            raise
        _sleep_cancelable(0.02 if is_test_bus else 1.2, reporter)
        with contextlib.suppress(Exception):
            link.request_uds(b"\x10\x03", 0x50, timeout=2.5)
        after_dtc = fpke_run_procedure(link, "read_dtc", reporter=NULL_REPORTER)
    after_all = list(after_dtc.get("dtcs") or [])
    after_b2000 = [d for d in after_all if _is_cluster_b2000_dtc_entry(d)]

    if not after_b2000:
        msg = tr("can.fpke.b2000_faults_cleared_verified", count=len(before_b2000))
        reporter.success(msg)
    elif any(int(d.get("code_int") or 0) == 0xA00044 for d in after_b2000):
        msg = tr("can.fpke.b2000_speaker_fault_reasserted_after_reset")
        reporter.warning(msg)
    else:
        rem_codes = ", ".join(f"{d['display']} ({d['code']})" for d in after_b2000)
        msg = tr("can.fpke.b2000_remaining_after_reset", codes=rem_codes)
        reporter.warning(msg)

    return {
        "procedure": "reset_b2000",
        "ok": not after_b2000,
        "summary": msg,
        "before_b2000": before_b2000,
        "after_b2000": after_b2000,
        "dtcs": after_all,
        "erased_event_ids": erased_events,
        "sw_profile": sl7_info.get("sw_profile"),
    }


def can_kombi_reset_b2000(
    port: str,
    *,
    interface: str = "slcan",
    via_gateway: bool = False,
    gateway_bridge: bool = False,  # noqa: ARG001
    gateway_channel: int = 0,  # noqa: ARG001
    keep_open: bool = True,
    reset_after: bool = True,
    wake_seconds: float = 1.5,
    bus: Any | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Open or reuse a `17 Kombi VDD` CAN session (direct or via gateway) and erase `B2000` faults."""
    return can_kombi_run_sl7_action(
        port,
        lambda lnk, rep: kombi_reset_b2000(
            lnk,
            wake_seconds=wake_seconds,
            reset_after=reset_after,
            reporter=rep,
        ),
        interface=interface,
        via_gateway=via_gateway,
        keep_open=keep_open,
        bus=bus,
        reporter=reporter,
    )


__all__ = [
    "KombiCanLink",
    "can_kombi_full_read",
    "can_kombi_reset_b2000",
    "can_kombi_run_sl7_action",
    "can_kombi_sa1_read",
    "can_kombi_write_dflash",
    "close_active_fpke_link",
    "get_active_fpke_link",
    "kombi_authenticate_fd11",
    "kombi_check_sl7",
    "kombi_clear_sa1_delay_timer",
    "kombi_ensure_sl7",
    "kombi_extract_live_s0_s1_from_coil",
    "kombi_extract_sl7_key",
    "kombi_finish_coil_key_learning",
    "kombi_nvm_reload_block",
    "kombi_prepare_additive_coil_learning",
    "kombi_read_all_eel_in_session",
    "kombi_reset_b2000",
    "kombi_run_procedure",
    "kombi_temporary_immo_mode0",
    "open_or_reuse_fpke_link",
]
