"""VAG MQB 2B ELV on ST SPC560D (Marquardt EV_ELVMarqMQBA0) — Data Flash readout core.

Derived from the CodeFlash dump of a Marquardt EV_ELVMarqMQBA0 unit
(3Q0905861B / 3Q0905861C / 2Q0905861, SW 0020, PowerPC e200z0 VLE, CodeWarrior build):

* Memory map — taken from the firmware's flash-driver block table at 0x0002968C..0x00029708 and
  `CFLASH1` (0xC3F8C000) initializer at 0x00022C0C..0x00022CBC (20-byte `BLOCK_CONFIG` entries
  `{mask, base, size, 0, 0x01000000}`): four 16 KiB Data Flash blocks at 0x00800000, 0x00804000,
  0x00808000 and 0x0080C000 — 64 KiB in total.
* On-flash container — Freescale/ST SSD `C90FL_EEE` (`0x000059D8..0x00006608`, `maxRecordId = 0x33`
  at `0x00029704`): 12-byte block header `{status0, eraseCycle BE32, status2}` at `+0x00` followed
  by fixed 88-byte (`0x58`) record slots `{recordStatus, dataSize, dataID, payload[80]}` from `+0x0C`.
* Developer memory read (0x1BFD8A0B -> 0x1BFD8A0A) is byte-for-byte identical to the Renesas
  V850 ELV: <addr LE32><len 1..8>"42B", answered with one 8-byte frame. FUN_00023CA2 performs
  NO session or SecurityAccess check.
* Address predicate — FUN_0001e3fe rejects addresses at or below 0x007FFFFF (plus a SRAM key/crypto
  blacklist) and never dereferences memory itself; for allowed addresses FUN_00023CA2 reads the
  requested byte directly. Reading an unmapped address on SW 0020 therefore raises a machine check
  and the unit resets (all 16 IVOR slots branch to the reset entry 0xF4). The Data Flash base
  address must consequently never be guessed — it is used only after the variant has been confirmed
  from identification data or explicitly selected by the operator.
"""

from __future__ import annotations

import hashlib
from pathlib import Path
import re
import struct
from typing import Any

from contitool.i18n import tr

# ────────────────────────────── Variant identifiers ──────────────────────────────

ELV_VARIANT_AUTO = "auto"
ELV_VARIANT_V850 = "v850"
ELV_VARIANT_SPC560D = "spc560d"
ELV_VARIANTS: tuple[str, ...] = (ELV_VARIANT_AUTO, ELV_VARIANT_V850, ELV_VARIANT_SPC560D)

# ────────────────────────────── SPC560D memory map ──────────────────────────────

ELV_SPC_DFLASH_BASE_ADDR = 0x0080_0000
ELV_SPC_DFLASH_SIZE = 65_536
ELV_SPC_DFLASH_BLOCK_SIZE = 0x4000
ELV_SPC_DFLASH_BLOCK_COUNT = 4
ELV_SPC_DFLASH_BLOCK_BASES: tuple[int, ...] = tuple(
    ELV_SPC_DFLASH_BASE_ADDR + i * ELV_SPC_DFLASH_BLOCK_SIZE for i in range(ELV_SPC_DFLASH_BLOCK_COUNT)
)
ELV_SPC_DFLASH_END_ADDR = ELV_SPC_DFLASH_BASE_ADDR + ELV_SPC_DFLASH_SIZE

ELV_SPC_PFLASH_SIZE = 262_144
ELV_SPC_SRAM_BASE_ADDR = 0x4000_0000
ELV_SPC_SRAM_SIZE = 16_384

# Freescale/ST SSD C90FL_EEE Data Flash container constants (0x000059D8..0x00006608)
ELV_SPC_EEE_BLOCK_HEADER_SIZE = 12
ELV_SPC_EEE_RECORD_STRIDE = 0x58
ELV_SPC_EEE_RECORD_HEADER_SIZE = 8
ELV_SPC_EEE_RECORD_MAX_DATA_SIZE = ELV_SPC_EEE_RECORD_STRIDE - ELV_SPC_EEE_RECORD_HEADER_SIZE
ELV_SPC_EEE_SLOTS_PER_BLOCK = (ELV_SPC_DFLASH_BLOCK_SIZE - ELV_SPC_EEE_BLOCK_HEADER_SIZE) // ELV_SPC_EEE_RECORD_STRIDE
ELV_SPC_EEE_RECORD_VALID = 0xFF00_0000
ELV_SPC_EEE_RECORD_INCOMPLETE = 0xFFFF_0000
ELV_SPC_EEE_RECORD_DELETED = 0x0000_0000
ELV_SPC_EEE_RECORD_TRANS_VALID = 0xFF00_FFFF
ELV_SPC_EEE_RECORD_TRANS_DELETED = 0x0000_FFFF

ELV_SPC_DFLASH_FILENAMES: tuple[str, ...] = (
    "elv_dflash_spc64k.bin",
    "elv_dflash_spc64k_backup.bin",
    "elv_dflash_spc64k.raw",
)
ELV_SPC_REPORT_FILENAMES: tuple[str, ...] = (
    "elv_spc_report.json",
    "elv_spc_backup_report.json",
)

# 0x00000000 holds the PowerPC reset word 0x005A0000 followed by the reset entry 0x000000F4;
# every IVOR slot (0x10..0xF0, step 0x10) is an e_b to that same reset entry.
ELV_SPC_PFLASH_RESET_WORD = bytes.fromhex("005A0000000000F4")

# ────────────────────────────── Identification ──────────────────────────────
# Note: DID 0xF197 (`system_name`) is "ELV-MQBB" / "ELV-MLBevo" on BOTH families (`0x00027ABC`),
# whereas DID 0xF19E (`asam_odx`) distinguishes "EV_ELVMarqMQBA0" (ST SPC560D) from
# "EV_ELVMarquMQBB" (Renesas V850). Keep `ELV_*_SYSTEM_NAME` aliases for backwards compatibility.
ELV_SPC_ASAM_ODX = "EV_ELVMarqMQBA0"
ELV_SPC_SYSTEM_NAME = ELV_SPC_ASAM_ODX
ELV_SPC_PART_NUMBERS: tuple[str, ...] = ("3Q0905861B", "3Q0905861C", "2Q0905861B", "2Q0905861C")
ELV_V850_ASAM_ODX = "EV_ELVMarquMQBB"
ELV_V850_SYSTEM_NAME = ELV_V850_ASAM_ODX
ELV_V850_PART_NUMBERS: tuple[str, ...] = ("3Q0905861",)
ELV_V850_SW_VERSIONS: tuple[str, ...] = ("0032",)

_ID_KEYS = (
    "system_name",
    "F197",
    "asam_odx",
    "F19E",
    "part_number",
    "F187",
    "hw_part_number",
    "F191",
    "sw_version",
    "F189",
    "asam_version",
    "F1A2",
)

_PART_KEYS = ("part_number", "F187", "hw_part_number", "F191")
_SW_KEYS = ("sw_version", "F189")
_ASAM_KEYS = ("asam_odx", "F19E")
_SYS_KEYS = ("system_name", "F197")
_META_KEYS = ("system_name", "F197", "asam_odx", "F19E", "asam_version", "F1A2")

_ASCII_RUN = re.compile(rb"[\x20-\x7E]{6,}")
_BLANK_SLOT_88 = b"\xFF" * ELV_SPC_EEE_RECORD_STRIDE


def _norm(val: Any) -> str:
    """Upper-case an identification string and strip spaces, dots and dashes."""
    return "".join(str(val or "").split()).replace(".", "").replace("-", "").upper()


def _collect(ident_or_passport: dict[str, Any] | list[dict[str, str]] | None) -> dict[str, str]:
    """Flatten a UDS identification list or an ELV passport into {key: normalized value}."""
    out: dict[str, str] = {}
    if isinstance(ident_or_passport, list):
        for it in ident_or_passport:
            if not isinstance(it, dict):
                continue
            did = str(it.get("did", "")).strip().upper()
            if did:
                out[did] = _norm(it.get("value", ""))
    elif isinstance(ident_or_passport, dict):
        for key, val in ident_or_passport.items():
            if key in _ID_KEYS and val not in (None, ""):
                out[str(key)] = _norm(val)
    return out


def elv_spc_detect_variant(
    ident_or_passport: dict[str, Any] | list[dict[str, str]] | None = None,
) -> dict[str, Any]:
    """Classify a 2B ELV as Renesas V850, ST SPC560D or unknown — without touching memory.

    Never guesses:
      * an ambiguous unit (e.g. a bare `2Q0905861` without `F19E`, or a standalone `SW 0032`
        without a V850 part number / ASAM identifier) is reported as unknown;
      * contradictory signals across SPC560D and V850 are also reported as unknown.
    """
    flat = _collect(ident_or_passport)
    asam_meta = " ".join(flat.get(k, "") for k in _ASAM_KEYS).strip()
    sys_meta = " ".join(flat.get(k, "") for k in _SYS_KEYS).strip()
    meta = " ".join(flat.get(k, "") for k in _META_KEYS).strip()
    parts = [flat.get(k, "") for k in _PART_KEYS if flat.get(k)]
    sws = [flat.get(k, "") for k in _SW_KEYS if flat.get(k)]

    spc_evidence: list[str] = []
    if _norm(ELV_SPC_ASAM_ODX) in asam_meta:
        spc_evidence.append(f"ASAM/ODX {ELV_SPC_ASAM_ODX}")
    elif _norm(ELV_SPC_ASAM_ODX) in sys_meta or _norm(ELV_SPC_ASAM_ODX) in meta:
        spc_evidence.append(f"ASAM/ODX {ELV_SPC_ASAM_ODX}")
    for pn in parts:
        if pn in ELV_SPC_PART_NUMBERS and f"part number {pn}" not in spc_evidence:
            spc_evidence.append(f"part number {pn}")

    v850_evidence: list[str] = []
    if _norm(ELV_V850_ASAM_ODX) in asam_meta:
        v850_evidence.append(f"ASAM/ODX {ELV_V850_ASAM_ODX}")
    elif _norm(ELV_V850_ASAM_ODX) in sys_meta or _norm(ELV_V850_ASAM_ODX) in meta:
        v850_evidence.append(f"ASAM/ODX {ELV_V850_ASAM_ODX}")
    for pn in parts:
        if pn in ELV_V850_PART_NUMBERS and f"part number {pn}" not in v850_evidence:
            v850_evidence.append(f"part number {pn}")
    if v850_evidence:
        for sw in sws:
            if sw in ELV_V850_SW_VERSIONS and f"SW {sw}" not in v850_evidence:
                v850_evidence.append(f"SW {sw}")

    if spc_evidence and v850_evidence:
        return {
            "variant": None,
            "confirmed": False,
            "evidence": [],
            "conflict": spc_evidence + v850_evidence,
            "part_numbers": parts,
            "sw_versions": sws,
        }

    if spc_evidence:
        return {
            "variant": ELV_VARIANT_SPC560D,
            "confirmed": True,
            "evidence": spc_evidence,
            "part_numbers": parts,
            "sw_versions": sws,
        }

    if v850_evidence:
        return {
            "variant": ELV_VARIANT_V850,
            "confirmed": True,
            "evidence": v850_evidence,
            "part_numbers": parts,
            "sw_versions": sws,
        }

    return {
        "variant": None,
        "confirmed": False,
        "evidence": [],
        "part_numbers": parts,
        "sw_versions": sws,
    }


def elv_spc_require_variant(
    ident_or_passport: dict[str, Any] | list[dict[str, str]] | None,
    *,
    expected: str = ELV_VARIANT_SPC560D,
    explicit: str | None = None,
) -> dict[str, Any]:
    """Return the variant verdict, raising unless the unit is confirmed as expected.

    explicit lets the operator override an unreadable or ambiguous passport. It is the only way
    to read memory on a unit whose identification does not confirm the variant, because a wrong
    base address makes the ECU dereference an unmapped address and reset.
    """
    detected = elv_spc_detect_variant(ident_or_passport)
    if detected["variant"] == expected:
        return {**detected, "explicit": False}

    if explicit:
        if explicit != expected:
            raise ValueError(
                tr(
                    f"Запрошен вариант {explicit!r}, но чтение памяти поддерживается только для {expected!r}.",
                    f"Requested variant {explicit!r}, but memory readout is only implemented for {expected!r}.",
                )
            )
        return {
            "variant": expected,
            "confirmed": False,
            "evidence": [],
            "part_numbers": detected["part_numbers"],
            "sw_versions": detected["sw_versions"],
            "explicit": True,
        }

    known = detected["variant"] or tr("не определён", "undetermined")
    raise RuntimeError(
        tr(
            f"Вариант блока ELV не подтверждён как {expected} (определён: {known}). "
            "Чтение памяти отменено: неверный базовый адрес Data Flash приведёт к обращению "
            "к неотображённому адресу и сбросу блока. Укажите вариант явно, если уверены в железе.",
            f"ELV variant is not confirmed as {expected} (detected: {known}). "
            "Memory readout aborted: a wrong Data Flash base address makes the ECU dereference an "
            "unmapped address and reset. Pass the variant explicitly if you are sure about the hardware.",
        )
    )


def elv_spc_refuse_foreign_variant(
    ident_or_passport: dict[str, Any] | list[dict[str, str]] | None,
    *,
    action_ru: str,
    action_en: str,
) -> None:
    """Abort a V850-only workflow when the connected unit is SPC560D or an unconfirmed 2Q0905861* / conflicting ELV."""
    detected = elv_spc_detect_variant(ident_or_passport)
    if detected["variant"] == ELV_VARIANT_SPC560D:
        evidence = ", ".join(detected["evidence"]) or tr("идентификатор", "identifier")
        raise RuntimeError(
            tr(
                f"Подключён блок ELV на ST SPC560D (Marquardt {ELV_SPC_SYSTEM_NAME}, "
                f"{evidence}), а не на Renesas V850: {action_ru} "
                f"Его Data Flash расположен по адресу 0x{ELV_SPC_DFLASH_BASE_ADDR:08X} (64 КБ), "
                "а не 0xFCFF8000 — чтение по адресу V850 здесь недопустимо.",
                f"A Marquardt {ELV_SPC_SYSTEM_NAME} ELV on ST SPC560D is connected "
                f"({evidence}), not a Renesas V850 one: {action_en} "
                f"Its Data Flash lives at 0x{ELV_SPC_DFLASH_BASE_ADDR:08X} (64 KB), "
                "not 0xFCFF8000 — reading the V850 address here is not allowed.",
            )
        )
    if detected["variant"] is None:
        conflict = detected.get("conflict") or []
        mqb_a0_pns = [pn for pn in detected["part_numbers"] if pn.startswith("2Q0905861")]
        if conflict or mqb_a0_pns:
            if conflict:
                detail_ru = f"противоречивые идентификаторы: {', '.join(conflict)}"
                detail_en = f"conflicting identifiers: {', '.join(conflict)}"
            else:
                pns_s = ", ".join(dict.fromkeys(mqb_a0_pns))
                detail_ru = f"номер детали {pns_s} без подтверждения ASAM/ODX (F19E)"
                detail_en = f"part number {pns_s} without ASAM/ODX (F19E) confirmation"
            raise RuntimeError(
                tr(
                    f"Вариант блока ELV не подтверждён как Renesas V850 ({detail_ru}): {action_ru} "
                    f"Блоки серии 2Q0905861* могут быть построены на ST SPC560D "
                    f"(Data Flash 0x{ELV_SPC_DFLASH_BASE_ADDR:08X}, 64 КБ), где обращение к адресу "
                    "V850 0xFCFF8000 вызывает аппаратное исключение (machine check) и сброс блока.",
                    f"ELV variant is not confirmed as Renesas V850 ({detail_en}): {action_en} "
                    f"2Q0905861* units can be built on ST SPC560D "
                    f"(Data Flash 0x{ELV_SPC_DFLASH_BASE_ADDR:08X}, 64 KB), where dereferencing "
                    "V850 address 0xFCFF8000 triggers a machine check and resets the unit.",
                )
            )


# ────────────────────────────── Offline image inspection ──────────────────────────────


def elv_is_spc_pflash_bytes(raw: bytes | bytearray | memoryview) -> bool:
    """Structural detector for a 256 KiB Marquardt EV_ELVMarqMQBA0 (SPC560D) CodeFlash dump."""
    buf = bytes(raw)
    if len(buf) != ELV_SPC_PFLASH_SIZE:
        return False
    if ELV_SPC_SYSTEM_NAME.encode("ascii") in buf:
        return True
    if buf[: len(ELV_SPC_PFLASH_RESET_WORD)] == ELV_SPC_PFLASH_RESET_WORD:
        # PowerPC reset word + reset entry; reject Renesas V850 images that share the size.
        return not (
            b"3Q0905861" in buf[0x10000:0x12000] or b"5Q0905861" in buf[0x10000:0x12000]
        )
    return False


def _parse_spc_eee_block(blk: bytes, block_index: int = 0) -> dict[str, Any]:
    """Parse one 16 KiB `C90FL_EEE` block (`0x000059D8..0x00006608` of `EV_ELVMarqMQBA0` firmware)."""
    if len(blk) != ELV_SPC_DFLASH_BLOCK_SIZE:
        return {"valid_eee": False, "eee_status": "raw", "erase_cycles": None, "records": []}
    if all(b == 0xFF for b in blk):
        return {"valid_eee": True, "eee_status": "erased", "erase_cycles": None, "records": []}

    w0, erase_cycles, w2 = struct.unpack_from(">III", blk, 0)
    tail_off = ELV_SPC_EEE_BLOCK_HEADER_SIZE + ELV_SPC_EEE_SLOTS_PER_BLOCK * ELV_SPC_EEE_RECORD_STRIDE
    if (
        w0 not in (0x0000_FFFF, 0x0000_0000)
        or erase_cycles == 0xFFFF_FFFF
        or (erase_cycles == 0 and w0 != 0x0000_FFFF)
        or w2 not in (0x0000_FFFF, 0xFFFF_FFFF, 0x0000_0000)
        or blk[tail_off:] != b"\xFF" * (ELV_SPC_DFLASH_BLOCK_SIZE - tail_off)
    ):
        return {"valid_eee": False, "eee_status": "raw", "erase_cycles": None, "records": []}

    if w0 == 0x0000_FFFF and w2 == 0x0000_FFFF:
        eee_status = "active"
    elif w0 == 0x0000_FFFF and w2 == 0xFFFF_FFFF:
        eee_status = "alternative"
    else:
        eee_status = "retired"

    records: list[dict[str, Any]] = []
    seen_blank = False
    committed_records = 0
    interrupted_slots = 0
    base_off = block_index * ELV_SPC_DFLASH_BLOCK_SIZE
    for slot_idx in range(ELV_SPC_EEE_SLOTS_PER_BLOCK):
        off = ELV_SPC_EEE_BLOCK_HEADER_SIZE + slot_idx * ELV_SPC_EEE_RECORD_STRIDE
        slot = blk[off : off + ELV_SPC_EEE_RECORD_STRIDE]
        if slot == _BLANK_SLOT_88:
            seen_blank = True
            continue
        if seen_blank:
            return {"valid_eee": False, "eee_status": "raw", "erase_cycles": None, "records": []}
        rec_status, raw_size, data_id = struct.unpack_from(">IHH", slot, 0)
        data_size = raw_size & 0x7FFF
        known_status = rec_status in (
            ELV_SPC_EEE_RECORD_VALID,
            ELV_SPC_EEE_RECORD_DELETED,
            ELV_SPC_EEE_RECORD_INCOMPLETE,
            ELV_SPC_EEE_RECORD_TRANS_VALID,
            ELV_SPC_EEE_RECORD_TRANS_DELETED,
        )
        if not (known_status and (1 <= data_size <= ELV_SPC_EEE_RECORD_MAX_DATA_SIZE) and data_id <= 0x00FF):
            if committed_records >= 1 and interrupted_slots == 0:
                rem_after = blk[off + ELV_SPC_EEE_RECORD_STRIDE : tail_off]
                if rem_after == b"\xFF" * len(rem_after):
                    break
                interrupted_slots += 1
                continue
            return {"valid_eee": False, "eee_status": "raw", "erase_cycles": None, "records": []}
        if rec_status == ELV_SPC_EEE_RECORD_VALID:
            st_name = "valid"
            committed_records += 1
        elif rec_status == ELV_SPC_EEE_RECORD_DELETED:
            st_name = "deleted"
            committed_records += 1
        else:
            st_name = "incomplete"
        payload = slot[ELV_SPC_EEE_RECORD_HEADER_SIZE : ELV_SPC_EEE_RECORD_HEADER_SIZE + data_size]
        records.append(
            {
                "block": block_index,
                "slot": slot_idx,
                "offset_hex": f"0x{base_off + off:05X}",
                "status": st_name,
                "status_hex": f"0x{rec_status:08X}",
                "data_id": data_id,
                "data_id_hex": f"0x{data_id:04X}",
                "size": data_size,
                "data_hex": payload.hex().upper(),
            }
        )

    return {
        "valid_eee": True,
        "eee_status": eee_status,
        "erase_cycles": erase_cycles,
        "records": records,
    }


def _is_c90fl_eee_blocks(parsed_blocks: list[dict[str, Any]]) -> bool:
    """Return True when all 4 blocks satisfy `C90FL_EEE` invariants, or >=2 initialized blocks + >=1 valid record survive a single-block swap brownout."""
    if len(parsed_blocks) != ELV_SPC_DFLASH_BLOCK_COUNT:
        return False
    if all(b["valid_eee"] for b in parsed_blocks):
        init_blocks = [b for b in parsed_blocks if b["eee_status"] != "erased"]
        if not init_blocks:
            return False
        total_records = sum(len(b["records"]) for b in init_blocks)
        return total_records >= 1 or len(init_blocks) >= 2
    valid_init_blocks = [
        b
        for b in parsed_blocks
        if b["valid_eee"] and b["eee_status"] in ("active", "alternative", "retired")
    ]
    valid_record_count = sum(
        1 for b in valid_init_blocks for r in b["records"] if r["status"] == "valid"
    )
    return len(valid_init_blocks) >= 2 and valid_record_count >= 1


def elv_is_spc_dflash_bytes(
    raw: bytes | bytearray | memoryview,
    *,
    filename: str = "",
) -> bool:
    """Structural detector for a 64 KiB ST SPC560D ELV Data Flash dump (`C90FL_EEE`).

    Rejects unrelated 64 KiB dumps (`19 J533`, `17 FPK_E`, `13 ACC MRR`, Renesas V850 `EEELib`,
    or arbitrary zero/FF buffers) unless the file explicitly carries a canonical ContiTool
    `elv_dflash_spc64k*` filename and is not another known ECU's Data Flash.
    """
    buf = bytes(raw)
    if len(buf) != ELV_SPC_DFLASH_SIZE:
        return False

    from contitool.core.elv import elv_is_dflash_bytes
    from contitool.core.fpke import is_fpke_dflash
    from contitool.core.mrr import MRR_DFLASH_SIZE, mrr_parse_dflash_fee

    if elv_is_dflash_bytes(buf) or is_fpke_dflash(buf):
        return False
    if len(buf) == MRR_DFLASH_SIZE:
        try:
            fee = mrr_parse_dflash_fee(buf)
            if fee.get("encryption_scheme", "unknown") != "unknown" or fee.get("shadow_secret_present"):
                return False
        except (ValueError, KeyError):
            pass

    parsed_eee = [
        _parse_spc_eee_block(
            buf[idx * ELV_SPC_DFLASH_BLOCK_SIZE : (idx + 1) * ELV_SPC_DFLASH_BLOCK_SIZE],
            idx,
        )
        for idx in range(ELV_SPC_DFLASH_BLOCK_COUNT)
    ]
    if _is_c90fl_eee_blocks(parsed_eee):
        return True

    if filename and Path(filename).name.lower() in ELV_SPC_DFLASH_FILENAMES:
        return True
    return False


def elv_spc_analyze_dflash(raw: bytes | bytearray | memoryview) -> dict[str, Any]:
    """Describe a raw 64 KiB SPC560D ELV Data Flash dump block by block.

    Inspects both physical block occupancy and Freescale/ST SSD `C90FL_EEE` headers/record slots
    (`0x000059D8..0x00006608`), while keeping `record_format_decoded=False` because NvM payload
    cryptography/CRC is not decoded yet.
    """
    buf = bytes(raw)
    if len(buf) != ELV_SPC_DFLASH_SIZE:
        raise ValueError(
            tr(
                f"Неподдерживаемый размер Data Flash SPC560D: {len(buf)} Б "
                f"(ожидается {ELV_SPC_DFLASH_SIZE} Б)",
                f"Unsupported SPC560D Data Flash size: {len(buf)} bytes "
                f"(expected {ELV_SPC_DFLASH_SIZE} bytes)",
            )
        )

    blocks: list[dict[str, Any]] = []
    parsed_eee: list[dict[str, Any]] = []
    for idx in range(ELV_SPC_DFLASH_BLOCK_COUNT):
        off = idx * ELV_SPC_DFLASH_BLOCK_SIZE
        blk = buf[off : off + ELV_SPC_DFLASH_BLOCK_SIZE]
        erased = all(b == 0xFF for b in blk)
        blank = all(b == 0x00 for b in blk)
        used = next((i for i, b in enumerate(blk) if b != 0xFF), None)
        last = next((i for i in range(len(blk) - 1, -1, -1) if blk[i] != 0xFF), None)
        eee_blk = _parse_spc_eee_block(blk, idx)
        parsed_eee.append(eee_blk)
        valid_recs = sum(1 for r in eee_blk["records"] if r["status"] == "valid")
        deleted_recs = sum(1 for r in eee_blk["records"] if r["status"] == "deleted")
        blocks.append(
            {
                "index": idx,
                "base_addr": ELV_SPC_DFLASH_BLOCK_BASES[idx],
                "base_addr_hex": f"0x{ELV_SPC_DFLASH_BLOCK_BASES[idx]:08X}",
                "offset_hex": f"0x{off:05X}",
                "size": ELV_SPC_DFLASH_BLOCK_SIZE,
                "state": "erased" if erased else ("blank" if blank else "used"),
                "eee_status": eee_blk["eee_status"],
                "erase_cycles": eee_blk["erase_cycles"],
                "valid_records": valid_recs,
                "deleted_records": deleted_recs,
                "non_ff_bytes": sum(1 for b in blk if b != 0xFF),
                "non_zero_bytes": sum(1 for b in blk if b != 0x00),
                "first_used_offset_hex": "" if used is None else f"0x{used:04X}",
                "last_used_offset_hex": "" if last is None else f"0x{last:04X}",
                "sha256": hashlib.sha256(blk).hexdigest(),
            }
        )

    eee_detected = _is_c90fl_eee_blocks(parsed_eee)
    eee_records: list[dict[str, Any]] = []
    if eee_detected:
        for eee_blk in parsed_eee:
            if eee_blk["valid_eee"]:
                eee_records.extend(eee_blk["records"])

    strings: list[dict[str, str]] = []
    for m in _ASCII_RUN.finditer(buf):
        text = m.group(0).decode("ascii", "replace")
        if not any(ch.isalnum() for ch in text):
            continue
        strings.append({"offset_hex": f"0x{m.start():05X}", "text": text})
        if len(strings) >= 64:
            break

    return {
        "format": "spc560d_raw64k",
        "size": len(buf),
        "base_addr_hex": f"0x{ELV_SPC_DFLASH_BASE_ADDR:08X}",
        "end_addr_hex": f"0x{ELV_SPC_DFLASH_END_ADDR:08X}",
        "sha256": hashlib.sha256(buf).hexdigest(),
        "all_erased": all(b["state"] == "erased" for b in blocks),
        "all_blank": all(b["state"] == "blank" for b in blocks),
        "used_blocks": [b["index"] for b in blocks if b["state"] == "used"],
        "blocks": blocks,
        "eee_layout_detected": eee_detected,
        "eee_record_count": len(eee_records),
        "eee_records": eee_records,
        "ascii_strings": strings,
        "record_format_decoded": False,
        "note": tr(
            "Криптография и полезная нагрузка записей Data Flash этого варианта ELV ещё не декодированы: "
            "отчёт содержит структурные сведения, проверка CRC/AES не выполнялась.",
            "The Data Flash record payload cryptography of this ELV variant is not decoded yet: "
            "the report holds structural facts only, no CRC or AES validation was performed.",
        ),
    }
