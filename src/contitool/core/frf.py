"""ODIS flash containers (.frf, .odx) for the J533 gateway: the application, its signature, and where it may go.

An FRF is a ZIP XOR-ed with a fixed keystream (frf_key.py) holding one ODX; a plain .odx is that ODX on its own.
For the gateway the ODX carries:
  * FD_0DATA — the application as plain bytes (ENCRYPT-COMPRESS-METHOD 00) for 0x00C200, 1,523,200 B;
  * the SHA1-RSA1024 signature (SECURITY-METHOD SIG_SHA1-RSA1024_S, 128 B) the factory bootloader checks in
    CheckMemory (31 01 02 02) — with it the application goes in over UDS on any bootloader, as ODIS flashes it;
  * EXPECTED-IDENTs — the spare part numbers (F187), software versions (F189), hardware numbers (F191) and hardware
    versions (F1A3) it may be flashed onto.
"""

from __future__ import annotations

import base64
import dataclasses
from functools import lru_cache
import hashlib
import io
import re
import struct
import xml.etree.ElementTree as ET
import zipfile
import zlib

from contitool.core.checksums import app_crc
from contitool.core.constants import APP_BASE, STOCK_FBL_MODULUS
from contitool.core.crypto import rsassa_pkcs1_v15_verify
from contitool.core.frf_key import _FRF_KEYSTREAM_B85, FRF_KEYSTREAM_LEN, FRF_KEYSTREAM_SHA256
from contitool.i18n import tr

APP_SIZE_FRF = 0x180000 - 0xC200
FRF_MAX_BYTES = 8 * 1024 * 1024
ODX_MAX_UNCOMPRESSED = 32 * 1024 * 1024
# EXPECTED-IDENT short name -> the gateway DID it is checked against
IDENT_DIDS = {
    "EI_VWSparePartNumbe": "F187",
    "EI_VWAppliSoftwVersiNumbe": "F189",
    "EI_VWECUHardwNumbe": "F191",
    "EI_VWECUHardwVersiNumbe": "F1A3",
}
HARDWARE_IDENTS = ("F191", "F1A3")  # flashing onto other hardware is refused outright
_XML_LEAD = b"\xef\xbb\xbf \t\r\n"  # UTF-8 BOM and whitespace allowed before an ODX's <?xml


@dataclasses.dataclass(frozen=True)
class FrfImage:
    name: str  # FL_3Q0907530AC_5388_S
    part_number: str  # 3Q0907530AC
    sw_version: str  # 5388
    app: bytes  # 1,523,200 B for 0x00C200
    signature: bytes  # 128 B, SHA1-RSA1024
    idents: dict[str, tuple[str, ...]]  # DID -> allowed values
    kind: str = "FRF"  # or "ODX": the container the user picked, for messages


@lru_cache(maxsize=1)
def _keystream() -> bytes:
    ks = zlib.decompress(base64.b85decode("".join(_FRF_KEYSTREAM_B85)))
    if len(ks) != FRF_KEYSTREAM_LEN or hashlib.sha256(ks).hexdigest() != FRF_KEYSTREAM_SHA256:
        raise RuntimeError("FRF keystream is damaged")
    return ks


def _local(tag: str) -> str:
    return tag.rpartition("}")[2]


def read_frf(data: bytes) -> FrfImage:
    """Decrypt and check an FRF for the J533 gateway; raises ValueError with the reason when it is not one."""
    if len(data) > FRF_MAX_BYTES:
        raise ValueError(tr("core.frf.too_large_gateway_frf_data_count_b", data_count=f'{len(data):,}'))
    ks = _keystream()
    if len(data) > len(ks):
        raise ValueError(tr(
            "core.frf.frf_longer_than_known_keystream_data_count",
            data_count=f'{len(data):,}',
            ks_count=f'{len(ks):,}',
        ))
    plain = bytes(a ^ b for a, b in zip(data, ks))
    try:
        with zipfile.ZipFile(io.BytesIO(plain)) as zf:
            odx_name = next(n for n in zf.namelist() if n.lower().endswith(".odx"))
            odx_info = zf.getinfo(odx_name)
            if odx_info.file_size > ODX_MAX_UNCOMPRESSED:
                raise ValueError(
                    tr(
                        "core.frf.uncompressed_odx_inside_frf_too_large_file",
                        file_size=f'{odx_info.file_size:,}',
                    )
                )
            odx_bytes = zf.read(odx_name)
        root = ET.fromstring(odx_bytes.lstrip(_XML_LEAD))  # noqa: S314 - a file the user picked; no entities are resolved
    except (zipfile.BadZipFile, StopIteration, ET.ParseError, KeyError, zlib.error) as exc:
        raise ValueError(tr("core.frf.not_odis_frf_it_damaged")) from exc
    return _from_odx(root, odx_name.rsplit("/", 1)[-1].rsplit(".", 1)[0], "FRF")


def read_odx(data: bytes, name: str = "") -> FrfImage:
    """The same flash container without the FRF wrapping: a plain ODX-F file (FL_..._S.odx). `name`: its file name."""
    if len(data) > FRF_MAX_BYTES:
        raise ValueError(tr("core.frf.too_large_gateway_odx_data_count_b", data_count=f'{len(data):,}'))
    try:
        # a BOM or a blank line before <?xml is common in hand-copied files and harmless, but expat refuses it
        root = ET.fromstring(data.lstrip(_XML_LEAD))  # noqa: S314 - a file the user picked; no entities are resolved
    except ET.ParseError as exc:
        raise ValueError(tr("core.frf.not_odx_file_it_damaged")) from exc
    return _from_odx(root, name.rsplit("/", 1)[-1].rsplit("\\", 1)[-1].rsplit(".", 1)[0], "ODX")


def read_flash_file(data: bytes, name: str = "") -> FrfImage:
    """An FRF or a plain ODX, told apart by content: an ODX is XML text, an FRF is XOR-ed binary."""
    head = data[:256].lstrip(_XML_LEAD)
    return read_odx(data, name) if head.startswith((b"<?xml", b"<ODX")) else read_frf(data)


def _parse_security_sig(sec_el: ET.Element) -> bytes | None:
    method = next((c.text or "" for c in sec_el if _local(c.tag) == "SECURITY-METHOD"), "")
    if not method.strip().startswith("SIG_"):
        return None
    sig = next((c.text or "" for c in sec_el if _local(c.tag) == "FW-SIGNATURE"), "")
    try:
        return bytes.fromhex("".join(sig.split()))
    except ValueError:
        return b""  # reported below as a missing signature


def _matches_fd_0data(ref: str, fd_id: str, matched_db_ids: set[str]) -> bool:
    r = ref.strip()
    if not r:
        return False
    if fd_id and r == fd_id:
        return True
    if r.endswith("FD_0DATA"):
        return True
    return r in matched_db_ids


def _extract_odx_signature(root: ET.Element, fd_id: str) -> bytes | None:
    parent_map: dict[ET.Element, ET.Element] = {child: par for par in root.iter() for child in par}

    def _enclosing_datablock(el: ET.Element) -> ET.Element | None:
        cur = parent_map.get(el)
        while cur is not None:
            if _local(cur.tag) == "DATABLOCK":
                return cur
            cur = parent_map.get(cur)
        return None

    matched_dbs: set[ET.Element] = set()
    matched_db_ids: set[str] = set()
    for db in root.iter():
        if _local(db.tag) != "DATABLOCK":
            continue
        refs = [
            (el.get("ID-REF") or "").strip()
            for el in db.iter()
            if _local(el.tag) == "FLASHDATA-REF"
        ]
        db_id = (db.get("ID") or "").strip()
        db_sn = next((c.text.strip() for c in db if _local(c.tag) == "SHORT-NAME" and c.text), "")
        if any((fd_id and r == fd_id) or r.endswith("FD_0DATA") for r in refs) or (
            not refs and (db_id.endswith("FD_0DATA") or db_sn.endswith("FD_0DATA"))
        ):
            matched_dbs.add(db)
            if db_id:
                matched_db_ids.add(db_id)
            if db_sn:
                matched_db_ids.add(db_sn)

    for db in matched_dbs:
        for el in db.iter():
            if _local(el.tag) == "SECURITY":
                sig = _parse_security_sig(el)
                if sig is not None:
                    return sig

    fallback_sig: bytes | None = None
    for el in root.iter():
        if _local(el.tag) != "SECURITY":
            continue
        sig = _parse_security_sig(el)
        if sig is None:
            continue
        validity = next((c.text.strip() for c in el if _local(c.tag) == "VALIDITY-FOR" and c.text), "")
        if validity:
            if _matches_fd_0data(validity, fd_id, matched_db_ids):
                return sig
            continue
        db = _enclosing_datablock(el)
        if db is not None and db not in matched_dbs:
            continue
        if fallback_sig is None:
            fallback_sig = sig

    return fallback_sig


def _from_odx(root: ET.Element, name: str, kind: str) -> FrfImage:
    app, fd_id, idents, mem = None, "", {}, ""
    for el in root.iter():
        tag = _local(el.tag)
        if tag == "ECU-MEM" and not mem:
            mem = next((c.text or "" for c in el if _local(c.tag) == "SHORT-NAME"), "")
        elif tag == "FLASHDATA" and (el.get("ID") or "").endswith("FD_0DATA"):
            fd_id = (el.get("ID") or "").strip()
            method = next((c.text for c in el if _local(c.tag) == "ENCRYPT-COMPRESS-METHOD"), "00")
            if (method or "00").strip() != "00":
                raise ValueError(tr(
                    "core.frf.kind_data_compressed_encrypted_method_method_not",
                    kind=kind,
                    method=method,
                ))
            hex_text = next((c.text for c in el if _local(c.tag) == "DATA"), "") or ""
            try:
                app = bytes.fromhex("".join(hex_text.split()))
            except ValueError as exc:
                raise ValueError(tr("core.frf.kind_application_data_damaged", kind=kind)) from exc
        elif tag == "EXPECTED-IDENT":
            ident = next((c.text or "" for c in el if _local(c.tag) == "SHORT-NAME"), "")
            did = IDENT_DIDS.get(ident.strip())
            if did:
                vals = tuple(v.text.strip() for v in el.iter() if _local(v.tag) == "IDENT-VALUE" and v.text)
                idents[did] = idents.get(did, ()) + vals

    signature = _extract_odx_signature(root, fd_id)

    if app is None or len(app) != APP_SIZE_FRF:
        raise ValueError(tr("core.frf.kind_has_no_j533_gateway_application_fd", kind=kind))
    if signature is None or len(signature) != 128:
        raise ValueError(tr("core.frf.kind_has_no_application_signature_sig_sha1", kind=kind))
    stored, calc = app_crc(app)
    if stored != calc:
        raise ValueError(tr(
            "core.frf.kind_application_damaged_crc_16_0x_stored",
            kind=kind,
            stored=f'{stored:04X}',
            calc=f'{calc:04X}',
        ))
    m = re.match(r"EMEM_(\w+?)(\d{4})_", mem or "")
    part, ver = (m.group(1), m.group(2)) if m else ("", "")
    return FrfImage(name or (f"FL_{part}_{ver}_S" if part else kind), part, ver, app, signature, idents, kind)


def frf_signature_ok(app: bytes, signature: bytes, modulus: bytes = STOCK_FBL_MODULUS) -> bool:
    """The check the bootloader makes in CheckMemory (31 01 02 02), done here before anything is erased:
    SHA-1 over BE32(0xC200) | BE32(length) | application, PKCS#1 v1.5, RSA-1024 e=3 (crypto.sign_fbl_odx_application
    signs the same message). Verified against a real ODIS FRF (5388) with the factory key."""
    return rsassa_pkcs1_v15_verify(struct.pack(">II", APP_BASE, len(app)) + app, signature, modulus, 3, "sha1")


def frf_signature_problem(frf: FrfImage, *, fbl_modulus: bytes | None = None, fbl_open: bool = False) -> str:
    """Why this ECU's bootloader would refuse the FRF ("" when it takes it). `fbl_modulus`: the key in the ECU's
    CodeFlash (0xA2F7) when a read of it is at hand — ContiTool can replace it with the user's own — else the factory
    key; `fbl_open`: the engineering bootloader, which checks no signature."""
    if fbl_open:
        return ""
    custom = fbl_modulus is not None and fbl_modulus != STOCK_FBL_MODULUS
    if frf_signature_ok(frf.app, frf.signature, fbl_modulus or STOCK_FBL_MODULUS):
        return ""
    return tr(
        "core.frf.frf_signature_does_not_verify_ecus_bootloader",
        custom=(tr("core.frf.it_has_its_own_key") if custom else ''),
    )


def _is_3q0_gateway_pn(pn: str) -> bool:
    return "".join((pn or "").split()).upper().startswith("3Q0907530")


def frf_ident_problems(frf: FrfImage, ecu: dict[str, str]) -> tuple[list[str], list[str]]:
    """(hardware mismatches — refused, other mismatches — ODIS would refuse, the user may override) for the ECU's DIDs."""
    labels = {"F187": tr("common.part_number"), "F189": tr("common.software_version"),
              "F191": tr("core.frf.hardware_number"), "F1A3": tr("core.frf.hardware_version")}
    hard: list[str] = []
    soft: list[str] = []
    ecu_hw_is_3q0 = _is_3q0_gateway_pn(ecu.get("F191") or "")
    frf_is_3q0 = _is_3q0_gateway_pn(frf.part_number) or any(
        _is_3q0_gateway_pn(a) for did in ("F191", "F187") for a in frf.idents.get(did, ())
    )
    same_3q0_family = ecu_hw_is_3q0 and frf_is_3q0
    for did, allowed in frf.idents.items():
        have = (ecu.get(did) or "").strip()
        if not have:  # a gateway stuck in its bootloader may not answer every one: the user decides
            soft.append(tr("core.frf.ecus_labels_could_not_be_read", labels=labels[did]))
        elif have not in {a.strip() for a in allowed}:
            line = tr("core.frf.ecus_labels_have_not_frfs_list", labels=labels[did], have=have)
            is_hard = (did in HARDWARE_IDENTS) and not same_3q0_family
            (hard if is_hard else soft).append(line)
    return hard, soft


__all__ = ["APP_BASE", "FrfImage", "frf_ident_problems", "frf_signature_ok", "frf_signature_problem", "read_flash_file", "read_frf", "read_odx"]
