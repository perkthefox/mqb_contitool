"""Dataset of the `6C` rear view camera: ODIS file, packing and checks.

The unpacked image is the header (`0x400` bytes, data flash) and the area (`0x30000` bytes, external flash)."""

from __future__ import annotations

import re
import struct
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from xml.etree.ElementTree import Element
from xml.sax.saxutils import escape

from contitool.core.rvc import RVC_FACTORY_SIZE, rvc_crc16
from contitool.i18n import tr

RVC_DATASET_HEAD = 0x400
RVC_DATASET_AREA = 0x30000
RVC_DATASET_SIZE = RVC_DATASET_HEAD + RVC_DATASET_AREA
RVC_DATASET_START = 1  # START_ADDRESS, the only one the camera accepts
RVC_DATASET_LOGIN = 801129
RVC_DATASET_FILE_MAX = 4 * 1024 * 1024
_STAMP = 0x63098C3C
_PART = slice(5, 17)
_PROJECT = RVC_DATASET_HEAD + 0x2FFF0
# name, start and end in the area; the CRC-16 follows the end
_CHECKS = (
    ("car data", 0x00000, 0x001E0),
    ("region 1", 0x00000, 0x0FFF0),
    ("region 2", 0x10000, 0x1FFF0),
    ("project code", 0x2FFF0, 0x2FFFC),
    ("region 3", 0x20000, 0x2FFFE),
)
_FILE_LINES = (
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<MESSAGE VERSION="1.1" DTD="XMLMSG">',
    " <RESULT>",
    '  <RESPONSE VERSION="1.4.7.1" ID="0" NAME="GetParametrizeData" DTD="RepairHints">',
    "   <DATA>",
    "    <REQUEST_ID>000000000</REQUEST_ID>",
    '    <PARAMETER_DATA DIAGNOSTIC_ADDRESS="0x006C" START_ADDRESS="0x1" PR_IDX="" ZDC_NAME="{number}" '
    'ZDC_VERSION="{version}" LOGIN="801129" LOGIN_IND="" DSD_TYPE="1" SESSIONNAME="" FILENAME="">{data}</PARAMETER_DATA>',
    "   </DATA>",
    "  </RESPONSE>",
    " </RESULT>",
    "</MESSAGE>",
)


@dataclass(frozen=True)
class RvcDataset:
    image: bytes
    number: str  # DID F1A0
    version: str  # DID F1A1
    packed: bytes = b""  # as it was in the file

    @property
    def part(self) -> str:
        return self.image[_PART].decode("ascii", "replace").strip(" \x00\xff")

    @property
    def project(self) -> str:
        return self.image[_PROJECT : _PROJECT + 12].decode("ascii", "replace").strip(" \x00\xff")

    @property
    def factory(self) -> bytes:
        return self.image[RVC_DATASET_HEAD : RVC_DATASET_HEAD + RVC_FACTORY_SIZE]


def rvc_unpack(data: bytes) -> bytes:
    """LZSS: a flag byte, high bit first; 1 = two bytes with a 6 bit length and a 10 bit distance."""
    out, i = bytearray(), 0
    while i < len(data):
        flags = data[i]
        i += 1
        for bit in range(8):
            if i >= len(data):
                break
            if not flags & 0x80 >> bit:
                out.append(data[i])
                i += 1
            else:
                if i + 1 >= len(data):
                    raise ValueError(tr("core.rvc_dataset.not_a_dataset"))
                ref = data[i] << 8 | data[i + 1]
                i += 2
                count, dist = ref >> 10, ref & 0x3FF
                if not dist or dist > len(out):
                    raise ValueError(tr("core.rvc_dataset.not_a_dataset"))
                for _ in range(count):
                    out.append(out[-dist])
            if len(out) > RVC_DATASET_SIZE:
                raise ValueError(tr("core.rvc_dataset.not_a_dataset"))
    return bytes(out)


def rvc_pack(raw: bytes) -> bytes:
    """Makes the same choices as the original packer, so an unchanged dataset gives the original bytes."""
    n, p, indexed = len(raw), 0, 0
    out, items, seen = bytearray(), [], {}  # type: bytearray, list[bytes], dict[bytes, list[int]]

    def flush() -> None:
        out.append(sum(0x80 >> k for k, item in enumerate(items) if len(item) == 2))
        out.extend(b"".join(items))
        items.clear()

    while p < n:
        while indexed + 3 <= p:
            seen.setdefault(raw[indexed : indexed + 3], []).append(indexed)
            indexed += 1
        best = dist = 0
        for q in reversed(seen.get(raw[p : p + 3], ())):
            d = p - q
            if d > 1023:
                break
            limit = min(64, d, n - p)
            if limit <= best or raw[q : q + best] != raw[p : p + best]:
                continue
            m = 3
            while m < limit and raw[q + m] == raw[p + m]:
                m += 1
            if m > best:
                best, dist = m, d
            if best == 64:
                break
        best = min(best, 63)
        if best >= 3:
            items.append(bytes((best << 2 | dist >> 8, dist & 0xFF)))
            p += best
        else:
            items.append(raw[p : p + 1])
            p += 1
        if len(items) == 8:
            flush()
    if items:
        flush()
    return bytes(out)


def rvc_dataset_problems(image: bytes, part: str = "") -> list[str]:
    """Everything the camera would object to. With `part` also whether the dataset belongs to that camera."""
    if len(image) != RVC_DATASET_SIZE:
        return [tr("core.rvc_dataset.wrong_size", size=len(image), expected=RVC_DATASET_SIZE)]
    bad = []
    if struct.unpack_from("<I", image, 0x3F0)[0] != zlib.crc32(image[:0x3F0]) ^ 0xFFFFFFFF:
        bad.append(tr("core.rvc_dataset.bad_checksum", area="header"))
    for name, start, end in _CHECKS:
        a, e = RVC_DATASET_HEAD + start, RVC_DATASET_HEAD + end
        if struct.unpack_from("<H", image, e)[0] != rvc_crc16(image[a:e]):
            bad.append(tr("core.rvc_dataset.bad_checksum", area=name))
    if struct.unpack_from("<I", image, 0x14)[0] != _STAMP:
        bad.append(tr("core.rvc_dataset.wrong_layout"))
    own = image[_PART].decode("ascii", "replace").strip(" \x00\xff")
    if part and own[:9] != part.replace(" ", "")[:9]:
        bad.append(tr("core.rvc_dataset.other_camera", part=own or "—", camera=part))
    return bad


def rvc_dataset_file(dataset: RvcDataset) -> bytes:
    data = ",".join(f"0x{b:02X}" for b in rvc_pack(dataset.image))
    text = "\r\n".join(_FILE_LINES).format(
        number=escape(dataset.number, {'"': "&quot;"}), version=escape(dataset.version, {'"': "&quot;"}), data=data
    )
    return (text + "\r\n").encode("utf-8")


def _payload(node: Element) -> bytes:
    text = (node.text or "").strip()
    try:
        if text[:2].lower() == "0x":
            items = [item for item in re.split(r"[\s,;]+", text) if item]
            if not all(re.fullmatch(r"0[xX][0-9A-Fa-f]{1,2}", item) for item in items):
                raise ValueError
            return bytes(int(item, 16) for item in items)
        return bytes.fromhex("".join(text.split()))
    except ValueError as exc:
        raise ValueError(tr("core.rvc_dataset.not_a_dataset")) from exc


def _number(text: str) -> int:
    try:
        return int(text.strip(), 0)
    except ValueError:
        return -1


def rvc_parse_dataset_file(data: bytes) -> RvcDataset:
    """The camera dataset of an ODIS parameterization file. Raises `ValueError` when anything does not fit."""
    import xml.etree.ElementTree as ET  # noqa: PLC0415 - only this one reader needs it

    if len(data) > RVC_DATASET_FILE_MAX:
        raise ValueError(tr("core.rvc_dataset.not_a_dataset"))
    try:
        root = ET.fromstring(data.lstrip(b"\xef\xbb\xbf \t\r\n"))  # noqa: S314 - a local file the user picked
    except ET.ParseError as exc:
        raise ValueError(tr("core.zdc.not_odis_parameterization_xml_file_exc", exc=exc)) from exc
    nodes = [el for el in root.iter() if el.tag.rpartition("}")[2] == "PARAMETER_DATA"]
    if len(nodes) != 1:
        raise ValueError(tr("core.rvc_dataset.one_block", count=len(nodes)))
    node = nodes[0]
    address = (node.get("DIAGNOSTIC_ADDRESS") or "").strip()
    if not re.fullmatch(r"(0[xX])?0*6[cC]", address):
        raise ValueError(tr("core.rvc_dataset.other_module", address=address))
    if _number(node.get("START_ADDRESS") or "") != RVC_DATASET_START:
        raise ValueError(tr("core.rvc_dataset.not_a_dataset"))
    number = (node.get("ZDC_NAME") or "").strip().upper()
    version = (node.get("ZDC_VERSION") or "").strip().upper()
    if not re.fullmatch(r"[0-9A-Z ]{1,11}", number) or not re.fullmatch(r"[0-9A-Z]{4}", version):
        raise ValueError(tr("core.rvc_dataset.no_number"))
    packed = _payload(node)
    dataset = RvcDataset(rvc_unpack(packed), number, version, packed)
    if bad := rvc_dataset_problems(dataset.image):
        raise ValueError(tr("core.rvc_dataset.refused", problems="; ".join(bad)))
    return dataset


def rvc_dataset_info(dataset: RvcDataset) -> dict[str, Any]:
    height, alpha, beta, gamma = struct.unpack_from("<4f", dataset.factory, 0x5C)
    return {
        "number": dataset.number,
        "version": dataset.version,
        "project": dataset.project,
        "part": dataset.part,
        "height_mm": round(height, 1),
        "angles": [round(v, 2) for v in (alpha, beta, gamma)],
        "problems": rvc_dataset_problems(dataset.image),
    }


def rvc_save_dataset(folder: Path, dataset: RvcDataset) -> list[Path]:
    """The ODIS file and the unpacked image. Never overwrites a file."""
    name = re.sub(r"[^0-9A-Za-z]+", "_", f"6C_{dataset.part}_{dataset.number}_{dataset.project}").strip("_")
    folder.mkdir(parents=True, exist_ok=True)
    files = [folder / f"{name}.xml", folder / f"{name}.bin"]
    for path, data in zip(files, (rvc_dataset_file(dataset), dataset.image), strict=True):
        with path.open("xb") as f:
            f.write(data)
    return files
