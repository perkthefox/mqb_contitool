"""Offline part of the `6C` rear view camera (`5Q0 980 556`, SW `0231`): calibration block and picture geometry.

The camera keeps its calibration in two banks of external flash and uses the valid one with the higher number.
Alpha, beta and gamma are deviations from the nominal mounting in degrees, as in DID `0x1500`.
Addresses belong to one firmware and live in `RvcProfile`; the block layout and the picture maths are common code.
"""

from __future__ import annotations

import bisect
import dataclasses
import hashlib
import math
import struct
from collections.abc import Sequence
from typing import Any

from contitool.i18n import tr

RVC_FLASH = 0x800000
RVC_BANK_SIZE = 500  # 498 bytes + CRC
RVC_SECTOR = 0x1000
RVC_FACTORY_SIZE = 0x1E2
RVC_PROJECT_SIZE = 14
RVC_LENS_SIZE = 7200  # 900 pairs of float32: distorted and ideal radius in mm
RVC_MAX_ANGLE = 5.0  # the camera's own calibration refuses more (error 0x50)
RVC_CALIBRATED_STATE = 5
RVC_DTC_NOT_CALIBRATED = 0xA01000  # B201000

# (start, end) of every checksummed part, its CRC follows at `end`. The one over the whole block is last.
_CHECKSUMS = ((0x00, 0x16), (0x18, 0x7C), (0x8C, 0xDC), (0x100, 0x150), (0x152, 0x1A2), (0x1A4, 0x1B0), (0, 0x1F2))
_PROJECT = slice(0x1A4, 0x1B0)

RVC_DUMP_PARTS = ("5Q0980556", "5Q0980566")  # rear view cameras
AREAVIEW_PARTS = ("5Q0907556",)  # 360 degree camera: same address and bus, but another unit. Identified only.


@dataclasses.dataclass(frozen=True)
class RvcProfile:
    """What differs between firmware versions. Take the values from that firmware, never from a similar one."""

    part_prefix: str
    sw: str
    # RAM the operations write to, so `code_sha256` has to cover the code that uses it.
    status_ram: int  # state, progress, restarts, flags, error (DID 0x1A14)
    hold_request: int  # the picture chip uses the same flash and has to be stopped first
    hold_keep: int
    hold_busy: int
    hold_mode: int
    status_eeprom: tuple[int, int]
    session_key: int  # key = seed + this, session 0x4F
    banks: tuple[int, int]
    project_addr: int
    lens_addr: int
    code_ranges: tuple[tuple[int, int], ...]  # (address, size) of the code and tables with the addresses above
    code_sha256: str
    writable: bool  # False until a backup of a real camera with this firmware has been checked

    def matches(self, part: str, sw: str) -> bool:
        return part.replace(" ", "").startswith(self.part_prefix) and sw.strip() == self.sw

    def code_ok(self, code: bytes) -> bool:
        return hashlib.sha256(code).hexdigest() == self.code_sha256


RVC_PROFILES = (
    RvcProfile(
        part_prefix="5Q0980556",
        sw="0231",
        status_ram=0x10000DFF,
        hold_request=0x100055C8,
        hold_keep=0x100055CD,
        hold_busy=0x100055CE,
        hold_mode=0x100055CF,
        status_eeprom=(0x70019B, 0x7003DB),
        session_key=0x0001D6C6,
        banks=(0x841000, 0x842000),
        project_addr=0x82FFF0,
        lens_addr=0x8C3484,
        code_ranges=((0x40028D70, 0x100), (0x4002F6E8, 0x140), (0x4002FD40, 0x60), (0x40046DDC, 0x3C0)),
        code_sha256="a09e4d683df4d54c39104a4dac6e8dacd68ccf6f3a74b5acd8cedef2230bcadc",
        writable=True,
    ),
)


def rvc_find_profile(part: str, sw: str) -> RvcProfile | None:
    return next((p for p in RVC_PROFILES if p.matches(part, sw)), None)


def rvc_supported() -> str:
    return ", ".join(f"{p.part_prefix} SW {p.sw}" for p in RVC_PROFILES)


def is_areaview(part: str) -> bool:
    return part.replace(" ", "").upper().startswith(AREAVIEW_PARTS)


def rvc_can_dump(part: str) -> bool:
    return part.replace(" ", "").startswith(RVC_DUMP_PARTS)


# Median of calibrated cars. A starting point, not a calibration: cars of one model differ by several degrees.
# No Golf: the only two known were retrofitted with a Passat dataset, and the angles count from its mounting.
RVC_TYPICAL_ANGLES: dict[str, tuple[float, float, float]] = {
    "arteon": (-0.22, 1.27, -0.16),
    "kodiaq": (2.33, -0.48, 0.18),
    "passat": (1.64, 0.76, 0.38),
    "superb": (0.56, -0.88, -0.19),
    "tiguan": (-1.19, -1.84, -0.87),
}
RVC_TYPICAL_CARS = {"arteon": 2, "kodiaq": 5, "passat": 13, "superb": 5, "tiguan": 2}

Vector = tuple[float, float, float]
Matrix = tuple[Vector, Vector, Vector]


class RvcRefused(RuntimeError):
    """The operation would be wrong for this camera, so nothing was written."""


def rvc_crc16(data: bytes) -> int:
    crc = 0xFFFF
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ 0x8408 if crc & 1 else crc >> 1
    return crc


# ── Calibration block ──
def rvc_bank_ok(bank: bytes) -> bool:
    if len(bank) != RVC_BANK_SIZE or bank[0] == 0xFF:
        return False

    def fits(start: int, end: int, data: bytes = bank) -> bool:
        return rvc_crc16(data[start:end]) == struct.unpack_from("<H", bank, end)[0]

    header, *parts = _CHECKSUMS
    # The camera raises the number after it has made the header checksum. Factory blocks have it for the final number.
    before = bytes(((bank[0] - 1) & 0xFF,)) + bank[1:]
    # A failed calibration leaves the dataset name and its checksum blank.
    blank = bank[_PROJECT.start : _PROJECT.stop + 2] == b"\xff" * RVC_PROJECT_SIZE
    return (fits(*header) or fits(*header, before)) and all(
        fits(s, e) or (blank and s == _PROJECT.start) for s, e in parts
    )


def rvc_bank_project(bank: bytes) -> str:
    name = bank[_PROJECT]
    return "—" if name == b"\xff" * len(name) else name.decode("ascii", "replace")


def rvc_bank_calibrated(bank: bytes) -> bool:
    return rvc_bank_ok(bank) and bank[3] == 0 and bank[_PROJECT] not in (b"CALIB_INCOMP", b"\xff" * 12)


def rvc_support_info(ident: list[dict[str, str]]) -> dict[str, Any]:
    """Memory addresses are known per firmware only. Area View also has address 6C, but is another unit."""
    vals = {item.get("did"): str(item.get("value") or "").replace(" ", "") for item in ident}
    part, sw = vals.get("F187", ""), vals.get("F189", "")
    if is_areaview(part):
        return {"verified": False, "warning": tr("can.rvc.areaview"), "tone": "info", "ident_only": True}
    if rvc_find_profile(part, sw):
        return {"verified": True, "warning": tr("can.rvc.untested"), "tone": "warn"}
    return {"verified": False, "warning": tr("can.rvc.other_unit", part=part or "—", sw=sw or "—", supported=rvc_supported()), "tone": "warn"}


def rvc_bank_info(bank: bytes) -> dict[str, Any]:
    if not rvc_bank_ok(bank):
        return {"valid": False, "calibrated": False}
    alpha, beta, gamma = struct.unpack_from("<3f", bank, 0x54)
    return {
        "valid": True,
        "calibrated": rvc_bank_calibrated(bank),
        "number": bank[0],
        "state": bank[3],
        "error": bank[4],
        "dataset": rvc_bank_project(bank),
        "alpha": round(alpha, 3),
        "beta": round(beta, 3),
        "gamma": round(gamma, 3),
    }


def rvc_seal_bank(block: bytes, number: int) -> bytes:
    """Give the block its bank number and all checksums."""
    out = bytearray(block)
    out[0] = number
    for start, end in _CHECKSUMS:
        struct.pack_into("<H", out, end, rvc_crc16(out[start:end]))
    if not rvc_bank_ok(bytes(out)):
        raise ValueError("invalid camera calibration block")
    return bytes(out)


def rvc_active_bank(banks: Sequence[bytes]) -> int:
    """Index of the bank the camera uses."""
    good = [i for i in (0, 1) if rvc_bank_ok(banks[i])]
    if not good:
        raise RvcRefused(tr("core.rvc.no_valid_bank"))
    if len(good) == 1:
        return good[0]
    if max(banks[0][0], banks[1][0]) >= 0xFD:  # the camera's wrap-around rule is not covered here
        raise RvcRefused(tr("core.rvc.bank_number_wrap"))
    return 1 if banks[1][0] > banks[0][0] else 0


def rvc_parse_project(raw: bytes) -> bytes:
    if len(raw) != RVC_PROJECT_SIZE or rvc_crc16(raw[:12]) != struct.unpack_from("<H", raw, 12)[0]:
        raise RvcRefused(tr("core.rvc.dataset_data_invalid"))
    return raw[:12]


def rvc_check_restore(block: bytes, project: bytes) -> None:
    """A saved bank fits only a camera with the same dataset."""
    if not rvc_bank_calibrated(block):
        raise RvcRefused(tr("core.rvc.not_a_finished_calibration"))
    if block[_PROJECT] != project:
        raise RvcRefused(
            tr(
                "core.rvc.other_dataset",
                file_dataset=rvc_bank_project(block),
                camera_dataset=project.decode("ascii", "replace"),
            )
        )


# ── Geometry ──
def _dot(a: Sequence[float], b: Sequence[float]) -> float:
    return math.fsum(x * y for x, y in zip(a, b, strict=True))


def _unit(v: Vector) -> Vector:
    n = math.sqrt(_dot(v, v))
    return (v[0] / n, v[1] / n, v[2] / n)


def _mul(a: Matrix, b: Matrix) -> Matrix:
    cols = tuple(zip(*b, strict=True))
    return tuple(tuple(_dot(row, col) for col in cols) for row in a)  # type: ignore[return-value]


def _rotation(alpha: float, beta: float, gamma: float) -> Matrix:
    ta, tb, tg = (math.tan(math.radians(v)) for v in (alpha, -beta, gamma))
    z = _unit((tb, ta, 1.0))
    x = _unit((1.0, tg, -(z[0] + tg * z[1]) / z[2]))
    y = (z[1] * x[2] - z[2] * x[1], z[2] * x[0] - z[0] * x[2], z[0] * x[1] - z[1] * x[0])
    return (x, y, z)


@dataclasses.dataclass(frozen=True)
class RvcCamera:
    """Nominal mounting and lens of one camera, from its factory block and lens curve."""

    width: int
    pitch: tuple[float, float]
    centre: tuple[float, float]
    scale_x: float
    focal: float
    position: Vector
    angles: Vector
    distorted: tuple[float, ...]
    ideal: tuple[float, ...]
    ground: tuple[Vector, ...]

    @property
    def nominal_height(self) -> float:
        return -self.position[1]

    @classmethod
    def parse(cls, factory: bytes, lens: bytes) -> RvcCamera:
        if (
            len(factory) != RVC_FACTORY_SIZE
            or len(lens) != RVC_LENS_SIZE
            or rvc_crc16(factory[:0x1E0]) != struct.unpack_from("<H", factory, 0x1E0)[0]
        ):
            raise RvcRefused(tr("core.rvc.dataset_data_invalid"))
        width, _height, pitch_x, pitch_y, cx, cy, scale_x, focal = struct.unpack_from("<2H6f", factory, 0x70)
        t = struct.unpack_from("<3f", factory, 0x160)
        r = struct.unpack_from("<9f", factory, 0x16C)
        curve = struct.unpack("<1800f", lens)
        ideal = curve[1::2]
        if any(b < a for a, b in zip(ideal, ideal[1:], strict=False)) or not all(map(math.isfinite, curve)):
            raise RvcRefused(tr("core.rvc.dataset_data_invalid"))
        count, x, z = struct.unpack_from("<3H", factory, 0x132)
        if not 4 <= count <= 32:
            raise RvcRefused(tr("core.rvc.dataset_data_invalid"))
        dx = struct.unpack_from(f"<{count}b", factory, 0x19F)
        dz = struct.unpack_from(f"<{count}b", factory, 0x1BF)
        ground = [(float(x), 0.0, float(z))]
        for i in range(1, count):
            x, z = x + 100 * dx[i], z + 100 * dz[i]
            ground.append((float(x), 0.0, float(z)))
        return cls(
            width=width,
            pitch=(pitch_x, pitch_y),
            centre=(cx, cy),
            scale_x=scale_x,
            focal=focal,
            position=tuple(-_dot(r[i::3], t) for i in range(3)),  # type: ignore[arg-type]
            angles=(
                math.degrees(math.atan2(r[7], r[8])),
                -math.degrees(math.atan2(r[6], r[8])),
                math.degrees(math.atan2(r[1], r[0])),
            ),
            distorted=curve[0::2],
            ideal=ideal,
            ground=tuple(ground),
        )

    def _distort(self, radius: float) -> float:
        i = bisect.bisect_right(self.ideal, radius)
        if i == 0:
            return self.distorted[0]
        if i == len(self.ideal):
            return self.distorted[-1]
        a, b = self.ideal[i - 1], self.ideal[i]
        return self.distorted[i - 1] + (self.distorted[i] - self.distorted[i - 1]) * (radius - a) / (b - a)

    def project(self, rotation: Matrix, position: Vector) -> list[tuple[float, float]]:
        """Ground points in centred, mirrored picture coordinates."""
        out = []
        for point in self.ground:
            d = tuple(p - q for p, q in zip(point, position, strict=True))
            px, py, pz = (_dot(row, d) for row in rotation)
            u, v = self.focal * px / pz, self.focal * py / pz
            radius = math.hypot(u, v)
            k = self._distort(radius) / radius if radius > 1e-8 else 1.0
            x = self.width - (u * k * self.scale_x / self.pitch[0] + self.centre[0]) - 1
            y = v * k / self.pitch[1] + self.centre[1]
            out.append((2 * x + 42 - 682, 2 * y + 6 - 494))
        return out


def _least_squares(rows: list[list[float]], rhs: list[float]) -> list[float]:
    """Modified Gram-Schmidt on scaled columns."""
    n = len(rows[0])
    cols = [[row[i] for row in rows] for i in range(n)]
    scale = [math.sqrt(_dot(c, c)) for c in cols]
    q = [[v / s for v in c] for c, s in zip(cols, scale, strict=True)] + [list(rhs)]
    r = [[0.0] * (n + 1) for _ in range(n)]
    for i in range(n):
        norm = math.sqrt(_dot(q[i], q[i]))
        if norm < 1e-10:
            raise ValueError("ground points do not define the picture correction")
        q[i] = [v / norm for v in q[i]]
        r[i][i] = norm
        for j in range(i + 1, n + 1):
            r[i][j] = _dot(q[i], q[j])
            q[j] = [a - r[i][j] * b for a, b in zip(q[j], q[i], strict=True)]
    x = [0.0] * n
    for i in reversed(range(n)):
        x[i] = (r[i][n] - math.fsum(r[i][j] * x[j] for j in range(i + 1, n))) / r[i][i]
    return [v / s for v, s in zip(x, scale, strict=True)]


def _fit(src: list[tuple[float, float]], dst: list[tuple[float, float]]) -> Matrix:
    mx, my = (math.fsum(p[i] for p in src) / len(src) for i in (0, 1))
    rows, rhs = [], []
    for (x, y), (u, v) in zip(src, dst, strict=True):
        x, y, u, v = x - mx, y - my, u - mx, v - my
        rows += [[0, 0, 0, -x, -y, -1, x * v, y * v], [x, y, 1, 0, 0, 0, -x * u, -y * u]]
        rhs += [-v, u]
    a = _least_squares(rows, rhs)
    h: Matrix = ((a[0], a[1], a[2]), (a[3], a[4], a[5]), (a[6], a[7], 1.0))
    return _mul(_mul(((1, 0, mx), (0, 1, my), (0, 0, 1)), h), ((1, 0, -mx), (0, 1, -my), (0, 0, 1)))


def _round(v: float) -> int:
    return math.floor(v + 0.5)


def _pack_row(row: Vector, last: Vector) -> tuple[bytes, int]:
    peak = max(_round(abs(v) * 1024) for v in (row[0], row[1], last[2]))
    for limit, shift, code in (
        (8, 8, 0x20), (16, 7, 0x10), (32, 6, 0), (64, 5, 1), (128, 4, 2), (256, 3, 3), (512, 2, 4), (1024, 1, 5),
        (1 << 30, 0, 6),
    ):  # fmt: skip
        if peak < limit:
            break
    k = 1024 * 2**shift
    values = (
        _round(row[0] * k), _round(row[1] * k), _round(row[2] * k * 8),
        _round(last[0] * 65536), _round(last[1] * 65536), _round(last[2] * k * 8),
    )  # fmt: skip
    if any(not -32768 <= values[i] <= 32767 for i in (0, 1, 3, 4, 5)):
        raise ValueError("picture correction does not fit its 16 bit format")
    return struct.pack("<2hi3h", *values), code


def rvc_picture_set(camera: RvcCamera, alpha: float, beta: float, gamma: float, height: float | None = None) -> bytes:
    """The 80 bytes with which the picture chip corrects the picture for these angles."""
    px, py, pz = camera.position
    position = (px, py if height is None else -height, pz)
    a, b, g = camera.angles
    h = _fit(
        camera.project(_rotation(a, b, g), position),
        camera.project(_rotation(a + alpha, b + beta, g + gamma), position),
    )
    row1, code1 = _pack_row(h[0], h[2])
    row2, code2 = _pack_row(h[1], h[2])
    out = (
        bytes.fromhex("55FF4800B63D") + row1 + row2
        + struct.pack("<8H", 256, 0, 0, 256, 0, 0, 682, 494)
        + struct.pack("<12H", 44800, 0, 44800, 0, 44800, 3200, 32000, 0, 32000, 0, 32000, 3200)
        + struct.pack("<2H", code1, code2) + bytes.fromhex("AAFF")
    )  # fmt: skip
    assert len(out) == 80
    return out


def rvc_check_angles(alpha: float, beta: float, gamma: float, height: float | None = None) -> None:
    if not all(math.isfinite(v) and abs(v) <= RVC_MAX_ANGLE for v in (alpha, beta, gamma)):
        raise RvcRefused(tr("core.rvc.angle_too_large", limit=f"{RVC_MAX_ANGLE:.0f}"))
    if height is not None and not 300 <= height <= 2000:
        raise RvcRefused(tr("core.rvc.height_out_of_range"))


def rvc_block_from_angles(
    old: bytes, camera: RvcCamera, project: bytes, angles: tuple[float, float, float], height: float | None = None
) -> bytes:
    """Calibration block for the given angles. `rvc_seal_bank` adds number and checksums."""
    rvc_check_angles(*angles, height)
    out = bytearray(old)
    out[3] = out[4] = 0  # finished, no error
    struct.pack_into("<3h", out, 0x4C, *(round(v * 100) for v in angles))
    struct.pack_into("<6f", out, 0x54, *angles, 0.0, 0.0, 0.0)
    out[0x8C:0xDC] = rvc_picture_set(camera, *angles, height)
    out[_PROJECT] = project
    return bytes(out)
