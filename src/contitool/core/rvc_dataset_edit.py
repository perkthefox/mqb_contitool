"""Editing a `6C` rear view camera dataset by field. Only fields whose use in the firmware is known are offered."""

from __future__ import annotations

import math
import re
import struct
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from contitool.core import rvc_dataset_blocks as blocks
from contitool.core.rvc_dataset import RvcDataset, rvc_dataset_problems
from contitool.i18n import tr

RVC_EDIT_GROUPS = ("mounting", "display", "parking", "steering", "electrical", "calibration")
_MOUNTING = (
    "camera_height_mm", "camera_alpha_beta_gamma_deg", "camera_behind_rear_axle_mm", "camera_sideways_mm",
    "rear_overhang_mm", "wheelbase_mm", "car_width_mm", "max_wheel_angle_for_lines_deg",
)
# Identity, limits of the coding check and values that follow from others.
_LOCKED = re.compile(r"software_version|part_number|layout_stamp|dataset_id|coding_plausibility|camera_height_part|^(nominal_)?camera_")
_ELECTRICAL = re.compile(r"line(_|$)|supply|voltage")
_LIMITS = {"b": (-128, 127), "B": (0, 255), "h": (-32768, 32767), "H": (0, 65535), "i": (-(2**31), 2**31 - 1), "I": (0, 2**32 - 1)}


@dataclass(frozen=True)
class RvcField:
    key: str  # "header.name" or "car.name"
    group: str
    kind: str  # struct type
    values: tuple[float, ...]

    @property
    def label(self) -> str:
        return self.key.partition(".")[2].replace("_", " ")

    @property
    def text(self) -> str:
        return ", ".join(_number_text(v) for v in self.values)

    def parse(self, text: str) -> tuple[float, ...]:
        """The values of an edited cell. Raises `ValueError` when they do not fit."""
        items = [item for item in re.split(r"[\s,;]+", text.strip()) if item]
        if len(items) != len(self.values):
            raise ValueError(tr("core.rvc_dataset.needs_values", field=self.label, count=len(self.values)))
        try:
            values = tuple(float(item) if self.kind == "f" else int(item) for item in items)
        except ValueError as exc:
            raise ValueError(tr("core.rvc_dataset.not_a_number", field=self.label)) from exc
        if self.kind == "f":
            if not all(math.isfinite(v) and abs(v) < 1e6 for v in values):
                raise ValueError(tr("core.rvc_dataset.not_a_number", field=self.label))
        else:
            low, high = _LIMITS[self.kind]
            if not all(low <= v <= high for v in values):
                raise ValueError(tr("core.rvc_dataset.out_of_range", field=self.label, low=low, high=high))
        return values


def _number_text(value: float) -> str:
    if isinstance(value, int):
        return str(value)
    for digits in range(1, 10):  # shortest text that gives the same 32 bit number
        text = f"{value:.{digits}g}"
        if struct.pack("<f", float(text)) == struct.pack("<f", value):
            return f"{float(text):.6f}".rstrip("0").rstrip(".") if 1e-4 <= abs(value) < 1e6 else text
    return repr(value)


def _group(table: str, name: str) -> str:
    if name in _MOUNTING:
        return "mounting"
    if _LOCKED.search(name) and not (table == "header" and name.startswith("camera_")):
        return ""
    if table == "car":
        return "calibration" if name.startswith("calibration_") else ""
    if name.startswith("park_"):
        return "parking"
    if name.startswith("steering_"):
        return "steering"
    return "electrical" if _ELECTRICAL.search(name) else "display"


def rvc_dataset_fields(image: bytes) -> list[RvcField]:
    out = []
    for table, base, fields in (("car", blocks.HEAD, blocks.CAR), ("header", 0, blocks.HEADER)):
        values = blocks.struct_read(image, base, fields)
        for _offset, kind, count, name, status in fields:
            group = _group(table, name)
            if status == blocks.K and group and kind in (*_LIMITS, "f"):
                value = values[name]
                out.append(RvcField(f"{table}.{name}", group, kind, tuple(value) if count > 1 else (value,)))
    return sorted(out, key=lambda f: (_MOUNTING.index(f.key[4:]) if f.group == "mounting" else 99))


def rvc_edit_dataset(
    dataset: RvcDataset,
    changes: dict[str, tuple[float, ...]],
    *,
    number: str = "",
    version: str = "",
    project: str = "",
    move_lines: bool = True,
    pictures: Path | None = None,
) -> tuple[RvcDataset, list[str]]:
    """The dataset with other field values, every checksum made again, and notes on what changed besides them."""
    number, version = (number or dataset.number).strip().upper(), (version or dataset.version).strip().upper()
    project = project or dataset.project
    if not re.fullmatch(r"[0-9A-Z]{1,11}", number) or not re.fullmatch(r"[0-9A-Z]{4}", version):
        raise ValueError(tr("core.rvc_dataset.no_number"))
    if not re.fullmatch(r"[0-9A-Za-z_ .-]{12}", project.ljust(12)):
        raise ValueError(tr("core.rvc_dataset.bad_project"))
    allowed = {field.key: field for field in rvc_dataset_fields(dataset.image)}
    if unknown := set(changes) - set(allowed):
        raise ValueError(f"not editable: {sorted(unknown)}")
    parts: list[dict[str, Any]] = blocks.to_json(dataset.image)
    if blocks.from_json(parts) != dataset.image:  # never save what this program does not fully understand
        raise ValueError(tr("core.rvc_dataset.cannot_rebuild"))
    blocks.NOTES.clear()
    for part in parts:
        if part["kind"] in ("car", "header"):
            for key, values in changes.items():
                table, _, name = key.partition(".")
                if table == part["kind"]:
                    part["fields"][name] = list(values) if len(values) > 1 else values[0]
        elif part["kind"] == "project_code" and project != dataset.project:
            part["code"] = project.ljust(12)
        elif pictures is not None and "shape" in part and (png := pictures / f"{part['offset']}.png").is_file():
            if blocks.picture_from_png(part, png):
                blocks.NOTES.append(f"picture {png.name} changed")
    image = blocks.from_json(parts)
    if move_lines and any(key.partition(".")[2] in _MOUNTING[:5] for key in changes):
        blocks.move_lines(dataset.image, image, parts)
        image = blocks.from_json(parts)
    if bad := [*rvc_dataset_problems(image), *blocks.problems(image)]:
        raise ValueError(tr("core.rvc_dataset.refused", problems="; ".join(bad)))
    return replace(dataset, image=image, number=number, version=version, packed=b""), list(blocks.NOTES)


def rvc_export_pictures(dataset: RvcDataset, folder: Path) -> int:
    """Every stored picture as PNG, named by its offset. Never overwrites a file."""
    shapes = [part for part in blocks.to_json(dataset.image) if "shape" in part]
    folder.mkdir(parents=True, exist_ok=True)
    if any((folder / f"{part['offset']}.png").exists() for part in shapes):
        raise FileExistsError(tr("core.rvc_dataset.pictures_exist", folder=folder))
    return sum(bool(blocks.png_write(folder / f"{part['offset']}.png", part)) for part in shapes)
