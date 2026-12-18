"""Shared safeguards for local cluster documents, independent of Qt and CAN."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from contitool.i18n import tr


def require_separate_output(output: Path, *sources: Path | None) -> None:
    """Protect inputs even when the file chooser returns a link or an alias."""
    dest = output.resolve()
    for source in sources:
        if source is None:
            continue
        if dest == source.resolve() or (output.exists() and source.exists() and output.samefile(source)):
            raise ValueError(tr("common.cluster_output_conflict"))


def read_immo_passport(path: Path) -> dict[str, Any]:
    """Reject malformed files before replacing the current selection. Keep legacy v1 support."""
    error = tr("ui.cluster.transfer.file_path_name_not_contitool_immo_passport", path_name=path.name)
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except (ValueError, RecursionError) as exc:
        raise ValueError(error) from exc
    if not isinstance(data, dict) or data.get("schema") not in (
        None, "contitool.immo_passport.v1", "contitool.kombi.immo_passport.v1", "contitool.fpke.immo_passport.v1"
    ):
        raise ValueError(error)
    immo = data.get("immo")
    if not immo or not isinstance(immo, dict) or not isinstance(immo.get("keys"), list):
        raise ValueError(error)
    counts = immo.get("counts")
    flags = immo.get("mode_and_flags")
    if not isinstance(counts, dict) or not isinstance(flags, dict) or "immo_mode" not in flags:
        raise ValueError(error)
    learned, allowed = counts.get("learned_keys"), counts.get("allowed_keys")
    if (
        type(learned) is not int or type(allowed) is not int
        or not 0 <= learned <= 15
        or not 0 <= allowed <= 255
        or len(immo["keys"]) > 8
    ):
        raise ValueError(error)
    for section, names in (
        (data, ("record_sources", "cluster_metadata", "component_protection_separate")),
        (immo, ("s0_s1", "key_queue_0x6a", "mac_fields")),
    ):
        if any(section.get(name) is not None and not isinstance(section[name], dict) for name in names):
            raise ValueError(error)
    meta = data.get("cluster_metadata") or {}
    cp = data.get("component_protection_separate") or {}
    # These values are sliced, formatted and joined before a document is displayed.
    # Never install a partially decoded selection that would fail during rendering.
    for section, names in (
        (data, ("platform", "dflash_sha256", "cflash_sha256")),
        (meta, ("part_number", "vin", "sw_version_eel", "coding_hex")),
        (immo, ("cs", "kc", "vin", "mac4", "vdo_cs_plus", "crc32_a_le", "crc32_b_le", "power_class_hex")),
        (cp, ("ika_cp3",)),
        (flags, ("partners_mask_hex",)),
    ):
        if any(section.get(name) is not None and not isinstance(section[name], str) for name in names):
            raise ValueError(error)
    if any(key is not None and not isinstance(key, str) for key in immo["keys"]):
        raise ValueError(error)
    if any(val is not None and type(val) is not int for val in (meta.get("odometer_km"), flags["immo_mode"])):
        raise ValueError(error)
    partners = immo.get("partners") or []
    codes = flags.get("adapted_partner_codes") or []
    if (
        not isinstance(codes, list) or not all(isinstance(code, str) for code in codes)
        or not isinstance(partners, list) or not all(isinstance(partner, dict) for partner in partners)
    ):
        raise ValueError(error)
    return data
