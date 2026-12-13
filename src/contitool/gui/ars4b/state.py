"""Separate observed 2Q0 data from pending form edits and persistent choices."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from contitool.core.ars4b import ARS4B_DEFAULT_SWAP_GROUPS


@dataclass(slots=True, repr=False)
class RadarSession:
    """Results and files that belong exclusively to the current radar."""

    passport: dict[str, Any] = field(default_factory=dict)
    status: dict[str, Any] = field(default_factory=dict)
    keys: dict[str, Any] = field(default_factory=dict)
    dtcs: list[dict[str, Any]] | None = None
    gate_error: str | None = None
    last_mem_report: dict[str, Any] = field(default_factory=dict)
    last_flash_report: dict[str, Any] = field(default_factory=dict)
    last_app_report: dict[str, Any] = field(default_factory=dict)

    app_image_path: Path | None = None
    driver_image_path: Path | None = None
    check_payload_path: Path | None = None
    patch_source_path: Path | None = None
    patched_image_path: Path | None = None
    patch_report: dict[str, Any] | None = None
    file_inspect_cache: tuple[str, int, int, dict[str, Any]] | None = None
    show_patch_sites: bool = False

    def report_files(self) -> dict[str, Path]:
        """Only offer the saved file referenced by the latest memory report."""
        name = self.last_mem_report.get("file")
        if not name:
            return {}
        path = Path(str(name))
        return {f"loaded/{path.name}": path} if path.is_file() else {}


@dataclass(slots=True, repr=False)
class RadarDraft:
    """Uncommitted form values reset when the current session ends."""

    cur_ika: str | None = None
    new_ika: str = ""
    new_gfa: str | None = None
    write_reset: bool = True

    region: str = "app"
    addr: str = ""
    len: str = ""
    read_via_vfbl: bool = False


@dataclass(slots=True, repr=False)
class RadarOptions:
    """User preferences kept across radar sessions."""

    cp_off: bool = True
    suppress_cp_errors: bool = False
    swap_keep: bool = False
    swap_groups: list[int] = field(default_factory=lambda: list(ARS4B_DEFAULT_SWAP_GROUPS))
    swap_level: int = 3
    bypass_self_check: bool = True
    with_dflash: bool = True
