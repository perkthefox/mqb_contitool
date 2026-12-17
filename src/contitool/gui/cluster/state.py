"""Cluster documents and form state, independent of Qt."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass(slots=True, repr=False)
class ClusterDocument:
    """One open cluster and its file history. A new document never inherits edits."""

    is_open: bool = False
    source: str = ""
    via_gateway: bool = False
    gateway_bridge: bool = False
    gateway_channel: int = 0
    folder: Path | None = None
    files: dict[str, Path] = field(default_factory=dict)
    ident_items: list[dict[str, str]] = field(default_factory=list)
    dflash_info: dict[str, Any] | None = None
    extra_info: dict[str, Any] | None = None
    extra_raw: bytes | None = None
    idauth_info: dict[str, Any] | None = None

    orig_dflash_path: Path | None = None
    orig_dflash_bytes: bytes | None = None
    working_dflash_path: Path | None = None
    working_dflash_bytes: bytes | None = None
    orig_cflash_path: Path | None = None
    orig_cflash_bytes: bytes | None = None
    working_cflash_path: Path | None = None
    cflash_bytes: bytes | None = None
    cflash_dirty: bool = False
    cflash_boot_info: dict[str, Any] | None = None
    cflash_boot_err: str | None = None
    cflash_speaker_info: dict[str, Any] | None = None
    cflash_speaker_err: str | None = None
    fbl_key_file: Path | None = None

    can_status_msg: str = ""
    can_status_tone: str = "muted"
    last_dtcs: list[dict[str, Any]] | None = None

    recovery_sw_profile: str | None = None

    @classmethod
    def from_files(
        cls,
        previous: ClusterDocument,
        detected: dict[str, Path],
        *,
        folder: Path | None,
        source: str,
        via_gateway: bool | None,
        gateway_bridge: bool | None,
        gateway_channel: int | None,
    ) -> ClusterDocument:
        """Only a continuing CAN session may inherit a route and identification."""
        current = cls(
            is_open=True,
            source=source,
            folder=folder or next((path.parent for path in detected.values()), None),
            files=dict(detected),
            can_status_msg=previous.can_status_msg,
            can_status_tone=previous.can_status_tone,
            last_dtcs=previous.last_dtcs,
        )
        if source == "can":
            current.via_gateway = previous.via_gateway
            current.gateway_bridge = previous.gateway_bridge
            current.gateway_channel = previous.gateway_channel
            current.ident_items = previous.ident_items
            current.idauth_info = previous.idauth_info
            current.recovery_sw_profile = previous.recovery_sw_profile
        if via_gateway is not None:
            current.via_gateway = bool(via_gateway)
        if gateway_bridge is not None:
            current.gateway_bridge = bool(gateway_bridge)
        if gateway_channel is not None:
            current.gateway_channel = int(gateway_channel)
        return current

    @property
    def is_dflash_modified(self) -> bool:
        return (
            self.orig_dflash_bytes is not None
            and self.working_dflash_bytes is not None
            and self.working_dflash_bytes != self.orig_dflash_bytes
        )

    @property
    def is_cflash_modified(self) -> bool:
        return (
            self.orig_cflash_bytes is not None
            and self.cflash_bytes is not None
            and self.cflash_bytes != self.orig_cflash_bytes
        )

    def report_files(self, *, include_code_edits: bool) -> dict[str, Path]:
        """List available report files. The user chooses what to include in the dialog."""
        originals = {"dflash": self.orig_dflash_path}
        if include_code_edits:
            originals["cflash"] = self.orig_cflash_path
        result: dict[str, Path] = {}
        for path in originals.values():
            if path is not None and path.is_file():
                result[f"loaded/{path.name}"] = path
        for kind, path in self.files.items():
            if originals.get(kind) is None and path is not None and path.is_file():
                result[f"loaded/{path.name}"] = path
        data = self.working_dflash_path
        if self.is_dflash_modified and data is not None and data.is_file():
            result[f"edited/{data.name}"] = data
        code = self.working_cflash_path
        if include_code_edits and self.is_cflash_modified and code is not None and code.is_file():
            result[f"edited/{code.name}"] = code
        return result


@dataclass(slots=True, repr=False)
class TransferState:
    """Files selected for the two sides of the comparison."""

    donor_path: Path | None = None
    donor_dflash: bytes | None = None
    donor_cflash: bytes | None = None
    donor_passport: dict[str, Any] | None = None
    recipient_path: Path | None = None
    recipient_dflash: bytes | None = None
    recipient_cflash: bytes | None = None
    swap_ab: bool = False


@dataclass(slots=True, repr=False)
class ClusterOptions:
    """Read and transfer choices kept when another cluster is opened."""

    stream: bool = False
    uflash: bool = False
    bflash: bool = False
    cflash: bool = False
    wake_seconds: float = 4.0

    transfer_immo: bool = True
    transfer_keys: bool = True
    transfer_odo: bool = True
    transfer_cp: bool = False
