"""File pickers, cached inspection and local input checks."""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING, Any

from PySide6.QtWidgets import QFileDialog, QMessageBox

from contitool.core.ars4b import (
    ARS4B_DB30_CHECK_PAYLOAD,
    ARS4B_DB30_STREAM,
    extract_ars4b_odx_app_image,
    extract_ars4b_odx_db51_block,
    inspect_app_patch,
    is_ars4b_engineering_x_sw,
    is_ars4b_odx_or_frf_bytes,
    parse_descriptor,
)
from contitool.i18n import tr

if TYPE_CHECKING:
    from contitool.gui.screens.ars4b import Ars4bScreen


def inspect_file_cached(screen: Ars4bScreen, path: Path) -> dict[str, Any] | None:
    try:
        stat = path.stat()
        cache = screen.session.file_inspect_cache
        key = (str(path), int(stat.st_mtime_ns), int(stat.st_size))
        if cache is not None and cache[:3] == key:
            return cache[3]
        raw = path.read_bytes()
        head = raw[:64].lstrip(b"\xef\xbb\xbf \t\r\n")
        if (
            path.suffix.lower() in (".odx", ".odx-f", ".frf")
            or raw[:4] == b"PK\x03\x04"
            or head.startswith((b"<?xml", b"<ODX"))
        ):
            unpacked = extract_ars4b_odx_app_image(raw)
            db51 = extract_ars4b_odx_db51_block(raw)
            app_bytes = unpacked["app_image"]
            sw_tag = str((db51 or {}).get("sw_version") or "").strip()
            src_kind = f"ODX / FRF · {sw_tag}" if sw_tag else "ODX / FRF"
        else:
            app_bytes = raw
            src_kind = "RAW .bin"
        desc = parse_descriptor(app_bytes)
        if not desc.valid:
            return None
        insp = dict(inspect_app_patch(app_bytes))
        insp["source_kind"] = src_kind
        insp["descriptor_length"] = desc.length
        screen.session.file_inspect_cache = (key[0], key[1], key[2], insp)
        return insp
    except Exception:
        return None


def pick_unlock_x_odx_path(screen: Ars4bScreen, *, start_hint: Path | None = None) -> Path | None:
    """Always prompt the user to explicitly select the signed engineering `X-ODX` / `FRF` (`X371..X390`) to flash."""
    start_dir = ""
    for cand in (
        screen._unlock_x_odx_path,
        start_hint,
        screen.session.patch_source_path,
        screen.session.app_image_path,
    ):
        if cand is not None:
            p = cand if cand.is_dir() else cand.parent
            if p.exists():
                start_dir = str(p)
                break

    picked = screen._pick_file(
        tr("ui.ars4b.files.select_engineering_x_firmware_odx_frf_e"),
        tr("ui.ars4b.files.engineering_x_sw_containers_x3_odx_x3"),
        start_dir,
    )
    if picked is None:
        return None
    try:
        raw = picked.read_bytes()
        if not is_ars4b_odx_or_frf_bytes(raw):
            raise ValueError(
                tr("ui.ars4b.files.unlocking_xcp_over_uds_requires_factory_signed")
            )
        unpacked = extract_ars4b_odx_app_image(raw)
        db51 = extract_ars4b_odx_db51_block(raw)
        sw_cand = str((db51 or {}).get("sw_version") or "").strip()
        emem = str(unpacked.get("emem") or picked.stem).upper()
        if not (is_ars4b_engineering_x_sw(sw_cand) or "_X3" in emem or "_X3" in picked.stem.upper()):
            raise ValueError(
                tr("ui.ars4b.files.picked_name_not_engineering_x_firmware_x371", picked_name=picked.name)
            )
    except (OSError, ValueError) as exc:
        QMessageBox.warning(
            screen,
            tr("ui.ars4b.files.invalid_x_odx_container"),
            str(exc),
        )
        return None
    screen._unlock_x_odx_path = picked
    return picked


def _is_ascii_hex_or_srec(head: bytes) -> bool:
    stripped = head.lstrip(b"\xef\xbb\xbf \t\r\n")
    if stripped.startswith((b"<?xml", b"<ODX")):
        return False
    return (
        head.startswith(b":")
        or head[:2] in (b"S0", b"S1", b"S2", b"S3")
        or (stripped.startswith(b":") or stripped[:2] in (b"S0", b"S1", b"S2", b"S3"))
    )


def validate_raw_binary_file(screen: Ars4bScreen, path: Path) -> bool:
    try:
        with path.open("rb") as fh:
            head = fh.read(64)
    except OSError as exc:
        QMessageBox.warning(screen, tr("common.file_read_error"), str(exc))
        return False
    if _is_ascii_hex_or_srec(head):
        QMessageBox.warning(
            screen,
            tr("ui.ars4b.files.binary_bin_odx_frf_image_required"),
            tr("ui.ars4b.files.path_name_ascii_intel_hex_motorola_s", path_name=path.name),
        )
        return False
    return True


def load_app_bytes_from_file(path: Path) -> tuple[bytes, bytes | None, bytes | None]:
    """Return `(app_image_bytes, odx_driver_or_none, odx_check_or_none)` from `.bin`, `.odx`, or `.frf`."""
    raw = path.read_bytes()
    head = raw[:64].lstrip(b"\xef\xbb\xbf \t\r\n")
    if (
        path.suffix.lower() in (".odx", ".odx-f", ".frf")
        or raw[:4] == b"PK\x03\x04"
        or head.startswith((b"<?xml", b"<ODX"))
    ):
        unpacked = extract_ars4b_odx_app_image(raw)
        return unpacked["app_image"], unpacked["driver_image"], unpacked["check_payload"]
    return raw, None, None


def choose_patch_image(screen: Ars4bScreen) -> None:
    path = screen._pick_file(
        tr("ui.ars4b.files.select_application_image_patch"),
        tr("ui.ars4b.files.firmware_images_bin_odx_frf_all_files"),
        str(screen.session.patch_source_path.parent) if screen.session.patch_source_path else "",
    )
    if path is None or not screen._validate_raw_binary_file(path):
        return
    screen.session.patch_source_path = path
    screen._cp_view = "file"
    screen.note.emit(tr("ui.ars4b.files.image_selected_patching_path_name", path_name=path.name))
    screen._render_page()


def choose_and_patch_file(screen: Ars4bScreen) -> None:
    screen.action_choose_patch_image()
    if screen.session.patch_source_path is not None:
        screen.action_apply_patch()


def resolve_driver_and_check(
    screen,
    *,
    odx_driver: bytes | None = None,
    odx_check: bytes | None = None,
) -> tuple[bytes, bytes, str] | None:
    if screen.session.driver_image_path is not None and screen.session.check_payload_path is not None:
        try:
            return (
                screen.session.driver_image_path.read_bytes(),
                screen.session.check_payload_path.read_bytes(),
                screen.session.driver_image_path.name,
            )
        except OSError as exc:
            QMessageBox.warning(screen, tr("ui.ars4b.files.driver_read_error"), str(exc))
            return None
    if odx_driver is not None and odx_check is not None:
        return odx_driver, odx_check, "ODX/FRF DB_30"
    return ARS4B_DB30_STREAM, ARS4B_DB30_CHECK_PAYLOAD, tr("ui.ars4b.files.built_db_30")


def pick_file(screen: Ars4bScreen, title: str, filters: str, start: str = "") -> Path | None:
    path_str, _ = QFileDialog.getOpenFileName(screen, title, start, filters)
    if not path_str:
        return None
    return Path(path_str)


def choose_app_image(screen: Ars4bScreen) -> None:
    path = screen._pick_file(
        tr("ui.ars4b.files.select_ars4b_radar_firmware_image"),
        tr("ui.ars4b.files.firmware_images_bin_odx_frf_all_files"),
        str(screen.session.app_image_path.parent) if screen.session.app_image_path else "",
    )
    if path is None or not screen._validate_raw_binary_file(path):
        return
    screen.session.app_image_path = path
    screen.note.emit(tr("ui.ars4b.files.application_image_selected_path_name", path_name=path.name))
    screen._render_page()


def choose_driver_image(screen: Ars4bScreen) -> None:
    path = screen._pick_file(
        tr("ui.ars4b.files.select_db_30_a0_flash_driver_stream"),
        tr("ui.ars4b.files.a0_driver_stream_raw_bin_all_files"),
        str(screen.session.driver_image_path.parent) if screen.session.driver_image_path else "",
    )
    if path is None:
        return
    screen.session.driver_image_path = path
    screen.note.emit(tr("ui.ars4b.files.flash_driver_selected_path_name", path_name=path.name))
    screen._render_page()


def choose_check_payload(screen: Ars4bScreen) -> None:
    path = screen._pick_file(
        tr("ui.ars4b.files.select_checkmemory_payload"),
        tr("ui.ars4b.files.data_bin_all_files"),
        str(screen.session.check_payload_path.parent) if screen.session.check_payload_path else "",
    )
    if path is None:
        return
    screen.session.check_payload_path = path
    screen.note.emit(tr("ui.ars4b.files.checkmemory_payload_selected_path_name", path_name=path.name))
    screen._render_page()
