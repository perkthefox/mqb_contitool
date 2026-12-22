"""VAG MQB 09 BCM (J519, Continental MPC5607B) live CAN transport, XCP, CP key read/write, and WFS Ch 3 FFB adaptation."""

from __future__ import annotations

from collections.abc import Iterator
import contextlib
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import time
from typing import Any

import can

from contitool.can.transport import (
    BLOCK_SEND_TIMEOUT,
    FRAME_SEND_TIMEOUT,
    P2_STAR_WAIT,
    TRANSPORT_ERRORS,
    J533CanLink,
    UdsNegativeResponse,
    UnexpectedUdsResponse,
)
from contitool.core.bcm import (
    BCM_B2000_MONITORED_NVM_IDS,
    BCM_CONTINENTAL_VIRGIN_IKA,
    BCM_CP_AES_CHECK_PT,
    BCM_CP_KEY_TYPE_GFA,
    BCM_CP_KEY_TYPE_IKA,
    BCM_DATASET_NVM_IDS,
    BCM_FREQUENCIES,
    BCM_KNOWN_VIRGIN_IKAS,
    BCM_NVM_CP_MISMATCH_ID,
    BCM_NVM_EXCLUDED_23_3D_IDS,
    BCM_NVM_FFB_COUNTER_BASE_ID,
    BCM_NVM_FFB_KEY_ID,
    BCM_NVM_FFB_PROTECTED_IDS,
    BCM_NVM_FFB_SERIAL_BASE_ID,
    BCM_NVM_FFB_SLOT_MASKS_ID,
    BCM_NVM_FFB_SYNC_BASE_ID,
    BCM_UDS_RX_ID,
    BCM_UDS_TX_ID,
    BCM_WFS_RX_ID,
    BCM_WFS_TX_ID,
    BCM_XCP_DD_RX_ID,
    BCM_XCP_DD_TX_ID,
    BCM_XCP_RX_ID,
    BCM_XCP_TX_ID,
    VAG_SHARED_VIRGIN_IKA,
    bcm_aes128_ecb_decrypt,
    bcm_build_cp_key_container,
    bcm_build_job3_injection_stages,
    bcm_build_wfs_80_01,
    bcm_build_wfs_80_02,
    bcm_compute_sa_key,
    bcm_decode_status_dids,
    bcm_derive_k_ffb,
    bcm_detect_profile,
    bcm_encrypt_ffb_key_record,
    bcm_extract_cluster_ffb_material,
    bcm_gfa_raw_to_working,
    bcm_is_b2000_or_checksum_dtc,
    bcm_is_non_continental,
    bcm_merge_cluster_and_bcm_ffb_keys,
    bcm_parse_ffb_key_plaintext,
    bcm_parse_nvm_backup_payload,
    bcm_recover_ika_from_job3,
    bcm_support_info,
)
from contitool.i18n import tr
from contitool.progress import NULL_REPORTER, OperationReporter
from contitool.storage import new_session, unit_name

# Exact RX IDs from 09 BCM on Komfort CAN (ch0) -> J533 bridge hardware GAFL filter
BCM_BRIDGE_RX_FILTER: tuple[tuple[int, bool], ...] = (
    (BCM_UDS_RX_ID, False),
    (BCM_WFS_RX_ID, True),
    (BCM_XCP_RX_ID, True),
    (BCM_XCP_DD_RX_ID, True),
)

BCM_STATUS_DIDS: tuple[int, ...] = (
    0x03DE,  # Component Protection mismatch counter (2 B, synchronous)
    0x0440,  # Component Protection virgin IKA status (byte 6 bit 0, synchronous)
    0x043F,  # Component Protection sub-function 0x81/0x82 flags (1 B, synchronous)
    # NOTE: Async KS/CP challenge DIDs 0x02E0 (FUN_000C2B32) and 0x02F9 (FUN_000C0732) are
    # intentionally omitted from passive status reads: MPC5607B BCM firmware gates FUN_000C24B6()
    # on Vector NMH state < 2 (FUN_000BC35A), so polling 0x02E0/0x02F9 while KL15 is OFF
    # (NMH ReadySleep) leaves Dcm permanently stuck in E_PENDING / NRC 0x78 (#379/#380/#382/#387/#399).
    # Fresh 22 02F9 challenges are requested only right before 2E 00BE / 2E 00BD key writes.
    0x0A65,  # RF receiver configuration (7 B: byte 0 = freq code 0x01/0x02/0x04)
    0x1983,  # FFB remote key status (4 B: learned count, active slot, button bits, sync)
    0x24A6,  # Extended FFB receiver diagnostics (6 B)
)

BCM_PASSPORT_DIDS: tuple[tuple[str, int], ...] = (
    ("part_number", 0xF187),
    ("sw_version", 0xF189),
    ("hw_part_number", 0xF191),
    ("hw_version", 0xF1A3),
    ("fazit", 0xF17C),
    ("system_name", 0xF197),
    ("asam_odx", 0xF19E),
    ("vin", 0xF190),
    ("coding", 0x0600),
)

BCM_KOMFORT_WAKE_FRAMES: tuple[tuple[int, bytes], ...] = (
    (0x1B000010, b"\x10\x40\x00\x00\x00\x00\x00\x00"),  # MQB Vector NMH wake (BCM FlexCAN_0 MB 55/56: 0x1B000000..FF)
    (0x17F00010, b"\x10\x00\x07\x00\x01\x00\x00\x00"),  # MQB Komfort CAN KN_GW wake
    (0x3C0, b"\x00\x00\x03\x00"),  # Klemmen_Status_01 (ZAS_Kl_15 = 1)
)


def _has_key_input(val: bytes | bytearray | memoryview | str | None) -> bool:
    if val is None:
        return False
    if isinstance(val, (bytes, bytearray, memoryview)):
        return len(val) > 0
    return bool(str(val).strip())


def _norm_key_16b(val: bytes | str, label: str) -> bytes:
    if isinstance(val, (bytes, bytearray, memoryview)):
        raw = bytes(val)
    else:
        cleaned = "".join(str(val).split()).replace("0x", "").replace("0X", "")
        try:
            raw = bytes.fromhex(cleaned)
        except ValueError as exc:
            raise ValueError(f"{label} must be 32 hex digits (16 bytes), got {val!r}") from exc
    if len(raw) != 16:
        raise ValueError(f"{label} must be 16 bytes (32 hex digits), got {len(raw)} bytes")
    return raw


def _norm_current_ika_16b(val: bytes | str, label: str = "current_ika") -> bytes:
    if isinstance(val, str):
        tok = val.strip().lower()
        if tok in ("virgin", "conti_virgin", "continental_virgin", "bcm_virgin", "default", "factory"):
            return BCM_CONTINENTAL_VIRGIN_IKA
        if tok == "vag_virgin":
            return VAG_SHARED_VIRGIN_IKA
    return _norm_key_16b(val, label)


def _clean_ascii(raw: bytes) -> str:
    return "".join(chr(b) for b in raw if 0x20 <= b < 0x7F).strip()


def _mask_key_hex(val: str | bytes | bytearray | memoryview) -> str:
    h = (
        bytes(val).hex().upper()
        if isinstance(val, (bytes, bytearray, memoryview))
        else str(val).strip().upper()
    )
    if not h:
        return "—"
    if len(h) <= 8:
        return "****"
    return f"{h[:4]}...{h[-4:]}"


_WIN32_RESERVED_NAMES = frozenset({
    "CON", "PRN", "AUX", "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
})


def _atomic_write_bytes(path: Path, payload: bytes) -> None:
    """Write binary payload atomically via a sibling temp file + `os.replace()`."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{time.time_ns()}.tmp")
    try:
        tmp.write_bytes(payload)
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            tmp.unlink()
        raise


def _atomic_write_text(path: Path, text: str) -> None:
    """Write UTF-8 text atomically via a sibling temp file + `os.replace()`."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{time.time_ns()}.tmp")
    try:
        tmp.write_text(text, encoding="utf-8")
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            tmp.unlink()
        raise


def _guard_safe_folder_name(name: str, *, fallback: str = "bcm_unknown") -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._\-]+", "-", (name or "").strip()).strip("-.")
    if not cleaned or ".." in cleaned:
        cleaned = fallback
    stem = cleaned.split(".", 1)[0].upper()
    if stem in _WIN32_RESERVED_NAMES:
        cleaned = f"bcm_{cleaned}"
    return cleaned


def bcm_unit_folder_name(passport: dict[str, Any] | None, profile: dict[str, Any] | None = None) -> str:
    """Build `<SW_PN>_<FAZIT>` unit folder name under `contitool_runs/` matching MRR/gateway storage layout."""
    pp = passport or {}
    pn = str(pp.get("part_number") or pp.get("hw_part_number") or "").strip()
    fazit = str(pp.get("fazit") or "").strip()
    unit = unit_name(pn, fazit)
    if unit != "unknown":
        return _guard_safe_folder_name(unit)
    if pn:
        fallback = unit_name(pn, "BCM")
        if fallback != "unknown":
            return _guard_safe_folder_name(fallback)
    raw_prof_id = str((profile or {}).get("id") or "unknown").strip()
    prof_id = re.sub(r"[^A-Za-z0-9._\-]+", "-", raw_prof_id).strip("-.")
    if not prof_id or ".." in prof_id:
        prof_id = "unknown"
    return _guard_safe_folder_name(f"bcm_{prof_id}")


def _nonempty_path(val: Path | str | None) -> Path | None:
    if val is None:
        return None
    if isinstance(val, str):
        s = val.strip()
        return Path(s) if s else None
    if str(val).strip() in ("", "."):
        return None if str(val).strip() == "" else val
    return val


def _resolve_bcm_session_dir(
    passport: dict[str, Any] | None,
    profile: dict[str, Any] | None,
    kind: str,
    *,
    session_dir: Path | str | None = None,
    output_dir: Path | str | None = None,
    out_root: Path | str | None = None,
    dumps: bool = True,
    reporter: OperationReporter = NULL_REPORTER,
) -> Path | None:
    s_path = _nonempty_path(session_dir)
    if s_path is not None:
        return s_path
    o_path = _nonempty_path(output_dir)
    if o_path is not None:
        return o_path
    r_path = _nonempty_path(out_root)
    if r_path is not None:
        try:
            return new_session(r_path, bcm_unit_folder_name(passport, profile), kind, dumps=dumps)
        except OSError as exc:
            reporter.warning(
                tr("can.bcm.could_not_create_09_bcm_session_folder", exc=exc)
            )
            return None
    return None


def format_bcm_report_text(result: dict[str, Any]) -> str:
    """Format a complete plain-text 09 BCM readout/operation log containing full unmasked IKA, GFA, K_ffb, and FFB KeyIDs."""
    passport = result.get("passport") if isinstance(result.get("passport"), dict) else {}
    profile = result.get("profile") if isinstance(result.get("profile"), dict) else {}
    status = result.get("status") if isinstance(result.get("status"), dict) else {}
    if not status and isinstance(result.get("status_after"), dict):
        status = result["status_after"]
    dtcs = result.get("dtcs", result.get("dtcs_after"))

    def _uhex(val: Any) -> str:
        s = str(val or "").strip().upper()
        return s if s else "-"

    ika_hex = _uhex(result.get("ika_hex") or result.get("active_ika_hex"))
    gfa_hex = _uhex(result.get("gfa_working_hex") or result.get("new_gfa_hex") or result.get("gfa_hex"))
    gfa_raw_hex = _uhex(result.get("gfa_raw_hex"))
    k_ffb_hex = _uhex(result.get("k_ffb_hex"))

    ts = str(result.get("timestamp_utc") or datetime.now(timezone.utc).isoformat())
    op = str(result.get("operation") or "status")
    via_gw = bool(result.get("via_gateway", False))
    bridged = bool(result.get("gateway_bridged", False))
    conn_desc = "J533 RAM-Bridge" if bridged else ("Via J533 Gateway (UDS)" if via_gw else "Direct Komfort CAN")
    prof_id = str(profile.get("id") or "-")
    prof_label = str(profile.get("label") or "")

    lines: list[str] = [
        "============================================================",
        "ContiTool — 09 BCM (J519) Readout Report",
        "============================================================",
        f"Timestamp (UTC) : {ts}",
        f"Operation       : {op}",
        f"Connection      : {conn_desc}",
        f"Profile         : {prof_id}" + (f" ({prof_label})" if prof_label else ""),
        "",
        "[Passport]",
        f"Part Number (F187) : {passport.get('part_number') or '-'}",
        f"SW Version  (F189) : {passport.get('sw_version') or '-'}",
        f"HW Number   (F191) : {passport.get('hw_part_number') or '-'}",
        f"HW Version  (F1A3) : {passport.get('hw_version') or '-'}",
        f"FAZIT       (F17C) : {passport.get('fazit') or '-'}",
        f"System Name (F197) : {passport.get('system_name') or '-'}",
        f"ASAM / ODX  (F19E) : {passport.get('asam_odx') or '-'}",
        f"VIN         (F190) : {passport.get('vin') or '-'}",
        f"Coding      (0600) : {passport.get('coding_hex') or '-'}",
        "",
        "[Keys — Full Unmasked]",
        f"IKA  (DID 0x00BE)       : {ika_hex}",
        f"GFA  (DID 0x00BD)       : {gfa_hex}",
    ]
    if gfa_raw_hex != "-":
        lines.append(f"GFA  (raw SRAM)         : {gfa_raw_hex}")
    lines.append(f"K_ffb (NvM 0x02, 16 B)  : {k_ffb_hex}")
    if result.get("error"):
        lines.append(f"Error                   : {result['error']}")

    lines.extend(["", "[Component Protection & RF Status]"])
    if status:
        cp_cnt = status.get("cp_mismatch_counter")
        cp_active = status.get("cp_active_fault") if "cp_active_fault" in status else status.get("cp_active")
        if cp_cnt is None and cp_active is False:
            cp_str = "-"
        elif cp_active is True:
            cp_str = "ACTIVE (SAFE CP)"
        elif cp_active is False:
            cp_str = "OK (inactive)"
        else:
            cp_str = "-"
        virgin = status.get("ika_virgin")
        freq_lbl = status.get("freq_label") or "-"
        freq_code = status.get("freq_code")
        rf_raw = status.get("rf_0a65_hex") or "-"
        ffb_cnt = status.get("ffb_learned_count")
        ffb_1983 = status.get("ffb_1983_hex") or "-"
        lines.append(f"CP Status       : {cp_str}" + (f" (0x03DE={cp_cnt})" if cp_cnt is not None else ""))
        if virgin is not None:
            cp_0440 = str(status.get("cp_0440_hex") or "").strip().upper()
            suffix_0440 = f" (0x0440={cp_0440})" if cp_0440 else ""
            lines.append(f"IKA Virgin      : {'YES' if virgin else 'NO'}{suffix_0440}")
        lines.append(
            f"RF Frequency    : {freq_lbl}"
            + (f" (code=0x{int(freq_code):02X}, DID 0x0A65={rf_raw})" if freq_code is not None else f" (DID 0x0A65={rf_raw})")
        )
        lines.append(
            f"FFB Learned     : {ffb_cnt if ffb_cnt is not None else '-'} (DID 0x1983={ffb_1983})"
        )
    else:
        lines.append("Status          : -")

    lines.extend(["", "[FFB Remote Key Slots (KeyID / Counter / Sync)]"])
    slots = [s for s in (status.get("ffb_slots") or []) if isinstance(s, dict)]
    populated_slots = [s for s in slots if s.get("populated")]
    if populated_slots:
        for s in populated_slots:
            slot_no = s.get("slot", "?")
            disp_id = str(s.get("display_id") or s.get("serial_be_hex") or "-").upper()
            le_hex = str(s.get("serial_le_hex") or "").strip().upper()
            if not le_hex:
                be_hex = str(s.get("serial_be_hex") or "").strip()
                if len(be_hex) == 8:
                    with contextlib.suppress(ValueError):
                        le_hex = bytes.fromhex(be_hex)[::-1].hex().upper()
            cnt_val = s.get("rolling_counter", 0)
            sync_code = s.get("sync_code")
            if sync_code is not None:
                sync_raw = f"0x{int(sync_code):02X}"
            else:
                sync_fallback = s.get("sync_raw") if s.get("sync_raw") is not None else s.get("sync_hex")
                sync_raw = str(sync_fallback).upper() if sync_fallback not in (None, "") else "-"
            flags: list[str] = []
            if s.get("desynced"):
                flags.append("desynced")
            if s.get("mask_learned") or s.get("learned"):
                flags.append("learned")
            if s.get("mask_synced") or s.get("synced"):
                flags.append("synced")
            flag_str = ",".join(flags) if flags else "populated"
            le_part = f" (LE={le_hex})" if le_hex else ""
            lines.append(f"Slot #{slot_no}: KeyID={disp_id}{le_part}  Counter={cnt_val}  Sync={sync_raw}  Status={flag_str}")
    elif not slots and status and (status.get("ffb_learned_count") or 0) > 0:
        lines.append("(NvM slots not polled)")
    else:
        lines.append("(no learned FFB key slots)")

    if result.get("dtc_warning"):
        lines.extend(["", "[DTCs]", str(result["dtc_warning"])])
    elif isinstance(dtcs, list) and dtcs:
        lines.extend(["", f"[DTCs ({len(dtcs)})]"])
        for d in dtcs:
            if not isinstance(d, dict):
                continue
            tag = "ACTIVE" if d.get("active") else "STORED"
            lines.append(
                f"[{tag}] {d.get('display') or d.get('code')} ({d.get('code')}, {d.get('status')}) — {d.get('description') or ''}"
            )
    lines.append("")
    return "\n".join(lines)


def save_bcm_session_report(
    result: dict[str, Any],
    session_dir: Path,
    *,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, str]:
    """Atomically write full unmasked `bcm_report.txt` and `bcm_report.json` into `session_dir` and attach paths to `result`."""
    s_dir = Path(session_dir)
    s_dir.mkdir(parents=True, exist_ok=True)
    ts = str(result.get("timestamp_utc") or datetime.now(timezone.utc).isoformat())
    txt_path = s_dir / "bcm_report.txt"
    json_path = s_dir / "bcm_report.json"
    snapshot = dict(result)
    snapshot["timestamp_utc"] = ts
    snapshot["session_dir"] = str(s_dir)
    snapshot["report_txt_path"] = str(txt_path)
    snapshot["report_json_path"] = str(json_path)
    _atomic_write_text(txt_path, format_bcm_report_text(snapshot))
    _atomic_write_text(json_path, json.dumps(snapshot, ensure_ascii=False, indent=2) + "\n")
    result["timestamp_utc"] = ts
    result["session_dir"] = str(s_dir)
    result["report_txt_path"] = str(txt_path)
    result["report_json_path"] = str(json_path)
    reporter.info(
        tr("can.bcm.09_bcm_report_saved_txt_path", txt_path=txt_path)
    )
    return {
        "session_dir": str(s_dir),
        "report_txt_path": str(txt_path),
        "report_json_path": str(json_path),
    }


def _try_save_bcm_session_report(
    result: dict[str, Any],
    session_dir: Path | None,
    *,
    reporter: OperationReporter = NULL_REPORTER,
) -> None:
    if session_dir is None:
        return
    try:
        save_bcm_session_report(result, session_dir, reporter=reporter)
    except OSError as exc:
        reporter.warning(
            tr("can.bcm.could_not_save_09_bcm_report_disk", exc=exc)
        )


class BcmCanLink(J533CanLink):
    """CAN link for 09 BCM (J519): 11-bit UDS `0x70E/0x778` (DLC=8 `0xAA` pad), 29-bit XCP, and 29-bit WFS Ch 3."""

    UDS_TX_ID = BCM_UDS_TX_ID
    UDS_RX_ID = BCM_UDS_RX_ID

    def __init__(
        self,
        port: str,
        *,
        interface: str = "slcan",
        bitrate: int = 500_000,
        tty_baudrate: int = 115_200,
        listen_only: bool = False,
        log_path: Path | None = None,
        bus: Any | None = None,
        via_gateway: bool = False,
        sw_profile: str | None = None,
    ) -> None:
        super().__init__(
            port,
            interface=interface,
            bitrate=bitrate,
            tty_baudrate=tty_baudrate,
            listen_only=listen_only,
            log_path=log_path,
            bus=bus,
        )
        self.via_gateway = bool(via_gateway)
        self.sw_profile = sw_profile.strip().lower() if sw_profile else None
        self.xcp_tx_id = BCM_XCP_TX_ID
        self.xcp_rx_id = BCM_XCP_RX_ID

    def send_frame(self, identifier: int, data: bytes | bytearray, pad: int | None = 0xAA) -> None:
        raw = bytes(data)
        if pad is not None and len(raw) < 8:
            raw += bytes([pad]) * (8 - len(raw))
        ext = bool(identifier > 0x7FF)
        message = can.Message(arbitration_id=identifier, data=raw, is_extended_id=ext)
        self._write_trace("tx", identifier, message.dlc, raw)
        self.bus.send(message, timeout=FRAME_SEND_TIMEOUT)
        self.tx_frames += 1

    def send_komfort_wake_burst(self, *, repeat: int = 1) -> None:
        """Broadcast Vector NMH (`0x1B000010`), KN_GW (`0x17F00010`), and KL15 (`0x3C0`) frames to wake BCM on Komfort CAN."""
        if self._hw_uds or self._should_use_hw_uds():
            return
        in_mem = _is_in_memory_bus(self)
        passes = max(1, int(repeat))
        for pass_idx in range(passes):
            for arb_id, payload in BCM_KOMFORT_WAKE_FRAMES:
                with contextlib.suppress(*TRANSPORT_ERRORS):
                    raw = bytes(payload)
                    msg = can.Message(arbitration_id=arb_id, data=raw, is_extended_id=bool(arb_id > 0x7FF))
                    self._write_trace("tx", arb_id, msg.dlc, raw)
                    self.bus.send(msg, timeout=FRAME_SEND_TIMEOUT)
                    self.tx_frames += 1
                if not in_mem:
                    time.sleep(0.003)
            if not in_mem and pass_idx + 1 < passes:
                time.sleep(0.02)
        if not in_mem and passes > 1:
            time.sleep(0.06)

    def send_isotp_channel(
        self,
        tx_id: int,
        rx_id: int,
        payload: bytes,
        *,
        wait_desc_addr: int | None = None,
        expected_desc_val: int | None = None,
        st_min_floor: float = 0.0,
        timeout: float = 2.0,
    ) -> None:
        """Send an ISO-TP SingleFrame or MultiFrame payload on `(tx_id, rx_id)` with strict 8-byte `0xAA` padding."""
        data = bytes(payload)
        if not data:
            raise ValueError("Empty ISO-TP payload")
        self._maybe_recycle_tx()
        length = len(data)
        if length <= 7:
            self.send_frame(tx_id, bytes([length]) + data, pad=0xAA)
            return

        self.send_frame(
            tx_id,
            bytes([0x10 | ((length >> 8) & 0x0F), length & 0xFF]) + data[:6],
            pad=0xAA,
        )
        offset = 6
        seq = 1
        while offset < length:
            block_size, st_min = self._receive_channel_flow_control(rx_id, timeout=timeout)
            if offset == 6 and wait_desc_addr is not None and expected_desc_val is not None:
                exp_bytes = int(expected_desc_val).to_bytes(4, "big")
                desc_deadline = time.monotonic() + timeout
                while self.xcp_read_memory(wait_desc_addr, 4, timeout=0.6) != exp_bytes:
                    if time.monotonic() >= desc_deadline:
                        raise TimeoutError(
                            f"BCM WFS RX descriptor @ 0x{wait_desc_addr:08X} did not arm to 0x{expected_desc_val:08X}"
                        )
                    time.sleep(0.02)

            delay = max(self._st_min_seconds(st_min), st_min_floor)
            sent_in_block = 0
            while offset < length and (block_size == 0 or sent_in_block < block_size):
                chunk = data[offset : offset + 7]
                self.send_frame(tx_id, bytes([0x20 | (seq & 0x0F)]) + chunk, pad=0xAA)
                seq = (seq + 1) & 0x0F
                offset += len(chunk)
                sent_in_block += 1
                if delay > 0 and offset < length:
                    time.sleep(delay)

    def _receive_channel_flow_control(self, rx_id: int, timeout: float = 2.0) -> tuple[int, int]:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            msg = self.receive_frame(rx_id, timeout=max(0.05, deadline - time.monotonic()))
            raw = bytes(msg.data)
            if not raw:
                continue
            pci_type = raw[0] >> 4
            fc_status = raw[0] & 0x0F
            if pci_type == 3:
                if fc_status == 0:
                    return raw[1] if len(raw) > 1 else 0, raw[2] if len(raw) > 2 else 0
                if fc_status == 1:
                    continue
                raise RuntimeError(f"ISO-TP FlowControl Overflow/Abort from 0x{rx_id:X}: {raw.hex()}")
        raise TimeoutError(f"Timed out waiting for ISO-TP FlowControl from 0x{rx_id:X}")

    def _should_use_hw_uds(self) -> bool:
        """Return True when the underlying bus requires hardware ISO-TP (`uds_only` / `nonraw` D-PDU)."""
        if self._hw_uds:
            return False
        bus_ctx = getattr(self.bus, "uds_session", None)
        if not callable(bus_ctx):
            return False
        return bool(getattr(self.bus, "uds_only", False)) or bool(getattr(self.bus, "nonraw", None))

    def request_uds(
        self,
        uds_payload: bytes,
        expected_sid: int | None = None,
        *,
        timeout: float = 2.0,
        allow_pending: bool = True,
        resend: bool = True,
    ) -> bytes:
        """Send UDS request on `0x70E/0x778`, routing via `uds_session` on `uds_only`/`nonraw` D-PDU buses."""
        if self._should_use_hw_uds():
            with self.uds_session() as active:
                if not active and getattr(self.bus, "uds_only", False):
                    refusal = str(getattr(self.bus, "uds_refusal", "") or "").strip()
                    detail = f" ({refusal})" if refusal else ""
                    raise TimeoutError(
                        tr(
                            "can.bcm.d_pdu_adapter_could_not_open_hardware",
                            uds_tx_id=f'{self.UDS_TX_ID:03X}',
                            uds_rx_id=f'{self.UDS_RX_ID:03X}',
                            detail=detail,
                        )
                    )
                return super().request_uds(
                    uds_payload,
                    expected_sid,
                    timeout=timeout,
                    allow_pending=allow_pending,
                    resend=resend,
                )
        return super().request_uds(
            uds_payload,
            expected_sid,
            timeout=timeout,
            allow_pending=allow_pending,
            resend=resend,
        )

    def receive_isotp_channel(self, tx_id: int, rx_id: int, timeout: float = 2.0) -> bytes:
        first = self.receive_frame(rx_id, timeout=timeout)
        raw0 = bytes(first.data)
        if not raw0:
            raise RuntimeError(f"Empty ISO-TP frame on 0x{rx_id:X}")
        kind = raw0[0] >> 4
        if kind == 0:
            sf_len = raw0[0] & 0x0F
            if sf_len == 0 or sf_len > 7 or len(raw0) < 1 + sf_len:
                raise RuntimeError(f"Malformed ISO-TP SingleFrame on 0x{rx_id:X}: {raw0.hex()}")
            return raw0[1 : 1 + sf_len]
        if kind != 1:
            raise RuntimeError(f"Unexpected ISO-TP frame on 0x{rx_id:X}: {raw0.hex()}")
        if len(raw0) < 2:
            raise RuntimeError(f"Truncated ISO-TP FirstFrame on 0x{rx_id:X}: {raw0.hex()}")
        length = ((raw0[0] & 0x0F) << 8) | raw0[1]
        if length == 0 or len(raw0) < min(8, 2 + length):
            raise RuntimeError(f"Malformed ISO-TP FirstFrame on 0x{rx_id:X} (len={length}): {raw0.hex()}")
        output = bytearray(raw0[2 : 2 + min(6, length)])
        expected_sn = 1
        self.send_frame(tx_id, b"\x30\x00\x00", pad=0xAA)
        while len(output) < length:
            msg = self.receive_frame(rx_id, timeout=timeout)
            cf = bytes(msg.data)
            if not cf or (cf[0] >> 4) != 2:
                raise RuntimeError(f"Expected ISO-TP ConsecutiveFrame on 0x{rx_id:X}, got: {cf.hex()}")
            sn = cf[0] & 0x0F
            if sn != expected_sn:
                raise RuntimeError(
                    f"ISO-TP ConsecutiveFrame sequence error on 0x{rx_id:X}: "
                    f"expected SN 0x{expected_sn:X}, got 0x{sn:X} ({cf.hex()})"
                )
            need = min(7, length - len(output))
            if len(cf) < 1 + need:
                raise RuntimeError(
                    f"Truncated ISO-TP ConsecutiveFrame on 0x{rx_id:X}: "
                    f"expected at least {1 + need} B, got {len(cf)} B ({cf.hex()})"
                )
            output.extend(cf[1 : 1 + need])
            expected_sn = (expected_sn + 1) & 0x0F
        return bytes(output[:length])

    def send_uds(self, uds_payload: bytes) -> None:
        self.send_isotp_channel(self.UDS_TX_ID, self.UDS_RX_ID, uds_payload)

    def receive_uds(self, timeout: float = 2.0) -> bytes:
        return self.receive_isotp_channel(self.UDS_TX_ID, self.UDS_RX_ID, timeout=timeout)

    def request_wfs(
        self,
        payload: bytes,
        *,
        expected_first_byte: int | None = 0xC0,
        timeout: float = 3.0,
        max_pending_retries: int = 12,
    ) -> bytes:
        """Send a WFS Channel 3 request on `0x17F8140E` and wait for the `0x17FA0E14` reply."""
        self.drain_rx(quick=True)
        self.send_isotp_channel(BCM_WFS_TX_ID, BCM_WFS_RX_ID, payload, st_min_floor=0.008, timeout=timeout)
        wait = timeout
        pending_count = 0
        overall_deadline = time.monotonic() + max(timeout + P2_STAR_WAIT * max(1, max_pending_retries), 30.0)
        while True:
            rem_overall = overall_deadline - time.monotonic()
            if rem_overall <= 0:
                raise TimeoutError(
                    tr(
                        "can.bcm.exceeded_overall_wfs_ch_3_deadline_0x",
                        bcm_wfs_rx_id=f'{BCM_WFS_RX_ID:08X}',
                        pending_count=pending_count,
                    )
                )
            resp = self.receive_isotp_channel(BCM_WFS_TX_ID, BCM_WFS_RX_ID, timeout=min(wait, rem_overall))
            if len(resp) >= 3 and resp[0] == 0x7F:
                # WFS Channel 3 (`FUN_000b809c` / `FUN_000b8fda`) emits 4-byte negative/pending replies:
                # `7F 80 <sub_cmd> <NRC>` (e.g. `7F 80 01 78` or `7F 80 02 78` while writing NvM blocks).
                nrc = resp[3] if len(resp) >= 4 else resp[2]
                if nrc == 0x78:
                    pending_count += 1
                    if pending_count > max_pending_retries:
                        raise TimeoutError(
                            tr(
                                "can.bcm.exceeded_wfs_ch_3_responsepending_0x78_retry",
                                pending_count=pending_count,
                            )
                        )
                    wait = max(timeout, P2_STAR_WAIT)
                    continue
            if expected_first_byte is not None and (not resp or resp[0] != expected_first_byte):
                if len(resp) >= 3 and resp[0] == 0x7F:
                    nrc = resp[3] if len(resp) >= 4 else resp[2]
                    raise UdsNegativeResponse(resp[1], nrc, resp)
                raise UnexpectedUdsResponse(
                    f"Unexpected WFS Ch 3 response on 0x{BCM_WFS_RX_ID:08X}: {resp.hex()}"
                )
            return resp

    def xcp_command(
        self,
        cmd: bytes,
        *,
        tx_id: int | None = None,
        rx_id: int | None = None,
        timeout: float = 1.0,
    ) -> bytes:
        """Send an 8-byte ASAM XCP command on `xcp_tx_id` and return the 8-byte reply from `xcp_rx_id`."""
        eff_tx = self.xcp_tx_id if tx_id is None else tx_id
        eff_rx = self.xcp_rx_id if rx_id is None else rx_id
        raw_cmd = bytes(cmd)
        if len(raw_cmd) < 8:
            raw_cmd += b"\x00" * (8 - len(raw_cmd))
        self.send_frame(eff_tx, raw_cmd[:8], pad=0x00)
        msg = self.receive_frame(eff_rx, timeout=timeout)
        return bytes(msg.data)

    def xcp_connect(
        self,
        *,
        profile: dict[str, Any] | None = None,
        timeout: float = 1.0,
    ) -> bytes:
        """Connect to BCM `Vector XcpBasic` agent, automatically probing both EA (`0x1BFC7600`) and DD (`0x1BFC6C00`) IDs."""
        candidates: list[tuple[int, int]] = []
        if profile and "xcp_tx_id" in profile and "xcp_rx_id" in profile:
            candidates.append((int(profile["xcp_tx_id"]), int(profile["xcp_rx_id"])))
        for pair in ((BCM_XCP_TX_ID, BCM_XCP_RX_ID), (BCM_XCP_DD_TX_ID, BCM_XCP_DD_RX_ID)):
            if pair not in candidates:
                candidates.append(pair)

        last_exc: Exception | None = None
        for round_idx in range(2):
            if round_idx == 1:
                if not self.via_gateway:
                    self.send_komfort_wake_burst()
                if not _is_in_memory_bus(self):
                    time.sleep(0.08)
            for tx_id, rx_id in candidates:
                try:
                    self.drain_rx(quick=True)
                    resp = self.xcp_command(
                        b"\xff\x00\x00\x00\x00\x00\x00\x00",
                        tx_id=tx_id,
                        rx_id=rx_id,
                        timeout=timeout,
                    )
                    if resp and resp[0] == 0xFF:
                        self.xcp_tx_id = tx_id
                        self.xcp_rx_id = rx_id
                        return resp
                    last_exc = RuntimeError(f"XCP CONNECT rejected on 0x{tx_id:08X}: {resp.hex()}")
                except TRANSPORT_ERRORS as exc:
                    last_exc = exc
        raise RuntimeError(
            tr("can.bcm.bcm_xcp_agent_did_not_respond_probed", last_exc=last_exc)
        )

    def xcp_read_memory(self, address: int, size: int, *, timeout: float = 1.0) -> bytes:
        """Read `size` bytes from BCM RAM/Flash at `address` using XCP `SHORT_UPLOAD` (`0xF4`)."""
        if size < 0:
            raise ValueError(f"XCP read size must be non-negative, got {size}")
        output = bytearray()
        for offset in range(0, size, 7):
            chunk_len = min(7, size - offset)
            addr = (address + offset) & 0xFFFFFFFF
            cmd = bytes([0xF4, chunk_len, 0x00, 0x00]) + addr.to_bytes(4, "big")
            resp = self.xcp_command(cmd, timeout=timeout)
            if not resp or resp[0] != 0xFF:
                raise RuntimeError(f"XCP SHORT_UPLOAD @ 0x{addr:08X} failed: {resp.hex()}")
            if len(resp) < 1 + chunk_len:
                raise RuntimeError(
                    f"Short XCP SHORT_UPLOAD response @ 0x{addr:08X}: "
                    f"expected at least {1 + chunk_len} B, got {len(resp)} B ({resp.hex()})"
                )
            output.extend(resp[1 : 1 + chunk_len])
        return bytes(output)

    def unlock_security_access(self, *, timeout: float = 2.0) -> dict[str, str]:
        """Unlock BCM Application UDS SecurityAccess (`27 03` -> `27 04`, `key = (seed + 0x7A73) & 0xFFFFFFFF`)."""
        seed_resp = self.request_uds(b"\x27\x03", 0x67, timeout=timeout)
        seed = seed_resp[2:6]
        if len(seed) != 4:
            raise RuntimeError(f"Unexpected BCM 27 03 seed response: {seed_resp.hex()}")
        if seed == b"\x00\x00\x00\x00":
            return {"seed_hex": seed.hex(), "key_hex": "00000000", "already_unlocked": "true"}
        key = bcm_compute_sa_key(seed)
        self.request_uds(b"\x27\x04" + key, 0x67, timeout=timeout)
        return {"seed_hex": seed.hex(), "key_hex": key.hex(), "already_unlocked": "false"}

    def read_nvm_block(self, nvm_id: int, *, timeout: float = 2.0) -> bytes:
        """Read a logical NvM block in Development Session (`10 4F`) via `23 12 <nvm_id> 00 00`.

        MPC5607B BCM firmware (`0x0005D4B6` on EA/0511, `0x00059B6C` on DD/0273) replies with:
        `63 12 <nvm_id> <len_hi> <len_lo> <payload[0..len-1]>`.
        """
        req = bytes([0x23, 0x12, nvm_id & 0xFF, 0x00, 0x00])
        resp = self.request_uds(req, 0x63, timeout=timeout)
        if len(resp) >= 5 and resp[1] == 0x12 and resp[2] == (nvm_id & 0xFF):
            pay_len = int.from_bytes(resp[3:5], "big")
            return resp[5 : 5 + pay_len]
        return resp[1:]

    def write_nvm_block(
        self,
        nvm_id: int,
        payload: bytes | bytearray | memoryview,
        *,
        timeout: float = 2.5,
    ) -> bytes:
        """Write a logical NvM block in Development Session (`10 4F`) via `3D 12 <nvm_id> <len_be16> <payload>`.

        MPC5607B BCM firmware (`0x0005DACC` on EA/0511) copies `payload` to the NvM RAM mirror,
        invokes `NvM_WriteBlock(nvm_id)` (`0x000DC21A`) to recalculate FEE `CRC-16`/`CRC-32`
        (and clear the `B2000` integrity latch via `0x000DC186` for `0x2B..0x4E`), and replies with `0x7D ...`.
        """
        nid = int(nvm_id) & 0xFF
        if nid == 0 or nid in BCM_NVM_EXCLUDED_23_3D_IDS:
            raise ValueError(f"BCM NvM block 0x{nid:02X} is excluded from UDS 0x3D WriteMemoryByAddress")
        raw_pay = bytes(payload)
        if not (1 <= len(raw_pay) <= 0x0FFA):
            raise ValueError(f"BCM NvM 0x{nid:02X} payload length must be 1..4090 B, got {len(raw_pay)} B")
        req = bytes([0x3D, 0x12, nid]) + len(raw_pay).to_bytes(2, "big") + raw_pay
        return self.request_uds(req, 0x7D, timeout=timeout)


def _warn_dpdu_29bit_bcm(reporter: OperationReporter) -> None:
    reporter.warning(
        tr("can.bcm.29_bit_d_pdu_rawmode_09_bcm")
    )


@contextlib.contextmanager
def _managed_bcm_session(
    port: str,
    *,
    interface: str = "slcan",
    log_path: Path | None = None,
    bus: Any | None = None,
    via_gateway: bool = False,
    gateway_bridge: bool = False,
    gateway_channel: int = 0,
    needs_raw_komfort: bool = False,
    sw_profile: str | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> Iterator[tuple[BcmCanLink, bool]]:
    """Open a `BcmCanLink` over direct Komfort CAN or through J533 Gateway (engaging RAM-Bridge only when 29-bit frames are needed)."""
    if not via_gateway or not needs_raw_komfort:
        if needs_raw_komfort and interface == "dpdu":
            _warn_dpdu_29bit_bcm(reporter)
        with BcmCanLink(
            port,
            interface=interface,
            log_path=log_path,
            bus=bus,
            via_gateway=via_gateway,
            sw_profile=sw_profile,
        ) as link:
            if not needs_raw_komfort and link._should_use_hw_uds():
                with link.uds_session() as active:
                    if not active and getattr(link.bus, "uds_only", False):
                        refusal = str(getattr(link.bus, "uds_refusal", "") or "").strip()
                        detail = f" ({refusal})" if refusal else ""
                        raise TimeoutError(
                            tr(
                                "can.bcm.d_pdu_adapter_could_not_open_hardware",
                                uds_tx_id=f'{link.UDS_TX_ID:03X}',
                                uds_rx_id=f'{link.UDS_RX_ID:03X}',
                                detail=detail,
                            )
                        )
                    if not via_gateway and not link._hw_uds:
                        link.send_komfort_wake_burst()
                    yield link, False
                return
            if needs_raw_komfort and bus is None and interface == "dpdu":
                from contitool.can.bridge import ensure_dpdu_rx_allowlist

                ensure_dpdu_rx_allowlist(interface, link.bus, BCM_BRIDGE_RX_FILTER)
            if not via_gateway:
                link.send_komfort_wake_burst()
            elif not link._hw_uds and not link._should_use_hw_uds() and not _is_in_memory_bus(link):
                with contextlib.suppress(*TRANSPORT_ERRORS):
                    link.send_frame(0x710, b"\x02\x10\x03", pad=0xAA)
                time.sleep(0.15)
                link.drain_rx(quick=True)
            yield link, False
        return

    if not gateway_bridge:
        raise RuntimeError(
            tr("can.bcm.working_29_bit_bcm_protocols_xcp_wfs")
        )

    if interface == "dpdu":
        _warn_dpdu_29bit_bcm(reporter)

    from contitool.can.bridge import j533_can_bridge

    with j533_can_bridge(
        port,
        interface=interface,
        target_channel=gateway_channel,
        log_path=None,
        bus=bus,
        target_rx_filter=BCM_BRIDGE_RX_FILTER,
        reporter=reporter,
    ) as bridge:
        with BcmCanLink(
            port,
            interface=interface,
            log_path=log_path,
            bus=bridge.bus,
            via_gateway=False,
            sw_profile=sw_profile,
        ) as br_link:
            br_link.send_komfort_wake_burst(repeat=3)
            yield br_link, True


def _keep_bcm_gateway_bus_awake(link: BcmCanLink, *, min_interval_s: float = 1.5) -> None:
    """Keep J533 diagnostic routing and Komfort CAN awake during multi-second UDS / NvM loops (#379, #380, #382)."""
    now = time.monotonic()
    if not hasattr(link, "_last_gw_keepalive_ts"):
        link._last_gw_keepalive_ts = now  # type: ignore[attr-defined]
        return
    last_ts = float(getattr(link, "_last_gw_keepalive_ts", now))
    if (now - last_ts) < min_interval_s:
        return
    link._last_gw_keepalive_ts = now  # type: ignore[attr-defined]
    if link.via_gateway:
        if not link._hw_uds and not link._should_use_hw_uds():
            with contextlib.suppress(*TRANSPORT_ERRORS):
                link.send_frame(0x710, b"\x02\x3e\x80", pad=0xAA)
    elif not link._hw_uds and not link._should_use_hw_uds():
        with contextlib.suppress(*TRANSPORT_ERRORS):
            link.send_komfort_wake_burst(repeat=1)


def _enter_bcm_diagnostic_session(link: BcmCanLink, session_id: int = 0x03, *, timeout: float = 1.5) -> bool:
    """Enter UDS session `session_id` on BCM, waking J533 + Komfort CAN on timeout and falling back on `NRC 0x22`."""
    if not hasattr(link, "_last_gw_keepalive_ts"):
        link._last_gw_keepalive_ts = time.monotonic()  # type: ignore[attr-defined]
    for attempt in range(3):
        try:
            link.request_uds(bytes([0x10, session_id & 0xFF]), 0x50, timeout=timeout)
            return True
        except UdsNegativeResponse as exc:
            if exc.nrc == 0x22 and session_id != 0x01 and attempt == 0:
                with contextlib.suppress(*TRANSPORT_ERRORS, UdsNegativeResponse, UnexpectedUdsResponse):
                    link.request_uds(b"\x10\x01", 0x50, timeout=timeout)
                continue
            return False
        except (TimeoutError, can.CanError, UnexpectedUdsResponse):
            if attempt < 2:
                if link.via_gateway:
                    if not link._hw_uds and not link._should_use_hw_uds():
                        with contextlib.suppress(*TRANSPORT_ERRORS):
                            link.send_frame(0x710, b"\x02\x10\x03", pad=0xAA)
                        if attempt >= 1:
                            with contextlib.suppress(*TRANSPORT_ERRORS):
                                link.send_frame(0x710, b"\x02\x3e\x80", pad=0xAA)
                        with contextlib.suppress(*TRANSPORT_ERRORS):
                            link.send_komfort_wake_burst(repeat=3)
                    link._last_gw_keepalive_ts = time.monotonic()  # type: ignore[attr-defined]
                    if not _is_in_memory_bus(link):
                        time.sleep(0.35 if attempt == 0 else 0.55)
                    continue
                if not link._hw_uds:
                    link.send_komfort_wake_burst(repeat=4)
                if not _is_in_memory_bus(link):
                    time.sleep(0.20 if attempt == 0 else 0.40)
                continue
            return False
    return False


def _read_bcm_passport_in_session(link: BcmCanLink) -> dict[str, Any]:
    """Read standard VAG identification DIDs from `09 BCM`."""
    session_ok = _enter_bcm_diagnostic_session(link, 0x03, timeout=1.2)
    passport: dict[str, Any] = {}
    consecutive_timeouts = 0
    for key, did in BCM_PASSPORT_DIDS:
        req = bytes([0x22, (did >> 8) & 0xFF, did & 0xFF])
        try:
            raw = link.request_uds(req, 0x62, timeout=1.2)[3:]
            consecutive_timeouts = 0
        except UdsNegativeResponse:
            consecutive_timeouts = 0
            continue
        except (*TRANSPORT_ERRORS, UnexpectedUdsResponse):
            consecutive_timeouts += 1
            if not passport and ((not session_ok and consecutive_timeouts >= 2) or consecutive_timeouts >= 3):
                break
            continue
        if key == "coding":
            passport["coding_hex"] = raw.hex().upper()
            passport["coding_len"] = len(raw)
        else:
            val = _clean_ascii(raw)
            if val and not passport.get(key):
                passport[key] = val
    return passport


def _is_in_memory_bus(link: BcmCanLink) -> bool:
    """Return True only for synthetic in-memory unit-test buses (`FakeBcmBus`), False for real CAN hardware."""
    return hasattr(link.bus, "rx_queue") and not hasattr(link.bus, "serialPortOrig")


def _read_ffb_slots_via_xcp(
    link: BcmCanLink,
    profile: dict[str, Any],
) -> dict[int, tuple[bytes, bytes, bytes]]:
    """Fallback read of the 7 FFB NvM RAM mirror slots (`Serial`, `Counter`, `Sync`) directly via XCP `SHORT_UPLOAD`."""
    if not bool(profile.get("matched", False)):
        return {}
    ser_base = profile.get("ffb_serials_addr")
    cnt_base = profile.get("ffb_counters_addr")
    sync_base = profile.get("ffb_syncs_addr")
    if not (ser_base and cnt_base and sync_base):
        return {}
    link.xcp_connect(profile=profile, timeout=1.2)
    ser_blob = link.xcp_read_memory(int(ser_base), 28, timeout=1.5)
    cnt_blob = link.xcp_read_memory(int(cnt_base), 28, timeout=1.5)
    sync_blob = link.xcp_read_memory(int(sync_base), 7, timeout=1.2)
    slots: dict[int, tuple[bytes, bytes, bytes]] = {}
    for idx in range(7):
        slots[idx + 1] = (
            ser_blob[idx * 4 : (idx + 1) * 4],
            cnt_blob[idx * 4 : (idx + 1) * 4],
            sync_blob[idx : idx + 1],
        )
    return slots


def _read_bcm_status_in_session(
    link: BcmCanLink,
    *,
    include_nvm_slots: bool = True,
    profile: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Read BCM Component Protection & FFB status DIDs (`0x03DE`, `0x0440`, `0x0A65`, `0x1983`, etc.) and optional NvM key slots."""
    _enter_bcm_diagnostic_session(link, 0x03, timeout=1.2)
    raw_dids: dict[int, bytes] = {}
    for did in BCM_STATUS_DIDS:
        req = bytes([0x22, (did >> 8) & 0xFF, did & 0xFF])
        try:
            raw_dids[did] = link.request_uds(req, 0x62, timeout=1.2)[3:]
        except (*TRANSPORT_ERRORS, UdsNegativeResponse, UnexpectedUdsResponse):
            continue

    nvm_slots: dict[int, tuple[bytes, ...]] = {}
    nvm_meta: dict[str, bytes] = {}
    if include_nvm_slots and _enter_bcm_diagnostic_session(link, 0x4F, timeout=1.5):
        try:
            with contextlib.suppress(*TRANSPORT_ERRORS, UdsNegativeResponse, UnexpectedUdsResponse):
                nvm_meta["nvm_03"] = link.read_nvm_block(BCM_NVM_FFB_SLOT_MASKS_ID, timeout=1.5)
            for slot_idx in range(1, 8):
                _keep_bcm_gateway_bus_awake(link, min_interval_s=1.2)
                ser_id = BCM_NVM_FFB_SERIAL_BASE_ID + (slot_idx - 1)
                sync_id = BCM_NVM_FFB_SYNC_BASE_ID + (slot_idx - 1)
                cnt_id = BCM_NVM_FFB_COUNTER_BASE_ID + (slot_idx - 1)
                try:
                    ser_raw = link.read_nvm_block(ser_id, timeout=1.5)
                    cnt_raw = link.read_nvm_block(cnt_id, timeout=1.5)
                    sync_raw = b""
                    with contextlib.suppress(*TRANSPORT_ERRORS, UdsNegativeResponse, UnexpectedUdsResponse):
                        sync_raw = link.read_nvm_block(sync_id, timeout=1.2)
                    nvm_slots[slot_idx] = (ser_raw, cnt_raw, sync_raw)
                except (*TRANSPORT_ERRORS, UdsNegativeResponse, UnexpectedUdsResponse):
                    break
        finally:
            _enter_bcm_diagnostic_session(link, 0x03, timeout=1.2)

    if (
        include_nvm_slots
        and not nvm_slots
        and profile is not None
        and bool(profile.get("matched", False))
        and not link.via_gateway
    ):
        with contextlib.suppress(Exception):
            nvm_slots = _read_ffb_slots_via_xcp(link, profile)

    return bcm_decode_status_dids(raw_dids, nvm_slots=nvm_slots or None, nvm_meta=nvm_meta or None)


def _read_bcm_dtcs_in_session(link: BcmCanLink) -> list[dict[str, Any]]:
    """Read and ODIS-decode active and stored DTCs (`UDS 19 02 FF`) inside an active BCM link."""
    from contitool.core import dtc as dtc_mod

    _keep_bcm_gateway_bus_awake(link, min_interval_s=0.5)
    _enter_bcm_diagnostic_session(link, 0x03, timeout=1.5)
    resp = link.request_uds(b"\x19\x02\xff", 0x59, timeout=3.0)
    if not dtc_mod.is_dtc_list_response(resp):
        raise UnexpectedUdsResponse(tr("can.ecus.incomplete_dtc_response"))
    active_dtcs: list[dict[str, Any]] = []
    stored_dtcs: list[dict[str, Any]] = []
    for off in range(3, len(resp) - 3, 4):
        code = int.from_bytes(resp[off : off + 3], "big")
        status = resp[off + 3]
        grp = dtc_mod.group(status)
        if grp == "untested":
            continue
        disp, desc = dtc_mod.describe_bcm(code)
        entry = {
            "code": f"0x{code:06X}",
            "code_int": code,
            "display": disp,
            "description": desc,
            "status": f"0x{status:02X}",
            "status_text": dtc_mod.status_text(status),
            "group": grp,
            "active": grp == "active",
        }
        if grp == "active":
            active_dtcs.append(entry)
        else:
            stored_dtcs.append(entry)
    return active_dtcs + stored_dtcs


def _require_verified_bcm_profile(
    passport: dict[str, Any],
    profile: dict[str, Any],
    *,
    sw_profile: str | None = None,
) -> None:
    """Refuse XCP / Job 3 / WFS `80 01` reads on unknown or non-Continental BCM units to prevent wrong SRAM reads and FFB key loss."""
    if passport and bcm_is_non_continental(passport):
        pn = passport.get("part_number") or "—"
        sw = passport.get("sw_version") or "—"
        raise RuntimeError(
            tr("can.bcm.09_bcm_unit_pn_sw_sw_manufactured", pn=pn, sw=sw)
        )
    if sw_profile:
        return
    if not passport:
        raise RuntimeError(
            tr("can.bcm.09_bcm_0x70e_0x778_did_not_answer_2")
        )
    if not profile.get("matched", True):
        pn = passport.get("part_number") or "—"
        sw = passport.get("sw_version") or "—"
        raise RuntimeError(
            tr("can.bcm.unsupported_09_bcm_firmware_pn_sw_sw", pn=pn, sw=sw)
        )


def _hard_reset_and_wait_bcm(
    link: BcmCanLink,
    profile: dict[str, Any] | None = None,
    *,
    timeout: float = 4.5,
) -> bool:
    """Send UDS `11 01` HardReset and wait cleanly past NvM flush + MCU reboot for BCM to reload clean SRAM."""
    sent = False
    for attempt in range(2):
        try:
            link.request_uds(b"\x11\x01", 0x51, timeout=1.5)
            sent = True
            break
        except UdsNegativeResponse as exc:
            if attempt == 0 and exc.nrc in (0x7F, 0x22):
                _enter_bcm_diagnostic_session(link, 0x03, timeout=1.2)
                continue
            return False
        except (*TRANSPORT_ERRORS, UnexpectedUdsResponse):
            break
    if not sent:
        return False

    fake_bus = _is_in_memory_bus(link)
    # Verified on real 5Q0937084EA hardware: after sending `51 01`, the old firmware stays alive for ~305 ms
    # flushing 5 NvM blocks (and will still answer `10 01` with `50 01`!), then executes MC_ME.MCTL reset
    # (~175 ms offline), then initializes OS / Soft-SHE / CanTp Ch 3 (~150-250 ms).
    if not fake_bus:
        time.sleep(0.85)
        link.drain_rx(max_frames=256, quick=True)

    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if not link.via_gateway:
            link.send_komfort_wake_burst()
        try:
            link.request_uds(b"\x10\x01", 0x50, timeout=0.6)
            if not fake_bus:
                time.sleep(0.20)
                if not link.via_gateway:
                    link.send_komfort_wake_burst()
                link.drain_rx(max_frames=128, quick=True)
            if profile is not None:
                job3_state_addr = int(profile["job3_state_addr"])
                gfa_working_addr = int(profile.get("gfa_working_addr", 0))
                ika_working_addr = int(profile.get("ika_working_addr", 0))
                clean_deadline = time.monotonic() + (0.2 if fake_bus else 1.5)
                while time.monotonic() < clean_deadline:
                    try:
                        link.xcp_connect(profile=profile, timeout=0.8)
                        st = link.xcp_read_memory(job3_state_addr, 17, timeout=0.8)
                        if len(st) == 17 and st[1:17] == bytes(16):
                            if fake_bus or (not gfa_working_addr and not ika_working_addr):
                                break
                            # Wait for the 21-tick Soft-SHE / NvM startup task to reload IKA & GFA into SRAM
                            if gfa_working_addr:
                                with contextlib.suppress(Exception):
                                    if link.xcp_read_memory(gfa_working_addr, 7, timeout=0.8) != bytes(7):
                                        break
                            if ika_working_addr:
                                with contextlib.suppress(Exception):
                                    if link.xcp_read_memory(ika_working_addr, 7, timeout=0.8) != bytes(7):
                                        break
                    except Exception:
                        pass
                    time.sleep(0.01 if fake_bus else 0.12)
            return True
        except (*TRANSPORT_ERRORS, UdsNegativeResponse, UnexpectedUdsResponse):
            time.sleep(0.01 if fake_bus else 0.10)
    return False


def _backup_bcm_ffb_for_read(
    link: BcmCanLink,
    *,
    profile: dict[str, Any] | None = None,
    pre_status: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Back up `NvM 0x02` (`K_ffb`) and learned FFB slots (`NvM 0x05..0x19`) before sending WFS `80 01 || 00×16`.

    BCM firmware (`0x000C7836..0x000C78EC` on EA/0511) unconditionally overwrites `NvM 0x02` (`K_ffb`) and zeroes
    every learned FFB slot (`NvM 0x05..0x0B`, `0x13..0x19`, `0x0C..0x12`) in DFLASH whenever `80 01` executes.
    """
    status = pre_status
    if status is None or not status.get("rf_0a65_hex") or not status.get("ffb_slots"):
        status = _read_bcm_status_in_session(link, include_nvm_slots=True, profile=profile)

    # If UDS 10 4F did not yield slot contents, try reading the NvM RAM mirror directly via XCP before `80 01` runs.
    if (
        profile is not None
        and bool(profile.get("matched", False))
        and not link.via_gateway
        and not status.get("ffb_slots")
    ):
        with contextlib.suppress(Exception):
            xcp_slots = _read_ffb_slots_via_xcp(link, profile)
            if xcp_slots:
                freq_code = int(status.get("freq_code", 0x03)) & 0xFF
                synth = bcm_decode_status_dids(
                    {0x0A65: bytes([(freq_code << 1) & 0x06])},
                    nvm_slots=xcp_slots,
                )
                status = {**status, "ffb_slots": synth.get("ffb_slots") or []}

    k_ffb = b""
    if _enter_bcm_diagnostic_session(link, 0x4F, timeout=1.5):
        try:
            with contextlib.suppress(*TRANSPORT_ERRORS, UdsNegativeResponse, UnexpectedUdsResponse):
                raw_02 = link.read_nvm_block(BCM_NVM_FFB_KEY_ID, timeout=1.5)
                if len(raw_02) >= 16:
                    k_ffb = raw_02[:16]
        finally:
            _enter_bcm_diagnostic_session(link, 0x01, timeout=1.2)
    else:
        _enter_bcm_diagnostic_session(link, 0x01, timeout=1.2)

    if (
        len(k_ffb) != 16
        and profile is not None
        and bool(profile.get("matched", False))
        and profile.get("ffb_nvm_key_addr")
    ):
        if not link.via_gateway:
            with contextlib.suppress(Exception):
                link.xcp_connect(profile=profile, timeout=1.2)
                raw_xcp_kffb = link.xcp_read_memory(int(profile["ffb_nvm_key_addr"]), 16, timeout=1.2)
                if len(raw_xcp_kffb) == 16:
                    k_ffb = raw_xcp_kffb

    populated_slots = [s for s in (status.get("ffb_slots") or []) if s.get("populated")]
    return {
        "k_ffb": k_ffb,
        "freq_code": int(status.get("freq_code", 0x03)) & 0xFF,
        "populated_slots": populated_slots,
        "status_before": status,
    }


def _request_wfs_80_01_with_settle_retry(
    link: BcmCanLink,
    pdu_80_01: bytes,
    *,
    timeout: float = 3.0,
    max_attempts: int = 3,
) -> bytes:
    """Send WFS Ch 3 `80 01`, retrying transient `NRC 0x21`/`0x22`/`0x35`/`0x37` while NvM/Soft-SHE settles after reset."""
    fake_bus = _is_in_memory_bus(link)
    settle_delay = 0.01 if fake_bus else 0.35
    attempts = max(1, int(max_attempts))
    for attempt in range(attempts):
        try:
            return link.request_wfs(pdu_80_01, expected_first_byte=0xC0, timeout=timeout)
        except UdsNegativeResponse as exc:
            if exc.nrc not in (0x21, 0x22, 0x35, 0x37) or attempt + 1 >= attempts:
                raise
            time.sleep(settle_delay)
            _enter_bcm_diagnostic_session(link, 0x01, timeout=1.2)
            if not link.via_gateway:
                link.send_komfort_wake_burst()
            link.drain_rx(quick=True)
    raise AssertionError("unreachable")


def _restore_bcm_ffb_after_read(
    link: BcmCanLink,
    gfa_working: bytes,
    backup: dict[str, Any],
    *,
    reporter: OperationReporter = NULL_REPORTER,
) -> bool:
    """Restore backed-up `K_ffb` (`80 01`) and learned FFB remote keys (`80 02`) after `80 01 || 00×16` GFA/IKA read."""
    k_ffb = bytes(backup.get("k_ffb") or b"")
    populated_slots = list(backup.get("populated_slots") or [])
    freq_code = int(backup.get("freq_code", 0x03)) & 0xFF

    if len(k_ffb) != 16:
        if populated_slots:
            reporter.warning(
                tr("can.bcm.could_not_read_nvm_0x02_k_ffb", populated_slots_count=len(populated_slots))
            )
        return False

    zero_dec = bcm_aes128_ecb_decrypt(gfa_working, bytes(16))
    if k_ffb in (b"\xff" * 16, zero_dec):
        reason_label = (
            tr("can.bcm.ff_16_blank")
            if k_ffb == b'\xff' * 16
            else tr("can.bcm.aes_dec_gfa_00_16_already_wiped")
        )
        if populated_slots:
            reporter.warning(
                tr(
                    "can.bcm.backed_up_nvm_0x02_k_ffb_invalid",
                    reason=reason_label,
                    populated_slots_count=len(populated_slots),
                )
            )
        else:
            reporter.warning(
                tr("can.bcm.backed_up_nvm_0x02_k_ffb_invalid_2", reason=reason_label)
            )
        return False
    if not populated_slots and k_ffb == bytes(16):
        return False

    _enter_bcm_diagnostic_session(link, 0x01, timeout=1.2)
    if not link.via_gateway:
        link.send_komfort_wake_burst()
    link.drain_rx(quick=True)

    pdu_80_01 = bcm_build_wfs_80_01(gfa_working, k_ffb)
    resp1 = _request_wfs_80_01_with_settle_retry(link, pdu_80_01, timeout=3.0)
    if resp1[:2] != b"\xc0\x01":
        reporter.warning(
            tr("can.bcm.k_ffb_restore_80_01_rejected_bcm", resp1=resp1.hex().upper())
        )
        return False

    if populated_slots:
        def _build_restore_entries(f_code: int) -> list[tuple[int, bytes]]:
            by_slot: dict[int, bytes] = {}
            used_slots: set[int] = set()
            for seq_idx, sl in enumerate(populated_slots[:7], start=1):
                pref = int(sl.get("slot", seq_idx))
                hw_slot = pref if (1 <= pref <= 7 and pref not in used_slots) else next(
                    (c for c in range(1, 8) if c not in used_slots),
                    seq_idx,
                )
                used_slots.add(hw_slot)
                ser_u32 = int(str(sl["display_id"]), 16)
                cnt_u32 = int(sl.get("rolling_counter", 0))
                by_slot[hw_slot] = bcm_encrypt_ffb_key_record(
                    k_ffb,
                    ser_u32,
                    rolling_counter=cnt_u32,
                    freq_code=f_code,
                )
            max_s = max(by_slot)
            if len(by_slot) == max_s:
                return [(s, by_slot[s]) for s in range(1, max_s + 1)]
            zero_blk = bcm_encrypt_ffb_key_record(
                k_ffb,
                0,
                rolling_counter=0,
                freq_code=f_code,
            )
            return [(s, by_slot.get(s, zero_blk)) for s in range(1, max_s + 1)]

        restored_real_count = min(7, len(populated_slots))
        entries = _build_restore_entries(freq_code)
        pdu_80_02 = bcm_build_wfs_80_02(entries)
        try:
            resp2 = link.request_wfs(pdu_80_02, expected_first_byte=0xC0, timeout=3.5)
        except UdsNegativeResponse as exc_22:
            if exc_22.nrc != 0x22:
                raise
            resp2 = b""
            for cand_freq in (0x03, 0x02, 0x01, 0x00):
                if cand_freq == freq_code:
                    continue
                cand_entries = _build_restore_entries(cand_freq)
                try:
                    link.request_wfs(pdu_80_01, expected_first_byte=0xC0, timeout=3.0)
                    resp2 = link.request_wfs(bcm_build_wfs_80_02(cand_entries), expected_first_byte=0xC0, timeout=3.5)
                    if resp2[:2] == b"\xc0\x02":
                        entries = cand_entries
                        break
                except UdsNegativeResponse as retry_exc:
                    if retry_exc.nrc == 0x22:
                        continue
                    raise
        if resp2[:2] != b"\xc0\x02":
            reporter.warning(
                tr("can.bcm.ffb_key_slot_restore_80_02_rejected", resp2=resp2.hex().upper())
            )
            return False
        if not _is_in_memory_bus(link):
            time.sleep(0.15)
        reporter.info(
            tr("can.bcm.preserved_restored_entries_count_learned_ffb_key", entries_count=restored_real_count)
        )
        return True

    if not _is_in_memory_bus(link):
        time.sleep(0.10)
    reporter.info(
        tr("can.bcm.restored_ffb_channel_secret_k_ffb_nvm")
    )
    return True


def _read_bcm_job3_target_in_session(
    link: BcmCanLink,
    profile: dict[str, Any],
    *,
    target_addr: int,
    trigger_80_01_pdu: bytes | None = None,
) -> dict[str, Any]:
    """Run one two-stage WFS Job 3 queue pass to read 16-byte RAM at `target_addr` and working `GFA`."""
    _enter_bcm_diagnostic_session(link, 0x01, timeout=1.2)
    if not link.via_gateway:
        link.send_komfort_wake_burst()
    link.drain_rx(quick=True)
    link.xcp_connect(profile=profile, timeout=1.2)

    buf_addr = int(profile["wfs_rx_buf"])
    desc_addr = int(profile["wfs_rx_desc"])
    job3_state_addr = int(profile["job3_state_addr"])
    template_size = (job3_state_addr - buf_addr) + 1

    pre_state = link.xcp_read_memory(job3_state_addr, 17, timeout=1.2)
    if len(pre_state) == 17 and pre_state[0] not in (0, 1):
        if _hard_reset_and_wait_bcm(link, profile=profile):
            link.xcp_connect(profile=profile, timeout=1.2)

    ram_snapshot = link.xcp_read_memory(buf_addr, template_size, timeout=1.5)
    stage1, stage2 = bcm_build_job3_injection_stages(profile, ram_snapshot, target_addr=target_addr)

    for attempt in range(2):
        try:
            if not link.via_gateway:
                link.send_komfort_wake_burst()
            link.drain_rx(quick=True)
            link.send_isotp_channel(
                BCM_WFS_TX_ID,
                BCM_WFS_RX_ID,
                stage1,
                wait_desc_addr=desc_addr,
                expected_desc_val=buf_addr,
                st_min_floor=0.008,
                timeout=2.5,
            )
            break
        except TimeoutError:
            if attempt == 0:
                if not link.via_gateway:
                    link.send_komfort_wake_burst()
                if not _is_in_memory_bus(link):
                    time.sleep(0.25)
                link.drain_rx(quick=True)
                continue
            raise

    time.sleep(0.02 if _is_in_memory_bus(link) else 0.25)
    if not link.via_gateway:
        link.send_komfort_wake_burst()
    armed_state = link.xcp_read_memory(job3_state_addr, 17, timeout=1.2)
    if armed_state[0] != 3:
        raise RuntimeError(
            tr(
                "can.bcm.stage_1_did_not_arm_crypto_job",
                job3_state_addr=f'{job3_state_addr:08X}',
                armed_state=armed_state.hex(),
            )
        )

    queue_base_addr = int(profile["queue_base_addr"])
    q0_off = queue_base_addr - buf_addr
    expected_q0 = stage2[q0_off : q0_off + 8]
    q0_actual = b""
    st2_actual = b""
    stage2_verified = False
    for attempt in range(2):
        try:
            if not link.via_gateway:
                link.send_komfort_wake_burst()
            link.drain_rx(quick=True)
            link.send_isotp_channel(
                BCM_WFS_TX_ID,
                BCM_WFS_RX_ID,
                stage2,
                wait_desc_addr=desc_addr,
                expected_desc_val=buf_addr,
                st_min_floor=0.008,
                timeout=2.5,
            )
        except TimeoutError:
            if attempt == 0:
                if not link.via_gateway:
                    link.send_komfort_wake_burst()
                if not _is_in_memory_bus(link):
                    time.sleep(0.25)
                link.drain_rx(quick=True)
                continue
            raise

        if not _is_in_memory_bus(link):
            time.sleep(0.15)
        if not link.via_gateway:
            link.send_komfort_wake_burst()
        try:
            q0_actual = link.xcp_read_memory(queue_base_addr, 8, timeout=1.2)
            st2_actual = link.xcp_read_memory(job3_state_addr, 1, timeout=1.2)
        except (*TRANSPORT_ERRORS, RuntimeError):
            q0_actual = b""
            st2_actual = b""
            if not link.via_gateway:
                link.send_komfort_wake_burst()
            with contextlib.suppress(Exception):
                link.xcp_connect(profile=profile, timeout=1.2)
                q0_actual = link.xcp_read_memory(queue_base_addr, 8, timeout=1.2)
                st2_actual = link.xcp_read_memory(job3_state_addr, 1, timeout=1.2)

        if q0_actual == expected_q0 and len(st2_actual) >= 1 and st2_actual[0] == 3:
            stage2_verified = True
            break
        if attempt == 0:
            if not link.via_gateway:
                link.send_komfort_wake_burst()
            if not _is_in_memory_bus(link):
                time.sleep(0.25)
            link.drain_rx(quick=True)

    if not stage2_verified:
        raise RuntimeError(
            tr(
                "can.bcm.stage_2_did_not_load_crypto_job",
                queue_base_addr=f'{queue_base_addr:08X}',
                q0_actual=q0_actual.hex() or '—',
                expected_q0=expected_q0.hex(),
                job3_state_addr=f'{job3_state_addr:08X}',
                st2_actual=st2_actual.hex() or '—',
            )
        )

    pdu_trigger = trigger_80_01_pdu if trigger_80_01_pdu is not None else (b"\x80\x01" + bytes(16))
    wfs_resp_hex = ""
    wfs_err = ""
    wfs_last_nrc: int | None = None
    for wfs_attempt in range(2):
        try:
            wfs_resp = link.request_wfs(pdu_trigger, expected_first_byte=0xC0, timeout=3.5)
            wfs_resp_hex = wfs_resp.hex()
            wfs_err = ""
            wfs_last_nrc = None
            break
        except TRANSPORT_ERRORS as exc:
            wfs_err = f"{type(exc).__name__}: {exc}"
            if wfs_attempt == 0:
                if not link.via_gateway:
                    link.send_komfort_wake_burst()
                if not _is_in_memory_bus(link):
                    time.sleep(0.15)
                link.drain_rx(quick=True)
                continue
            break
        except UdsNegativeResponse as exc:
            wfs_err = f"{type(exc).__name__}: {exc}"
            wfs_last_nrc = exc.nrc
            if wfs_attempt == 0 and exc.nrc in (0x21, 0x22, 0x35, 0x37):
                if exc.nrc == 0x35 and trigger_80_01_pdu is None:
                    with contextlib.suppress(Exception):
                        cand_raw = link.xcp_read_memory(int(profile["gfa_aes_buf"]), 16, timeout=1.2)
                        if len(cand_raw) == 16 and cand_raw not in (bytes(16), b"\xff" * 16):
                            cand_gfa = bcm_gfa_raw_to_working(cand_raw)
                            fb_k = getattr(link, "_bcm_fallback_k_ffb", None)
                            cand_kffb = fb_k if (isinstance(fb_k, bytes) and len(fb_k) == 16) else (b"\x01" * 16)
                            pdu_trigger = bcm_build_wfs_80_01(cand_gfa, cand_kffb)
                if not link.via_gateway:
                    link.send_komfort_wake_burst()
                time.sleep(0.01 if _is_in_memory_bus(link) else 0.35)
                link.drain_rx(quick=True)
                continue
            break
        except Exception as exc:
            wfs_err = f"{type(exc).__name__}: {exc}"
            break
    if not link.via_gateway:
        link.send_komfort_wake_burst()

    final_state = b""
    if _is_in_memory_bus(link):
        poll_delays: tuple[float, ...] = (0.01,)
    elif wfs_last_nrc == 0x35:
        # When WFS `80 01` returns `7F 80 01 35`, the firmware rejected before starting the scheduler (Virgin GFA == 00*16).
        poll_delays = (0.05, 0.1)
    else:
        poll_delays = (0.05, 0.1, 0.2, 0.5, 1.0, 2.0)
    for delay in poll_delays:
        time.sleep(delay)
        try:
            final_state = link.xcp_read_memory(job3_state_addr, 17, timeout=1.2)
        except (*TRANSPORT_ERRORS, RuntimeError):
            if not link.via_gateway:
                link.send_komfort_wake_burst()
            with contextlib.suppress(Exception):
                link.xcp_connect(profile=profile, timeout=1.2)
            continue
        if (
            len(final_state) == 17
            and final_state[0] == 1
            and final_state[1:17] != bytes(16)
            and (armed_state[1:17] == bytes(16) or final_state[1:17] != armed_state[1:17])
        ):
            break
    if (
        len(final_state) < 17
        or final_state[0] != 1
        or final_state[1:17] == bytes(16)
        or (armed_state[1:17] != bytes(16) and final_state[1:17] == armed_state[1:17])
    ):
        diag_q0 = ""
        diag_cur = ""
        diag_sel = ""
        with contextlib.suppress(Exception):
            diag_q0 = link.xcp_read_memory(queue_base_addr, 8, timeout=0.8).hex()
            diag_cur = link.xcp_read_memory(int(profile["current_queue_addr"]), 2, timeout=0.8).hex()
            diag_sel = link.xcp_read_memory(int(profile["selected_queue_addr"]), 1, timeout=0.8).hex()
        diag_parts = [
            f"queue0={diag_q0 or '—'}",
            f"cur={diag_cur or '—'}",
            f"sel={diag_sel or '—'}",
            f"wfs_resp={wfs_resp_hex or '—'}",
        ]
        if wfs_err:
            diag_parts.append(f"wfs_err={wfs_err}")
        diag_summary = ", ".join(diag_parts)
        sched_err = RuntimeError(
            tr(
                "can.bcm.crypto_job_3_scheduler_did_not_complete",
                job3_state_addr=f'{job3_state_addr:08X}',
                final_state=final_state.hex(),
                diag_summary=diag_summary,
            )
        )
        sched_err._wfs_nrc = wfs_last_nrc  # type: ignore[attr-defined]
        sched_err._template_sha256 = hashlib.sha256(ram_snapshot).hexdigest()  # type: ignore[attr-defined]
        raise sched_err

    def _xcp_read_with_reconnect(addr: int, size: int) -> bytes:
        try:
            return link.xcp_read_memory(addr, size, timeout=1.2)
        except (*TRANSPORT_ERRORS, RuntimeError):
            if not link.via_gateway:
                link.send_komfort_wake_burst()
            link.xcp_connect(profile=profile, timeout=1.2)
            return link.xcp_read_memory(addr, size, timeout=1.2)

    gfa_raw = _xcp_read_with_reconnect(int(profile["gfa_aes_buf"]), 16)
    last_rk = _xcp_read_with_reconnect(int(profile["last_round_key_addr"]), 16)
    gfa_working = bcm_gfa_raw_to_working(gfa_raw)
    recovered = bcm_recover_ika_from_job3(final_state[1:17], last_rk, gfa_working)
    return {
        "plaintext_bytes": bytes.fromhex(recovered["ika_hex"]),
        "plaintext_hex": recovered["ika_hex"],
        "gfa_working": gfa_working,
        "gfa_working_hex": gfa_working.hex(),
        "gfa_raw_hex": gfa_raw.hex(),
        "last_round_key_hex": last_rk.hex(),
        "job3_output_hex": recovered["job3_output_hex"],
        "encrypted_final_hex": recovered["final_block_hex"],
        "template_sha256": hashlib.sha256(ram_snapshot).hexdigest(),
        "wfs_trigger_response": wfs_resp_hex,
    }


def _require_ffb_slots_backed_up(ffb_backup: dict[str, Any]) -> None:
    """Fail closed before `80 01` if DID 0x1983 reports learned FFB keys that were not backed up."""
    learned = (ffb_backup.get("status_before") or {}).get("ffb_learned_count")
    if isinstance(learned, int) and learned > 0 and not ffb_backup.get("populated_slots"):
        raise RuntimeError(
            tr("can.bcm.did_0x1983_reports_learned_learned_ffb_key", learned=learned)
        )


def _persist_ffb_backup(
    backup: dict[str, Any],
    *,
    output_dir: Path | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> None:
    """Log and optionally save backed-up FFB key material to disk BEFORE WFS `80 01` clears DFLASH."""
    k_ffb = bytes(backup.get("k_ffb") or b"")
    slots = list(backup.get("populated_slots") or [])
    if len(k_ffb) != 16 and not slots:
        return
    slot_summary = ", ".join(
        f"#{s.get('slot')}:{s.get('display_id')}({s.get('rolling_counter', 0)})" for s in slots
    )
    k_ffb_masked = _mask_key_hex(k_ffb) if len(k_ffb) == 16 else "—"
    reporter.can_log(
        tr(
            "can.bcm.ffb_pre_wipe_backup_before_wfs_80",
            k_ffb_masked=k_ffb_masked,
            freq_code=f"{int(backup.get('freq_code', 3)):02X}",
            slot_summary=slot_summary,
        )
    )
    if output_dir is not None:
        try:
            bkp_payload = {
                "timestamp_utc": datetime.now(timezone.utc).isoformat(),
                "k_ffb_hex": k_ffb.hex(),
                "freq_code": int(backup.get("freq_code", 0x03)) & 0xFF,
                "populated_slots": slots,
            }
            _atomic_write_text(
                output_dir / "bcm_ffb_backup.json",
                json.dumps(bkp_payload, ensure_ascii=False, indent=2) + "\n",
            )
        except OSError as exc:
            reporter.warning(
                tr("can.bcm.could_not_save_pre_wipe_ffb_backup", exc=exc)
            )


def _is_wfs_8001_gfa_unprogrammed_error(exc: BaseException) -> bool:
    return getattr(exc, "_wfs_nrc", None) == 0x35 or "7f800135" in str(exc).lower()


def _recover_virgin_bcm_keys_after_nrc35(
    link: BcmCanLink,
    profile: dict[str, Any],
    *,
    status_before: dict[str, Any] | None = None,
    k_ffb_hex: str = "",
    template_sha256: str = "",
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, str] | None:
    """Resolve `IKA` cleanly when WFS `80 01` returns `7F 80 01 35` because `GFA` is Virgin / unprogrammed (`00*16`)."""
    with contextlib.suppress(Exception):
        link.xcp_connect(profile=profile, timeout=1.0)
        gfa_aes_raw = link.xcp_read_memory(int(profile["gfa_aes_buf"]), 16, timeout=1.0)
        if len(gfa_aes_raw) == 16 and gfa_aes_raw not in (bytes(16), b"\xff" * 16):
            return None

    ika_bytes: bytes | None = None
    with contextlib.suppress(Exception):
        raw_xcp_ika = link.xcp_read_memory(int(profile["ika_working_addr"]), 16, timeout=1.0)
        if len(raw_xcp_ika) == 16 and raw_xcp_ika not in (bytes(16), b"\xff" * 16, b"\xeb" * 16, BCM_CP_AES_CHECK_PT):
            ika_bytes = raw_xcp_ika

    st = dict(status_before or {})
    if ika_bytes is None and ("ika_virgin" not in st or st.get("ika_virgin") is None):
        with contextlib.suppress(Exception):
            st = _read_bcm_status_in_session(link, include_nvm_slots=False, profile=profile)
    ks_flags = st.get("ks_subfunc_flags")
    is_virgin_ika = bool(st.get("ika_virgin") is True or (isinstance(ks_flags, int) and (ks_flags & 0x01) == 0))
    if ika_bytes is None and not is_virgin_ika:
        return None

    if not _hard_reset_and_wait_bcm(link, profile=profile):
        reporter.warning(
            tr("can.bcm.warning_09_bcm_did_not_confirm_hardreset")
        )
    clean_kffb = "" if k_ffb_hex in ("00" * 16, "ff" * 16) else k_ffb_hex
    if ika_bytes is not None:
        reporter.info(
            tr(
                "can.bcm.bcm_virgin_state_ika_read",
                mask_key_hex=_mask_key_hex(ika_bytes),
            )
        )
        return {
            "ika_hex": ika_bytes.hex(),
            "ika_virgin": "true" if is_virgin_ika else "",
            "gfa_working_hex": "",
            "gfa_raw_hex": "00" * 16,
            "gfa_virgin": "true",
            "k_ffb_hex": clean_kffb,
            "last_round_key_hex": "",
            "job3_output_hex": "",
            "encrypted_ika_final_hex": "",
            "template_sha256": template_sha256,
        }

    reporter.info(tr("can.bcm.bcm_virgin_ika_shadow_flash_protected"))
    return {
        "ika_hex": "",
        "ika_virgin": "true",
        "gfa_working_hex": "",
        "gfa_raw_hex": "00" * 16,
        "gfa_virgin": "true",
        "k_ffb_hex": clean_kffb,
        "last_round_key_hex": "",
        "job3_output_hex": "",
        "encrypted_ika_final_hex": "",
        "template_sha256": template_sha256,
    }


def _read_bcm_keys_in_session(
    link: BcmCanLink,
    profile: dict[str, Any],
    *,
    pre_status: dict[str, Any] | None = None,
    preserve_ffb: bool = True,
    output_dir: Path | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, str]:
    """Run two-stage WFS Job 3 queue + XCP read to recover working `IKA`, `GFA`, and `K_ffb`, restoring SRAM & FFB keys."""
    ffb_backup = (
        _backup_bcm_ffb_for_read(link, profile=profile, pre_status=pre_status)
        if preserve_ffb
        else {"k_ffb": b"", "freq_code": 0x03, "populated_slots": []}
    )
    if preserve_ffb:
        _persist_ffb_backup(ffb_backup, output_dir=output_dir, reporter=reporter)
        _require_ffb_slots_backed_up(ffb_backup)

    status_before = ffb_backup.get("status_before") or pre_status
    k_ffb_hex = ffb_backup["k_ffb"].hex() if len(ffb_backup.get("k_ffb") or b"") == 16 else ""
    ika_trigger_pdu: bytes | None = None
    pass1_gfa_working: bytes | None = None

    # If `NvM 0x02` (`K_ffb`) is blocked on UDS `23 12` / XCP, run a first Job 3 pass targeting
    # `ffb_nvm_key_addr` (`0x40005D24` on EA/0511, `0x40004356` on DD/0273) even when 0 slots are learned.
    # Job 3 (priority 0x01) reads `K_ffb` before Job 5 (priority 0x0A) or `80 01` NvM writes touch `NvM 0x02`.
    if (
        preserve_ffb
        and len(ffb_backup.get("k_ffb") or b"") != 16
        and profile.get("ffb_nvm_key_addr")
    ):
        try:
            kffb_pass = _read_bcm_job3_target_in_session(
                link,
                profile,
                target_addr=int(profile["ffb_nvm_key_addr"]),
            )
        except RuntimeError as exc_p1:
            if _is_wfs_8001_gfa_unprogrammed_error(exc_p1):
                virgin_res = _recover_virgin_bcm_keys_after_nrc35(
                    link,
                    profile,
                    status_before=status_before,
                    k_ffb_hex=k_ffb_hex,
                    template_sha256=str(getattr(exc_p1, "_template_sha256", "") or ""),
                    reporter=reporter,
                )
                if virgin_res is not None:
                    return virgin_res
            raise
        ffb_backup["k_ffb"] = kffb_pass["plaintext_bytes"]
        k_ffb_hex = kffb_pass["plaintext_hex"]
        pass1_gfa_working = kffb_pass["gfa_working"]
        _persist_ffb_backup(ffb_backup, output_dir=output_dir, reporter=reporter)
        ika_trigger_pdu = bcm_build_wfs_80_01(pass1_gfa_working, ffb_backup["k_ffb"])
        _hard_reset_and_wait_bcm(link, profile=profile)

    try:
        with contextlib.suppress(Exception):
            link._bcm_fallback_k_ffb = ffb_backup.get("k_ffb") if len(ffb_backup.get("k_ffb") or b"") == 16 else None
        ika_pass = _read_bcm_job3_target_in_session(
            link,
            profile,
            target_addr=int(profile["ika_working_addr"]),
            trigger_80_01_pdu=ika_trigger_pdu,
        )
    except Exception as exc_ika:
        if isinstance(exc_ika, RuntimeError) and _is_wfs_8001_gfa_unprogrammed_error(exc_ika):
            virgin_res = _recover_virgin_bcm_keys_after_nrc35(
                link,
                profile,
                status_before=status_before,
                k_ffb_hex=k_ffb_hex,
                template_sha256=str(getattr(exc_ika, "_template_sha256", "") or ""),
                reporter=reporter,
            )
            if virgin_res is not None:
                return virgin_res
        if preserve_ffb and len(ffb_backup.get("k_ffb") or b"") == 16:
            gfa_restore = pass1_gfa_working
            if gfa_restore is None:
                with contextlib.suppress(Exception):
                    gfa_err_raw = link.xcp_read_memory(int(profile["gfa_aes_buf"]), 16, timeout=1.2)
                    if gfa_err_raw not in (bytes(16), b"\xff" * 16):
                        gfa_restore = bcm_gfa_raw_to_working(gfa_err_raw)
            with contextlib.suppress(Exception):
                _hard_reset_and_wait_bcm(link, profile=profile)
                if gfa_restore is not None:
                    _restore_bcm_ffb_after_read(link, gfa_restore, ffb_backup, reporter=reporter)
        raise

    gfa_working = ika_pass["gfa_working"]

    # Restore clean working IKA in SRAM from NvM so repeated reads and subsequent 2E 00BE/00BD writes are deterministic.
    if not _hard_reset_and_wait_bcm(link, profile=profile):
        reporter.warning(
            tr("can.bcm.warning_09_bcm_did_not_confirm_hardreset")
        )

    # Restore pre-existing K_ffb & learned FFB remote keys that `80 01` cleared in DFLASH.
    if preserve_ffb:
        try:
            _restore_bcm_ffb_after_read(link, gfa_working, ffb_backup, reporter=reporter)
        except Exception as exc:
            reporter.warning(
                tr("can.bcm.could_not_auto_restore_ffb_keys_exc", exc=exc, mask_key_hex=_mask_key_hex(k_ffb_hex))
            )

    reporter.info(
        tr(
            "can.bcm.bcm_ika_mask_key_hex_gfa_mask",
            mask_key_hex=_mask_key_hex(ika_pass['plaintext_hex']),
            mask_key_hex_2=_mask_key_hex(gfa_working),
            k_ffb_hex=f' | K_ffb: {_mask_key_hex(k_ffb_hex)}' if k_ffb_hex else '',
        )
    )
    return {
        "ika_hex": ika_pass["plaintext_hex"],
        "gfa_working_hex": ika_pass["gfa_working_hex"],
        "gfa_raw_hex": ika_pass["gfa_raw_hex"],
        "k_ffb_hex": k_ffb_hex,
        "last_round_key_hex": ika_pass["last_round_key_hex"],
        "job3_output_hex": ika_pass["job3_output_hex"],
        "encrypted_ika_final_hex": ika_pass["encrypted_final_hex"],
        "template_sha256": ika_pass["template_sha256"],
    }


def can_bcm_read_all(
    port: str,
    *,
    interface: str = "slcan",
    bus: Any | None = None,
    via_gateway: bool = False,
    gateway_bridge: bool = False,
    gateway_channel: int = 0,
    sw_profile: str | None = None,
    include_keys: bool = False,
    session_dir: Path | None = None,
    out_root: Path | None = None,
    log_path: Path | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Single-session read of 09 BCM on connect: passport, KS/FFB status, NvM FFB slots, and ODIS DTCs (plus optional keyless IKA/GFA)."""
    can_xcp = bool(include_keys and ((not via_gateway) or gateway_bridge))
    pre_keys_warning = ""
    if can_xcp and via_gateway and gateway_bridge and not sw_profile:
        try:
            _precheck_bcm_profile_before_bridge(
                port,
                interface=interface,
                bus=bus,
                sw_profile=sw_profile,
                reporter=reporter,
            )
        except Exception as exc:
            can_xcp = False
            pre_keys_warning = str(exc)
            reporter.warning(
                tr("can.bcm.auto_ika_gfa_read_via_xcp_skipped", exc=exc)
            )
    total_steps = 4 if can_xcp else 3
    with _managed_bcm_session(
        port,
        interface=interface,
        log_path=log_path,
        bus=bus,
        via_gateway=via_gateway,
        gateway_bridge=gateway_bridge,
        gateway_channel=gateway_channel,
        needs_raw_komfort=can_xcp,
        sw_profile=sw_profile,
        reporter=reporter,
    ) as (link, bridged):
        reporter.step(
            1,
            total_steps,
            tr("can.bcm.reading_09_bcm_passport_uds_0x70e_0x778"),
        )
        passport = _read_bcm_passport_in_session(link)
        if not passport:
            raise RuntimeError(tr("can.bcm.09_bcm_0x70e_0x778_did_not_respond"))
        profile = bcm_detect_profile(passport, sw_profile=sw_profile)
        sup = bcm_support_info(passport, sw_profile=sw_profile)
        if sup["warning"]:
            reporter.warning(sup["warning"])

        reporter.step(
            2,
            total_steps,
            tr("can.bcm.reading_component_protection_status_ffb_remote_key"),
        )
        status = _read_bcm_status_in_session(link, include_nvm_slots=True, profile=profile)

        reporter.step(
            3,
            total_steps,
            tr("can.bcm.reading_decoding_dtcs_uds_19_02"),
        )
        dtcs: list[dict[str, Any]] | None = None
        dtc_warning = ""
        try:
            dtcs = _read_bcm_dtcs_in_session(link)
        except Exception as exc:
            dtc_warning = str(exc) or type(exc).__name__
            reporter.warning(tr("can.bcm.dtc_read_failed_exc", exc=dtc_warning))

        eff_session_dir = _resolve_bcm_session_dir(
            passport,
            profile,
            "bcm_read",
            session_dir=session_dir,
            out_root=out_root,
            dumps=True,
            reporter=reporter,
        )

        ika_hex = ""
        ika_virgin = ""
        gfa_working_hex = ""
        gfa_virgin = ""
        k_ffb_hex = ""
        keys_warning = pre_keys_warning
        if can_xcp:
            reporter.step(
                4,
                total_steps,
                tr("can.bcm.reading_ika_gfa_keys_wfs_ch_3"),
            )
            try:
                _require_verified_bcm_profile(passport, profile, sw_profile=sw_profile)
                key_info = _read_bcm_keys_in_session(
                    link,
                    profile,
                    pre_status=status,
                    output_dir=eff_session_dir,
                    reporter=reporter,
                )
                ika_hex = key_info["ika_hex"]
                ika_virgin = key_info.get("ika_virgin", "")
                gfa_working_hex = key_info["gfa_working_hex"]
                gfa_virgin = key_info.get("gfa_virgin", "")
                k_ffb_hex = key_info.get("k_ffb_hex", "")
            except Exception as exc:
                keys_warning = str(exc)
                reporter.warning(
                    tr("can.bcm.auto_ika_gfa_read_via_xcp_skipped_2", exc=exc)
                )

        result: dict[str, Any] = {
            "ecu_kind": "bcm",
            "operation": "read_all",
            "flash_writes": False,
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "via_gateway": bool(via_gateway),
            "gateway_bridged": bool(bridged),
            "profile": profile,
            "officially_supported": bool(sup["verified"]),
            "support_warning": sup["warning"],
            "passport": passport,
            "status": status,
            "dtcs": dtcs,
            "ika_hex": ika_hex,
            "gfa_working_hex": gfa_working_hex,
            "k_ffb_hex": k_ffb_hex,
            "keys_warning": keys_warning,
            "dtc_warning": dtc_warning,
        }
        if ika_virgin == "true":
            result["ika_virgin"] = ika_virgin
        if gfa_virgin == "true":
            result["gfa_virgin"] = gfa_virgin
        _try_save_bcm_session_report(result, eff_session_dir, reporter=reporter)
        return result


def _read_bcm_gfa_in_session(
    link: BcmCanLink,
    profile: dict[str, Any],
    *,
    pre_status: dict[str, Any] | None = None,
    preserve_ffb: bool = True,
    output_dir: Path | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, str]:
    """Read BCM working `GFA` keyless via WFS Ch 3 + XCP `SHORT_UPLOAD`, preserving `K_ffb` and learned FFB keys."""
    ffb_backup = (
        _backup_bcm_ffb_for_read(link, profile=profile, pre_status=pre_status)
        if preserve_ffb
        else {"k_ffb": b"", "freq_code": 0x03, "populated_slots": []}
    )
    if preserve_ffb:
        _persist_ffb_backup(ffb_backup, output_dir=output_dir, reporter=reporter)
        _require_ffb_slots_backed_up(ffb_backup)
    k_ffb_hex = ffb_backup["k_ffb"].hex() if len(ffb_backup.get("k_ffb") or b"") == 16 else ""

    if (
        preserve_ffb
        and len(ffb_backup.get("k_ffb") or b"") != 16
        and profile.get("ffb_nvm_key_addr")
    ):
        try:
            kffb_pass = _read_bcm_job3_target_in_session(
                link,
                profile,
                target_addr=int(profile["ffb_nvm_key_addr"]),
            )
        except RuntimeError as exc_gfa_p1:
            if _is_wfs_8001_gfa_unprogrammed_error(exc_gfa_p1):
                with contextlib.suppress(Exception):
                    _hard_reset_and_wait_bcm(link, profile=profile)
                raise RuntimeError(
                    tr("can.bcm.bcm_gfa_not_programmed_virgin", id=profile["id"])
                ) from exc_gfa_p1
            raise
        ffb_backup["k_ffb"] = kffb_pass["plaintext_bytes"]
        k_ffb_hex = kffb_pass["plaintext_hex"]
        _persist_ffb_backup(ffb_backup, output_dir=output_dir, reporter=reporter)
        gfa_working = kffb_pass["gfa_working"]
        if not _hard_reset_and_wait_bcm(link, profile=profile):
            reporter.warning(
                tr("can.bcm.warning_09_bcm_did_not_confirm_hardreset_2")
            )
        try:
            _restore_bcm_ffb_after_read(link, gfa_working, ffb_backup, reporter=reporter)
        except Exception as exc:
            reporter.warning(
                tr("can.bcm.could_not_auto_restore_ffb_keys_exc", exc=exc, mask_key_hex=_mask_key_hex(k_ffb_hex))
            )
        reporter.info(
            tr(
                "can.bcm.bcm_gfa_read_profile_id_mask_key_2",
                id=profile['id'],
                mask_key_hex=_mask_key_hex(gfa_working),
                mask_key_hex_2=_mask_key_hex(k_ffb_hex),
            )
        )
        return {
            "gfa_working_hex": kffb_pass["gfa_working_hex"],
            "gfa_raw_hex": kffb_pass["gfa_raw_hex"],
            "k_ffb_hex": k_ffb_hex,
            "last_round_key_hex": kffb_pass["last_round_key_hex"],
            "wfs_trigger_response": kffb_pass["wfs_trigger_response"],
        }

    _enter_bcm_diagnostic_session(link, 0x01, timeout=1.2)
    if not link.via_gateway:
        link.send_komfort_wake_burst()
    link.xcp_connect(profile=profile, timeout=1.2)
    wfs_gfa_nrc: int | None = None
    try:
        wfs_resp = link.request_wfs(b"\x80\x01" + bytes(16), expected_first_byte=0xC0, timeout=3.5)
        wfs_resp_hex = wfs_resp.hex()
    except UdsNegativeResponse as exc:
        wfs_gfa_nrc = exc.nrc
        wfs_resp_hex = repr(exc)
    except Exception as exc:
        wfs_resp_hex = repr(exc)
    time.sleep(0.01 if _is_in_memory_bus(link) else 0.05)

    gfa_raw = link.xcp_read_memory(int(profile["gfa_aes_buf"]), 16, timeout=1.2)
    last_rk = link.xcp_read_memory(int(profile["last_round_key_addr"]), 16, timeout=1.2)
    if gfa_raw in (bytes(16), b"\xff" * 16):
        if wfs_gfa_nrc == 0x35:
            raise RuntimeError(
                tr("can.bcm.bcm_gfa_not_programmed_virgin", id=profile["id"])
            )
        raise RuntimeError(
            tr(
                "can.bcm.gfa_buffer_0x_gfa_aes_buf_empty",
                gfa_aes_buf=f"{int(profile['gfa_aes_buf']):08X}",
                gfa_raw=gfa_raw.hex(),
                id=profile['id'],
            )
        )
    gfa_working = bcm_gfa_raw_to_working(gfa_raw)
    if preserve_ffb:
        try:
            _restore_bcm_ffb_after_read(link, gfa_working, ffb_backup, reporter=reporter)
        except Exception as exc:
            reporter.warning(
                tr("can.bcm.could_not_auto_restore_ffb_keys_exc", exc=exc, mask_key_hex=_mask_key_hex(k_ffb_hex))
            )
    reporter.info(
        tr("can.bcm.bcm_gfa_read_profile_id_mask_key", id=profile['id'], mask_key_hex=_mask_key_hex(gfa_working))
    )
    return {
        "gfa_working_hex": gfa_working.hex(),
        "gfa_raw_hex": gfa_raw.hex(),
        "k_ffb_hex": k_ffb_hex,
        "last_round_key_hex": last_rk.hex(),
        "wfs_trigger_response": wfs_resp_hex,
    }


def can_bcm_status(
    port: str,
    *,
    interface: str = "slcan",
    bus: Any | None = None,
    via_gateway: bool = False,
    gateway_bridge: bool = False,
    gateway_channel: int = 0,
    sw_profile: str | None = None,
    include_nvm_slots: bool = True,
    session_dir: Path | None = None,
    out_root: Path | None = None,
    log_path: Path | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Read 09 BCM passport, Component Protection (`KS`) state, RF frequency (`0x0A65`), and learned FFB remote keys over UDS."""
    with _managed_bcm_session(
        port,
        interface=interface,
        log_path=log_path,
        bus=bus,
        via_gateway=via_gateway,
        gateway_bridge=gateway_bridge,
        gateway_channel=gateway_channel,
        needs_raw_komfort=False,
        sw_profile=sw_profile,
        reporter=reporter,
    ) as (link, bridged):
        reporter.step(
            1,
            2,
            tr("can.bcm.reading_09_bcm_passport_uds_0x70e_0x778"),
        )
        passport = _read_bcm_passport_in_session(link)
        if not passport:
            raise RuntimeError(tr("can.bcm.09_bcm_0x70e_0x778_did_not_respond"))
        profile = bcm_detect_profile(passport, sw_profile=sw_profile)
        sup = bcm_support_info(passport, sw_profile=sw_profile)
        if sup["warning"]:
            reporter.warning(sup["warning"])
        reporter.step(
            2,
            2,
            tr("can.bcm.reading_component_protection_ks_ffb_remote_key"),
        )
        status = _read_bcm_status_in_session(link, include_nvm_slots=include_nvm_slots, profile=profile)
        result: dict[str, Any] = {
            "ecu_kind": "bcm",
            "operation": "status",
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "via_gateway": bool(via_gateway),
            "gateway_bridged": bool(bridged),
            "profile": profile,
            "officially_supported": bool(sup["verified"]),
            "support_warning": sup["warning"],
            "passport": passport,
            "status": status,
        }
        eff_session_dir = _resolve_bcm_session_dir(
            passport,
            profile,
            "bcm_status",
            session_dir=session_dir,
            out_root=out_root,
            dumps=True,
            reporter=reporter,
        )
        _try_save_bcm_session_report(result, eff_session_dir, reporter=reporter)
        return result


def _precheck_bcm_profile_before_bridge(
    port: str,
    *,
    interface: str = "slcan",
    bus: Any | None = None,
    sw_profile: str | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Verify 09 BCM UDS passport & profile support over normal J533 routing BEFORE launching the J533 RAM bridge."""
    if sw_profile:
        return {}
    pre_passport: dict[str, Any] = {}
    try:
        with _managed_bcm_session(
            port,
            interface=interface,
            log_path=None,
            bus=bus,
            via_gateway=True,
            gateway_bridge=False,
            needs_raw_komfort=False,
            sw_profile=sw_profile,
            reporter=reporter,
        ) as (pre_link, _):
            try:
                pre_passport = _read_bcm_passport_in_session(pre_link)
                pre_profile = bcm_detect_profile(pre_passport, sw_profile=sw_profile)
                _require_verified_bcm_profile(pre_passport, pre_profile, sw_profile=sw_profile)
            finally:
                if pre_passport:
                    with contextlib.suppress(*TRANSPORT_ERRORS, UdsNegativeResponse, UnexpectedUdsResponse):
                        _enter_bcm_diagnostic_session(pre_link, 0x01, timeout=0.8)
    finally:
        if bus is None and interface != "dpdu":
            time.sleep(0.15)
    return pre_passport


def _verify_bcm_reachable_on_bridge(link: BcmCanLink, gateway_channel: int) -> None:
    """Confirm 11-bit UDS reachability of `09 BCM` (`0x70E -> 0x778`) over the J533 RAM bridge before running XCP/WFS."""
    if _enter_bcm_diagnostic_session(link, 0x03, timeout=1.5):
        return
    raise RuntimeError(
        tr("can.bcm.09_bcm_0x70e_0x778_did_not_answer", gateway_channel=gateway_channel)
    )


def _ensure_bcm_ks_nmh_active_before_write(
    link: BcmCanLink,
    *,
    reporter: OperationReporter = NULL_REPORTER,
) -> bool:
    """Ensure BCM Vector NMH is in an active state (`< 2`) BEFORE the first `22 02F9` key-write challenge.

    In MPC5607B BCM firmware (`FUN_000BC35A`), the KS/CP crypto engine (`FUN_000C24B6`) only runs when
    `FUN_0007562E() < 2` (`RepeatMessage = 0` or `NormalOperation = 1`). On a bench with KL15 OFF (or
    behind J533 gateway with KL15 OFF), BCM can stay trapped in `ReadySleep (2)` where `22 02F9` locks
    `Dcm` into `E_PENDING / NRC 0x78` indefinitely (#379/#380/#382/#387/#399). Calling `UDS 11 01`
    BEFORE any `2E 00BE` write cleanly boots BCM into its 4.0 s `RepeatMessage (0)` window (`NMH < 2`).
    Returns True if a pre-write `11 01` reset was performed.
    """
    fake_bus = _is_in_memory_bus(link)
    needs_reset = False

    if not link.via_gateway and not link._hw_uds and not link._should_use_hw_uds():
        # Direct Komfort CAN: BCM broadcasts 0x3C0 (Klemmen_Status_01) every 100 ms (byte 2 bit 1 = ZAS_Kl_15).
        # If KL15 is OFF, BCM is either already in ReadySleep (NMH == 2) or near the end of its 4 s
        # RepeatMessage window, so a pre-write 11 01 guarantees a full fresh 4 s active NMH window.
        saw_3c0 = False
        kl15_on = False
        deadline = time.monotonic() + (0.0 if fake_bus else 0.25)
        while True:
            rem = max(0.0, deadline - time.monotonic())
            try:
                msg = link.bus.recv(timeout=0.0 if fake_bus else min(0.05, rem))
            except Exception:
                break
            if msg is None:
                if fake_bus or time.monotonic() >= deadline:
                    break
                continue
            aid = int(getattr(msg, "arbitration_id", 0))
            data = bytes(getattr(msg, "data", b"") or b"")
            if aid == 0x3C0 and len(data) >= 3:
                saw_3c0 = True
                kl15_on = (data[2] & 0x02) != 0
                break
            if not fake_bus and time.monotonic() >= deadline:
                break
        if saw_3c0:
            needs_reset = not kl15_on
        else:
            # Fallback when 0x3C0 was not observed within the short sniff window: check DID 0x1992.
            with contextlib.suppress(*TRANSPORT_ERRORS, UdsNegativeResponse, UnexpectedUdsResponse):
                resp_1992 = link.request_uds(b"\x22\x19\x92", 0x62, timeout=1.0)
                if len(resp_1992) >= 4 and (resp_1992[3] & 0x01) == 0:
                    needs_reset = True
    else:
        # Via J533 gateway or hardware ISO-TP: raw 0x1B00000E / 0x3C0 are not visible, so check
        # synchronous standard VAG Terminal status DID 0x1992 (byte 0 bit 0 = KL15 / DAT_4000113d).
        with contextlib.suppress(*TRANSPORT_ERRORS, UdsNegativeResponse, UnexpectedUdsResponse):
            resp_1992 = link.request_uds(b"\x22\x19\x92", 0x62, timeout=1.0)
            if len(resp_1992) >= 4 and (resp_1992[3] & 0x01) == 0:
                needs_reset = True

    if not needs_reset:
        return False

    reporter.info(tr("can.bcm.waking_bcm_nmh_via_reset_before_ks"))
    reset_ok = _hard_reset_and_wait_bcm(link)
    if reset_ok:
        _enter_bcm_diagnostic_session(link, 0x03, timeout=1.5)
    return reset_ok


def _request_bcm_cp_challenge(
    link: BcmCanLink,
    *,
    timeout: float = 3.0,
    max_attempts: int = 5,
) -> bytes:
    """Request KS key-write challenge `22 02 F9`, safely retrying transient `NRC 0x21`/`0x22` and wake timeouts without hard-reset."""
    fake_bus = _is_in_memory_bus(link)
    delay = 0.01 if fake_bus else 0.35
    attempts = max(1, int(max_attempts))
    last_nrc_exc: UdsNegativeResponse | None = None
    timeout_retries = 0
    for attempt in range(attempts):
        try:
            return link.request_uds(b"\x22\x02\xf9", 0x62, timeout=timeout)
        except TimeoutError as exc:
            # On direct Komfort CAN, one Vector NMH 0x1B000010 wake burst can wake a BCM in
            # PrepareBusSleep/BusSleep into RepeatMessage (0) so FUN_000C24B6() finishes 22 02F9.
            if (
                timeout_retries == 0
                and attempt + 1 < attempts
                and not link.via_gateway
                and not link._hw_uds
                and not link._should_use_hw_uds()
            ):
                timeout_retries += 1
                link.send_komfort_wake_burst(repeat=2)
                if not fake_bus:
                    time.sleep(0.15)
                continue
            raise RuntimeError(tr("can.bcm.ks_challenge_02f9_timeout_kl15_nmh")) from exc
        except UdsNegativeResponse as exc:
            if exc.nrc not in (0x21, 0x22):
                raise
            last_nrc_exc = exc
            if attempt + 1 >= attempts:
                break
            time.sleep(delay)
            if attempt >= 1 or exc.nrc == 0x22:
                # Safe session toggle (10 01 -> 10 03); NEVER hard-reset here because 2E 00BE may already have written new IKA.
                _enter_bcm_diagnostic_session(link, 0x01, timeout=1.2)
                if not link.via_gateway and not link._hw_uds:
                    link.send_komfort_wake_burst()
                _enter_bcm_diagnostic_session(link, 0x03, timeout=1.2)
            elif not link.via_gateway and not link._hw_uds:
                link.send_komfort_wake_burst()
    assert last_nrc_exc is not None
    if last_nrc_exc.nrc == 0x21:
        raise RuntimeError(
            tr("can.bcm.09_bcm_rejected_ks_challenge_request_22", attempts=attempts)
        ) from last_nrc_exc
    raise last_nrc_exc


def can_bcm_read_gfa(
    port: str,
    *,
    interface: str = "slcan",
    bus: Any | None = None,
    via_gateway: bool = False,
    gateway_bridge: bool = False,
    gateway_channel: int = 0,
    sw_profile: str | None = None,
    session_dir: Path | None = None,
    output_dir: Path | None = None,
    out_root: Path | None = None,
    log_path: Path | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Read BCM group key `GFA` keyless via WFS Ch 3 Job 5 trigger + XCP `SHORT_UPLOAD` (zero flash writes)."""
    pre_passport: dict[str, Any] = {}
    if via_gateway and gateway_bridge and not sw_profile:
        pre_passport = _precheck_bcm_profile_before_bridge(
            port,
            interface=interface,
            bus=bus,
            sw_profile=sw_profile,
            reporter=reporter,
        )
    with _managed_bcm_session(
        port,
        interface=interface,
        log_path=log_path,
        bus=bus,
        via_gateway=via_gateway,
        gateway_bridge=gateway_bridge,
        gateway_channel=gateway_channel,
        needs_raw_komfort=True,
        sw_profile=sw_profile,
        reporter=reporter,
    ) as (link, bridged):
        reporter.step(
            1,
            2,
            tr("can.bcm.identifying_09_bcm_connecting_xcp_agent"),
        )
        passport = pre_passport or _read_bcm_passport_in_session(link)
        profile = bcm_detect_profile(passport, sw_profile=sw_profile)
        _require_verified_bcm_profile(passport, profile, sw_profile=sw_profile)
        if bridged and pre_passport:
            _verify_bcm_reachable_on_bridge(link, gateway_channel)
        eff_session_dir = _resolve_bcm_session_dir(
            passport,
            profile,
            "bcm_gfa",
            session_dir=session_dir,
            output_dir=output_dir,
            out_root=out_root,
            dumps=True,
            reporter=reporter,
        )
        reporter.step(
            2,
            2,
            tr("can.bcm.reading_gfa_group_key_wfs_job_5"),
        )
        gfa_info = _read_bcm_gfa_in_session(link, profile, output_dir=eff_session_dir, reporter=reporter)
        status = _read_bcm_status_in_session(link, include_nvm_slots=True, profile=profile)
        result: dict[str, Any] = {
            "ecu_kind": "bcm",
            "operation": "read_gfa",
            "flash_writes": False,
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "via_gateway": bool(via_gateway),
            "gateway_bridged": bool(bridged),
            "profile": profile,
            "passport": passport,
            "status": status,
            **gfa_info,
        }
        _try_save_bcm_session_report(result, eff_session_dir, reporter=reporter)
        return result


def can_bcm_read_keys(
    port: str,
    *,
    interface: str = "slcan",
    bus: Any | None = None,
    via_gateway: bool = False,
    gateway_bridge: bool = False,
    gateway_channel: int = 0,
    sw_profile: str | None = None,
    session_dir: Path | None = None,
    output_dir: Path | None = None,
    out_root: Path | None = None,
    log_path: Path | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Read both BCM `IKA` (individual key) and `GFA` (vehicle group key) via WFS Ch 3 queue + XCP (zero flash writes)."""
    pre_passport: dict[str, Any] = {}
    if via_gateway and gateway_bridge and not sw_profile:
        pre_passport = _precheck_bcm_profile_before_bridge(
            port,
            interface=interface,
            bus=bus,
            sw_profile=sw_profile,
            reporter=reporter,
        )
    with _managed_bcm_session(
        port,
        interface=interface,
        log_path=log_path,
        bus=bus,
        via_gateway=via_gateway,
        gateway_bridge=gateway_bridge,
        gateway_channel=gateway_channel,
        needs_raw_komfort=True,
        sw_profile=sw_profile,
        reporter=reporter,
    ) as (link, bridged):
        reporter.step(
            1,
            2,
            tr("can.bcm.identifying_09_bcm_connecting_xcp_agent"),
        )
        passport = pre_passport or _read_bcm_passport_in_session(link)
        profile = bcm_detect_profile(passport, sw_profile=sw_profile)
        _require_verified_bcm_profile(passport, profile, sw_profile=sw_profile)
        if bridged and pre_passport:
            _verify_bcm_reachable_on_bridge(link, gateway_channel)

        eff_session_dir = _resolve_bcm_session_dir(
            passport,
            profile,
            "bcm_keys",
            session_dir=session_dir,
            output_dir=output_dir,
            out_root=out_root,
            dumps=True,
            reporter=reporter,
        )

        reporter.step(
            2,
            2,
            tr("can.bcm.reading_ika_gfa_wfs_ch_3_xcp"),
        )
        key_info = _read_bcm_keys_in_session(link, profile, output_dir=eff_session_dir, reporter=reporter)
        status = _read_bcm_status_in_session(link, include_nvm_slots=True, profile=profile)

        result: dict[str, Any] = {
            "ecu_kind": "bcm",
            "operation": "read_keys",
            "flash_writes": False,
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "via_gateway": bool(via_gateway),
            "gateway_bridged": bool(bridged),
            "profile": profile,
            "passport": passport,
            "status": status,
            **key_info,
        }
        if eff_session_dir is not None:
            _try_save_bcm_session_report(result, eff_session_dir, reporter=reporter)
            try:
                out_file = eff_session_dir / "bcm_keys.json"
                keys_snapshot = dict(result)
                keys_snapshot["output_path"] = str(out_file)
                _atomic_write_text(out_file, json.dumps(keys_snapshot, ensure_ascii=False, indent=2) + "\n")
                result["output_path"] = str(out_file)
            except OSError as exc:
                reporter.warning(
                    tr("can.bcm.09_bcm_keys_read_but_could_not", exc=exc)
                )
        return result


def can_bcm_write_keys(
    port: str,
    *,
    current_ika: bytes | str,
    new_ika: bytes | str | None = None,
    new_gfa: bytes | str | None = None,
    restore_gfa: bytes | str | None = None,
    hard_reset: bool = True,
    interface: str = "slcan",
    bus: Any | None = None,
    via_gateway: bool = False,
    gateway_bridge: bool = False,
    gateway_channel: int = 0,
    sw_profile: str | None = None,
    session_dir: Path | None = None,
    out_root: Path | None = None,
    log_path: Path | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Write personalized `IKA` (`2E 00BE`) and/or vehicle group key `GFA` (`2E 00BD`) to 09 BCM over standard UDS (`0x70E/0x778`).

    Important BCM firmware rule (`FUN_000BF998` / `FUN_000BFA5E`):
    - Writing `DID 0x00BE` (`new_ika`) automatically erases the stored `GFA` to `16 x 0xFF` and immediately switches
      the active key to `new_ika`.
    - Therefore, `new_ika` (`0x00BE`) is always written FIRST (encrypted under `current_ika`), and `new_gfa` (or
      `restore_gfa`) (`0x00BD`) is written SECOND (encrypted under the updated `active_ika`).
    """
    cur_ika_bytes = _norm_current_ika_16b(current_ika, "current_ika")
    if cur_ika_bytes == BCM_CP_AES_CHECK_PT:
        raise ValueError(tr("can.bcm.refusing_aes_check_constant_as_virgin_ika"))
    new_ika_bytes = _norm_key_16b(new_ika, "new_ika") if _has_key_input(new_ika) else None
    eff_gfa_input = new_gfa if _has_key_input(new_gfa) else restore_gfa
    new_gfa_bytes = _norm_key_16b(eff_gfa_input, "new_gfa") if _has_key_input(eff_gfa_input) else None

    if new_ika_bytes is not None and (
        new_ika_bytes == BCM_CP_AES_CHECK_PT
        or (
            new_ika_bytes in BCM_KNOWN_VIRGIN_IKAS
            and (new_gfa_bytes is not None or cur_ika_bytes in BCM_KNOWN_VIRGIN_IKAS)
        )
    ):
        raise ValueError(tr("can.bcm.refusing_virgin_ika_as_new_ika"))

    if new_ika_bytes is None and new_gfa_bytes is None:
        raise ValueError("At least one of new_ika or new_gfa must be specified for can_bcm_write_keys()")

    with _managed_bcm_session(
        port,
        interface=interface,
        log_path=log_path,
        bus=bus,
        via_gateway=via_gateway,
        gateway_bridge=gateway_bridge,
        gateway_channel=gateway_channel,
        needs_raw_komfort=False,
        sw_profile=sw_profile,
        reporter=reporter,
    ) as (link, bridged):
        total_steps = (1 if new_ika_bytes is not None else 0) + (1 if new_gfa_bytes is not None else 0) + 1
        step_idx = 1
        reporter.step(
            step_idx,
            total_steps,
            tr("can.bcm.identifying_09_bcm_before_writing_cp_ks"),
        )
        passport = _read_bcm_passport_in_session(link)
        if not passport:
            raise RuntimeError(tr("can.bcm.09_bcm_0x70e_0x778_did_not_respond"))
        if new_ika_bytes is None and new_gfa_bytes is not None:
            raw_0440 = b""
            with contextlib.suppress(Exception):
                raw_0440 = link.request_uds(b"\x22\x04\x40", 0x62, timeout=1.5)
            p_0440 = raw_0440[3:] if len(raw_0440) > 3 else b""
            if p_0440 and ((p_0440[6] if len(p_0440) >= 7 else p_0440[0]) & 0x01) != 0:
                raise RuntimeError(tr("can.bcm.virgin_bcm_requires_00be_before_00bd"))
        active_ika = cur_ika_bytes
        used_cur_ika = cur_ika_bytes
        ika_written = False
        gfa_written = False
        challenge_ika_hex = ""
        challenge_gfa_hex = ""

        # Before any key mutation (2E 00BE / 00BD), ensure BCM Vector NMH is active (< 2) so 22 02F9
        # does not deadlock Dcm in E_PENDING / NRC 0x78 on a bench with KL15 OFF (#379/#380/#382/#387/#399).
        _ensure_bcm_ks_nmh_active_before_write(link, reporter=reporter)

        if new_ika_bytes is not None:
            step_idx += 1
            reporter.step(
                step_idx,
                total_steps,
                tr("can.bcm.requesting_22_02f9_challenge_writing_individual_key"),
            )
            _keep_bcm_gateway_bus_awake(link, min_interval_s=0.5)
            _enter_bcm_diagnostic_session(link, 0x03, timeout=1.5)
            candidate_ikas: list[bytes] = [cur_ika_bytes]
            if cur_ika_bytes in BCM_KNOWN_VIRGIN_IKAS:
                for cand in BCM_KNOWN_VIRGIN_IKAS:
                    if cand not in candidate_ikas:
                        candidate_ikas.append(cand)

            resp_be = b""
            for cand_idx, cand_ika in enumerate(candidate_ikas):
                ch_resp = _request_bcm_cp_challenge(link, timeout=3.0)
                challenge_ika_hex = ch_resp[3:].hex()
                container_ika = bcm_build_cp_key_container(cand_ika, new_ika_bytes, BCM_CP_KEY_TYPE_IKA)
                try:
                    resp_be = link.request_uds(b"\x2e\x00\xbe" + container_ika, 0x6E, timeout=6.0)
                    used_cur_ika = cand_ika
                    break
                except UdsNegativeResponse as exc_be:
                    if exc_be.nrc in (0x31, 0x35):
                        if cand_idx + 1 < len(candidate_ikas):
                            next_cand = candidate_ikas[cand_idx + 1]
                            reporter.info(
                                tr(
                                    "can.bcm.virgin_ika_candidate_rejected_retrying",
                                    nrc=f"0x{exc_be.nrc:02X}",
                                    next_ika=_mask_key_hex(next_cand),
                                )
                            )
                            continue
                        raise RuntimeError(
                            tr(
                                "can.bcm.write_00be_rejected_nrc35_wrong_current_ika",
                                nrc=f"0x{exc_be.nrc:02X}",
                            )
                        ) from exc_be
                    raise
            if resp_be[:3] != b"\x6e\x00\xbe":
                raise RuntimeError(f"Unexpected 2E 00BE response: {resp_be.hex()}")
            ika_written = True
            active_ika = new_ika_bytes
            reporter.info(
                tr("can.bcm.new_ika_accepted_09_bcm_6e_00be", mask_key_hex=_mask_key_hex(new_ika_bytes))
            )
            if new_gfa_bytes is not None and not _is_in_memory_bus(link):
                time.sleep(0.15)

        if new_gfa_bytes is not None:
            step_idx += 1
            reporter.step(
                step_idx,
                total_steps,
                tr("can.bcm.requesting_22_02f9_challenge_writing_vehicle_group"),
            )
            try:
                ch_resp = _request_bcm_cp_challenge(link, timeout=3.0)
                challenge_gfa_hex = ch_resp[3:].hex()
                container_gfa = bcm_build_cp_key_container(active_ika, new_gfa_bytes, BCM_CP_KEY_TYPE_GFA)
                try:
                    resp_bd = link.request_uds(b"\x2e\x00\xbd" + container_gfa, 0x6E, timeout=6.0)
                except UdsNegativeResponse as exc_bd:
                    if exc_bd.nrc == 0x22 and not ika_written:
                        raise RuntimeError(tr("can.bcm.virgin_bcm_requires_00be_before_00bd")) from exc_bd
                    raise
                if resp_bd[:3] != b"\x6e\x00\xbd":
                    raise RuntimeError(f"Unexpected 2E 00BD response: {resp_bd.hex()}")
            except Exception as exc:
                if ika_written:
                    profile_partial = bcm_detect_profile(passport, sw_profile=sw_profile)
                    partial_res: dict[str, Any] = {
                        "ecu_kind": "bcm",
                        "operation": "write_keys_partial",
                        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
                        "via_gateway": bool(via_gateway),
                        "gateway_bridged": bool(bridged),
                        "profile": profile_partial,
                        "passport": passport,
                        "ika_written": True,
                        "gfa_written": False,
                        "active_ika_hex": active_ika.hex(),
                        "new_gfa_hex": new_gfa_bytes.hex() if new_gfa_bytes else "",
                        "challenge_ika_hex": challenge_ika_hex,
                        "challenge_gfa_hex": challenge_gfa_hex,
                        "error": str(exc),
                    }
                    partial_dir = _resolve_bcm_session_dir(
                        passport,
                        profile_partial,
                        "bcm_write_keys_partial",
                        session_dir=session_dir,
                        out_root=out_root,
                        dumps=False,
                        reporter=reporter,
                    )
                    _try_save_bcm_session_report(partial_res, partial_dir, reporter=reporter)
                    raise RuntimeError(
                        tr(
                            "can.bcm.warning_new_ika_active_ika_was_already",
                            active_ika=active_ika.hex().upper(),
                            exc=exc,
                        )
                    ) from exc
                raise
            gfa_written = True
            reporter.info(
                tr("can.bcm.group_key_gfa_accepted_09_bcm_6e", mask_key_hex=_mask_key_hex(new_gfa_bytes))
            )

        reset_ok = False
        if hard_reset:
            reset_ok = _hard_reset_and_wait_bcm(link)

        status_after = _read_bcm_status_in_session(link, include_nvm_slots=False)
        profile_w = bcm_detect_profile(passport, sw_profile=sw_profile)
        result_w: dict[str, Any] = {
            "ecu_kind": "bcm",
            "operation": "write_keys",
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "via_gateway": bool(via_gateway),
            "gateway_bridged": bool(bridged),
            "profile": profile_w,
            "passport": passport,
            "ika_written": ika_written,
            "gfa_written": gfa_written,
            "used_current_ika_hex": used_cur_ika.hex(),
            "active_ika_hex": active_ika.hex(),
            "new_gfa_hex": new_gfa_bytes.hex() if new_gfa_bytes else "",
            "challenge_ika_hex": challenge_ika_hex,
            "challenge_gfa_hex": challenge_gfa_hex,
            "hard_reset_sent": reset_ok,
            "status_after": status_after,
        }
        eff_session_dir = _resolve_bcm_session_dir(
            passport,
            profile_w,
            "bcm_write_keys",
            session_dir=session_dir,
            out_root=out_root,
            dumps=False,
            reporter=reporter,
        )
        _try_save_bcm_session_report(result_w, eff_session_dir, reporter=reporter)
        return result_w


def can_bcm_adapt_ffb(
    port: str,
    *,
    gfa: bytes | str | None = None,
    kc: bytes | str | None = None,
    k_ffb: bytes | str | None = None,
    entries: list[tuple[int, bytes | str]] | None = None,
    keys: list[dict[str, Any]] | None = None,
    freq_code: int | None = None,
    clear_all: bool = False,
    verify_after: bool = True,
    interface: str = "slcan",
    bus: Any | None = None,
    via_gateway: bool = False,
    gateway_bridge: bool = False,
    gateway_channel: int = 0,
    sw_profile: str | None = None,
    session_dir: Path | None = None,
    out_root: Path | None = None,
    log_path: Path | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Adapt FFB remote keys in 09 BCM via stock WFS Channel 3 protocol (`0x17F8140E -> 0x17FA0E14`, `80 01` + `80 02`)."""
    provided_gfa_bytes = _norm_key_16b(gfa, "gfa") if _has_key_input(gfa) else None  # type: ignore[arg-type]

    if _has_key_input(k_ffb):
        k_ffb_bytes = _norm_key_16b(k_ffb, "k_ffb")  # type: ignore[arg-type]
    elif _has_key_input(kc):
        kc_bytes = _norm_key_16b(kc, "kc")  # type: ignore[arg-type]
        k_ffb_bytes = bcm_derive_k_ffb(kc_bytes)
    else:
        raise ValueError("Either kc (Immobilizer master key K_c) or k_ffb must be provided for FFB adaptation")

    entry_by_slot: dict[int, bytes] = {}
    key_specs_by_slot: dict[int, tuple[int | bytes, int, bytes]] = {}
    real_keys_count = 0
    if clear_all:
        real_keys_count = 0
    elif entries is not None:
        # BCM 80 02 handler (`0x000B8814` on DD/0273, `0x000C795E` on EA/0511) requires sequential 1..N header nibbles,
        # while UHF RF reception (`0x000B5A02` / `0x000B96D4`) binds each key's immobilizer number `1..7` to its exact
        # BCM hardware slot `1..7`. Keep valid `1..7` slot positions and pad intermediate empty slots with encrypted
        # Serial=0x00000000 (`FUN_000b675a` marks 0x00000000/0xFFFFFFFF unlearned in `learned_mask`).
        non_empty = [
            (int(slot_num), c_val)
            for slot_num, c_val in entries
            if _has_key_input(c_val)
        ]
        if len(non_empty) > 7:
            raise ValueError(f"BCM supports at most 7 FFB remote key slots, got {len(non_empty)}")
        used_entry_slots: set[int] = set()
        for seq_idx, (slot_num, c_val) in enumerate(non_empty, start=1):
            c_bytes = _norm_key_16b(c_val, f"FFB entry #{seq_idx}")
            dec_chk = bcm_parse_ffb_key_plaintext(bcm_aes128_ecb_decrypt(k_ffb_bytes, c_bytes))
            is_zero_placeholder = bool(
                dec_chk.get("crc_ok") and dec_chk.get("serial_be_hex") in ("00000000", "FFFFFFFF")
            )
            if 1 <= slot_num <= 7 and slot_num not in used_entry_slots:
                hw_slot = slot_num
            else:
                hw_slot = next(c for c in range(1, 8) if c not in used_entry_slots)
            used_entry_slots.add(hw_slot)
            entry_by_slot[hw_slot] = c_bytes
            if not is_zero_placeholder:
                real_keys_count += 1
    elif keys is not None:
        if len(keys) > 7:
            raise ValueError(f"BCM supports at most 7 FFB remote key slots, got {len(keys)}")
        used_key_slots: set[int] = set()
        for idx, k_item in enumerate(keys, start=1):
            raw_sn = k_item.get("slot_number", k_item.get("slot"))
            if raw_sn is not None:
                hw_slot = int(raw_sn)
                if not (1 <= hw_slot <= 7):
                    raise ValueError(f"FFB key #{idx} slot_number must be 1..7, got {raw_sn!r}")
                if hw_slot in used_key_slots:
                    raise ValueError(f"Duplicate FFB key slot_number #{hw_slot}")
            else:
                hw_slot = next(c for c in range(1, 8) if c not in used_key_slots)
            used_key_slots.add(hw_slot)

            ser_val = k_item.get("serial_id")
            if isinstance(ser_val, str):
                ser_clean = "".join(ser_val.split()).replace("0x", "").replace("0X", "")
                if len(ser_clean) != 8:
                    raise ValueError(f"FFB key #{idx} serial_id must be 8 hex digits, got {ser_val!r}")
                ser_arg: int | bytes = int(ser_clean, 16)
            elif "serial_le_hex" in k_item:
                ser_raw = bytes.fromhex(str(k_item["serial_le_hex"]))
                if len(ser_raw) != 4:
                    raise ValueError(f"FFB key #{idx} serial_le_hex must be 4 bytes, got {len(ser_raw)}")
                ser_arg = ser_raw
            elif isinstance(ser_val, (bytes, bytearray, memoryview)):
                ser_raw = bytes(ser_val)
                if len(ser_raw) != 4:
                    raise ValueError(f"FFB key #{idx} serial_id must be 4 bytes, got {len(ser_raw)}")
                ser_arg = ser_raw
            elif isinstance(ser_val, int) and not isinstance(ser_val, bool):
                ser_arg = ser_val
            else:
                raise ValueError(f"FFB key #{idx} missing serial_id")
            cnt_val = int(k_item.get("rolling_counter", 0))
            flags_raw = k_item.get("flags")
            if flags_raw is None and k_item.get("flags_hex"):
                flags_clean = "".join(str(k_item["flags_hex"]).split()).replace("0x", "").replace("0X", "")
                if len(flags_clean) != 6:
                    raise ValueError(f"FFB key #{idx} flags_hex must be 6 hex digits (3 bytes), got {k_item['flags_hex']!r}")
                flags_raw = bytes.fromhex(flags_clean)
            if flags_raw is None:
                flags_b = b"\x00\x00\x00"
            elif isinstance(flags_raw, (bytes, bytearray, memoryview)) and len(flags_raw) == 3:
                flags_b = bytes(flags_raw)
            else:
                raise ValueError(f"FFB key #{idx} flags must be 3 bytes, got {flags_raw!r}")
            key_specs_by_slot[hw_slot] = (ser_arg, cnt_val, flags_b)
        real_keys_count = len(key_specs_by_slot)
    else:
        raise ValueError("Specify entries, keys, or clear_all=True for can_bcm_adapt_ffb()")

    pre_passport: dict[str, Any] = {}
    if provided_gfa_bytes is None and via_gateway and gateway_bridge and not sw_profile:
        pre_passport = _precheck_bcm_profile_before_bridge(
            port,
            interface=interface,
            bus=bus,
            sw_profile=sw_profile,
            reporter=reporter,
        )

    with _managed_bcm_session(
        port,
        interface=interface,
        log_path=log_path,
        bus=bus,
        via_gateway=via_gateway,
        gateway_bridge=gateway_bridge,
        gateway_channel=gateway_channel,
        needs_raw_komfort=True,
        sw_profile=sw_profile,
        reporter=reporter,
    ) as (link, bridged):
        reporter.step(
            1,
            4,
            tr("can.bcm.reading_09_bcm_rf_configuration_did_0x0a65"),
        )
        passport = pre_passport or _read_bcm_passport_in_session(link)
        profile = bcm_detect_profile(passport, sw_profile=sw_profile)
        status_before = _read_bcm_status_in_session(link, include_nvm_slots=False)
        eff_freq = int(status_before.get("freq_code", 0x03) if freq_code is None else freq_code) & 0xFF

        if provided_gfa_bytes is not None:
            gfa_bytes = provided_gfa_bytes
            gfa_source = "provided"
        else:
            _require_verified_bcm_profile(passport, profile, sw_profile=sw_profile)
            reporter.info(
                tr("can.bcm.gfa_key_not_provided_reading_gfa_09")
            )
            gfa_info = _read_bcm_gfa_in_session(link, profile, preserve_ffb=False, reporter=reporter)
            gfa_bytes = bytes.fromhex(gfa_info["gfa_working_hex"])
            gfa_source = "bcm_xcp"

        def _build_entries_from_key_specs(f_code: int) -> list[tuple[int, bytes]]:
            if not key_specs_by_slot:
                return []
            max_s = max(key_specs_by_slot)
            zero_blk = bcm_encrypt_ffb_key_record(
                k_ffb_bytes,
                0,
                rolling_counter=0,
                freq_code=f_code,
            )
            built: list[tuple[int, bytes]] = []
            for s_num in range(1, max_s + 1):
                spec = key_specs_by_slot.get(s_num)
                if spec is None:
                    built.append((s_num, zero_blk))
                else:
                    s_arg, c_arg, fl_b = spec
                    built.append(
                        (
                            s_num,
                            bcm_encrypt_ffb_key_record(
                                k_ffb_bytes,
                                s_arg,
                                rolling_counter=c_arg,
                                freq_code=f_code,
                                flags=fl_b,
                            ),
                        )
                    )
            return built

        norm_entries: list[tuple[int, bytes]] = []
        if clear_all:
            norm_entries = []
        elif entries is not None:
            if entry_by_slot:
                max_s = max(entry_by_slot)
                if len(entry_by_slot) == max_s:
                    norm_entries = [(s_num, entry_by_slot[s_num]) for s_num in range(1, max_s + 1)]
                else:
                    first_c = next(iter(entry_by_slot.values()))
                    dec0 = bcm_parse_ffb_key_plaintext(bcm_aes128_ecb_decrypt(k_ffb_bytes, first_c))
                    pad_freq = (
                        int(dec0["freq_code"]) & 0x03
                        if dec0.get("crc_ok")
                        else (int(status_before["freq_code"]) & 0x03 if "freq_code" in status_before else (eff_freq & 0x03))
                    )
                    zero_blk = bcm_encrypt_ffb_key_record(
                        k_ffb_bytes,
                        0,
                        rolling_counter=0,
                        freq_code=pad_freq,
                    )
                    norm_entries = [(s_num, entry_by_slot.get(s_num, zero_blk)) for s_num in range(1, max_s + 1)]
        elif keys is not None:
            # If the live BCM just reported its DID 0x0A65 frequency in Step 1, prefer the BCM's actual DID 0x0A65
            # frequency code because BCM firmware (`0x000C7998` on EA/0511) rejects any 80 02 record whose P[8]
            # differs from `(DID_0A65[0] >> 1) & 3` with `7F 80 02 22`.
            if status_before.get("rf_0a65_hex") and "freq_code" in status_before:
                live_bcm_freq = int(status_before["freq_code"]) & 0x03
                if eff_freq != live_bcm_freq:
                    reporter.info(
                        tr(
                            "can.bcm.key_frequency_synchronized_09_bcm_did_0x0a65",
                            live_bcm_freq=f'{live_bcm_freq:02X}',
                            get=BCM_FREQUENCIES.get(live_bcm_freq, hex(live_bcm_freq)),
                        )
                    )
                    eff_freq = live_bcm_freq
            norm_entries = _build_entries_from_key_specs(eff_freq)

        pdu_80_01 = bcm_build_wfs_80_01(gfa_bytes, k_ffb_bytes)
        pdu_80_02 = bcm_build_wfs_80_02(norm_entries)

        def _err_wfs_80_02_nrc35(extra_detail: str = "") -> RuntimeError:
            suffix = f" ({extra_detail})" if extra_detail else ""
            return RuntimeError(
                tr("can.bcm.09_bcm_rejected_80_02_ffb_key", suffix=suffix)
            )

        def _run_wfs_80_01_02(cur_pdu_80_01: bytes) -> tuple[bytes, bytes, int, list[tuple[int, bytes]], bytes]:
            nonlocal norm_entries, eff_freq, pdu_80_02
            r_80_01 = _request_wfs_80_01_with_settle_retry(link, cur_pdu_80_01, timeout=3.0)
            if r_80_01[:2] != b"\xc0\x01":
                raise RuntimeError(
                    tr("can.bcm.bcm_rejected_80_01_received_r_80", r_80_01=r_80_01.hex().upper())
                )

            reporter.step(
                3,
                4,
                tr(
                    "can.bcm.wfs_ch_3_step_2_0x17f8140e_sending",
                    norm_entries_count=real_keys_count,
                    get=BCM_FREQUENCIES.get(eff_freq, hex(eff_freq)),
                ),
            )
            try:
                r_80_02 = link.request_wfs(pdu_80_02, expected_first_byte=0xC0, timeout=3.5)
            except UdsNegativeResponse as exc_22:
                if exc_22.nrc != 0x22 or not key_specs_by_slot:
                    raise
                # NRC 0x22 on `80 02` is exclusively a 2-bit RF frequency code mismatch (`P[8] != (DID_0A65[0] >> 1) & 3`).
                # Probe remaining 2-bit frequency codes (prioritizing 0x03 = 434.42 MHz).
                r_80_02 = b""
                for cand_freq in (0x03, 0x02, 0x01, 0x00):
                    if cand_freq == eff_freq:
                        continue
                    cand_entries = _build_entries_from_key_specs(cand_freq)
                    cand_80_02 = bcm_build_wfs_80_02(cand_entries)
                    try:
                        r_80_01 = link.request_wfs(cur_pdu_80_01, expected_first_byte=0xC0, timeout=3.0)
                        r_80_02 = link.request_wfs(cand_80_02, expected_first_byte=0xC0, timeout=3.5)
                        if r_80_02[:2] == b"\xc0\x02":
                            eff_freq = cand_freq
                            norm_entries = cand_entries
                            pdu_80_02 = cand_80_02
                            break
                    except UdsNegativeResponse as retry_exc:
                        if retry_exc.nrc == 0x22:
                            continue
                        raise
                if r_80_02[:2] != b"\xc0\x02":
                    raise
            return r_80_01, r_80_02, eff_freq, norm_entries, pdu_80_02

        reporter.step(
            2,
            4,
            tr("can.bcm.wfs_ch_3_step_1_0x17f8140e_sending"),
        )
        try:
            resp_80_01, resp_80_02, eff_freq, norm_entries, pdu_80_02 = _run_wfs_80_01_02(pdu_80_01)
        except UdsNegativeResponse as exc_wfs:
            if exc_wfs.nrc != 0x35:
                raise
            can_xcp_fallback = (
                gfa_source == "provided"
                and not (passport and bcm_is_non_continental(passport))
                and (bool(profile.get("matched")) or bool(sw_profile))
            )
            if can_xcp_fallback:
                reporter.warning(
                    tr("can.bcm.09_bcm_rejected_80_02_7f_80")
                )
                try:
                    gfa_info = _read_bcm_gfa_in_session(link, profile, preserve_ffb=False, reporter=reporter)
                    actual_bcm_gfa = bytes.fromhex(gfa_info["gfa_working_hex"])
                except Exception as xcp_exc:
                    raise _err_wfs_80_02_nrc35(str(xcp_exc)) from exc_wfs
                if actual_bcm_gfa == gfa_bytes:
                    raise _err_wfs_80_02_nrc35(
                        tr("can.bcm.xcp_read_gfa_matches_provided_value")
                    ) from exc_wfs
                gfa_bytes = actual_bcm_gfa
                gfa_source = "bcm_xcp_fallback"
                pdu_80_01 = bcm_build_wfs_80_01(gfa_bytes, k_ffb_bytes)
                try:
                    resp_80_01, resp_80_02, eff_freq, norm_entries, pdu_80_02 = _run_wfs_80_01_02(pdu_80_01)
                except UdsNegativeResponse as retry_35:
                    if retry_35.nrc == 0x35:
                        raise _err_wfs_80_02_nrc35(
                            tr("can.bcm.retry_after_auto_reading_09_bcm_gfa")
                        ) from retry_35
                    raise
            else:
                raise _err_wfs_80_02_nrc35() from exc_wfs
        if resp_80_02[:2] != b"\xc0\x02":
            raise RuntimeError(
                tr(
                    "can.bcm.bcm_rejected_80_02_key_records_received",
                    resp_80_02=resp_80_02.hex().upper(),
                    eff_freq=f'{eff_freq:02X}',
                )
            )

        reporter.step(
            4,
            4,
            tr("can.bcm.verifying_stored_ffb_key_slots_09_bcm"),
        )
        time.sleep(0.15)
        status_after = _read_bcm_status_in_session(link, include_nvm_slots=verify_after, profile=profile)
        reporter.info(
            tr(
                "can.bcm.ffb_adaptation_completed_c0_01_c0_02",
                norm_entries_count=real_keys_count,
                ffb_1983_hex=status_after.get('ffb_1983_hex', ''),
            )
        )
        result_ffb: dict[str, Any] = {
            "ecu_kind": "bcm",
            "operation": "adapt_ffb",
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "via_gateway": bool(via_gateway),
            "gateway_bridged": bool(bridged),
            "profile": profile,
            "passport": passport,
            "gfa_source": gfa_source,
            "gfa_hex": gfa_bytes.hex(),
            "k_ffb_hex": k_ffb_bytes.hex(),
            "freq_code": eff_freq,
            "freq_label": BCM_FREQUENCIES.get(eff_freq, f"0x{eff_freq:02X}"),
            "keys_adapted": real_keys_count,
            "pdu_80_01_hex": pdu_80_01.hex(),
            "resp_80_01_hex": resp_80_01.hex(),
            "pdu_80_02_hex": pdu_80_02.hex(),
            "resp_80_02_hex": resp_80_02.hex(),
            "status_before": status_before,
            "status_after": status_after,
        }
        eff_session_dir = _resolve_bcm_session_dir(
            passport,
            profile,
            "bcm_adapt_ffb",
            session_dir=session_dir,
            out_root=out_root,
            dumps=False,
            reporter=reporter,
        )
        _try_save_bcm_session_report(result_ffb, eff_session_dir, reporter=reporter)
        return result_ffb


def can_bcm_adapt_ffb_from_cluster(
    port: str,
    *,
    fpke_dflash: bytes | None = None,
    fpke_cflash: bytes | None = None,
    gfa_override: bytes | str | None = None,
    prefer_raw_eel_6a: bool = True,
    sync_bcm_gfa_to_cluster: bool = False,
    current_bcm_ika: bytes | str | None = None,
    interface: str = "slcan",
    bus: Any | None = None,
    via_gateway: bool = False,
    gateway_bridge: bool = False,
    gateway_channel: int = 0,
    sw_profile: str | None = None,
    session_dir: Path | None = None,
    out_root: Path | None = None,
    log_path: Path | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Read `K_c`, `GFA (/1)`, and learned keys from `17 FPK_E` (live over CAN or from provided Dflash) and adapt `09 BCM` FFB."""
    # Verify bridge availability BEFORE reading FPK_E over CAN or any flash write (2E 00BD GFA sync)
    if via_gateway and not gateway_bridge:
        raise RuntimeError(
            tr("can.bcm.ffb_remote_key_adaptation_wfs_channel_3")
        )

    dflash_bytes = fpke_dflash
    cluster_read_report: dict[str, Any] | None = None
    cluster_read_out_path: Path | None = None
    fpke_ident: list[dict[str, str]] = []
    live_cluster_is_kombi = False
    if dflash_bytes is None:
        from contitool.can.ecus import _probe_uds_1003, _read_ident_dids
        from contitool.can.fpke import close_active_fpke_link
        from contitool.can.workflows import _probe_fpke_uds_with_wake
        from contitool.core.fpke import is_fpke_ident
        from contitool.core.kombi import is_kombi_ident

        if bus is None:
            close_active_fpke_link()

        reporter.info(
            tr("can.bcm.checking_17_fpk_e_instrument_cluster_0x714")
        )
        with J533CanLink(port, interface=interface, bus=bus) as probe_link:
            if via_gateway:
                fpke_ok, _ = _probe_uds_1003(
                    probe_link,
                    0x714,
                    0x77E,
                    timeout=0.45 if bus is not None else 1.2,
                )
            else:
                fpke_ok, _ = _probe_fpke_uds_with_wake(
                    probe_link,
                    bus=bus,
                    interface=interface,
                    reporter=reporter,
                )
            if not fpke_ok:
                raise RuntimeError(
                    tr("can.bcm.17_fpk_e_instrument_cluster_0x714_0x77e")
                )
            fpke_ident = _read_ident_dids(
                probe_link,
                keepalive_direct_fpke=not via_gateway,
                reporter=reporter,
            )
            if fpke_ident:
                if is_kombi_ident(fpke_ident):
                    live_cluster_is_kombi = True
                elif not is_fpke_ident(fpke_ident):
                    raise RuntimeError(
                        tr("can.bcm.unsupported_instrument_cluster_answered_address_17")
                    )

    # Check 09 BCM reachability, RF frequency (DID 0x0A65), and currently learned FFB remote serials over UDS
    st_res = can_bcm_status(
        port,
        interface=interface,
        bus=bus,
        via_gateway=via_gateway,
        gateway_bridge=gateway_bridge,
        gateway_channel=gateway_channel,
        sw_profile=sw_profile,
        include_nvm_slots=True,
        log_path=log_path,
        reporter=reporter,
    )
    bcm_freq = int(st_res["status"].get("freq_code", 0x02)) & 0xFF

    if dflash_bytes is None:
        from contitool.can.workflows import default_session_dir

        reporter.info(
            tr("can.bcm.reading_17_fpk_e_instrument_cluster_dataflash")
        )
        sub_cluster_dir: Path | None = None
        if _nonempty_path(session_dir) is not None:
            sub_cluster_dir = Path(session_dir) / ("kombi_read" if live_cluster_is_kombi else "fpke_dflash")
        elif _nonempty_path(out_root) is not None:
            sub_cluster_dir = default_session_dir(out_root, "kombi_read" if live_cluster_is_kombi else "fpke_dflash")

        if live_cluster_is_kombi:
            from contitool.can.kombi import can_kombi_full_read

            cluster_read_report = can_kombi_full_read(
                port,
                read_cflash=False,
                interface=interface,
                session_dir=sub_cluster_dir,
                ident=fpke_ident or None,
                via_gateway=via_gateway,
                gateway_bridge=gateway_bridge,
                gateway_channel=gateway_channel,
                bus=bus,
                reporter=reporter,
            )
            kombi_df_info = cluster_read_report.get("dflash")
            kombi_df_dict = kombi_df_info if isinstance(kombi_df_info, dict) else {}
            out_path = Path(
                kombi_df_dict.get("output")
                or cluster_read_report.get("dflash_output")
                or kombi_df_dict.get("logical_output")
                or cluster_read_report.get("eel_logical_output")
                or cluster_read_report["output"]
            )
        else:
            from contitool.can.fpke import can_fpke_read_region

            cluster_read_report = can_fpke_read_region(
                port,
                mode="dflash",
                interface=interface,
                session_dir=sub_cluster_dir,
                via_gateway=via_gateway,
                gateway_bridge=gateway_bridge,
                gateway_channel=gateway_channel,
                bus=bus,
                reporter=reporter,
            )
            out_path = Path(cluster_read_report["output"])
        cluster_read_out_path = out_path
        dflash_bytes = out_path.read_bytes()

    cluster_mat = bcm_extract_cluster_ffb_material(dflash_bytes, fpke_cflash, freq_code=bcm_freq)
    if not cluster_mat.get("kc_hex"):
        raise RuntimeError(
            tr("can.bcm.immobilizer_master_key_k_c_eel_0x68")
        )

    merged_keys, keys_origin = bcm_merge_cluster_and_bcm_ffb_keys(
        cluster_mat,
        st_res["status"].get("ffb_slots"),
        freq_code=bcm_freq,
    )
    raw_6a_counters_intact = (
        keys_origin == "cluster_6a"
        and len(merged_keys) == len(cluster_mat.get("valid_ffb_keys") or [])
        and all(
            int(m.get("rolling_counter", 0)) == int(orig.get("rolling_counter", 0))
            for m, orig in zip(merged_keys, cluster_mat.get("valid_ffb_keys") or [], strict=False)
        )
    )
    if (
        prefer_raw_eel_6a
        and keys_origin == "cluster_6a"
        and raw_6a_counters_intact
        and cluster_mat.get("raw_6a_matches_freq")
        and cluster_mat.get("recommended_entries")
    ):
        entries_arg: list[tuple[int, bytes | str]] | None = [
            (int(s), str(c)) for s, c in cluster_mat["recommended_entries"]
        ]
        keys_arg: list[dict[str, Any]] | None = None
    else:
        entries_arg = None
        keys_arg = merged_keys
        if keys_origin == "bcm_preserved":
            kept_ids = ", ".join(str(k.get("display_id") or "") for k in merged_keys)
            reporter.info(
                tr(
                    "can.bcm.preserving_bcm_ffb_remotes_under_cluster_kffb",
                    kept_ids=kept_ids,
                )
            )
        elif keys_origin == "cluster_6a_plus_bcm":
            bcm_ids = ", ".join(str(k.get("display_id") or "") for k in merged_keys if k.get("source_kind") == "bcm")
            new_ids = ", ".join(str(k.get("display_id") or "") for k in merged_keys if k.get("source_kind") != "bcm")
            reporter.info(
                tr(
                    "can.bcm.merging_bcm_and_cluster_6a_ffb_remotes",
                    bcm_ids=bcm_ids,
                    new_ids=new_ids,
                )
            )

    if not entries_arg and not keys_arg:
        active_tp = list(cluster_mat.get("active_transponders") or [])
        if active_tp:
            tp_ids = ", ".join(str(t.get("display_id") or "") for t in active_tp if t.get("display_id"))
            raise RuntimeError(
                tr("can.bcm.no_uhf_ffb_records_in_6a_or_bcm", tp_ids=tp_ids or "—")
            )
        raise RuntimeError(
            tr("can.bcm.17_fpk_e_instrument_cluster_has_no")
        )

    # Optionally synchronize BCM GFA to cluster's /1 GFA before FFB adaptation if requested
    if sync_bcm_gfa_to_cluster and cluster_mat.get("gfa_hex"):
        sub_keys_dir = (Path(session_dir) / "pre_sync_keys") if _nonempty_path(session_dir) is not None else None
        sub_write_dir = (Path(session_dir) / "pre_sync_gfa_write") if _nonempty_path(session_dir) is not None else None
        ika_for_sync = current_bcm_ika
        if not ika_for_sync:
            keys_res = can_bcm_read_keys(
                port,
                interface=interface,
                bus=bus,
                via_gateway=via_gateway,
                gateway_bridge=gateway_bridge,
                gateway_channel=gateway_channel,
                sw_profile=sw_profile,
                session_dir=sub_keys_dir,
                out_root=None if sub_keys_dir is not None else out_root,
                log_path=log_path,
                reporter=reporter,
            )
            ika_for_sync = keys_res["ika_hex"]
            if not ika_for_sync:
                if keys_res.get("ika_virgin") in (True, "true"):
                    raise RuntimeError(tr("can.bcm.virgin_bcm_requires_00be_before_00bd"))
                raise RuntimeError(tr("can.bcm.write_00be_rejected_nrc35_wrong_current_ika", nrc="—"))
        can_bcm_write_keys(
            port,
            current_ika=ika_for_sync,
            new_gfa=cluster_mat["gfa_hex"],
            hard_reset=True,
            interface=interface,
            bus=bus,
            via_gateway=via_gateway,
            gateway_bridge=gateway_bridge,
            gateway_channel=gateway_channel,
            sw_profile=sw_profile,
            session_dir=sub_write_dir,
            out_root=None if sub_write_dir is not None else out_root,
            log_path=log_path,
            reporter=reporter,
        )
        eff_gfa: bytes | str | None = cluster_mat["gfa_hex"]
    else:
        # Use explicit override if provided; otherwise let can_bcm_adapt_ffb read BCM's actual active GFA via XCP
        eff_gfa = gfa_override

    adapt_res = can_bcm_adapt_ffb(
        port,
        gfa=eff_gfa,
        k_ffb=cluster_mat["k_ffb_hex"],
        entries=entries_arg,
        keys=keys_arg,
        freq_code=bcm_freq,
        verify_after=True,
        interface=interface,
        bus=bus,
        via_gateway=via_gateway,
        gateway_bridge=gateway_bridge,
        gateway_channel=gateway_channel,
        sw_profile=sw_profile,
        session_dir=session_dir,
        out_root=out_root,
        log_path=log_path,
        reporter=reporter,
    )
    adapt_res["cluster_material"] = cluster_mat
    if cluster_read_report is not None:
        adapt_res["cluster_read_output"] = (
            str(cluster_read_out_path)
            if cluster_read_out_path is not None
            else cluster_read_report.get("output")
        )
    return adapt_res


BCM_NVM_MAX_LOGICAL_ID = 0xF3
BCM_XCP_SRAM_BASE = 0x40000000


def _bcm_xcp_sram_size_for_profile(profile: dict[str, Any]) -> int:
    """Return nominal MPC5605B/MPC5607B SRAM span (`64 KiB` on 0112..0212 or unmatched profiles, `96 KiB` on matched 0273..0511)."""
    if not bool(profile.get("matched", False)):
        return 0x10000
    prof_id = str(profile.get("id") or "").lower()
    if prof_id in ("s_0112", "ac_0137", "bl_0175", "bq_0212"):
        return 0x10000
    return 0x18000


def can_bcm_read_nvm_backup(
    port: str,
    *,
    include_xcp_sram: bool = False,
    max_nvm_id: int = BCM_NVM_MAX_LOGICAL_ID,
    interface: str = "slcan",
    bus: Any | None = None,
    via_gateway: bool = False,
    gateway_bridge: bool = False,
    gateway_channel: int = 0,
    sw_profile: str | None = None,
    session_dir: Path | None = None,
    out_root: Path | None = None,
    log_path: Path | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Back up all readable `09 BCM` logical NvM blocks (`UDS 10 4F` + `23 12`) and optional XCP-permitted SRAM."""
    raw_capable_iface = (interface or "slcan") not in ("j2534", "dpdu")
    want_xcp = bool(include_xcp_sram and raw_capable_iface and (not via_gateway or gateway_bridge))
    pre_passport: dict[str, Any] = {}
    if want_xcp and via_gateway and gateway_bridge and not sw_profile:
        try:
            pre_passport = _precheck_bcm_profile_before_bridge(
                port,
                interface=interface,
                bus=bus,
                sw_profile=sw_profile,
                reporter=reporter,
            )
        except Exception as exc:
            want_xcp = False
            reporter.warning(tr("can.bcm.auto_ika_gfa_read_via_xcp_skipped", exc=exc))
    total_steps = 3 if want_xcp else 2
    with _managed_bcm_session(
        port,
        interface=interface,
        log_path=log_path,
        bus=bus,
        via_gateway=via_gateway,
        gateway_bridge=gateway_bridge,
        gateway_channel=gateway_channel,
        needs_raw_komfort=want_xcp,
        sw_profile=sw_profile,
        reporter=reporter,
    ) as (link, bridged):
        reporter.step(1, total_steps, tr("can.bcm.reading_09_bcm_passport_uds_0x70e_0x778"))
        passport = pre_passport or _read_bcm_passport_in_session(link)
        if not passport:
            raise RuntimeError(tr("can.bcm.09_bcm_0x70e_0x778_did_not_respond"))
        profile = bcm_detect_profile(passport, sw_profile=sw_profile)
        sup = bcm_support_info(passport, sw_profile=sw_profile)
        if sup["warning"]:
            reporter.warning(sup["warning"])
        status = _read_bcm_status_in_session(link, include_nvm_slots=True, profile=profile)

        reporter.step(2, total_steps, tr("can.bcm.reading_bcm_nvm_blocks_23_12"))
        if not _enter_bcm_diagnostic_session(link, 0x4F, timeout=1.5):
            raise RuntimeError(tr("can.bcm.bcm_rejected_development_session_10_4f"))
        with contextlib.suppress(*TRANSPORT_ERRORS, UdsNegativeResponse, UnexpectedUdsResponse, RuntimeError):
            link.unlock_security_access(timeout=1.5)

        try:
            snapshot_int, tlv_bytes = _read_bcm_nvm_snapshot_in_4f(
                link,
                max_nvm_id=max_nvm_id,
                reporter=reporter,
            )
        finally:
            _enter_bcm_diagnostic_session(link, 0x03, timeout=1.2)
        nvm_blocks: dict[str, str] = {f"0x{nid:02X}": pay.hex() for nid, pay in sorted(snapshot_int.items())}
        tlv_blob = bytearray(tlv_bytes)
        total_nvm_bytes = sum(len(pay) for pay in snapshot_int.values())

        xcp_sram_bytes: bytes | None = None
        xcp_readable_bytes = 0
        xcp_sram_span = 0
        xcp_sram_warning = ""
        if want_xcp and not bcm_is_non_continental(passport):
            reporter.step(3, total_steps, tr("can.bcm.reading_bcm_xcp_permitted_sram"))
            xcp_sram_span = _bcm_xcp_sram_size_for_profile(profile)
            sram_buf = bytearray(xcp_sram_span)
            xcp_connected = False
            try:
                link.xcp_connect(profile=profile, timeout=1.5)
                xcp_connected = True
                off = 0
                chunk_idx = 0
                while off < xcp_sram_span:
                    reporter.check_cancelled()
                    if chunk_idx > 0 and chunk_idx % 256 == 0:
                        _keep_bcm_gateway_bus_awake(link)
                    # Do not straddle the 64 KiB SRAM boundary (`0x40010000`) in a single 7-byte XCP read
                    next_boundary = 0x10000 if off < 0x10000 < xcp_sram_span else xcp_sram_span
                    chunk_len = min(7, next_boundary - off, xcp_sram_span - off)
                    addr = BCM_XCP_SRAM_BASE + off
                    cmd = bytes([0xF4, chunk_len, 0x00, 0x00]) + addr.to_bytes(4, "big")
                    resp = link.xcp_command(cmd, timeout=1.0)
                    if resp and resp[0] == 0xFF and len(resp) >= 1 + chunk_len:
                        sram_buf[off : off + chunk_len] = resp[1 : 1 + chunk_len]
                        xcp_readable_bytes += chunk_len
                    off += chunk_len
                    chunk_idx += 1
                    if (off % 1792) < 7 or off >= xcp_sram_span:
                        reporter.progress(off, xcp_sram_span)
                xcp_sram_bytes = bytes(sram_buf)
            except (*TRANSPORT_ERRORS, RuntimeError) as exc:
                xcp_sram_warning = str(exc)
                reporter.warning(tr("can.bcm.auto_ika_gfa_read_via_xcp_skipped", exc=exc))
            finally:
                if xcp_connected:
                    with contextlib.suppress(*TRANSPORT_ERRORS, RuntimeError):
                        link.xcp_command(b"\xfe\x00\x00\x00\x00\x00\x00\x00", timeout=0.5)

        # A TLV with only zero-length records cannot restore any data. Do not
        # create files or replace a previous snapshot with this result.
        if not total_nvm_bytes or not tlv_blob:
            raise RuntimeError(tr("can.bcm.empty_nvm_backup"))
        eff_session_dir = _resolve_bcm_session_dir(
            passport,
            profile,
            "bcm_nvm_backup",
            session_dir=session_dir,
            out_root=out_root,
            dumps=True,
            reporter=reporter,
        )
        result: dict[str, Any] = {
            "ecu_kind": "bcm",
            "operation": "read_nvm_backup",
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "via_gateway": bool(via_gateway),
            "gateway_bridged": bool(bridged),
            "profile": profile,
            "officially_supported": bool(sup["verified"]),
            "support_warning": sup["warning"],
            "passport": passport,
            "status": status,
            "nvm_block_count": len(nvm_blocks),
            "nvm_total_bytes": total_nvm_bytes,
            "nvm_blocks": nvm_blocks,
            "xcp_sram_included": xcp_sram_bytes is not None,
            "xcp_sram_size": xcp_sram_span,
            "xcp_sram_readable_bytes": xcp_readable_bytes,
        }
        if xcp_sram_warning:
            result["xcp_sram_warning"] = xcp_sram_warning
        if eff_session_dir is not None:
            eff_session_dir.mkdir(parents=True, exist_ok=True)
            nvm_json_path = eff_session_dir / "bcm_nvm_backup.json"
            nvm_bin_path = eff_session_dir / "bcm_nvm_logical.bin"
            _atomic_write_text(
                nvm_json_path,
                json.dumps(
                    {
                        "passport": passport,
                        "profile_id": profile.get("id"),
                        "nvm_block_count": len(nvm_blocks),
                        "nvm_total_bytes": total_nvm_bytes,
                        "nvm_blocks": nvm_blocks,
                        "xcp_sram_included": xcp_sram_bytes is not None,
                        "xcp_sram_size": xcp_sram_span,
                        "xcp_sram_readable_bytes": xcp_readable_bytes,
                    },
                    ensure_ascii=False,
                    indent=2,
                )
                + "\n",
            )
            _atomic_write_bytes(nvm_bin_path, bytes(tlv_blob))
            result["nvm_json_path"] = str(nvm_json_path)
            result["nvm_bin_path"] = str(nvm_bin_path)
            if xcp_sram_bytes is not None:
                sram_path = eff_session_dir / "bcm_xcp_sram.bin"
                _atomic_write_bytes(sram_path, xcp_sram_bytes)
                result["xcp_sram_path"] = str(sram_path)
        _try_save_bcm_session_report(result, eff_session_dir, reporter=reporter)
        reporter.info(
            tr(
                "can.bcm.bcm_nvm_backup_completed",
                block_count=len(nvm_blocks),
                total_bytes=total_nvm_bytes,
            )
        )
        return result


def _read_bcm_nvm_snapshot_in_4f(
    link: BcmCanLink,
    *,
    max_nvm_id: int = BCM_NVM_MAX_LOGICAL_ID,
    reporter: OperationReporter = NULL_REPORTER,
) -> tuple[dict[int, bytes], bytes]:
    """Read all accessible BCM logical NvM blocks (`0x01..max_nvm_id`) while in `10 4F`."""
    upper_id = max(1, min(0xFF, int(max_nvm_id)))
    blocks: dict[int, bytes] = {}
    tlv_blob = bytearray()
    for nvm_id in range(1, upper_id + 1):
        reporter.check_cancelled()
        if nvm_id % 12 == 0:
            _keep_bcm_gateway_bus_awake(link)
        if nvm_id in BCM_NVM_EXCLUDED_23_3D_IDS:
            reporter.progress(nvm_id, upper_id)
            continue
        try:
            blk = link.read_nvm_block(nvm_id, timeout=1.5)
        except UdsNegativeResponse:
            reporter.progress(nvm_id, upper_id)
            continue
        blocks[nvm_id] = blk
        tlv_blob.append(nvm_id & 0xFF)
        tlv_blob.extend(len(blk).to_bytes(2, "big"))
        tlv_blob.extend(blk)
        reporter.progress(nvm_id, upper_id)
    return blocks, bytes(tlv_blob)


def _save_bcm_nvm_snapshot_files(
    target_dir: Path | None,
    *,
    stem: str,
    passport: dict[str, Any],
    profile: dict[str, Any],
    blocks: dict[int, bytes],
    tlv_bytes: bytes,
) -> tuple[str, str]:
    """Write `<stem>.json` and `<stem>.bin` atomically if `target_dir` is available."""
    if target_dir is None:
        return "", ""
    target_dir.mkdir(parents=True, exist_ok=True)
    json_path = target_dir / f"{stem}.json"
    bin_path = target_dir / f"{stem}.bin"
    nvm_hex_map = {f"0x{nid:02X}": pay.hex() for nid, pay in sorted(blocks.items())}
    _atomic_write_text(
        json_path,
        json.dumps(
            {
                "passport": passport,
                "profile_id": profile.get("id"),
                "nvm_block_count": len(nvm_hex_map),
                "nvm_total_bytes": sum(len(pay) for pay in blocks.values()),
                "nvm_blocks": nvm_hex_map,
            },
            ensure_ascii=False,
            indent=2,
        )
        + "\n",
    )
    _atomic_write_bytes(bin_path, tlv_bytes)
    return str(json_path), str(bin_path)


def _clear_bcm_dtcs_in_session(link: BcmCanLink) -> tuple[bool, list[dict[str, Any]]]:
    """Clear BCM DTCs via `14 FF FF FF` inside `10 4F` (unlocking `B2000xx` in `Dem_ClearDTC` @ `0x000651D2`), falling back to `10 03`."""
    used_dev = _enter_bcm_diagnostic_session(link, 0x4F, timeout=1.5)
    if not used_dev:
        _enter_bcm_diagnostic_session(link, 0x03, timeout=1.2)
    try:
        link.request_uds(b"\x14\xff\xff\xff", 0x54, timeout=4.0)
        if not _is_in_memory_bus(link):
            time.sleep(0.20)
    finally:
        _enter_bcm_diagnostic_session(link, 0x03, timeout=1.2)
    try:
        dtcs_after = _read_bcm_dtcs_in_session(link)
    except (*TRANSPORT_ERRORS, UdsNegativeResponse, UnexpectedUdsResponse) as exc:
        raise RuntimeError(tr("can.bcm.dtc_unconfirmed")) from exc
    return used_dev, dtcs_after


def can_bcm_clear_dtcs(
    port: str,
    *,
    interface: str = "slcan",
    bus: Any | None = None,
    via_gateway: bool = False,
    sw_profile: str | None = None,
    log_path: Path | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Clear `09 BCM` fault codes using `10 4F` + `14 FF FF FF` (so `B2000xx` internal faults are not skipped by `Dem_ClearDTC`)."""
    with _managed_bcm_session(
        port,
        interface=interface,
        log_path=log_path,
        bus=bus,
        via_gateway=via_gateway,
        needs_raw_komfort=False,
        sw_profile=sw_profile,
        reporter=reporter,
    ) as (link, bridged):
        reporter.step(1, 1, tr("can.bcm.clearing_bcm_dtcs_10_4f_14"))
        used_dev, dtcs_after = _clear_bcm_dtcs_in_session(link)
        b2000_rem = [d for d in dtcs_after if bcm_is_b2000_or_checksum_dtc(d)]
        if b2000_rem:
            reporter.warning(
                tr(
                    "can.bcm.b2000_remained_after_clear_hint_repair",
                    codes=", ".join(str(d.get("display") or d.get("code")) for d in b2000_rem),
                )
            )
        elif dtcs_after:
            reporter.info(
                tr(
                    "can.bcm.bcm_dtcs_cleared_remaining_active",
                    remaining_count=len(dtcs_after),
                )
            )
        else:
            reporter.success(tr("common.fault_codes_cleared"))
        return {
            "ok": True,
            "ecu_kind": "bcm",
            "operation": "clear_dtcs",
            "via_gateway": bool(via_gateway),
            "gateway_bridged": bool(bridged),
            "used_dev_session_4f": bool(used_dev),
            "dtcs": dtcs_after,
            "remaining_count": len(dtcs_after),
            "b2000_remaining": [str(d.get("display") or d.get("code")) for d in b2000_rem],
        }


def _bcm_integrity_codes(dtcs: list[dict[str, Any]] | None) -> list[str] | None:
    if dtcs is None:
        return None
    return [str(d.get("display") or d.get("code")) for d in dtcs if bcm_is_b2000_or_checksum_dtc(d)]


def _bcm_faults_after_write(link: BcmCanLink) -> tuple[list[dict[str, Any]] | None, Exception | None]:
    try:
        return _read_bcm_dtcs_in_session(link), None
    except (*TRANSPORT_ERRORS, UdsNegativeResponse, UnexpectedUdsResponse) as exc:
        return None, exc


def _finish_bcm_nvm_report(
    result: dict[str, Any], session_dir: Path | None, verification_error: Exception | None, reporter: OperationReporter
) -> None:
    # Preserve the acknowledged write and the backup paths even when the last
    # read failed. GUI and CLI must not report a verified repair or retry it.
    if verification_error is not None:
        result["dtc_warning"] = tr("can.bcm.dtc_after_write_unknown")
    _try_save_bcm_session_report(result, session_dir, reporter=reporter)
    if verification_error is not None:
        raise RuntimeError(result["dtc_warning"]) from verification_error


def can_bcm_repair_nvm_and_b2000(
    port: str,
    *,
    rewrite_all_nvm: bool = False,
    reset_cp_counter: bool = False,
    hard_reset: bool = True,
    max_nvm_id: int = BCM_NVM_MAX_LOGICAL_ID,
    interface: str = "slcan",
    bus: Any | None = None,
    via_gateway: bool = False,
    sw_profile: str | None = None,
    session_dir: Path | None = None,
    out_root: Path | None = None,
    log_path: Path | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Recalculate `09 BCM` FEE NvM checksums via `UDS 3D 12`, clear the `B2000` integrity latch, and erase `B2000xx` in `10 4F`."""
    total_steps = 4
    with _managed_bcm_session(
        port,
        interface=interface,
        log_path=log_path,
        bus=bus,
        via_gateway=via_gateway,
        needs_raw_komfort=False,
        sw_profile=sw_profile,
        reporter=reporter,
    ) as (link, bridged):
        reporter.step(1, total_steps, tr("can.bcm.reading_09_bcm_passport_uds_0x70e_0x778"))
        passport = _read_bcm_passport_in_session(link)
        if not passport:
            raise RuntimeError(tr("can.bcm.09_bcm_0x70e_0x778_did_not_respond"))
        if bcm_is_non_continental(passport):
            pn = passport.get("part_number") or "—"
            sw = passport.get("sw_version") or "—"
            raise RuntimeError(tr("can.bcm.09_bcm_unit_pn_sw_sw_manufactured", pn=pn, sw=sw))
        profile = bcm_detect_profile(passport, sw_profile=sw_profile)
        sup = bcm_support_info(passport, sw_profile=sw_profile)
        if sup["warning"]:
            reporter.warning(sup["warning"])
        status_before = _read_bcm_status_in_session(link, include_nvm_slots=True, profile=profile)
        try:
            dtcs_before = _read_bcm_dtcs_in_session(link)
        except (*TRANSPORT_ERRORS, UdsNegativeResponse, UnexpectedUdsResponse) as exc:
            dtcs_before = None
            reporter.warning(tr("can.bcm.dtc_read_failed_exc", exc=str(exc) or type(exc).__name__))

        reporter.step(2, total_steps, tr("can.bcm.reading_bcm_nvm_blocks_23_12"))
        if not _enter_bcm_diagnostic_session(link, 0x4F, timeout=1.5):
            raise RuntimeError(tr("can.bcm.bcm_rejected_development_session_10_4f"))
        with contextlib.suppress(*TRANSPORT_ERRORS, UdsNegativeResponse, UnexpectedUdsResponse, RuntimeError):
            link.unlock_security_access(timeout=1.5)

        exited_4f_cleanly = False
        try:
            snapshot, tlv_bytes = _read_bcm_nvm_snapshot_in_4f(
                link,
                max_nvm_id=max_nvm_id,
                reporter=reporter,
            )
            if not snapshot:
                raise RuntimeError(tr("can.bcm.bcm_nvm_read_returned_no_blocks"))

            eff_session_dir = _resolve_bcm_session_dir(
                passport,
                profile,
                "bcm_repair",
                session_dir=session_dir,
                out_root=out_root,
                dumps=False,
                reporter=reporter,
            )
            pre_json_path, pre_bin_path = _save_bcm_nvm_snapshot_files(
                eff_session_dir,
                stem="bcm_nvm_pre_repair",
                passport=passport,
                profile=profile,
                blocks=snapshot,
                tlv_bytes=tlv_bytes,
            )

            reporter.step(3, total_steps, tr("can.bcm.rewriting_nvm_blocks_3d_12_recalc_crc"))
            if rewrite_all_nvm:
                target_ids = [nid for nid in sorted(snapshot) if nid not in BCM_NVM_EXCLUDED_23_3D_IDS]
            else:
                priority_ids = (*BCM_B2000_MONITORED_NVM_IDS, *BCM_DATASET_NVM_IDS)
                seen_p: set[int] = set()
                target_ids = []
                for nid in priority_ids:
                    if nid in snapshot and nid not in seen_p:
                        seen_p.add(nid)
                        target_ids.append(nid)
                if not target_ids:
                    target_ids = [
                        nid
                        for nid in sorted(snapshot)
                        if nid not in BCM_NVM_EXCLUDED_23_3D_IDS and nid not in BCM_NVM_FFB_PROTECTED_IDS
                    ] or [nid for nid in sorted(snapshot) if nid not in BCM_NVM_EXCLUDED_23_3D_IDS]

            write_plan: dict[int, bytes] = {nid: snapshot[nid] for nid in target_ids}
            if reset_cp_counter:
                if BCM_NVM_CP_MISMATCH_ID in snapshot:
                    write_plan[BCM_NVM_CP_MISMATCH_ID] = b"\x00" * len(snapshot[BCM_NVM_CP_MISMATCH_ID])
                else:
                    with contextlib.suppress(*TRANSPORT_ERRORS, UdsNegativeResponse, UnexpectedUdsResponse):
                        raw_62 = link.read_nvm_block(BCM_NVM_CP_MISMATCH_ID, timeout=1.5)
                        if raw_62:
                            write_plan[BCM_NVM_CP_MISMATCH_ID] = b"\x00" * len(raw_62)

            fake_bus = _is_in_memory_bus(link)
            rewritten_ids: list[str] = []
            skipped_blocks: list[dict[str, str]] = []
            ordered_plan = sorted(write_plan.items())
            for idx, (nid, pay) in enumerate(ordered_plan, start=1):
                reporter.check_cancelled()
                _keep_bcm_gateway_bus_awake(link)
                if idx % 10 == 0:
                    # Keep 0x4F alive via TesterPresent (`3E 00`) so unlocked SecurityAccess (`0x27`) is NOT reset.
                    try:
                        link.request_uds(b"\x3e\x00", 0x7E, timeout=1.0)
                    except (*TRANSPORT_ERRORS, UdsNegativeResponse, UnexpectedUdsResponse):
                        if _enter_bcm_diagnostic_session(link, 0x4F, timeout=1.2):
                            with contextlib.suppress(*TRANSPORT_ERRORS, UdsNegativeResponse, UnexpectedUdsResponse, RuntimeError):
                                link.unlock_security_access(timeout=1.5)
                try:
                    link.write_nvm_block(nid, pay, timeout=2.5)
                    rewritten_ids.append(f"0x{nid:02X}")
                except UdsNegativeResponse as exc:
                    skipped_blocks.append({"id": f"0x{nid:02X}", "nrc": f"0x{exc.nrc:02X}"})
                if not fake_bus:
                    time.sleep(0.35 if (idx % 8 == 0) else 0.04)
                reporter.progress(idx, max(1, len(ordered_plan)))

            if not rewritten_ids:
                raise RuntimeError(tr("can.bcm.bcm_rejected_all_3d_12_nvm_writes"))
            exited_4f_cleanly = True
        finally:
            if not exited_4f_cleanly:
                with contextlib.suppress(Exception):
                    _enter_bcm_diagnostic_session(link, 0x03, timeout=1.0)

        reporter.step(4, total_steps, tr("can.bcm.clearing_b2000_in_10_4f_and_verifying"))
        if not fake_bus:
            time.sleep(0.45)
        used_dev_clear = _enter_bcm_diagnostic_session(link, 0x4F, timeout=1.5)
        if not used_dev_clear:
            _enter_bcm_diagnostic_session(link, 0x03, timeout=1.2)
        with contextlib.suppress(*TRANSPORT_ERRORS, UdsNegativeResponse, UnexpectedUdsResponse):
            link.request_uds(b"\x14\xff\xff\xff", 0x54, timeout=4.0)
        if not fake_bus:
            time.sleep(0.20)

        reset_ok = False
        if hard_reset:
            reset_ok = _hard_reset_and_wait_bcm(link, None, timeout=5.0)
        else:
            _enter_bcm_diagnostic_session(link, 0x03, timeout=1.2)

        status_after = _read_bcm_status_in_session(link, include_nvm_slots=True, profile=profile)
        dtcs_after, verification_error = _bcm_faults_after_write(link)
        b2000_after = _bcm_integrity_codes(dtcs_after)

        result: dict[str, Any] = {
            "ecu_kind": "bcm",
            "operation": "repair_nvm_and_b2000",
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "via_gateway": bool(via_gateway),
            "gateway_bridged": bool(bridged),
            "profile": profile,
            "officially_supported": bool(sup["verified"]),
            "support_warning": sup["warning"],
            "passport": passport,
            "rewrite_all_nvm": bool(rewrite_all_nvm),
            "reset_cp_counter": bool(reset_cp_counter),
            "hard_reset_requested": bool(hard_reset),
            "hard_reset_ok": bool(reset_ok),
            "used_dev_session_4f": bool(used_dev_clear),
            "rewritten_count": len(rewritten_ids),
            "rewritten_ids": rewritten_ids,
            "skipped_blocks": skipped_blocks,
            "status_before": status_before,
            "status_after": status_after,
            "dtcs_before": dtcs_before,
            "dtcs_after": dtcs_after,
            "b2000_before": _bcm_integrity_codes(dtcs_before),
            "b2000_after": b2000_after,
            "b2000_cleared": not b2000_after if b2000_after is not None else None,
        }
        if pre_json_path:
            result["pre_repair_json_path"] = pre_json_path
        if pre_bin_path:
            result["pre_repair_bin_path"] = pre_bin_path
        _finish_bcm_nvm_report(result, eff_session_dir, verification_error, reporter)
        if b2000_after:
            reporter.warning(
                tr(
                    "can.bcm.bcm_nvm_repair_done_b2000_still_present",
                    rewritten_count=len(rewritten_ids),
                    codes=", ".join(b2000_after),
                )
            )
        else:
            reporter.success(
                tr(
                    "can.bcm.bcm_nvm_repair_completed",
                    rewritten_count=len(rewritten_ids),
                )
            )
        return result


def can_bcm_write_nvm_backup(
    port: str,
    backup: bytes | bytearray | str | dict[str, Any] | Path,
    *,
    only_datasets: bool = False,
    skip_ffb_slots: bool = False,
    clear_dtcs: bool = True,
    hard_reset: bool = True,
    max_nvm_id: int = BCM_NVM_MAX_LOGICAL_ID,
    interface: str = "slcan",
    bus: Any | None = None,
    via_gateway: bool = False,
    sw_profile: str | None = None,
    session_dir: Path | None = None,
    out_root: Path | None = None,
    log_path: Path | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Write logical NvM blocks / parameterization datasets (`bcm_nvm_backup.json` or `.bin`) to `09 BCM` via `UDS 3D 12`."""
    raw_input: bytes | bytearray | str | dict[str, Any]
    if isinstance(backup, Path):
        raw_input = backup.read_bytes()
    else:
        raw_input = backup
    parsed_blocks = bcm_parse_nvm_backup_payload(raw_input)

    filtered_blocks: dict[int, bytes] = {}
    dataset_set = frozenset(BCM_DATASET_NVM_IDS)
    for nid, pay in sorted(parsed_blocks.items()):
        if nid in BCM_NVM_EXCLUDED_23_3D_IDS or not pay:
            continue
        if only_datasets and nid not in dataset_set:
            continue
        if skip_ffb_slots and nid in BCM_NVM_FFB_PROTECTED_IDS:
            continue
        filtered_blocks[nid] = pay
    if not filtered_blocks:
        raise ValueError(tr("can.bcm.no_matching_nvm_blocks_in_backup"))

    total_steps = 4
    with _managed_bcm_session(
        port,
        interface=interface,
        log_path=log_path,
        bus=bus,
        via_gateway=via_gateway,
        needs_raw_komfort=False,
        sw_profile=sw_profile,
        reporter=reporter,
    ) as (link, bridged):
        reporter.step(1, total_steps, tr("can.bcm.reading_09_bcm_passport_uds_0x70e_0x778"))
        passport = _read_bcm_passport_in_session(link)
        if not passport:
            raise RuntimeError(tr("can.bcm.09_bcm_0x70e_0x778_did_not_respond"))
        if bcm_is_non_continental(passport):
            pn = passport.get("part_number") or "—"
            sw = passport.get("sw_version") or "—"
            raise RuntimeError(tr("can.bcm.09_bcm_unit_pn_sw_sw_manufactured", pn=pn, sw=sw))
        profile = bcm_detect_profile(passport, sw_profile=sw_profile)
        sup = bcm_support_info(passport, sw_profile=sw_profile)
        if sup["warning"]:
            reporter.warning(sup["warning"])
        status_before = _read_bcm_status_in_session(link, include_nvm_slots=True, profile=profile)

        reporter.step(2, total_steps, tr("can.bcm.reading_bcm_nvm_blocks_23_12"))
        if not _enter_bcm_diagnostic_session(link, 0x4F, timeout=1.5):
            raise RuntimeError(tr("can.bcm.bcm_rejected_development_session_10_4f"))
        with contextlib.suppress(*TRANSPORT_ERRORS, UdsNegativeResponse, UnexpectedUdsResponse, RuntimeError):
            link.unlock_security_access(timeout=1.5)

        exited_wr_4f_cleanly = False
        try:
            eff_max_id = max(int(max_nvm_id), max(filtered_blocks))
            current_snapshot, tlv_bytes = _read_bcm_nvm_snapshot_in_4f(
                link,
                max_nvm_id=eff_max_id,
                reporter=reporter,
            )
            eff_session_dir = _resolve_bcm_session_dir(
                passport,
                profile,
                "bcm_write_nvm",
                session_dir=session_dir,
                out_root=out_root,
                dumps=False,
                reporter=reporter,
            )
            pre_json_path, pre_bin_path = _save_bcm_nvm_snapshot_files(
                eff_session_dir,
                stem="bcm_nvm_pre_write",
                passport=passport,
                profile=profile,
                blocks=current_snapshot,
                tlv_bytes=tlv_bytes,
            )

            reporter.step(3, total_steps, tr("can.bcm.writing_bcm_nvm_blocks_3d_12"))
            fake_bus = _is_in_memory_bus(link)
            written_ids: list[str] = []
            skipped_blocks: list[dict[str, str]] = []
            ordered_items = sorted(filtered_blocks.items())
            for idx, (nid, pay) in enumerate(ordered_items, start=1):
                reporter.check_cancelled()
                _keep_bcm_gateway_bus_awake(link)
                if nid in current_snapshot and len(current_snapshot[nid]) != len(pay):
                    skipped_blocks.append(
                        {
                            "id": f"0x{nid:02X}",
                            "reason": f"length_mismatch({len(pay)}!={len(current_snapshot[nid])})",
                        }
                    )
                    reporter.progress(idx, len(ordered_items))
                    continue
                if idx % 10 == 0:
                    try:
                        link.request_uds(b"\x3e\x00", 0x7E, timeout=1.0)
                    except (*TRANSPORT_ERRORS, UdsNegativeResponse, UnexpectedUdsResponse):
                        if _enter_bcm_diagnostic_session(link, 0x4F, timeout=1.2):
                            with contextlib.suppress(*TRANSPORT_ERRORS, UdsNegativeResponse, UnexpectedUdsResponse, RuntimeError):
                                link.unlock_security_access(timeout=1.5)
                try:
                    link.write_nvm_block(nid, pay, timeout=2.5)
                    written_ids.append(f"0x{nid:02X}")
                except UdsNegativeResponse as exc:
                    skipped_blocks.append({"id": f"0x{nid:02X}", "nrc": f"0x{exc.nrc:02X}"})
                if not fake_bus:
                    time.sleep(0.35 if (idx % 8 == 0) else 0.04)
                reporter.progress(idx, len(ordered_items))

            if not written_ids:
                raise RuntimeError(tr("can.bcm.bcm_rejected_all_3d_12_nvm_writes"))
            exited_wr_4f_cleanly = True
        finally:
            if not exited_wr_4f_cleanly:
                with contextlib.suppress(Exception):
                    _enter_bcm_diagnostic_session(link, 0x03, timeout=1.0)

        reporter.step(4, total_steps, tr("can.bcm.clearing_b2000_in_10_4f_and_verifying"))
        if not fake_bus:
            time.sleep(0.45)
        if clear_dtcs:
            if not _enter_bcm_diagnostic_session(link, 0x4F, timeout=1.5):
                _enter_bcm_diagnostic_session(link, 0x03, timeout=1.2)
            with contextlib.suppress(*TRANSPORT_ERRORS, UdsNegativeResponse, UnexpectedUdsResponse):
                link.request_uds(b"\x14\xff\xff\xff", 0x54, timeout=4.0)
            if not fake_bus:
                time.sleep(0.20)

        reset_ok = False
        if hard_reset:
            reset_ok = _hard_reset_and_wait_bcm(link, None, timeout=5.0)
        else:
            _enter_bcm_diagnostic_session(link, 0x03, timeout=1.2)

        status_after = _read_bcm_status_in_session(link, include_nvm_slots=True, profile=profile)
        dtcs_after, verification_error = _bcm_faults_after_write(link)

        result: dict[str, Any] = {
            "ecu_kind": "bcm",
            "operation": "write_nvm_backup",
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "via_gateway": bool(via_gateway),
            "gateway_bridged": bool(bridged),
            "profile": profile,
            "officially_supported": bool(sup["verified"]),
            "support_warning": sup["warning"],
            "passport": passport,
            "only_datasets": bool(only_datasets),
            "skip_ffb_slots": bool(skip_ffb_slots),
            "clear_dtcs": bool(clear_dtcs),
            "hard_reset_requested": bool(hard_reset),
            "hard_reset_ok": bool(reset_ok),
            "written_count": len(written_ids),
            "written_ids": written_ids,
            "skipped_blocks": skipped_blocks,
            "status_before": status_before,
            "status_after": status_after,
            "dtcs_after": dtcs_after,
        }
        if pre_json_path:
            result["pre_write_json_path"] = pre_json_path
        if pre_bin_path:
            result["pre_write_bin_path"] = pre_bin_path
        _finish_bcm_nvm_report(result, eff_session_dir, verification_error, reporter)
        reporter.success(
            tr(
                "can.bcm.bcm_nvm_write_completed",
                written_count=len(written_ids),
                skipped_count=len(skipped_blocks),
            )
        )
        return result
