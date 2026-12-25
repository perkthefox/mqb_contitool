"""VAG MQB 13 ACC Radar / J428 (Bosch MRRevo14F Gen1 3Q0 & Gen2 5Q0/3QF) live CAN/UDS/XCP workflows."""

from __future__ import annotations

from collections import deque
from collections.abc import Iterator
import contextlib
import hashlib
import json
from pathlib import Path
import struct
import sys
import time
from typing import Any

import can

from contitool.can.bridge import j533_can_bridge
from contitool.can.transport import (
    FRAME_SEND_TIMEOUT,
    P2_STAR_WAIT,
    TRANSPORT_ERRORS,
    J533CanLink,
    UdsNegativeResponse,
    UnexpectedUdsResponse,
)
from contitool.core import dtc as _dtc_mod
from contitool.core.mrr import (
    C90FL_SECTORS_5674K,
    C90FL_SECTORS_5675K,
    MRR_APP_BASE,
    MRR_BOOT_BASE,
    MRR_BOOT_SIZE,
    MRR_CP_KEY_TYPE_GFA,
    MRR_CP_KEY_TYPE_IKA,
    MRR_DEV_ADDEND_0192,
    MRR_DFLASH_ADDR,
    MRR_DFLASH_SIZE,
    MRR_DRIVER_ADDRESS,
    MRR_DRIVER_CONTROL,
    MRR_DRIVER_CONTROL_SAVE_SIZE,
    MRR_FAST_CAN_CHUNK_SIZE,
    MRR_FAST_CAN_ID,
    MRR_FAST_CAN_TIMEOUT_LOOPS,
    MRR_FAST_READ_DRIVER_ADDRESS,
    MRR_FAST_WRITE_CHUNK_BYTES,
    MRR_FBLV_SECTOR_ADDR,
    MRR_FBLV_SECTOR_SIZE,
    MRR_FLASH_DRIVER_ADDRESS,
    MRR_FLASH_DRIVER_HALF_SIZE,
    MRR_FLASH_DRIVER_SIZE,
    MRR_FLASH_DRIVER_UPPER_PHYS,
    MRR_FLASH_SECTOR_DRIVER_ADDR,
    MRR_FLASH_STAGE_BUFFER,
    MRR_FLASH_STREAM_BATCH_BYTES,
    MRR_FLASH_STREAM_TIMEOUT_LOOPS,
    MRR_GEN1_SWAP_PACKAGES,
    MRR_GEN1_SWAP_STOCK_MODULUS,
    MRR_GEN2_MMU_R31_BASE,
    MRR_GEN2_SWAP_DEV_MODULUS,
    MRR_GEN2_SWAP_SERIES_MODULUS,
    MRR_LOGIN_XCP_GATE,
    MRR_LOGIN_XCP_GATE_VW372,
    MRR_SRAM_ADDR,
    MRR_STIL_MAGIC_PASS,
    MRR_STIL_RX_ID,
    MRR_STIL_SA_KEY_SUBFN,
    MRR_STIL_SA_SEED_SUBFN,
    MRR_STIL_SESSION_SUBFN,
    MRR_STIL_TX_ID,
    MRR_STIL_WAKE_BITRATE,
    MRR_STIL_WAKE_MAX_BITRATE,
    MRR_STIL_WAKE_MIN_BITRATE,
    MRR_SWAP_RSA_KEY_DID,
    MRR_SWAP_STATUS_ACTIVE,
    MRR_SWAP_STATUS_DID,
    MRR_SWAP_VCRN_DID,
    MRR_UDS_RX_ID,
    MRR_UDS_TX_ID,
    MRR_XCP_RX_ID,
    MRR_XCP_TX_ID,
    MrrFrfBlock,
    MrrFrfImage,
    mrr_apply_cp_disable_patch,
    mrr_apply_swap_patch,
    mrr_apply_swap_sites,
    mrr_build_cp_key_container,
    mrr_build_fast_read_control_block,
    mrr_build_fast_read_ram_driver,
    mrr_build_fast_write_ram_driver,
    mrr_build_flash_sector_write_driver,
    mrr_build_gen2_swap_group_stub,
    mrr_build_stil_download_init_request,
    mrr_build_stil_jump_fblv_stub,
    mrr_build_tlb1_0b_descriptor,
    mrr_decode_status_dids,
    mrr_describe_gen2_swap_groups,
    mrr_detect_profile,
    mrr_extract_cp_affected_sectors,
    mrr_extract_swap_affected_sectors,
    mrr_extract_swap_rsa_affected_sectors,
    mrr_extract_swap_rsa_check_affected_sectors,
    mrr_fblv_compute_key,
    mrr_frf_compatibility,
    mrr_get_eraserouti_driver,
    mrr_get_profile,
    mrr_inspect_cflash_cp_state,
    mrr_inspect_cflash_swap_state,
    mrr_inspect_fblv_rsa_state,
    mrr_inspect_swap_rsa_check,
    mrr_inspect_swap_rsa_key,
    mrr_inspect_swap_sites,
    mrr_is_stil_supported_part,
    mrr_is_virgin_ika,
    mrr_parse_dflash_fee,
    mrr_parse_swap_uds_response,
    mrr_patch_fblv_rsa_check,
    mrr_patch_swap_rsa_check,
    mrr_read_frf,
    mrr_set_swap_rsa_key,
    mrr_stil_compute_key,
    mrr_sum32_be,
    mrr_support_info,
    mrr_xcp_compute_key,
)
from contitool.i18n import localized, tr
from contitool.progress import NULL_REPORTER, OperationReporter

# Exact RX IDs from 13 ACC Radar on Extended CAN (ch2) -> J533 bridge hardware GAFL filter
MRR_BRIDGE_RX_FILTER: tuple[tuple[int, bool], ...] = (
    (MRR_UDS_RX_ID, False),
    (MRR_FAST_CAN_ID, False),
    (MRR_XCP_RX_ID, True),
)

# MQB AUTOSAR NM wakeup frame (29-bit) + VW NMH_Gateway (`0x17F00010`) used alongside KL15 0x3C0
MRR_NM_WAKE_ID = 0x1B000010
MRR_NM_WAKE_DATA = bytes.fromhex("1040000000000000")
MRR_NMH_WAKE_ID = 0x17F00010
MRR_NMH_WAKE_DATA_0 = bytes.fromhex("2010000000000000")
MRR_NMH_WAKE_DATA_1 = bytes.fromhex("2010000000000080")
# Elevated bridge idle_limit during silent 256 KiB C90FL sector erase + blank check (first_ready_timeout=20s)
MRR_BRIDGE_FLASH_IDLE_LIMIT = 160_000_000

MRR_PASSPORT_DIDS: tuple[tuple[str, int], ...] = (
    ("part_number", 0xF187),
    ("sw_version", 0xF189),
    ("hw_part_number", 0xF191),
    ("hw_version", 0xF1A3),
    ("fazit", 0xF17C),
    ("system_name", 0xF197),
    ("asam_odx", 0xF19E),
    ("odx_version", 0xF1A2),
    ("vin", 0xF190),
    ("coding", 0x0600),
)

MRR_STATUS_DIDS: tuple[int, ...] = (
    0x03DE,  # Component Protection counter / state (2 B)
    0x0440,  # KS info & virgin IKA / GFA missing flags (7 B)
    0x043F,  # KS 16-bit options mask (2 B)
    0x02E0,  # KS active challenge nonce (4 B)
    0x02F9,  # KS VCRN / FAZIT IEEE CRC-32 (5 B)
    0x0902,  # Adaptation channel including bit 3 XcpGate (1 B)
)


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


def _clean_ascii(raw: bytes) -> str:
    return "".join(chr(b) for b in raw if 0x20 <= b < 0x7F).strip()


class _MrrFastReadUnavailable(RuntimeError):
    """Internal signal that 0x77E burst fast-read could not complete its first chunk (SRAM cleanly restored)."""


def _mrr_changed_spot_spans(
    pre_data: bytes,
    target_data: bytes,
    *,
    head_tail: int = 16,
    merge_gap: int = 14,
    max_bytes: int = 2048,
) -> list[tuple[int, int]]:
    """Compute byte spans to spot-verify over XCP SHORT_UPLOAD after BUILD_CHECKSUM post-flash verification.

    Always covers sector head & tail plus every changed byte range (merged across <= `merge_gap` gaps),
    capped at `max_bytes` total (evenly sampling across diffs if a full custom sector image changed).
    """
    n = len(target_data)
    if n == 0:
        return []
    if n <= head_tail * 2:
        return [(0, n)]

    diff_spans: list[tuple[int, int]] = []
    if len(pre_data) == n:
        step = 64
        for blk in range(0, n, step):
            blk_end = min(n, blk + step)
            if pre_data[blk:blk_end] == target_data[blk:blk_end]:
                continue
            i = blk
            while i < blk_end:
                if pre_data[i] != target_data[i]:
                    start = i
                    while i < blk_end and pre_data[i] != target_data[i]:
                        i += 1
                    diff_spans.append((start, i))
                else:
                    i += 1

    def _merge(spans: list[tuple[int, int]], *, gap: int = merge_gap) -> list[tuple[int, int]]:
        if not spans:
            return []
        ordered = sorted(spans)
        merged: list[tuple[int, int]] = [ordered[0]]
        for s, e in ordered[1:]:
            ps, pe = merged[-1]
            if s <= pe + gap:
                merged[-1] = (ps, max(pe, e))
            else:
                merged.append((s, e))
        return merged

    anchors = [(0, min(head_tail, n)), (max(0, n - head_tail), n)]
    merged_all = _merge(anchors + diff_spans)
    if sum(e - s for s, e in merged_all) <= max_bytes:
        return merged_all

    merged_diffs = _merge(diff_spans)
    anchor_spans = _merge(anchors)
    budget = max(0, max_bytes - sum(e - s for s, e in anchor_spans))
    slice_len = 16
    max_samples = budget // slice_len
    sampled: list[tuple[int, int]] = []
    if merged_diffs and max_samples > 0:
        diff_total = sum(e - s for s, e in merged_diffs)
        step_bytes = max(slice_len, diff_total // max_samples)
        cursor = 0
        next_pick = 0
        for s, e in merged_diffs:
            span_len = e - s
            while next_pick < cursor + span_len and len(sampled) < max_samples:
                pick_start = s + (next_pick - cursor)
                pick_end = min(e, pick_start + slice_len)
                sampled.append((pick_start, pick_end))
                next_pick += step_bytes
            cursor += span_len
    return _merge(anchor_spans + sampled, gap=0)


class MrrCanLink(J533CanLink):
    """CAN link for 13 ACC Radar (J428): 11-bit UDS `0x757/0x7C1`, 29-bit XCP `0x1BFEBA00/01`, 11-bit Fast CAN `0x77E`."""

    UDS_TX_ID = MRR_UDS_TX_ID
    UDS_RX_ID = MRR_UDS_RX_ID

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
        via_bridge: bool = False,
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
        self.via_bridge = bool(via_bridge)
        self.sw_profile = sw_profile.strip().upper() if sw_profile else None
        self._detected_sw: str | None = None
        self._detected_asam_odx: str | None = None
        self.xcp_tx_id = MRR_XCP_TX_ID
        self.xcp_rx_id = MRR_XCP_RX_ID
        self.fast_can_id = MRR_FAST_CAN_ID
        self.last_wd_kick_count = 0
        self.last_wd_challenge = 0
        self.last_read_used_fast = False
        self._fast_read_failed = False
        self._stream_left_ecu_active = False
        self._kl15_cnt = 0
        self._prefetched_dids: dict[int, bytes] = {}
        self._verified_region_hashes: set[tuple[int, bytes]] = set()

    def _is_dpdu_bus(self) -> bool:
        return (
            self.interface == "dpdu"
            or getattr(getattr(self.bus, "__class__", None), "__name__", "") in ("DPduBus", "OpenPduBus")
        )

    def _is_gs_usb_bus(self) -> bool:
        raw_bus = getattr(self.bus, "_bus", None) or self.bus
        return (
            self.interface == "gs_usb"
            or getattr(raw_bus, "gs_usb", None) is not None
            or getattr(getattr(raw_bus, "__class__", None), "__name__", "") == "GsUsbBus"
        )

    def _is_fake_bus(self) -> bool:
        mod = getattr(getattr(self.bus, "__class__", None), "__module__", "") or ""
        return mod.startswith("tests") or mod.startswith("test_")

    def _xcp_timeout(self, timeout: float) -> float:
        if self._is_dpdu_bus() and not self._is_fake_bus():
            return max(timeout, 1.5)
        return timeout

    def _drain_after_xcp_timeout(self) -> None:
        self.drain_rx(max_frames=64, quick=True)
        if not self._is_fake_bus():
            is_dpdu = self._is_dpdu_bus()
            self.drain_until_quiet(
                self.xcp_rx_id,
                quiet_window=0.12 if is_dpdu else 0.05,
                max_wait=0.45 if is_dpdu else 0.25,
            )

    def send_wake_pulse(self) -> None:
        """Send VW NMH_Gateway (`0x17F00010`), AUTOSAR NM (`0x1B000010`), and rolling KL15 (`0x3C0`) wakeup frames."""
        from contitool.can.fpke import build_fpke_drive_frame

        for nm_id, nm_payload in (
            (MRR_NMH_WAKE_ID, MRR_NMH_WAKE_DATA_0),
            (MRR_NMH_WAKE_ID, MRR_NMH_WAKE_DATA_1),
            (MRR_NM_WAKE_ID, MRR_NM_WAKE_DATA),
        ):
            with contextlib.suppress(Exception):
                self.send_frame(nm_id, nm_payload, pad=None)
                if not self._is_fake_bus():
                    time.sleep(0.015)
        for _ in range(2):
            frame = build_fpke_drive_frame(0x3C0, self._kl15_cnt, kl15=True)
            self._kl15_cnt = (self._kl15_cnt + 1) & 0x0F
            with contextlib.suppress(Exception):
                self.send_frame(0x3C0, frame, pad=None)
                if not self._is_fake_bus():
                    time.sleep(0.02)

    def send_frame(self, identifier: int, data: bytes | bytearray, pad: int | None = 0xAA) -> None:
        raw = bytes(data)
        if len(raw) > 8:
            raise ValueError(f"Classic CAN frame cannot exceed 8 bytes (got {len(raw)})")
        if pad is not None and len(raw) < 8:
            raw = raw + bytes([pad & 0xFF]) * (8 - len(raw))
        is_ext = identifier > 0x7FF
        msg = can.Message(arbitration_id=identifier, is_extended_id=is_ext, data=raw)
        self._write_trace("tx", identifier, msg.dlc, raw)
        self.bus.send(msg, timeout=FRAME_SEND_TIMEOUT)
        self.tx_frames += 1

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
        """Send UDS request on `0x757/0x7C1`, routing via `uds_session` on `uds_only`/`nonraw` D-PDU buses."""
        if self._should_use_hw_uds():
            with self.uds_session() as active:
                if not active and getattr(self.bus, "uds_only", False):
                    refusal = str(getattr(self.bus, "uds_refusal", "") or "").strip()
                    detail = f" ({refusal})" if refusal else ""
                    raise TimeoutError(
                        tr(
                            "can.mrr.d_pdu_adapter_could_not_open_hardware",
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

    def _recv_matching(self, identifiers: set[int], timeout: float) -> Any:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            msg = self.bus.recv(timeout=min(0.05, max(0.002, deadline - time.monotonic())))
            if msg is None:
                continue
            if (
                not getattr(msg, "is_rx", True)
                or getattr(msg, "is_error_frame", False)
                or getattr(msg, "is_remote_frame", False)
            ):
                continue
            raw = bytes(msg.data)
            self.rx_frames += 1
            self._write_trace("rx", msg.arbitration_id, msg.dlc, raw)
            if msg.arbitration_id in identifiers:
                return msg
        return None

    def _recv_matching_nonblocking(self, identifiers: set[int]) -> Any:
        raw_bus = getattr(self.bus, "_bus", None) or self.bus
        slcan_port = getattr(raw_bus, "serialPortOrig", None)
        parsed = getattr(raw_bus, "_queue", None)
        raw_buf = getattr(raw_bus, "_buffer", None)
        gs_has_stashed = getattr(raw_bus, "_gs_usb_has_stashed_rx", None)
        for _ in range(32):
            if callable(gs_has_stashed) and not self._is_fake_bus() and not gs_has_stashed():
                # `GsUsbBus._recv_internal(0.0)` turns `0.0` into a blocking 1 ms WinUSB read (#455).
                return None
            has_buf_line = isinstance(raw_buf, bytearray) and (13 in raw_buf or 7 in raw_buf)
            if slcan_port is not None:
                try:
                    in_wait = int(slcan_port.in_waiting)
                except Exception:
                    in_wait = 0
                if not in_wait and not (parsed and parsed.qsize()) and not has_buf_line:
                    return None
            try:
                msg = self.bus.recv(timeout=0.0)
            except Exception:
                return None
            if msg is None:
                return None
            if (
                not getattr(msg, "is_rx", True)
                or getattr(msg, "is_error_frame", False)
                or getattr(msg, "is_remote_frame", False)
            ):
                continue
            raw = bytes(msg.data)
            self.rx_frames += 1
            self._write_trace("rx", msg.arbitration_id, msg.dlc, raw)
            if msg.arbitration_id in identifiers:
                return msg
        return None

    def read_did(self, did: int, *, timeout: float = 1.5) -> bytes:
        cached = self._prefetched_dids.pop(did, None)
        if cached is not None:
            return cached
        hi = (did >> 8) & 0xFF
        lo = did & 0xFF
        resp = self.request_uds(bytes([0x22, hi, lo]), 0x62, timeout=timeout)
        if len(resp) < 3 or resp[1] != hi or resp[2] != lo:
            raise UnexpectedUdsResponse(f"Unexpected ReadDataByIdentifier response for 0x{did:04X}: {resp.hex()}")
        return resp[3:]

    def read_passport(self) -> dict[str, Any]:
        passport: dict[str, Any] = {}
        raw_dids: dict[str, str] = {}
        for field_name, did in MRR_PASSPORT_DIDS:
            with contextlib.suppress(*TRANSPORT_ERRORS, UdsNegativeResponse, UnexpectedUdsResponse):
                val = self.read_did(did, timeout=1.0)
                raw_dids[f"{did:04X}"] = val.hex()
                if field_name == "coding":
                    passport[field_name] = val.hex()
                else:
                    passport[field_name] = _clean_ascii(val)
        if not raw_dids:
            if self.via_bridge:
                raise RuntimeError(
                    tr("can.mrr.13_acc_radar_0x757_0x7c1_did_not_2")
                )
            if self.via_gateway:
                raise RuntimeError(
                    tr("can.mrr.13_acc_radar_0x757_0x7c1_did_not_3")
                )
            raise RuntimeError(
                tr("can.mrr.13_acc_radar_0x757_0x7c1_did_not")
            )
        passport["raw_dids"] = raw_dids
        self._detected_sw = str(passport.get("sw_version") or "").strip().upper() or None
        self._detected_asam_odx = str(passport.get("asam_odx") or "").strip().upper() or None
        profile = mrr_detect_profile(passport, sw_version=self.sw_profile or "")
        passport["detected_profile"] = profile["sw"]
        passport["profile_verified"] = bool(profile.get("verified", False))
        passport["family"] = profile["family"]
        passport["mcu"] = profile["mcu"]
        return passport

    def read_status_dids(self) -> dict[str, Any]:
        raw_dids: dict[str, str] = {}
        for did in MRR_STATUS_DIDS:
            with contextlib.suppress(*TRANSPORT_ERRORS, UdsNegativeResponse, UnexpectedUdsResponse):
                val = self.read_did(did, timeout=1.0)
                raw_dids[f"{did:04X}"] = val.hex()
        decoded = mrr_decode_status_dids(raw_dids)
        decoded["raw_status_dids"] = raw_dids
        return decoded

    def read_swap_status_uds(
        self,
        *,
        include_metadata: bool = True,
        coding_raw: bytes | None = None,
        generation: int | None = None,
    ) -> dict[str, Any]:
        """Read standard UDS SWaP / FeC status (`22 3C 00`) plus optional metadata (`3C0A` VCRN, `3C05` RSA key, `0600` coding)."""
        with contextlib.suppress(*TRANSPORT_ERRORS, UdsNegativeResponse, UnexpectedUdsResponse):
            self.request_uds(b"\x10\x03", 0x50, timeout=1.5)
        fake_bus = getattr(self.bus, "__class__", None).__module__.startswith("tests")
        raw_3c00 = b""
        for attempt in range(3):
            raw_3c00 = self.read_did(MRR_SWAP_STATUS_DID, timeout=2.0)
            if len(raw_3c00) % 5 != 0:
                raise UnexpectedUdsResponse(
                    f"Unexpected UDS 22 3C 00 payload length ({len(raw_3c00)} B): {raw_3c00.hex()}"
                )
            checking = False
            for off in range(0, len(raw_3c00), 5):
                if raw_3c00[off : off + 4] in (b"\x00\x00\x00\x00", b"\xff\xff\xff\xff"):
                    continue
                st = raw_3c00[off + 4]
                if (st & 0x01) and (st & MRR_SWAP_STATUS_ACTIVE) != MRR_SWAP_STATUS_ACTIVE:
                    checking = True
                    break
            if not checking or attempt == 2:
                break
            time.sleep(0.02 if fake_bus else 0.6)

        raw_3c0a: bytes | None = None
        raw_3c05: bytes | None = None
        raw_0600: bytes | None = bytes(coding_raw) if coding_raw is not None else None
        if include_metadata:
            with contextlib.suppress(*TRANSPORT_ERRORS, UdsNegativeResponse, UnexpectedUdsResponse):
                raw_3c0a = self.read_did(MRR_SWAP_VCRN_DID, timeout=1.2)
            with contextlib.suppress(*TRANSPORT_ERRORS, UdsNegativeResponse, UnexpectedUdsResponse):
                raw_3c05 = self.read_did(MRR_SWAP_RSA_KEY_DID, timeout=2.0)
            if raw_0600 is None:
                with contextlib.suppress(*TRANSPORT_ERRORS, UdsNegativeResponse, UnexpectedUdsResponse):
                    raw_0600 = self.read_did(0x0600, timeout=1.2)

        return mrr_parse_swap_uds_response(
            raw_3c00,
            raw_3c0a=raw_3c0a,
            raw_3c05=raw_3c05,
            raw_0600=raw_0600,
            generation=generation,
        )

    def read_dtcs(self) -> list[dict[str, Any]]:
        """Read and decode 13 ACC Radar fault codes (`UDS 19 02 FF`) on the currently open link."""
        with contextlib.suppress(*TRANSPORT_ERRORS, UdsNegativeResponse, UnexpectedUdsResponse):
            self.request_uds(b"\x10\x03", 0x50, timeout=1.2)
        resp = self.request_uds(b"\x19\x02\xff", 0x59, timeout=3.0)
        active_dtcs: list[dict[str, Any]] = []
        stored_dtcs: list[dict[str, Any]] = []
        for off in range(3, len(resp) - 3, 4):
            code = int.from_bytes(resp[off:off + 3], "big")
            status = resp[off + 3]
            grp = _dtc_mod.group(status)
            if grp == "untested":
                continue
            disp, desc = _dtc_mod.describe_mrr(code)
            entry = {
                "code": f"0x{code:06X}",
                "code_int": code,
                "display": disp,
                "description": desc,
                "status": f"0x{status:02X}",
                "status_text": _dtc_mod.status_text(status),
                "group": grp,
                "active": grp == "active",
            }
            if grp == "active":
                active_dtcs.append(entry)
            else:
                stored_dtcs.append(entry)
        return active_dtcs + stored_dtcs

    # ── XCP on CAN (0x1BFEBA00 -> 0x1BFEBA01) ────────────────────────────────
    def xcp_request(self, payload: bytes, *, timeout: float = 0.6) -> bytes:
        raw = bytes(payload)
        if len(raw) > 8:
            raise ValueError(f"XCP CTO payload cannot exceed 8 bytes, got {len(raw)}")
        self._maybe_recycle_tx()
        self.send_frame(self.xcp_tx_id, raw, pad=0x00)
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            rem = max(0.005, deadline - time.monotonic())
            msg = self._recv_matching({self.xcp_rx_id}, rem)
            if msg is None:
                continue
            data = bytes(msg.data)
            if not data:
                continue
            if data[0] == 0xFE:
                err_code = data[1] if len(data) > 1 else 0x00
                raise RuntimeError(f"XCP command {raw.hex()} returned ERR 0x{err_code:02X}")
            if data[0] == 0xFF:
                return data
        raise TimeoutError(f"Timed out waiting for XCP DTO 0x{self.xcp_rx_id:08X} on {raw.hex()}")

    def xcp_request_with_burst(
        self,
        payload: bytes,
        *,
        burst_id: int = MRR_FAST_CAN_ID,
        expected_frames: int = 0,
        timeout: float = 2.5,
    ) -> tuple[bytes, list[bytes]]:
        raw = bytes(payload)
        self._maybe_recycle_tx()
        self.send_frame(self.xcp_tx_id, raw, pad=0x00)
        deadline = time.monotonic() + timeout
        burst: list[bytes] = []
        dto: bytes | None = None
        watch_ids = {self.xcp_rx_id, burst_id}
        while time.monotonic() < deadline:
            rem = max(0.002, deadline - time.monotonic())
            msg = self._recv_matching(watch_ids, rem)
            if msg is None:
                continue
            data = bytes(msg.data)
            if msg.arbitration_id == burst_id:
                if len(data) != 8:
                    raise RuntimeError(
                        f"Malformed burst frame on 0x{burst_id:03X}: expected 8 bytes, got {len(data)}"
                    )
                burst.append(data)
                if dto is not None and len(burst) >= expected_frames:
                    if len(burst) != expected_frames:
                        raise RuntimeError(
                            f"Burst frame count mismatch on 0x{burst_id:03X}: got {len(burst)}, expected {expected_frames}"
                        )
                    return dto, burst
                continue
            if msg.arbitration_id == self.xcp_rx_id and data:
                if data[0] == 0xFE:
                    code = data[1] if len(data) > 1 else 0
                    raise RuntimeError(f"XCP {raw.hex()} returned ERR 0x{code:02X}")
                if data[0] == 0xFF:
                    dto = data
                    if dto[:2] != b"\xFF\x00":
                        return dto, burst
                    if len(burst) >= expected_frames:
                        if len(burst) != expected_frames:
                            raise RuntimeError(
                                f"Burst frame count mismatch on 0x{burst_id:03X}: got {len(burst)}, expected {expected_frames}"
                            )
                        return dto, burst
        raise TimeoutError(
            f"XCP burst timeout on {raw.hex()} (got {len(burst)}/{expected_frames} frames)"
        )

    def xcp_connect_and_unlock(self, *, timeout: float = 0.6) -> bytes:
        fake_bus = self._is_fake_bus()
        is_dpdu = self._is_dpdu_bus()
        eff_timeout = self._xcp_timeout(timeout)
        disc_timeout = 0.45 if (is_dpdu and not fake_bus) else 0.15
        disconnect_timed_out = False
        try:
            self.xcp_request(b"\xFE\x00", timeout=disc_timeout)
        except TimeoutError:
            disconnect_timed_out = True
        except Exception:
            pass
        self.drain_rx(max_frames=64, quick=True)
        if disconnect_timed_out and not fake_bus:
            self.drain_until_quiet(
                self.xcp_rx_id,
                quiet_window=0.15 if is_dpdu else 0.05,
                max_wait=0.45 if is_dpdu else 0.25,
            )

        # Send CONNECT (0xFF 0x00) and discard any late/stale DISCONNECT ACK (`FF` 1-byte or `FF 00...`)
        # so subsequent GET_SEED / UNLOCK responses never desynchronize (#140, #142).
        self.send_frame(self.xcp_tx_id, b"\xFF\x00", pad=0x00)
        deadline = time.monotonic() + eff_timeout
        conn_resp: bytes | None = None
        while time.monotonic() < deadline:
            rem = max(0.005, deadline - time.monotonic())
            msg = self._recv_matching({self.xcp_rx_id}, rem)
            if msg is None:
                continue
            data = bytes(msg.data)
            if not data:
                continue
            if data[0] == 0xFE:
                err_code = data[1] if len(data) > 1 else 0x00
                raise RuntimeError(f"XCP command ff00 returned ERR 0x{err_code:02X}")
            if data[0] == 0xFF:
                # Valid ASAM XCP CONNECT positive DTO is always 8 bytes with non-zero capability metadata.
                if len(data) < 8 or all(b == 0 for b in data[1:]):
                    continue  # stale/late DISCONNECT ACK (`FF` 1-byte or `FF 00 00 00 00 00 00 00`)
                conn_resp = data
                break
        if conn_resp is None:
            raise TimeoutError(f"Timed out waiting for XCP CONNECT DTO 0x{self.xcp_rx_id:08X}")

        for resource in (0x01, 0x04):
            seed_cmd = bytes([0xF8, 0x00, resource])
            self.send_frame(self.xcp_tx_id, seed_cmd, pad=0x00)
            seed_deadline = time.monotonic() + eff_timeout
            seed_resp: bytes | None = None
            last_unexpected_seed: bytes | None = None
            while time.monotonic() < seed_deadline:
                rem = max(0.005, seed_deadline - time.monotonic())
                msg = self._recv_matching({self.xcp_rx_id}, rem)
                if msg is None:
                    continue
                data = bytes(msg.data)
                if not data:
                    continue
                if data[0] == 0xFE:
                    err_code = data[1] if len(data) > 1 else 0x00
                    raise RuntimeError(f"XCP command {seed_cmd.hex()} returned ERR 0x{err_code:02X}")
                if data[0] == 0xFF:
                    if len(data) < 2:
                        last_unexpected_seed = data
                        continue  # stale 1-byte DISCONNECT ACK (`FF`)
                    if data[1] == 0 or (data[1] == 4 and len(data) >= 6):
                        seed_resp = data
                        break
                    # Stale CONNECT DTO (e.g. `FF 05 01 08 00 08 01 01`) or unexpected length
                    last_unexpected_seed = data
                    continue
            if seed_resp is None:
                if last_unexpected_seed is not None:
                    raise RuntimeError(
                        f"Unexpected XCP GET_SEED(0x{resource:02X}) DTO: {last_unexpected_seed.hex()}"
                    )
                raise TimeoutError(f"Timed out waiting for XCP DTO 0x{self.xcp_rx_id:08X} on {seed_cmd.hex()}")

            if len(seed_resp) >= 6 and seed_resp[1] == 4:
                seed = int.from_bytes(seed_resp[2:6], "big")
                if seed != 0:
                    key = mrr_xcp_compute_key(seed)
                    unlock_cmd = bytes([0xF7, 0x04]) + key.to_bytes(4, "little")
                    self.send_frame(self.xcp_tx_id, unlock_cmd, pad=0x00)
                    unlock_deadline = time.monotonic() + eff_timeout
                    unlock_resp: bytes | None = None
                    last_unexpected_unlock: bytes | None = None
                    while time.monotonic() < unlock_deadline:
                        rem = max(0.005, unlock_deadline - time.monotonic())
                        msg = self._recv_matching({self.xcp_rx_id}, rem)
                        if msg is None:
                            continue
                        data = bytes(msg.data)
                        if not data:
                            continue
                        if data[0] == 0xFE:
                            err_code = data[1] if len(data) > 1 else 0x00
                            raise RuntimeError(f"XCP command {unlock_cmd.hex()} returned ERR 0x{err_code:02X}")
                        if data[0] == 0xFF:
                            if len(data) < 2:
                                last_unexpected_unlock = data
                                continue  # stale 1-byte DISCONNECT ACK (`FF`)
                            is_stale_seed = data[1] == 4 and (
                                len(data) == 6
                                or (
                                    len(data) == 8
                                    and data[6:8] == b"\x00\x00"
                                    and any(b != 0 for b in data[2:6])
                                )
                            )
                            if is_stale_seed or (data[1] & resource) != 0:
                                last_unexpected_unlock = data
                                continue  # stale GET_SEED / CONNECT DTO or resource still locked
                            unlock_resp = data
                            break
                    if unlock_resp is None:
                        if last_unexpected_unlock is not None:
                            raise RuntimeError(
                                f"Unexpected XCP UNLOCK(0x{resource:02X}) DTO: {last_unexpected_unlock.hex()}"
                            )
                        raise TimeoutError(
                            f"Timed out waiting for XCP DTO 0x{self.xcp_rx_id:08X} on {unlock_cmd.hex()}"
                        )
        self.drain_rx(max_frames=32, quick=True)
        return conn_resp

    def _xcp_gate_login_addend(self) -> int:
        """Select deterministic UDS 27 03/04 XcpGate login addend (`20976` for VW372 / `5Q0907572A..K`, `24085` otherwise)."""
        asam = (self._detected_asam_odx or "").strip().upper()
        if not asam:
            with contextlib.suppress(*TRANSPORT_ERRORS, UdsNegativeResponse, UnexpectedUdsResponse):
                asam = _clean_ascii(self.read_did(0xF19E, timeout=0.8)).strip().upper()
                if asam:
                    self._detected_asam_odx = asam
        if asam.startswith(("EV_ACCMRRBOSCHVW372", "EV_ACCBOSCHVW372")):
            return MRR_LOGIN_XCP_GATE_VW372
        return MRR_LOGIN_XCP_GATE

    def _is_stuck_in_fblv_without_app(self) -> bool:
        """Detect a radar sitting in `FBLv` bootloader mode without a running application (#405)."""
        nrc31_count = 0
        for app_did in (0x0902, 0x0600, 0x03DE, 0xF197):
            try:
                resp = self.read_did(app_did, timeout=0.45)
                if resp is not None:
                    return False
            except UdsNegativeResponse as exc:
                if exc.nrc == 0x31:
                    nrc31_count += 1
                elif exc.nrc in (0x22, 0x33):
                    return False
            except (*TRANSPORT_ERRORS, UnexpectedUdsResponse):
                pass
        fblv_in_default = False
        try:
            self.request_uds(b"\x10\x01", 0x50, timeout=0.6)
            if self._hw_uds or getattr(self.bus, "uds_only", False) or (
                bool(getattr(self.bus, "nonraw", None)) and self.UDS_TX_ID not in getattr(self.bus, "nonraw", ())
            ):
                try:
                    r1002 = self.request_uds(b"\x10\x02", 0x50, timeout=0.45, allow_pending=True, resend=False)
                    fblv_in_default = len(r1002) >= 2 and r1002[0] == 0x50 and r1002[1] == 0x02
                except UdsNegativeResponse:
                    fblv_in_default = False
            else:
                fblv_in_default = _probe_fblv_10_02_once(self, wait_sec=0.12) == "fblv"
        except (*TRANSPORT_ERRORS, UdsNegativeResponse, UnexpectedUdsResponse):
            pass
        finally:
            with contextlib.suppress(*TRANSPORT_ERRORS, UdsNegativeResponse, UnexpectedUdsResponse):
                self.request_uds(b"\x10\x03", 0x50, timeout=0.8)
        return fblv_in_default or nrc31_count >= 3

    def enable_xcp_gate_uds(self, *, reporter: OperationReporter = NULL_REPORTER) -> dict[str, Any]:
        """Enable persistent XcpGate (DID 0x0902 = 0x08) over UDS 10 03 -> 27 03/04 -> 2E F198 -> 2E 0902 08."""
        self.request_uds(b"\x10\x03", 0x50, timeout=1.5)
        live_sw = (self._detected_sw or self.sw_profile or "").strip().upper()
        if not live_sw:
            with contextlib.suppress(*TRANSPORT_ERRORS, UdsNegativeResponse, UnexpectedUdsResponse):
                live_sw = _clean_ascii(self.read_did(0xF189, timeout=1.0)).strip().upper()
        gate_login = self._xcp_gate_login_addend()
        reporter.info(
            tr("can.mrr.enabling_xcpgate_did_0x0902_0x08_over_uds", gate_login=gate_login)
        )

        unlocked = False
        used_addend = gate_login
        last_nrc_35: UdsNegativeResponse | None = None
        primary_sa_err: Exception | None = None
        last_err: Exception | None = None
        entered_4f = False
        is_eng_sw = live_sw.startswith("X")

        sa_attempts: list[tuple[int, int]] = [(0x03, gate_login)]
        if is_eng_sw:
            for alt_addend in (MRR_LOGIN_XCP_GATE_VW372, MRR_LOGIN_XCP_GATE, MRR_DEV_ADDEND_0192):
                if (0x03, alt_addend) not in sa_attempts:
                    sa_attempts.append((0x03, alt_addend))
        sa_attempts.append((0x4F, MRR_DEV_ADDEND_0192))

        for session_id, addend in sa_attempts:
            if session_id == 0x4F and last_nrc_35 is not None and not is_eng_sw and (
                live_sw != "0192" or gate_login != MRR_LOGIN_XCP_GATE
            ):
                break
            try:
                if session_id != 0x03 and not entered_4f:
                    self.request_uds(bytes([0x10, session_id]), 0x50, timeout=1.2)
                    entered_4f = True
                seed_resp = self.request_uds(b"\x27\x03", 0x67, timeout=1.2)
                if len(seed_resp) >= 6:
                    seed = int.from_bytes(seed_resp[2:6], "big")
                    if seed == 0:
                        unlocked = True
                        used_addend = addend
                        break
                    key = (seed + addend) & 0xFFFFFFFF
                    self.request_uds(b"\x27\x04" + key.to_bytes(4, "big"), 0x67, timeout=1.2)
                    unlocked = True
                    used_addend = addend
                    break
            except UdsNegativeResponse as exc:
                if session_id == 0x03 or primary_sa_err is None:
                    primary_sa_err = exc
                last_err = exc
                if exc.nrc in (0x36, 0x37):
                    if entered_4f:
                        with contextlib.suppress(*TRANSPORT_ERRORS, UdsNegativeResponse, UnexpectedUdsResponse):
                            self.request_uds(b"\x10\x03", 0x50, timeout=1.2)
                    nrc_name = "exceededNumberOfAttempts" if exc.nrc == 0x36 else "requiredTimeDelayNotExpired"
                    raise RuntimeError(
                        tr(
                            "can.mrr.securityaccess_27_03_04_xcpgate_activation_locked",
                            nrc=f'{exc.nrc:02X}',
                            nrc_name=nrc_name,
                        )
                    ) from exc
                if exc.nrc == 0x35:
                    last_nrc_35 = exc
                    continue
                continue
            except (*TRANSPORT_ERRORS, UnexpectedUdsResponse) as exc:
                if session_id == 0x03 or primary_sa_err is None:
                    primary_sa_err = exc
                last_err = exc
                continue

        if entered_4f and not unlocked:
            with contextlib.suppress(*TRANSPORT_ERRORS, UdsNegativeResponse, UnexpectedUdsResponse):
                self.request_uds(b"\x10\x03", 0x50, timeout=1.2)
            entered_4f = False

        # Engineering `X...` firmwares (e.g. 5Q0907572M SW X720, #373) may reject `27 03` / `10 4F` with NRC 0x12/0x22/0x7F
        # while allowing `2E 0902 08` directly in `10 03`. Try writing `0x0902` on `X...` before aborting on missing SA.
        allow_unauthenticated_0902_probe = bool(
            is_eng_sw
            and not unlocked
            and last_nrc_35 is None
            and isinstance(primary_sa_err, UdsNegativeResponse)
            and primary_sa_err.nrc in (0x11, 0x12, 0x22, 0x7E, 0x7F)
        )

        if not unlocked and not allow_unauthenticated_0902_probe:
            if last_nrc_35 is not None:
                raise RuntimeError(
                    tr("can.mrr.13_acc_radar_rejected_securityaccess_key_27")
                ) from last_nrc_35
            if (
                isinstance(primary_sa_err, UdsNegativeResponse)
                and primary_sa_err.nrc in (0x11, 0x12, 0x7E, 0x7F)
                and self._is_stuck_in_fblv_without_app()
            ):
                raise RuntimeError(
                    tr("can.mrr.radar_stuck_in_fblv_no_app")
                ) from primary_sa_err
            report_err = primary_sa_err if primary_sa_err is not None else last_err
            detail = f": {report_err}" if report_err is not None else ""
            raise RuntimeError(
                tr("can.mrr.failed_unlock_13_acc_radar_securityaccess_27", detail=detail)
            ) from report_err

        orig_0902 = 0x00
        with contextlib.suppress(*TRANSPORT_ERRORS, UdsNegativeResponse, UnexpectedUdsResponse):
            prev = self.read_did(0x0902, timeout=1.0)
            if prev:
                orig_0902 = prev[0]
        target_0902 = orig_0902 | 0x08

        with contextlib.suppress(Exception):
            self.request_uds(b"\x2E\xF1\x98" + bytes([0x01, 0x02, 0x03, 0x04, 0x05, 0x06]), 0x6E, timeout=1.2)

        try:
            self.request_uds(bytes([0x2E, 0x09, 0x02, target_0902]), 0x6E, timeout=1.5)
        except UdsNegativeResponse as first_write_err:
            wrote_in_4f = False
            if not entered_4f:
                try:
                    self.request_uds(b"\x10\x4F", 0x50, timeout=1.2)
                    entered_4f = True
                    for fb_addend in dict.fromkeys((used_addend, MRR_DEV_ADDEND_0192)):
                        with contextlib.suppress(UdsNegativeResponse, *TRANSPORT_ERRORS, UnexpectedUdsResponse):
                            s_resp = self.request_uds(b"\x27\x03", 0x67, timeout=1.2)
                            if len(s_resp) >= 6:
                                s_val = int.from_bytes(s_resp[2:6], "big")
                                if s_val != 0:
                                    k_val = (s_val + fb_addend) & 0xFFFFFFFF
                                    self.request_uds(b"\x27\x04" + k_val.to_bytes(4, "big"), 0x67, timeout=1.2)
                                break
                    self.request_uds(bytes([0x2E, 0x09, 0x02, target_0902]), 0x6E, timeout=1.5)
                    wrote_in_4f = True
                except UdsNegativeResponse as second_err:
                    if second_err.sid == 0x2E:
                        first_write_err = second_err
                except (*TRANSPORT_ERRORS, UnexpectedUdsResponse):
                    pass
                finally:
                    if entered_4f:
                        with contextlib.suppress(*TRANSPORT_ERRORS, UdsNegativeResponse, UnexpectedUdsResponse):
                            self.request_uds(b"\x10\x03", 0x50, timeout=1.2)
            if not wrote_in_4f:
                if first_write_err.nrc in (0x11, 0x31, 0x7E, 0x7F) and not unlocked and self._is_stuck_in_fblv_without_app():
                    raise RuntimeError(
                        tr("can.mrr.radar_stuck_in_fblv_no_app")
                    ) from first_write_err
                if first_write_err.nrc == 0x31:
                    asam_u = (self._detected_asam_odx or "").strip().upper()
                    if gate_login == MRR_LOGIN_XCP_GATE_VW372 or asam_u.startswith(
                        ("EV_ACCMRRBOSCHVW372", "EV_ACCBOSCHVW372")
                    ):
                        raise RuntimeError(
                            tr("can.mrr.vw372_mrr1plus_rejected_did_0x0902_write")
                        ) from first_write_err
                    raise RuntimeError(
                        tr("can.mrr.13_acc_radar_rejected_did_0x0902_write")
                    ) from first_write_err
                raise first_write_err
        readback = self.read_did(0x0902, timeout=1.2)
        return {
            "unlocked": unlocked,
            "addend": f"0x{used_addend:X}",
            "did_0902_hex": readback.hex(),
            "xcp_gate_enabled": bool(readback and (readback[0] & 0x08)),
        }

    def ensure_xcp_enabled(self, *, reporter: OperationReporter = NULL_REPORTER) -> dict[str, Any]:
        """Connect and unlock XCP; if XcpGate is closed, enable it over UDS first."""
        try:
            dto = self.xcp_connect_and_unlock(timeout=0.5)
            return {"connected": True, "auto_enabled_gate": False, "connect_dto": dto.hex()}
        except (TimeoutError, RuntimeError):
            gate_info = self.enable_xcp_gate_uds(reporter=reporter)
            dto = self.xcp_connect_and_unlock(timeout=1.0)
            return {
                "connected": True,
                "auto_enabled_gate": True,
                "connect_dto": dto.hex(),
                "gate_info": gate_info,
            }

    def xcp_set_mta(self, address: int, *, timeout: float = 0.6, retries: int = 2) -> None:
        eff_timeout = self._xcp_timeout(timeout)
        cmd = bytes([0xF6, 0x00, 0x00, 0x00]) + (address & 0xFFFFFFFF).to_bytes(4, "big")
        attempts = max(1, int(retries) + 1)
        for attempt in range(attempts):
            try:
                self.xcp_request(cmd, timeout=eff_timeout)
                return
            except TimeoutError:
                if attempt + 1 >= attempts:
                    raise
                self._drain_after_xcp_timeout()

    def xcp_build_checksum(
        self,
        address: int,
        length: int,
        *,
        timeout: float = 1.0,
        retries: int = 3,
    ) -> int:
        eff_timeout = self._xcp_timeout(timeout)
        cmd = bytes([0xF3, 0x00, 0x00, 0x00]) + (length & 0xFFFFFFFF).to_bytes(4, "big")
        attempts = max(1, int(retries) + 1)
        for attempt in range(attempts):
            try:
                self.xcp_set_mta(address, timeout=eff_timeout, retries=0)
                resp = self.xcp_request(cmd, timeout=eff_timeout)
                if len(resp) < 8:
                    if attempt + 1 < attempts:
                        self._drain_after_xcp_timeout()
                        continue
                    raise RuntimeError(f"Short XCP BUILD_CHECKSUM response at 0x{address:08X}: {resp.hex()}")
                return int.from_bytes(resp[4:8], "big")
            except TimeoutError:
                if attempt + 1 >= attempts:
                    raise
                self._drain_after_xcp_timeout()
        raise RuntimeError(f"Failed XCP BUILD_CHECKSUM at 0x{address:08X}")  # pragma: no cover

    def verify_region_checksum(
        self,
        address: int,
        data: bytes,
        *,
        block_size: int = 0x0400,
        timeout: float = 1.5,
        retries: int = 3,
        reporter: OperationReporter = NULL_REPORTER,
        label: str = "",
        abort_hint: bool = True,
    ) -> None:
        """Verify `data` against live ECU memory via XCP `BUILD_CHECKSUM` (`0xF3`, `ADD_44`).

        Bosch MRR XCP firmware enforces a hard maximum `BUILD_CHECKSUM` block size of `0x0400` (1024 B,
        returning `ERR_OUT_OF_RANGE 0x22` for larger blocks) and post-increments MTA by `block_size`.
        """
        if len(data) % 4 != 0:
            raise ValueError(f"Region length for BUILD_CHECKSUM must be 4-byte aligned, got {len(data)}")
        step = min(max(4, int(block_size) & ~3), 0x0400)
        if not data:
            return
        eff_timeout = self._xcp_timeout(timeout)
        attempts = max(1, int(retries) + 1)
        started = time.monotonic()
        self.xcp_set_mta(address, timeout=eff_timeout, retries=retries)
        for off in range(0, len(data), step):
            reporter.check_cancelled()
            chunk = data[off : off + step]
            expected = mrr_sum32_be(chunk)
            cmd = bytes([0xF3, 0x00, 0x00, 0x00]) + len(chunk).to_bytes(4, "big")
            resp: bytes | None = None
            for attempt in range(attempts):
                try:
                    if attempt > 0:
                        # BUILD_CHECKSUM post-increments MTA: always re-sync MTA before retrying.
                        self.xcp_set_mta(address + off, timeout=eff_timeout, retries=0)
                    cand = self.xcp_request(cmd, timeout=eff_timeout)
                    if len(cand) < 8:
                        if attempt + 1 < attempts:
                            self._drain_after_xcp_timeout()
                            continue
                        raise RuntimeError(f"Short XCP BUILD_CHECKSUM response at 0x{address + off:08X}: {cand.hex()}")
                    resp = cand
                    break
                except TimeoutError:
                    if attempt + 1 >= attempts:
                        raise
                    self._drain_after_xcp_timeout()
            assert resp is not None
            actual = int.from_bytes(resp[4:8], "big")
            if actual != expected:
                if abort_hint:
                    raise RuntimeError(
                        tr(
                            "can.mrr.xcp_build_checksum_mismatch_0x_address_chunk",
                            address=f'{address + off:08X}',
                            chunk_count=len(chunk),
                            actual=f'{actual:08X}',
                            expected=f'{expected:08X}',
                        )
                    )
                raise RuntimeError(
                    tr(
                        "can.mrr.post_write_xcp_build_checksum_mismatch_0x",
                        address=f'{address + off:08X}',
                        chunk_count=len(chunk),
                        actual=f'{actual:08X}',
                        expected=f'{expected:08X}',
                    )
                )
            done = off + len(chunk)
            if label and len(data) >= 8192 and (done % 16384 == 0 or done == len(data)):
                dt = max(time.monotonic() - started, 1e-6)
                reporter.progress(
                    done,
                    len(data),
                    unit="B",
                    detail=f"{label}: {done // 1024}/{len(data) // 1024} KiB ({done / dt:.0f} B/s)",
                )
        self._verified_region_hashes.add((address, hashlib.sha256(data).digest()))

    def xcp_read_memory(
        self,
        address: int,
        length: int,
        *,
        timeout: float = 0.6,
        retries: int = 3,
        use_checksum_skip: bool = False,
        reporter: OperationReporter = NULL_REPORTER,
        label: str = "",
    ) -> bytes:
        """Read memory over standard XCP SHORT_UPLOAD (0xF4), optionally skipping 1 KiB 0xFF flash blocks via ADD_44."""
        if address < 0 or length < 0 or address + length > 0x100000000:
            raise ValueError(f"Invalid XCP read range: 0x{address:08X} + 0x{length:X}")
        output = bytearray()
        started = time.monotonic()
        eff_timeout = self._xcp_timeout(timeout)
        attempts = max(1, int(retries) + 1)
        if use_checksum_skip:
            reporter.warning(
                tr("can.mrr.heuristic_blank_block_skipping_use_checksum_skip")
            )

        while len(output) < length:
            reporter.check_cancelled()
            current = address + len(output)
            rem = length - len(output)
            if use_checksum_skip and (current % 1024 == 0) and rem >= 1024:
                with contextlib.suppress(Exception):
                    # Require 4 independent 256 B ADD_44 sub-checksums (0xFFFFFFC0 each) PLUS head/mid/tail
                    # SHORT_UPLOAD probes so a single 32-bit ADD_44 collision across 1 KiB cannot skip non-0xFF bytes.
                    if (
                        self.xcp_build_checksum(current, 1024, timeout=eff_timeout, retries=retries) == 0xFFFFFF00
                        and all(
                            self.xcp_build_checksum(current + q_off, 256, timeout=eff_timeout, retries=retries)
                            == 0xFFFFFFC0
                            for q_off in (0, 256, 512, 768)
                        )
                        and all(
                            self.xcp_read_memory(
                                current + p_off,
                                7,
                                timeout=eff_timeout,
                                retries=retries,
                                use_checksum_skip=False,
                            )
                            == b"\xFF" * 7
                            for p_off in (0, 512, 1017)
                        )
                    ):
                        output.extend(b"\xFF" * 1024)
                        continue
            size = min(7, rem)
            cmd = bytes([0xF4, size, 0x00, 0x00]) + current.to_bytes(4, "big")
            resp: bytes | None = None
            for attempt in range(attempts):
                reporter.check_cancelled()
                try:
                    cand = self.xcp_request(cmd, timeout=eff_timeout)
                except TimeoutError:
                    if attempt + 1 >= attempts:
                        raise
                    self._drain_after_xcp_timeout()
                    continue
                if len(cand) < size + 1:
                    if attempt + 1 >= attempts:
                        raise RuntimeError(f"Short XCP SHORT_UPLOAD response at 0x{current:08X}: {cand.hex()}")
                    self._drain_after_xcp_timeout()
                    continue
                resp = cand
                break
            assert resp is not None
            output.extend(resp[1:size + 1])
            if label and length >= 4096 and (len(output) % 2048 < 7 or len(output) == length):
                dt = max(time.monotonic() - started, 1e-6)
                reporter.progress(
                    len(output),
                    length,
                    unit="B",
                    detail=f"{label}: {len(output) // 1024}/{length // 1024} KiB ({len(output) / dt:.0f} B/s)",
                )
        return bytes(output)

    def xcp_write_ram_unchecked(
        self,
        address: int,
        data: bytes,
        *,
        ram_end: int = 0x4005E000,
        timeout: float = 0.6,
        retries: int = 3,
    ) -> None:
        if address < MRR_SRAM_ADDR or address + len(data) > ram_end:
            raise ValueError(
                f"RAM writes are restricted to 0x{MRR_SRAM_ADDR:08X}..0x{ram_end - 1:08X}"
            )
        if not data:
            return
        eff_timeout = self._xcp_timeout(timeout)
        attempts = max(1, int(retries) + 1)
        self.xcp_set_mta(address, timeout=eff_timeout, retries=retries)
        for offset in range(0, len(data), 6):
            chunk = data[offset:offset + 6]
            cmd = bytes([0xF0, len(chunk)]) + chunk
            for attempt in range(attempts):
                try:
                    if attempt > 0:
                        # XCP DOWNLOAD (0xF0) post-increments MTA on the ECU; always re-sync MTA
                        # before retrying so a dropped DTO ACK never shifts subsequent chunks (#202).
                        self.xcp_set_mta(address + offset, timeout=eff_timeout, retries=0)
                    self.xcp_request(cmd, timeout=eff_timeout)
                    break
                except TimeoutError:
                    if attempt + 1 >= attempts:
                        raise
                    self._drain_after_xcp_timeout()

    def xcp_write_ram(
        self,
        address: int,
        data: bytes,
        *,
        verify: bool = True,
        ram_end: int = 0x4005E000,
        timeout: float = 0.6,
        retries: int = 3,
    ) -> bytes:
        self.xcp_write_ram_unchecked(address, data, ram_end=ram_end, timeout=timeout, retries=retries)
        if not verify:
            return data
        readback = self.xcp_read_memory(address, len(data), timeout=timeout, retries=retries)
        if readback != data:
            raise RuntimeError(
                f"XCP RAM readback mismatch at 0x{address:08X}: expected {data.hex()}, got {readback.hex()}"
            )
        return readback

    def xcp_inspect_live_cp_patch_state(
        self,
        *,
        profile: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Read the 7 CP patch sites directly from Code Flash over XCP (<25 ms) and classify stock vs cp_disabled."""
        prof = profile or mrr_get_profile(self.sw_profile or "0192")
        points: list[dict[str, Any]] = []
        stock_count = 0
        patched_count = 0
        for name, address, expected_hex, replacement_hex in prof["patches"]:
            expected = bytes.fromhex(expected_hex)
            replacement = bytes.fromhex(replacement_hex)
            actual = self.xcp_read_memory(int(address), len(expected))
            if actual == expected:
                state = "stock"
                stock_count += 1
            elif actual == replacement:
                state = "cp_disabled"
                patched_count += 1
            else:
                state = "unknown"
            points.append({
                "name": name,
                "physical_address": f"0x{int(address):08X}",
                "stock_hex": expected_hex,
                "patched_hex": replacement_hex,
                "actual_hex": actual.hex(),
                "state": state,
            })
        total = len(points)
        if patched_count == total:
            overall = "cp_disabled"
        elif stock_count == total:
            overall = "stock"
        elif patched_count > 0 and stock_count > 0:
            overall = "partial"
        else:
            overall = "unknown"
        return {
            "unit": prof["unit"],
            "sw": prof["sw"],
            "cp_patch_state": overall,
            "stock_points": stock_count,
            "patched_points": patched_count,
            "total_points": total,
            "points": points,
        }

    def xcp_inspect_live_swap_patch_state(
        self,
        *,
        profile: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Read the SWaP / FSC + UDS 22 3C 00 patch sites directly from Code Flash over XCP and classify state."""
        prof = profile or mrr_get_profile(self.sw_profile or "0192")
        return mrr_inspect_swap_sites(prof, self.xcp_read_memory)

    def xcp_configure_sram_exec(
        self,
        executable: bool = True,
        *,
        profile: dict[str, Any] | None = None,
    ) -> None:
        """Return-safe TLB1[0x0B / 0x04] SX configuration via MMU_DISPATCH_WRAPPER -> MMU_LOAD_SINGLE_ENTRY."""
        prof = profile or mrr_get_profile(self.sw_profile or "0192")
        r3_arg_state = int(prof["xcp_r3_arg_state"])
        synch_slot = int(prof["xcp_synch_slot"])
        mmu_wrapper = int(prof["mmu_dispatch_wrapper"])
        mmu_entry = int(prof["mmu_load_single_entry"])
        ram_end = int(prof["ram_safe_end"])
        tlb1_entry = int(prof.get("tlb1_sram_entry") or 0x0B)
        mmu_mode = str(prof.get("mmu_dispatch_mode") or "direct")
        ctrl_addr = int(prof.get("driver_control_addr") or MRR_DRIVER_CONTROL)

        arg_state = (0).to_bytes(4, "big") + (ctrl_addr + 8).to_bytes(4, "big")
        self.xcp_write_ram(
            ctrl_addr + 8,
            mrr_build_tlb1_0b_descriptor(
                executable,
                mmu_load_single_entry=mmu_entry,
                tlb1_entry=tlb1_entry,
                mmu_dispatch_mode=mmu_mode,
                driver_control_addr=ctrl_addr,
            ),
            ram_end=ram_end,
        )
        self.xcp_write_ram(synch_slot, mmu_wrapper.to_bytes(4, "big"), ram_end=ram_end)
        saved_arg_state = self.xcp_read_memory(r3_arg_state, 8)
        ptr_addr: int | None = None
        saved_ptr: bytes | None = None
        sentinel_addr: int | None = None
        saved_sentinel: bytes | None = None
        if tlb1_entry != 0x0B:
            ptr_addr = MRR_GEN2_MMU_R31_BASE + 0x48
            sentinel_addr = (ctrl_addr + 8 + ((MRR_GEN2_MMU_R31_BASE * 20) & 0xFFFFFFFF)) & 0xFFFFFFFF
            saved_ptr = self.xcp_read_memory(ptr_addr, 4)
            saved_sentinel = self.xcp_read_memory(sentinel_addr, 4)
        arg_written = False
        sentinel_written = False
        ptr_written = False
        primary_exc = False
        with self.no_link_recycle():
            try:
                arg_written = True
                self.xcp_write_ram(r3_arg_state, arg_state, ram_end=ram_end)
                if sentinel_addr is not None:
                    sentinel_written = True
                    self.xcp_write_ram_unchecked(
                        sentinel_addr,
                        b"\xFF\x00\x00\x00",
                        ram_end=ram_end,
                    )
                if ptr_addr is not None:
                    ptr_written = True
                    self.xcp_write_ram_unchecked(
                        ptr_addr,
                        (ctrl_addr + 0x14).to_bytes(4, "big"),
                        ram_end=ram_end,
                    )
                self.xcp_request(b"\xFC\x00", timeout=self._xcp_timeout(1.0))
            except TimeoutError:
                primary_exc = True
                self._drain_after_xcp_timeout()
                raise
            except BaseException:
                primary_exc = True
                raise
            finally:
                restore_err: Exception | None = None
                for cond, addr_r, val_r in (
                    (ptr_written, ptr_addr, saved_ptr),
                    (sentinel_written, sentinel_addr, saved_sentinel),
                    (arg_written, r3_arg_state, saved_arg_state),
                ):
                    if cond and addr_r is not None and val_r is not None:
                        try:
                            self.xcp_write_ram_unchecked(addr_r, val_r, ram_end=ram_end)
                        except Exception as exc:  # noqa: BLE001
                            if restore_err is None:
                                restore_err = exc
                if restore_err is not None and not primary_exc:
                    raise restore_err

    def _fast_read_eligible(
        self,
        prof: dict[str, Any],
        non_empty: list[tuple[str, int, int]],
    ) -> bool:
        """Return True when the 25 KiB/s 0x77E burst RAM reader can run safely on this link & profile."""
        if self._fast_read_failed or (
            self._is_dpdu_bus() and not bool(getattr(self.bus, "every_id_raw", False))
        ):
            return False
        # Native J533 Application-mode routing forwards UDS (0x757/0x7C1) and 29-bit XCP (0x1BFEBA00/01),
        # but NEVER forwards 11-bit Fast CAN 0x77E from Extended CAN ch2 to Diag CAN ch3.
        if self.via_gateway and not self.via_bridge:
            return False
        # Gen 1 (TLB1[0x0B]) and relocated Gen 2 (TLB1[0x04] @ 0x40060000 + r31_base 0x40000700) are both safe.
        tlb1_entry = int(prof.get("tlb1_sram_entry") or 0x0B)
        return (
            tlb1_entry in (0x0B, 0x04)
            and bool(prof.get("verified", True))
            and bool(prof.get("fast_driver_supported"))
            and all((addr & 3) == 0 and (size & 7) == 0 for _, addr, size in non_empty)
        )

    def _xcp_read_regions_short_upload(
        self,
        regions: list[tuple[str, int, int]],
        *,
        reporter: OperationReporter = NULL_REPORTER,
    ) -> list[tuple[str, bytes, int, float]]:
        results: list[tuple[str, bytes, int, float]] = []
        for name, reg_addr, reg_len in regions:
            reporter.check_cancelled()
            if reg_len == 0:
                results.append((name, b"", 0, 0.0))
                continue
            t0 = time.monotonic()
            data = self.xcp_read_memory(
                reg_addr,
                reg_len,
                use_checksum_skip=False,
                reporter=reporter,
                label=name,
            )
            elapsed = time.monotonic() - t0
            results.append((name, data, (reg_len + 6) // 7, elapsed))
        return results

    def xcp_read_fast_regions(
        self,
        regions: list[tuple[str, int, int]],
        *,
        profile: dict[str, Any] | None = None,
        timeout_loops: int = MRR_FAST_CAN_TIMEOUT_LOOPS,
        reporter: OperationReporter = NULL_REPORTER,
        fallback_to_short_upload: bool = True,
    ) -> list[tuple[str, bytes, int, float]]:
        """Read one or more memory regions using the 25 KiB/s 0x77E burst RAM driver (with automatic XCP fallback)."""
        prof = profile or mrr_get_profile(self.sw_profile or "0192")
        self.last_read_used_fast = False
        non_empty = [(name, addr, size) for name, addr, size in regions if size > 0]
        if not non_empty:
            return [(name, b"", 0, 0.0) for name, _, _ in regions]

        can_use_fast = self._fast_read_eligible(prof, non_empty)
        synch_slot = int(prof.get("xcp_synch_slot") or 0)
        synch_default = int(prof.get("xcp_synch_default") or 0).to_bytes(4, "big")
        r3_arg_state = int(prof.get("xcp_r3_arg_state") or 0)
        ram_end = int(prof.get("ram_safe_end") or 0x4005E000)

        original_slot = b""
        if can_use_fast and synch_slot:
            original_slot = self.xcp_read_memory(synch_slot, 4)
            if original_slot != synch_default:
                can_use_fast = False

        if not can_use_fast:
            if not fallback_to_short_upload:
                raise _MrrFastReadUnavailable("fast 0x77E burst read not eligible on this link")
            return self._xcp_read_regions_short_upload(regions, reporter=reporter)

        ctrl_addr = int(prof.get("driver_control_addr") or MRR_DRIVER_CONTROL)
        # Keep fast_read_ram_driver disjoint from fast_write_ram_driver (`driver_address`) so e200z7d
        # Harvard L1 I-cache never executes stale fast-read lines when fast-write is uploaded right after.
        drv_addr = int(prof.get("fast_read_driver_addr") or MRR_FAST_READ_DRIVER_ADDRESS)
        dto_buf = int(prof.get("xcp_dto_buffer") or 0x4003A26C)
        driver_code = mrr_build_fast_read_ram_driver(
            dto_buffer_addr=dto_buf,
            driver_control_addr=ctrl_addr,
        )
        ctrl_save_size = 0x70 if int(prof.get("tlb1_sram_entry") or 0x0B) != 0x0B else 0x3C
        original_arg_state = self.xcp_read_memory(r3_arg_state, 8)
        original_control = self.xcp_read_memory(ctrl_addr, ctrl_save_size)
        original_payload = self.xcp_read_memory(drv_addr, len(driver_code))
        self.last_read_used_fast = True
        chunks_ok = 0
        fallback_err: Exception | None = None
        cleanup_err: Exception | None = None
        primary_exc = False
        try:
            self.xcp_configure_sram_exec(True, profile=prof)
            self.xcp_write_ram(drv_addr, driver_code, ram_end=ram_end)
            # Bound Can_RxIsr burst duration strictly inside the OS SBC window-watchdog margin:
            # MPC5675K Gen 2 (180 MHz, 16 ms window, 9.92 ms OS kick): 24 frames (192 B = ~5.3 ms) -> 9.92 + 5.3 < 16 ms.
            # MPC5674K Gen 1 (90 MHz, 32 ms window, 19.86 ms OS kick): 48 frames (384 B = ~10.6 ms) -> 19.86 + 10.6 < 32 ms.
            max_chunk_bytes = min(
                MRR_FAST_CAN_CHUNK_SIZE,
                192 if str(prof.get("mcu") or "") == "MPC5675K" else 384,
            )
            max_burst_frames = max_chunk_bytes // 8
            first_addr, first_len = non_empty[0][1], non_empty[0][2]
            initial_frames = min(max_burst_frames, (first_len + 7) // 8)
            initial_ctrl = mrr_build_fast_read_control_block(
                first_addr,
                initial_frames * 8,
                timeout_loops=timeout_loops,
            )
            self.xcp_write_ram(ctrl_addr, initial_ctrl, ram_end=ram_end)
            self.xcp_write_ram(synch_slot, drv_addr.to_bytes(4, "big"), ram_end=ram_end)
            self.drain_rx(max_frames=64, quick=True)
            state = {
                "expected_addr": first_addr,
                "last_frames": initial_frames,
            }
            results = []
            with self.suspend_rx_trace():
                for name, reg_addr, reg_len in regions:
                    if reg_len == 0:
                        results.append((name, b"", 0, 0.0))
                        continue
                    reg_started = time.monotonic()
                    output = bytearray()
                    calls = 0
                    while len(output) < reg_len:
                        reporter.check_cancelled()
                        chunk_addr = reg_addr + len(output)
                        chunk_len = min(max_chunk_bytes, reg_len - len(output))
                        n_frames = (chunk_len + 7) // 8
                        chunk_data: bytes | None = None
                        last_chunk_err: Exception | None = None
                        for chunk_try in range(3):
                            if chunk_try > 0 or chunk_addr != state["expected_addr"] or n_frames != state["last_frames"]:
                                if chunk_try > 0:
                                    self.drain_rx(max_frames=128, quick=True)
                                if chunk_try == 0 and n_frames == state["last_frames"]:
                                    self.xcp_write_ram_unchecked(
                                        ctrl_addr,
                                        chunk_addr.to_bytes(4, "big"),
                                        ram_end=ram_end,
                                    )
                                else:
                                    self.xcp_write_ram_unchecked(
                                        ctrl_addr,
                                        chunk_addr.to_bytes(4, "big") + n_frames.to_bytes(4, "big"),
                                        ram_end=ram_end,
                                    )
                                    state["last_frames"] = n_frames
                            try:
                                dto, frames = self.xcp_request_with_burst(
                                    b"\xFC\x00",
                                    burst_id=self.fast_can_id,
                                    expected_frames=n_frames,
                                    timeout=2.5,
                                )
                            except (TimeoutError, RuntimeError, can.CanError) as exc:
                                if bool(getattr(self.bus, "spent", False)):
                                    raise
                                last_chunk_err = exc
                                state["expected_addr"] = -1
                                continue
                            if dto[:2] != b"\xFF\x00":
                                raise RuntimeError(f"Fast RAM reader error at 0x{chunk_addr:08X}: {dto.hex()}")
                            joined = b"".join(frames)
                            if len(frames) != n_frames or len(joined) < chunk_len:
                                last_chunk_err = RuntimeError(
                                    f"Incomplete burst at 0x{chunk_addr:08X}: {len(frames)}/{n_frames} frames ({len(joined)} B)"
                                )
                                state["expected_addr"] = -1
                                continue
                            chunk_data = joined[:chunk_len]
                            break
                        if chunk_data is None:
                            assert last_chunk_err is not None
                            raise last_chunk_err
                        chunks_ok += 1
                        state["expected_addr"] = (chunk_addr + n_frames * 8) & 0xFFFFFFFF
                        output.extend(chunk_data)
                        calls += 1
                        if reg_len >= 8192 and (len(output) % 16384 == 0 or len(output) == reg_len):
                            dt = max(time.monotonic() - reg_started, 1e-6)
                            reporter.progress(
                                len(output),
                                reg_len,
                                unit="B",
                                detail=f"{name}: {len(output) // 1024}/{reg_len // 1024} KiB ({len(output) / dt:.0f} B/s)",
                            )
                    # Splice pre-hook original SRAM bytes back in if the read overlapped our injected workspace.
                    for ov_addr, ov_bytes in (
                        (synch_slot, original_slot),
                        (ctrl_addr, original_control),
                        (drv_addr, original_payload),
                    ):
                        if not ov_bytes:
                            continue
                        ov_start = max(reg_addr, ov_addr)
                        ov_end = min(reg_addr + reg_len, ov_addr + len(ov_bytes))
                        if ov_start < ov_end:
                            dst_off = ov_start - reg_addr
                            src_off = ov_start - ov_addr
                            output[dst_off : dst_off + (ov_end - ov_start)] = ov_bytes[
                                src_off : src_off + (ov_end - ov_start)
                            ]
                    results.append((name, bytes(output), calls, time.monotonic() - reg_started))
            return results
        except (TimeoutError, RuntimeError, can.CanError) as exc:
            if chunks_ok == 0 and not bool(getattr(self.bus, "spent", False)):
                fallback_err = exc
            else:
                primary_exc = True
                raise
        except BaseException:
            primary_exc = True
            raise
        finally:
            cleanup_err = None
            for step_name, fn in (
                ("restore_synch_pre", lambda: self.xcp_write_ram(synch_slot, original_slot, ram_end=ram_end)),
                ("disable_sram_exec", lambda: self.xcp_configure_sram_exec(False, profile=prof)),
                ("restore_synch_post", lambda: self.xcp_write_ram(synch_slot, original_slot, ram_end=ram_end)),
                ("restore_arg_state", lambda: self.xcp_write_ram(r3_arg_state, original_arg_state, ram_end=ram_end)),
                ("restore_ctrl", lambda: self.xcp_write_ram(ctrl_addr, original_control, ram_end=ram_end)),
                ("restore_payload", lambda: self.xcp_write_ram(drv_addr, original_payload, ram_end=ram_end)),
            ):
                try:
                    fn()
                except Exception as exc:  # noqa: BLE001
                    if cleanup_err is None:
                        cleanup_err = exc
                    reporter.warning(
                        tr("can.mrr.sram_cleanup_warning_after_fast_read_step", step_name=step_name, exc=exc)
                    )
            if cleanup_err is not None and not primary_exc and fallback_err is None:
                raise cleanup_err

        assert fallback_err is not None
        if cleanup_err is not None:
            raise fallback_err
        self._fast_read_failed = True
        self.last_read_used_fast = False
        if not fallback_to_short_upload:
            raise _MrrFastReadUnavailable(str(fallback_err)) from fallback_err
        reporter.warning(
            tr("can.mrr.fast_0x77e_burst_read_unavailable_fallback_err", fallback_err=fallback_err)
        )
        return self._xcp_read_regions_short_upload(regions, reporter=reporter)

    def _stream_on_ready(
        self,
        data: bytes,
        start_addr: int,
        *,
        count_in_bytes: bool = False,
        first_ready_timeout: float = 20.0,
        batch_timeout: float = 8.0,
        label: str = "stream",
        reporter: OperationReporter = NULL_REPORTER,
    ) -> tuple[bytes, int, float]:
        if not data or (len(data) % 8) != 0:
            raise ValueError("Stream payload length must be a positive multiple of 8")
        if count_in_bytes and (len(data) % MRR_FLASH_STREAM_BATCH_BYTES) != 0:
            raise ValueError("Flash stream payload length must be a multiple of 64")
        self.drain_rx(max_frames=64, quick=True)
        self.send_frame(self.xcp_tx_id, b"\xFC\x00", pad=0x00)
        self._stream_left_ecu_active = True
        started = time.monotonic()
        total = len(data)
        batches = 0
        next_offset = 0
        last_sent_offset: int | None = None
        last_send_time = 0.0
        last_ready_mismatch: str | None = None
        watch_ids = {self.fast_can_id, self.xcp_rx_id}
        pending_msgs: deque[Any] = deque()
        fake_bus = self._is_fake_bus()
        # Pace 8-frame 0x1BFEBA00 batches on D-PDU (#236) and gs_usb / candleLight (#455) so single-mailbox
        # FlexCAN MB[30] never overruns during DSPI2 SBC watchdog kicks and double-buffered EP 0x02 never drops frames.
        stream_frame_gap = (
            0.0
            if fake_bus
            else (0.0015 if self._is_dpdu_bus() else (0.0012 if self._is_gs_usb_bus() else 0.0))
        )

        while True:
            wait_sec = first_ready_timeout if next_offset == 0 else batch_timeout
            deadline = time.monotonic() + wait_sec
            got_event = False
            while time.monotonic() < deadline:
                if pending_msgs:
                    msg = pending_msgs.popleft()
                else:
                    rem = max(0.002, deadline - time.monotonic())
                    msg = self._recv_matching(watch_ids, rem)
                if msg is None:
                    continue
                can_id = msg.arbitration_id
                fdata = bytes(msg.data)
                if can_id == self.fast_can_id and len(fdata) == 8:
                    while True:
                        nxt = self._recv_matching_nonblocking(watch_ids)
                        if nxt is None:
                            break
                        if nxt.arbitration_id == self.fast_can_id and bytes(nxt.data) == fdata:
                            continue
                        pending_msgs.append(nxt)
                        break
                    ready_addr = int.from_bytes(fdata[0:4], "big")
                    ready_rem = int.from_bytes(fdata[4:8], "big")
                    offset = (ready_addr - start_addr) & 0xFFFFFFFF
                    if (
                        not fake_bus
                        and last_sent_offset is not None
                        and offset == last_sent_offset
                        and offset != next_offset
                        and (time.monotonic() - last_send_time) < 0.10
                    ):
                        continue
                    if offset not in (next_offset, last_sent_offset) or offset >= total:
                        exp_addr = (start_addr + min(next_offset, total)) & 0xFFFFFFFF
                        exp_rem = (
                            (total - min(next_offset, total))
                            if count_in_bytes
                            else ((total - min(next_offset, total)) // 8)
                        )
                        last_ready_mismatch = (
                            f"{label} READY mismatch at +0x{next_offset:X}: "
                            f"got (0x{ready_addr:08X}, 0x{ready_rem:X}), "
                            f"expected (0x{exp_addr:08X}, 0x{exp_rem:X})"
                        )
                        continue
                    exp_rem = (total - offset) if count_in_bytes else ((total - offset) // 8)
                    if ready_rem != exp_rem:
                        last_ready_mismatch = (
                            f"{label} READY remaining count mismatch at +0x{offset:X}: "
                            f"got 0x{ready_rem:X}, expected 0x{exp_rem:X}"
                        )
                        continue
                    # Do not abort while the RAM driver is still consuming frames: cleanup XCP commands would become stream data.
                    last_ready_mismatch = None
                    batch = data[offset:offset + MRR_FLASH_STREAM_BATCH_BYTES]
                    for f_off in range(0, len(batch), 8):
                        self.send_frame(self.xcp_tx_id, batch[f_off:f_off + 8], pad=0x00)
                        if stream_frame_gap > 0.0 and f_off + 8 < len(batch):
                            time.sleep(stream_frame_gap)
                    last_sent_offset = offset
                    last_send_time = time.monotonic()
                    if offset == next_offset:
                        batches += 1
                        next_offset = offset + len(batch)
                        if total >= 8192 and (next_offset % 16384 == 0 or next_offset == total):
                            dt = max(time.monotonic() - started, 1e-6)
                            reporter.progress(
                                next_offset,
                                total,
                                unit="B",
                                detail=f"{label}: {next_offset // 1024}/{total // 1024} KiB ({next_offset / dt:.0f} B/s)",
                            )
                    got_event = True
                    break
                if can_id == self.xcp_rx_id and fdata:
                    if fdata[0] == 0xFE:
                        self._stream_left_ecu_active = False
                        code = fdata[1] if len(fdata) > 1 else 0
                        raise RuntimeError(f"{label} returned XCP ERR 0x{code:02X}")
                    if fdata[0] == 0xFF:
                        if batches == 0 and next_offset < total and fdata[:2] == b"\xFF\x00":
                            continue
                        self._stream_left_ecu_active = False
                        if next_offset < total:
                            suffix = f" ({last_ready_mismatch})" if last_ready_mismatch is not None else ""
                            raise RuntimeError(
                                f"{label} terminated early at +0x{next_offset:X}: DTO {fdata.hex()}{suffix}"
                            )
                        return fdata, batches, time.monotonic() - started
            if not got_event:
                if last_ready_mismatch is not None:
                    raise RuntimeError(last_ready_mismatch)
                if next_offset < total:
                    raise TimeoutError(f"{label} timeout waiting for 0x77E READY at +0x{next_offset:X}")
                raise TimeoutError(f"{label} timeout waiting for final XCP DTO")

    def _quiesce_aborted_sram_stream(self, *, timeout: float = 6.0) -> None:
        """Passively wait for an aborted SRAM stream driver to exit wait_rx and drain its final DTO before XCP cleanup."""
        if not self._stream_left_ecu_active:
            return
        self._stream_left_ecu_active = False
        if getattr(self.bus, "spent", False):
            return
        if self._is_fake_bus():
            self.drain_rx(max_frames=64, quick=True)
            return
        watch_ids = {self.fast_can_id, self.xcp_rx_id}
        deadline = time.monotonic() + max(0.2, float(timeout))
        while time.monotonic() < deadline:
            if getattr(self.bus, "spent", False):
                return
            rem = max(0.01, min(0.5, deadline - time.monotonic()))
            msg = self._recv_matching(watch_ids, rem)
            if msg is None:
                continue
            if msg.arbitration_id == self.xcp_rx_id and bytes(msg.data)[:1] in (b"\xFE", b"\xFF"):
                break
        if not getattr(self.bus, "spent", False):
            self.drain_rx(max_frames=64, quick=True)

    def _write_fast_ram_raw(
        self,
        regions: list[tuple[str, int, bytes]],
        *,
        profile: dict[str, Any],
        timeout_loops: int = MRR_FLASH_STREAM_TIMEOUT_LOOPS,
        reporter: OperationReporter = NULL_REPORTER,
    ) -> list[tuple[str, int, float]]:
        synch_slot = int(profile["xcp_synch_slot"])
        ram_end = int(profile["ram_safe_end"])
        sbc_tb = int(profile.get("sbc_last_tb_addr") or 0x40025E28)
        dto_buf = int(profile.get("xcp_dto_buffer") or 0x4003A26C)
        ctrl_addr = int(profile.get("driver_control_addr") or MRR_DRIVER_CONTROL)
        drv_addr = int(profile.get("driver_address") or MRR_DRIVER_ADDRESS)
        if self._is_dpdu_bus() or self._is_gs_usb_bus():
            results: list[tuple[str, int, float]] = []
            for name, address, data in regions:
                if not data:
                    results.append((name, 0, 0.0))
                    continue
                t0 = time.monotonic()
                self.xcp_write_ram_unchecked(address, data, ram_end=ram_end)
                if len(data) % 4 == 0:
                    self.verify_region_checksum(
                        address,
                        data,
                        reporter=reporter,
                        label=name,
                        abort_hint=False,
                    )
                else:
                    readback = self.xcp_read_memory(address, len(data))
                    if readback != data:
                        raise RuntimeError(
                            f"XCP RAM readback mismatch on {name} at 0x{address:08X}: "
                            f"expected {data.hex()}, got {readback.hex()}"
                        )
                results.append((name, (len(data) + 5) // 6, time.monotonic() - t0))
            self.last_wd_kick_count = 0
            self.last_wd_challenge = 0
            return results
        fast_wr_drv = mrr_build_fast_write_ram_driver(
            sbc_last_tb_addr=sbc_tb,
            dto_buffer_addr=dto_buf,
            driver_control_addr=ctrl_addr,
        )
        self.xcp_write_ram(drv_addr, fast_wr_drv, ram_end=ram_end)
        self.xcp_write_ram(synch_slot, drv_addr.to_bytes(4, "big"), ram_end=ram_end)
        self.xcp_write_ram(ctrl_addr + 0x0C, timeout_loops.to_bytes(4, "big"), ram_end=ram_end)
        self.xcp_write_ram(ctrl_addr + 0x60, b"\x00" * 8, ram_end=ram_end)
        results = []

        for name, address, data in regions:
            if not data:
                results.append((name, 0, 0.0))
                continue
            aligned_len = (len(data) // 8) * 8
            batches = 0
            stream_sec = 0.0
            if aligned_len > 0:
                chunk_offset = 0
                last_n_frames: int | None = None
                while chunk_offset < aligned_len:
                    chunk_bytes = min(MRR_FAST_WRITE_CHUNK_BYTES, aligned_len - chunk_offset)
                    n_frames = chunk_bytes // 8
                    if chunk_offset == 0:
                        self.xcp_write_ram(
                            ctrl_addr,
                            (address + chunk_offset).to_bytes(4, "big") + n_frames.to_bytes(4, "big"),
                            verify=True,
                            ram_end=ram_end,
                        )
                        last_n_frames = n_frames
                    elif n_frames != last_n_frames:
                        self.xcp_write_ram(
                            ctrl_addr + 4,
                            n_frames.to_bytes(4, "big"),
                            verify=True,
                            ram_end=ram_end,
                        )
                        last_n_frames = n_frames
                    dto, c_batches, c_sec = self._stream_on_ready(
                        data[chunk_offset:chunk_offset + chunk_bytes],
                        address + chunk_offset,
                        count_in_bytes=False,
                        first_ready_timeout=5.0,
                        batch_timeout=8.0,
                        label=name,
                        reporter=reporter,
                    )
                    if dto[:2] != b"\xFF\x00":
                        raise RuntimeError(
                            f"Fast RAM write error on {name} (0x{address + chunk_offset:08X}): {dto.hex()}"
                        )
                    batches += c_batches
                    stream_sec += c_sec
                    chunk_offset += chunk_bytes
            if aligned_len < len(data):
                t0 = time.monotonic()
                self.xcp_write_ram(address + aligned_len, data[aligned_len:], ram_end=ram_end)
                stream_sec += time.monotonic() - t0
            results.append((name, batches, stream_sec))

        wd_words = self.xcp_read_memory(ctrl_addr + 0x60, 8)
        self.last_wd_kick_count = int.from_bytes(wd_words[0:4], "big")
        self.last_wd_challenge = int.from_bytes(wd_words[4:8], "big")
        return results

    def xcp_flash_write_sectors(
        self,
        sectors: list[tuple[int, bytes]],
        *,
        driver_image: bytes | None = None,
        profile: dict[str, Any] | None = None,
        skip_unchanged: bool = True,
        backup_dir: Path | None = None,
        pre_read_sectors: dict[int, bytes] | None = None,
        timeout_loops: int = MRR_FLASH_STREAM_TIMEOUT_LOOPS,
        reporter: OperationReporter = NULL_REPORTER,
    ) -> dict[str, Any]:
        """Erase and program C90FL Code Flash sectors via XCP + DB_99ERASEROUTI.bin with Bosch SBC watchdog service."""
        if self.via_gateway and not self.via_bridge:
            raise _err_mrr_flash_requires_fast_can()
        prof = profile or mrr_get_profile(self.sw_profile or "0192")
        if not prof.get("verified", True) or not prof.get("flash_write_supported"):
            raise RuntimeError(
                tr("can.mrr.direct_xcp_code_flash_sector_programming_supported", sw=prof['sw'])
            )
        drv_bytes = driver_image if driver_image is not None else mrr_get_eraserouti_driver(prof["sw"])
        if len(drv_bytes) != MRR_FLASH_DRIVER_SIZE:
            raise ValueError(f"HIS Flash Driver must be {MRR_FLASH_DRIVER_SIZE} bytes")
        if hashlib.sha256(drv_bytes).hexdigest() != prof["eraserouti_sha256"]:
            raise ValueError("HIS Flash Driver SHA-256 does not match verified profile driver")

        valid_geometries = dict(
            C90FL_SECTORS_5674K if prof["mcu"] == "MPC5674K" else C90FL_SECTORS_5675K
        )
        for sector_addr, sector_data in sectors:
            expected_size = valid_geometries.get(sector_addr)
            if expected_size is None or len(sector_data) != expected_size:
                raise ValueError(
                    f"Invalid C90FL sector geometry (addr=0x{sector_addr:08X}, len=0x{len(sector_data):X})"
                )

        use_pre_read = (
            pre_read_sectors is not None
            and all(
                addr in pre_read_sectors and len(pre_read_sectors[addr]) == len(data)
                for addr, data in sectors
            )
        )
        if use_pre_read:
            assert pre_read_sectors is not None
            pre_pairs = [(addr, data, bytes(pre_read_sectors[addr])) for addr, data in sectors]
        else:
            pre_specs = [(f"pre_0x{addr:06X}", addr, len(data)) for addr, data in sectors]
            pre_reads = self.xcp_read_fast_regions(pre_specs, profile=prof, reporter=reporter)
            pre_pairs = [
                (addr, data, pre_data)
                for (addr, data), (_, pre_data, _, _) in zip(sectors, pre_reads)
            ]

        to_write: list[tuple[int, bytes, dict[str, Any]]] = []
        sector_reports: list[dict[str, Any]] = []

        for addr, data, pre_data in pre_pairs:
            pre_digest = hashlib.sha256(pre_data).digest()
            if not (use_pre_read and (addr, pre_digest) in self._verified_region_hashes):
                self.verify_region_checksum(addr, pre_data)
            if backup_dir is not None:
                bkp_dir = Path(backup_dir)
                bkp_dir.mkdir(parents=True, exist_ok=True)
                bkp_file = bkp_dir / f"backup_sector_0x{addr:06X}.bin"
                if not bkp_file.exists():
                    bkp_file.write_bytes(pre_data)
            pre_sha = pre_digest.hex()
            target_sha = hashlib.sha256(data).hexdigest()
            unchanged = pre_data == data
            entry: dict[str, Any] = {
                "sector_address": f"0x{addr:08X}",
                "sector_size": len(data),
                "pre_sha256": pre_sha,
                "target_sha256": target_sha,
                "skipped_unchanged": bool(skip_unchanged and unchanged),
                "erased_and_written": False,
            }
            sector_reports.append(entry)
            if not (skip_unchanged and unchanged):
                to_write.append((addr, data, entry))

        synch_slot = int(prof["xcp_synch_slot"])
        synch_default = int(prof["xcp_synch_default"]).to_bytes(4, "big")
        r3_arg_state = int(prof["xcp_r3_arg_state"])
        ram_end = int(prof["ram_safe_end"])
        canary_addr = int(prof["user_stack_canary_addr"])
        sbc_tb = int(prof.get("sbc_last_tb_addr") or 0x40025E28)
        dto_buf = int(prof.get("xcp_dto_buffer") or 0x4003A26C)
        flash_drv_low_addr = int(prof.get("flash_driver_addr") or MRR_FLASH_DRIVER_ADDRESS)
        flash_drv_low_phys = int(prof.get("flash_driver_lower_phys") or flash_drv_low_addr)
        flash_drv_high_addr = int(prof.get("flash_driver_upper_phys") or MRR_FLASH_DRIVER_UPPER_PHYS)
        ctrl_addr = int(prof.get("driver_control_addr") or MRR_DRIVER_CONTROL)
        drv_addr = int(prof.get("driver_address") or MRR_DRIVER_ADDRESS)
        stage_buf_addr = int(prof.get("flash_stage_buffer_addr") or MRR_FLASH_STAGE_BUFFER)
        sector_drv_addr = int(prof.get("flash_sector_driver_addr") or MRR_FLASH_SECTOR_DRIVER_ADDR)

        canary_before = self.xcp_read_memory(canary_addr, 8)
        if to_write:
            self._verified_region_hashes.clear()
            reporter.check_cancelled()
            original_slot = self.xcp_read_memory(synch_slot, 4)
            if original_slot != synch_default:
                raise RuntimeError(f"Unexpected XCP SYNCH handler: {original_slot.hex()}")
            ctrl_save_size = max(MRR_DRIVER_CONTROL_SAVE_SIZE, 0x70)
            original_arg_state = self.xcp_read_memory(r3_arg_state, 8)
            original_control = self.xcp_read_memory(ctrl_addr, ctrl_save_size)
            sector_drv_code = mrr_build_flash_sector_write_driver(
                mcu=prof["mcu"],
                sbc_last_tb_addr=sbc_tb,
                dto_buffer_addr=dto_buf,
                driver_control_addr=ctrl_addr,
                sector_driver_addr=sector_drv_addr,
                stage_buffer_addr=stage_buf_addr,
                flash_driver_lower_phys=flash_drv_low_phys,
                flash_driver_upper_phys=flash_drv_high_addr,
            )
            padded_sector_drv = sector_drv_code + b"\x00" * ((-len(sector_drv_code)) % 8)
            fast_wr_drv = mrr_build_fast_write_ram_driver(
                sbc_last_tb_addr=sbc_tb,
                dto_buffer_addr=dto_buf,
                driver_control_addr=ctrl_addr,
            )
            # The lower Gen 2 copy also preserves the MMU sentinel at 0x40068C08 until restore_drv_low completes.
            saved_flash_ram = self.xcp_read_fast_regions(
                [
                    ("orig_drv_low", flash_drv_low_phys, MRR_FLASH_DRIVER_HALF_SIZE),
                    ("orig_drv_high", flash_drv_high_addr, MRR_FLASH_DRIVER_HALF_SIZE),
                    ("orig_sector_drv", sector_drv_addr, len(padded_sector_drv)),
                    ("orig_stage", stage_buf_addr, MRR_FLASH_STREAM_BATCH_BYTES),
                ],
                profile=prof,
                reporter=reporter,
            )
            orig_drv_low = saved_flash_ram[0][1]
            orig_drv_high = saved_flash_ram[1][1]
            orig_sector_drv = saved_flash_ram[2][1]
            orig_stage = saved_flash_ram[3][1]
            original_payload = self.xcp_read_memory(drv_addr, len(fast_wr_drv))
            reporter.check_cancelled()
            sram_written = False
            primary_exc = False
            with reporter.uninterruptible():
                try:
                    self.xcp_configure_sram_exec(True, profile=prof)
                    sram_written = True
                    with self.suspend_rx_trace():
                        self._write_fast_ram_raw(
                            [
                                ("flash_sector_drv", sector_drv_addr, padded_sector_drv),
                                (
                                    "flash_drv_high",
                                    flash_drv_high_addr,
                                    drv_bytes[MRR_FLASH_DRIVER_HALF_SIZE:MRR_FLASH_DRIVER_SIZE],
                                ),
                                ("flash_drv_low", flash_drv_low_phys, drv_bytes[:MRR_FLASH_DRIVER_HALF_SIZE]),
                            ],
                            profile=prof,
                            timeout_loops=timeout_loops,
                            reporter=reporter,
                        )
                    for reg_name, reg_addr, reg_bytes in (
                        ("flash_sector_drv", sector_drv_addr, padded_sector_drv),
                        (
                            "flash_drv_high",
                            flash_drv_high_addr,
                            drv_bytes[MRR_FLASH_DRIVER_HALF_SIZE:MRR_FLASH_DRIVER_SIZE],
                        ),
                        ("flash_drv_low", flash_drv_low_phys, drv_bytes[:MRR_FLASH_DRIVER_HALF_SIZE]),
                    ):
                        if (reg_addr, hashlib.sha256(reg_bytes).digest()) not in self._verified_region_hashes:
                            self.verify_region_checksum(
                                reg_addr,
                                reg_bytes,
                                reporter=reporter,
                                label=reg_name,
                                abort_hint=False,
                            )
                    self.xcp_write_ram(synch_slot, sector_drv_addr.to_bytes(4, "big"), ram_end=ram_end)
                    for addr, data, entry in to_write:
                        reporter.info(
                            tr(
                                "can.mrr.erasing_programming_code_flash_sector_0x_addr",
                                addr=f'{addr:08X}',
                                data_count=len(data) // 1024,
                            )
                        )
                        ctrl_params = (
                            addr.to_bytes(4, "big")
                            + len(data).to_bytes(4, "big")
                            + (0xFFFFFFFF).to_bytes(4, "big")
                            + (0).to_bytes(4, "big")
                            + timeout_loops.to_bytes(4, "big")
                        )
                        self.xcp_write_ram(ctrl_addr + 0x28, ctrl_params, ram_end=ram_end)
                        self.xcp_write_ram(ctrl_addr + 0x60, b"\x00" * 8, ram_end=ram_end)
                        with self.suspend_rx_trace():
                            dto, batches, stream_sec = self._stream_on_ready(
                                data,
                                addr,
                                count_in_bytes=True,
                                first_ready_timeout=20.0,
                                batch_timeout=8.0,
                                label=f"flash_0x{addr:06X}",
                                reporter=reporter,
                            )
                        status_words = self.xcp_read_memory(ctrl_addr + 0x30, 8)
                        wd_words = self.xcp_read_memory(ctrl_addr + 0x60, 8)
                        drv_status = int.from_bytes(status_words[0:4], "big")
                        drv_detail = int.from_bytes(status_words[4:8], "big")
                        wd_kicks = int.from_bytes(wd_words[0:4], "big")
                        wd_challenge = int.from_bytes(wd_words[4:8], "big")
                        entry["dto"] = dto.hex()
                        entry["driver_status"] = drv_status
                        entry["driver_detail"] = f"0x{drv_detail:08X}"
                        entry["wd_kick_count"] = wd_kicks
                        entry["last_wd_challenge"] = f"0x{wd_challenge:08X}"
                        entry["batches"] = batches
                        entry["stream_elapsed_sec"] = round(stream_sec, 3)
                        entry["stream_bytes_per_sec"] = round(len(data) / stream_sec) if stream_sec else 0
                        if dto[:2] != b"\xFF\x00" or drv_status != 0:
                            raise RuntimeError(
                                f"Flash sector write failed at 0x{addr:08X}: "
                                f"dto={dto.hex()} status=0x{drv_status:X} detail=0x{drv_detail:08X}"
                            )
                        entry["erased_and_written"] = True
                except BaseException:
                    primary_exc = True
                    raise
                finally:
                    if self._stream_left_ecu_active:
                        with contextlib.suppress(Exception):
                            self._quiesce_aborted_sram_stream()
                    cleanup_err: Exception | None = None
                    cleanup_steps: list[tuple[str, Any]] = [
                        ("restore_synch_pre", lambda: self.xcp_write_ram(synch_slot, original_slot, ram_end=ram_end)),
                    ]
                    if sram_written:
                        def _restore_driver_sram() -> None:
                            with self.suspend_rx_trace():
                                self._write_fast_ram_raw(
                                    [
                                        ("restore_drv_low", flash_drv_low_phys, orig_drv_low),
                                        ("restore_drv_high", flash_drv_high_addr, orig_drv_high),
                                        ("restore_stage", stage_buf_addr, orig_stage),
                                        ("restore_sector_drv", sector_drv_addr, orig_sector_drv),
                                    ],
                                    profile=prof,
                                    timeout_loops=timeout_loops,
                                    reporter=reporter,
                                )

                        cleanup_steps.append(("restore_flash_drv_sram", _restore_driver_sram))
                    cleanup_steps.extend(
                        [
                            ("restore_synch_mid", lambda: self.xcp_write_ram(synch_slot, original_slot, ram_end=ram_end)),
                            ("disable_sram_exec", lambda: self.xcp_configure_sram_exec(False, profile=prof)),
                            ("restore_synch_post", lambda: self.xcp_write_ram(synch_slot, original_slot, ram_end=ram_end)),
                            ("restore_arg_state", lambda: self.xcp_write_ram(r3_arg_state, original_arg_state, ram_end=ram_end)),
                            ("restore_ctrl", lambda: self.xcp_write_ram(ctrl_addr, original_control, ram_end=ram_end)),
                            ("restore_payload", lambda: self.xcp_write_ram(drv_addr, original_payload, ram_end=ram_end)),
                        ]
                    )
                    for step_name, fn in cleanup_steps:
                        try:
                            fn()
                        except Exception as exc:  # noqa: BLE001
                            if self._stream_left_ecu_active:
                                with contextlib.suppress(Exception):
                                    self._quiesce_aborted_sram_stream()
                            if cleanup_err is None:
                                cleanup_err = exc
                            reporter.warning(
                                tr(
                                    "can.mrr.sram_cleanup_warning_after_flash_write_step",
                                    step_name=step_name,
                                    exc=exc,
                                )
                            )
                        except BaseException:
                            if self._stream_left_ecu_active:
                                with contextlib.suppress(Exception):
                                    self._quiesce_aborted_sram_stream()
                            raise
                    if cleanup_err is not None and not primary_exc:
                        raise cleanup_err

        canary_after = self.xcp_read_memory(canary_addr, 8)
        if canary_after != canary_before:
            raise RuntimeError(
                f"User stack canary corrupted: {canary_before.hex()} -> {canary_after.hex()}"
            )

        def _verify_post_via_checksum() -> None:
            for (addr, data, pre_data), entry in zip(pre_pairs, sector_reports):
                self.verify_region_checksum(
                    addr,
                    data,
                    reporter=reporter,
                    label=f"verify_0x{addr:06X}",
                    abort_hint=False,
                )
                spot_spans = _mrr_changed_spot_spans(pre_data, data)
                spot_bytes = 0
                for sp_start, sp_end in spot_spans:
                    expected_slice = data[sp_start:sp_end]
                    actual_slice = self.xcp_read_memory(addr + sp_start, len(expected_slice))
                    spot_bytes += len(expected_slice)
                    if actual_slice != expected_slice:
                        raise RuntimeError(
                            f"Flash readback verification failed at 0x{addr + sp_start:08X}: "
                            f"expected {expected_slice.hex()}, got {actual_slice.hex()}"
                        )
                entry["verify_mode"] = "xcp_build_checksum"
                entry["post_sha256"] = None
                entry["spot_verified_bytes"] = spot_bytes
                entry["verified"] = True

        post_specs = [(f"post_0x{addr:06X}", addr, len(data)) for addr, data in sectors]
        if self._fast_read_eligible(prof, post_specs):
            try:
                post_reads = self.xcp_read_fast_regions(
                    post_specs,
                    profile=prof,
                    reporter=reporter,
                    fallback_to_short_upload=False,
                )
            except _MrrFastReadUnavailable as exc:
                reporter.warning(
                    tr("can.mrr.fast_0x77e_read_unavailable_during_post_write", exc=exc)
                )
                _verify_post_via_checksum()
            else:
                for (addr, data), entry, (_, post_data, _, _) in zip(sectors, sector_reports, post_reads):
                    self.verify_region_checksum(
                        addr,
                        post_data,
                        reporter=reporter,
                        label=f"verify_0x{addr:06X}",
                        abort_hint=False,
                    )
                    post_sha = hashlib.sha256(post_data).hexdigest()
                    entry["verify_mode"] = "full_readback"
                    entry["post_sha256"] = post_sha
                    entry["verified"] = post_data == data
                    if post_data != data:
                        raise RuntimeError(
                            f"Flash readback verification failed at 0x{addr:08X}: "
                            f"expected {entry['target_sha256']}, got {post_sha}"
                        )
        else:
            reporter.info(
                tr("can.mrr.verifying_programmed_sectors_via_xcp_build_checksum")
            )
            _verify_post_via_checksum()
        return {
            "user_stack_canary_before": canary_before.hex(),
            "user_stack_canary_after": canary_after.hex(),
            "sectors": sector_reports,
        }


def _warn_dpdu_29bit_mrr(reporter: OperationReporter) -> None:
    reporter.warning(
        tr("can.mrr.29_bit_d_pdu_rawmode_13_acc")
    )


def _require_bosch_mrr_platform(passport: dict[str, Any], sup: dict[str, Any]) -> None:
    """Refuse Bosch MRR XCP / Login 24085 / Flash workflows on non-Bosch radar platforms (e.g. 2Q0 / Continental, #180/#183)."""
    if not passport or sup.get("bosch_family", True):
        return
    pn = str(passport.get("part_number") or sup.get("part_number") or passport.get("hw_part_number") or "").strip()
    sw = str(passport.get("sw_version") or sup.get("sw_version") or "").strip()
    sys_name = str(passport.get("system_name") or "").strip()
    asam = str(passport.get("asam_odx") or "").strip()
    unit = (
        tr("common.part_with_version", pn=pn, sw=sw)
        if pn and sw
        else pn or (tr("common.software_with_version", sw=sw) if sw else '13 ACC')
    )
    meta_parts = [x for x in (sys_name, asam) if x]
    meta_str = f" [{', '.join(meta_parts)}]" if meta_parts else ""
    raise RuntimeError(
        tr("can.mrr.13_acc_radar_unit_meta_str_belongs", unit=unit, meta_str=meta_str)
    )


def _require_matching_mrr_sw_profile(
    passport: dict[str, Any],
    sw_profile: str | None,
    *,
    force: bool = False,
) -> None:
    """Refuse dangerous RAM/Flash writes when a manual `sw_profile` override conflicts with the live ECU SW version."""
    override = (sw_profile or "").strip().upper()
    if not override or force:
        return
    live_sw = str(passport.get("sw_version") or "").strip().upper()
    if not live_sw:
        return
    if live_sw != override:
        raise RuntimeError(
            tr(
                "can.mrr.manual_mrr_sw_profile_override_override_does",
                override=override,
                live_sw=live_sw,
                part_number=passport.get('part_number') or '—',
            )
        )


# ── Managed Session Context (Direct or J533 Gateway Bridge Ch 2) ────────────
_DISCOVERED_MRR_BRIDGE_CHANNEL_BY_PORT: dict[tuple[str, str], int] = {}


def _err_mrr_flash_requires_fast_can() -> RuntimeError:
    return RuntimeError(
        tr("can.mrr.code_flash_sector_programming_cp_disable_swap")
    )


def _probe_mrr_link_alive(link: MrrCanLink, *, attempts: int = 4) -> bool:
    """Wake the bridged sub-bus (`0x17F00010` NMH + `0x1B000010` NM + `0x3C0` KL15) and probe `22 F1 87` on `0x757 -> 0x7C1`."""
    fake_bus = link._is_fake_bus()
    link.send_wake_pulse()
    if not fake_bus:
        time.sleep(0.15)
    total_attempts = max(1, int(attempts))
    for attempt in range(total_attempts):
        try:
            val = link.read_did(0xF187, timeout=0.75)
            link._prefetched_dids[0xF187] = val
            return True
        except UdsNegativeResponse:
            return True
        except (*TRANSPORT_ERRORS, UnexpectedUdsResponse):
            if getattr(link.bus, "spent", False):
                raise
            if attempt + 1 < total_attempts:
                link.send_wake_pulse()
                if not fake_bus:
                    time.sleep(0.20)
                with contextlib.suppress(*TRANSPORT_ERRORS, UdsNegativeResponse, UnexpectedUdsResponse):
                    link.request_uds(b"\x10\x03", 0x50, timeout=0.6)
    return False


def _wait_mrr_gateway_routing(link: MrrCanLink, *, attempts: int = 4) -> bool:
    """After J533 bridge exit/reboot, let sub-bus routing settle and wake/probe 0x757 -> 0x7C1 before passport read (#124)."""
    fake_bus = link._is_fake_bus()
    if not fake_bus:
        time.sleep(0.4)
        link.drain_rx(max_frames=64, quick=True)
    for attempt in range(max(1, attempts)):
        try:
            link.request_uds(b"\x10\x03", 0x50, timeout=0.8)
            return True
        except UdsNegativeResponse:
            return True
        except (*TRANSPORT_ERRORS, UnexpectedUdsResponse):
            pass
        try:
            val = link.read_did(0xF187, timeout=0.8)
            link._prefetched_dids[0xF187] = val
            return True
        except UdsNegativeResponse:
            return True
        except (*TRANSPORT_ERRORS, UnexpectedUdsResponse):
            if attempt + 1 < attempts and not fake_bus:
                time.sleep(0.5)
    return False


def _precheck_mrr_platform_before_bridge(
    port: str,
    *,
    interface: str = "slcan",
    log_path: Path | None = None,
    sw_profile: str | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> None:
    """Fast UDS passport probe over standard J533 routing before entering the 4-channel RAM-bridge scan (#180, #183)."""
    del reporter
    passport: dict[str, Any] = {}
    precheck_dids: tuple[tuple[str, int], ...] = (
        ("part_number", 0xF187),
        ("sw_version", 0xF189),
        ("hw_part_number", 0xF191),
        ("system_name", 0xF197),
        ("asam_odx", 0xF19E),
    )
    opened_real_non_dpdu = False

    def _probe(link: MrrCanLink) -> None:
        replied = False
        for idx, (field_name, did) in enumerate(precheck_dids):
            try:
                val = link.read_did(did, timeout=0.6 if idx == 0 else 0.5)
                replied = True
                passport[field_name] = _clean_ascii(val)
            except UdsNegativeResponse:
                replied = True
            except (*TRANSPORT_ERRORS, UnexpectedUdsResponse):
                if not replied and idx == 0:
                    continue
                if not replied and idx >= 1:
                    break
        if replied:
            # Arm the radar's 5.0 s S3Server timer (10 03 + 3E 00) right before J533 enters FBL / RAM bridge
            # so ComM and DCM stay awake while J533 pauses cyclic NMH_Gateway / Gateway_72 frames (#246).
            with contextlib.suppress(*TRANSPORT_ERRORS, UdsNegativeResponse, UnexpectedUdsResponse):
                link.request_uds(b"\x10\x03", 0x50, timeout=0.6)
                link.request_uds(b"\x3E\x00", 0x7E, timeout=0.5)

    try:
        with MrrCanLink(
            port,
            interface=interface,
            log_path=log_path,
            via_gateway=True,
            via_bridge=False,
            sw_profile=sw_profile,
        ) as link:
            opened_real_non_dpdu = (not link._is_fake_bus()) and (interface != "dpdu")
            if link._should_use_hw_uds():
                with link.uds_session():
                    _probe(link)
            else:
                _probe(link)
    except Exception:  # noqa: BLE001
        return

    if passport:
        sup = mrr_support_info(passport, sw_version=sw_profile or "")
        _require_bosch_mrr_platform(passport, sup)

    if opened_real_non_dpdu:
        time.sleep(0.15)


def _hold_mrr_s3_via_gateway(
    port: str,
    *,
    interface: str = "slcan",
    log_path: Path | None = None,
    sw_profile: str | None = None,
) -> None:
    """Re-wake 13 ACC via native J533 routing and re-arm its 5.0 s S3Server timer between bridge channel probes."""
    try:
        with MrrCanLink(
            port,
            interface=interface,
            log_path=log_path,
            via_gateway=True,
            via_bridge=False,
            sw_profile=sw_profile,
        ) as gw_link:
            if gw_link._should_use_hw_uds():
                with gw_link.uds_session():
                    _wait_mrr_gateway_routing(gw_link, attempts=2)
                    with contextlib.suppress(*TRANSPORT_ERRORS, UdsNegativeResponse, UnexpectedUdsResponse):
                        gw_link.request_uds(b"\x3E\x00", 0x7E, timeout=0.5)
            else:
                _wait_mrr_gateway_routing(gw_link, attempts=2)
                with contextlib.suppress(*TRANSPORT_ERRORS, UdsNegativeResponse, UnexpectedUdsResponse):
                    gw_link.request_uds(b"\x3E\x00", 0x7E, timeout=0.5)
    except Exception:  # noqa: BLE001
        return


@contextlib.contextmanager
def _managed_mrr_session(
    port: str,
    *,
    interface: str = "slcan",
    log_path: Path | None = None,
    bus: Any | None = None,
    via_gateway: bool = False,
    gateway_bridge: bool = False,
    gateway_channel: int = 2,
    needs_raw_extended_can: bool = False,
    allow_native_gateway_fallback: bool = True,
    idle_limit: int = 40_000_000,
    sw_profile: str | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> Iterator[tuple[MrrCanLink, bool]]:
    """Open MrrCanLink, activating J533 RSCAN0 ch3<->ch2 (or auto-discovered ch0/ch1/ch5) bridge when needed for XCP/0x77E."""
    if via_gateway and needs_raw_extended_can:
        if not gateway_bridge:
            raise RuntimeError(
                tr("can.mrr.29_bit_xcp_operations_memory_read_ika")
            )
        if interface == "dpdu":
            _warn_dpdu_29bit_mrr(reporter)
        fake_bus = bus is not None or str(getattr(getattr(bus, "__class__", None), "__module__", "")).startswith("tests")
        if fake_bus:
            with j533_can_bridge(
                port,
                interface=interface,
                target_channel=gateway_channel,
                bus=bus,
                idle_limit=idle_limit,
                target_rx_filter=MRR_BRIDGE_RX_FILTER,
                log_path=None,
                reporter=reporter,
            ) as bridge:
                with MrrCanLink(
                    port,
                    interface=interface,
                    log_path=log_path,
                    bus=bridge.bus,
                    via_gateway=False,
                    via_bridge=True,
                    sw_profile=sw_profile,
                ) as link:
                    yield link, True
            return

        _precheck_mrr_platform_before_bridge(
            port,
            interface=interface,
            log_path=log_path,
            sw_profile=sw_profile,
            reporter=reporter,
        )

        from contitool.can.bridge import bridge_bus_label

        port_key = (str(port or ""), str(interface or ""))
        first_ch = _DISCOVERED_MRR_BRIDGE_CHANNEL_BY_PORT.get(port_key, gateway_channel)
        cand_channels = [first_ch] + [c for c in (gateway_channel, 0, 1, 4, 5) if c != first_ch]
        for idx, cand_ch in enumerate(cand_channels):
            reporter.check_cancelled()
            need_next_probe = False
            with j533_can_bridge(
                port,
                interface=interface,
                target_channel=cand_ch,
                bus=bus,
                idle_limit=idle_limit,
                target_rx_filter=MRR_BRIDGE_RX_FILTER,
                log_path=None,
                reporter=reporter,
            ) as bridge:
                with MrrCanLink(
                    port,
                    interface=interface,
                    log_path=log_path,
                    bus=bridge.bus,
                    via_gateway=False,
                    via_bridge=True,
                    sw_profile=sw_profile,
                ) as link:
                    if _probe_mrr_link_alive(link):
                        _DISCOVERED_MRR_BRIDGE_CHANNEL_BY_PORT[port_key] = cand_ch
                        if cand_ch != gateway_channel:
                            reporter.info(
                                tr(
                                    "can.mrr.13_acc_radar_detected_j533_sub_bus",
                                    bridge_bus_label=bridge_bus_label(cand_ch),
                                )
                            )
                        yield link, True
                        return
                    if idx + 1 < len(cand_channels):
                        need_next_probe = True
                        next_ch = cand_channels[idx + 1]
                        reporter.warning(
                            tr(
                                "can.mrr.13_acc_radar_0x757_0x7c1_did_not_4",
                                bridge_bus_label=bridge_bus_label(cand_ch),
                                bridge_bus_label_2=bridge_bus_label(next_ch),
                            )
                        )
            if need_next_probe:
                _hold_mrr_s3_via_gateway(
                    port,
                    interface=interface,
                    log_path=log_path,
                    sw_profile=sw_profile,
                )

        if not allow_native_gateway_fallback:
            raise _err_mrr_flash_requires_fast_can()

        reporter.warning(
            tr("can.mrr.13_acc_radar_did_not_answer_over")
        )
        with MrrCanLink(
            port,
            interface=interface,
            log_path=log_path,
            bus=bus,
            via_gateway=True,
            via_bridge=False,
            sw_profile=sw_profile,
        ) as link:
            _wait_mrr_gateway_routing(link)
            yield link, False
        return

    if needs_raw_extended_can and interface == "dpdu":
        _warn_dpdu_29bit_mrr(reporter)

    with MrrCanLink(
        port,
        interface=interface,
        log_path=log_path,
        bus=bus,
        via_gateway=via_gateway,
        sw_profile=sw_profile,
    ) as link:
        if needs_raw_extended_can and bus is None and interface == "dpdu":
            from contitool.can.bridge import ensure_dpdu_rx_allowlist

            ensure_dpdu_rx_allowlist(interface, link.bus, MRR_BRIDGE_RX_FILTER)
        if not needs_raw_extended_can and link._should_use_hw_uds():
            with link.uds_session() as active:
                if not active and getattr(link.bus, "uds_only", False):
                    refusal = str(getattr(link.bus, "uds_refusal", "") or "").strip()
                    detail = f" ({refusal})" if refusal else ""
                    raise TimeoutError(
                        tr(
                            "can.mrr.d_pdu_adapter_could_not_open_hardware",
                            uds_tx_id=f'{link.UDS_TX_ID:03X}',
                            uds_rx_id=f'{link.UDS_RX_ID:03X}',
                            detail=detail,
                        )
                    )
                yield link, False
            return
        yield link, False


def _reset_and_wait_mrr(
    link: MrrCanLink,
    *,
    reset_subfn: int = 0x02,
    timeout: float = 6.0,
) -> bool:
    sent = False
    for attempt in range(2):
        try:
            link.request_uds(bytes([0x11, reset_subfn & 0xFF]), 0x51, timeout=1.5)
            sent = True
            break
        except UdsNegativeResponse as exc:
            if attempt == 0 and exc.nrc in (0x7F, 0x22):
                with contextlib.suppress(*TRANSPORT_ERRORS, UdsNegativeResponse, UnexpectedUdsResponse):
                    link.request_uds(b"\x10\x03", 0x50, timeout=1.2)
                continue
            return False
        except (*TRANSPORT_ERRORS, UnexpectedUdsResponse):
            # ECU may drop off bus before replying 0x51; treat transport loss on first try as possibly sent
            sent = True
            break
    if not sent:
        return False
    fake_bus = getattr(link.bus, "__class__", None).__module__.startswith("tests")
    if not fake_bus:
        time.sleep(0.9)
        link.drain_rx(max_frames=128, quick=True)
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            link.request_uds(b"\x10\x01", 0x50, timeout=0.6)
            return True
        except (*TRANSPORT_ERRORS, UdsNegativeResponse, UnexpectedUdsResponse):
            time.sleep(0.01 if fake_bus else 0.12)
    return False


# ── High-Level MRR Workflows ────────────────────────────────────────────────
def can_mrr_status(
    port: str,
    *,
    interface: str = "slcan",
    bus: Any | None = None,
    via_gateway: bool = False,
    gateway_bridge: bool = False,
    gateway_channel: int = 2,
    sw_profile: str | None = None,
    log_path: Path | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Read 13 ACC Radar UDS passport, Component Protection status DIDs, SWaP/FeC status (22 3C 00), and XcpGate state."""
    with _managed_mrr_session(
        port,
        interface=interface,
        log_path=log_path,
        bus=bus,
        via_gateway=via_gateway,
        gateway_bridge=gateway_bridge,
        gateway_channel=gateway_channel,
        needs_raw_extended_can=False,
        sw_profile=sw_profile,
        reporter=reporter,
    ) as (link, bridged):
        reporter.step(
            1,
            2,
            tr("can.mrr.reading_13_acc_radar_j428_passport"),
        )
        passport = link.read_passport()
        prof = mrr_detect_profile(passport, sw_version=sw_profile or "")
        sup = mrr_support_info(passport, sw_version=sw_profile or "")
        if sup["warning"]:
            reporter.warning(sup["warning"])
        gen = 1 if prof["mcu"] == "MPC5674K" else 2
        coding_raw = bytes.fromhex(str(passport["coding"])) if passport.get("coding") else None
        reporter.step(
            2,
            2,
            tr("can.mrr.reading_component_protection_ks_swap_3c00_xcpgate"),
        )
        status = link.read_status_dids()
        swap_uds: dict[str, Any] | None = None
        try:
            swap_uds = link.read_swap_status_uds(
                include_metadata=True,
                coding_raw=coding_raw,
                generation=gen,
            )
        except Exception as exc:  # noqa: BLE001
            reporter.warning(tr("can.mrr.could_not_read_swap_status_22_3c", exc=exc))
        dtcs: list[dict[str, Any]] | None = None
        try:
            dtcs = link.read_dtcs()
        except Exception as exc:  # noqa: BLE001
            reporter.warning(tr("can.mrr.could_not_read_dtcs_exc", exc=exc))
        return {
            "ecu": "13_MRR",
            "ecu_kind": "mrr",
            "via_gateway": via_gateway,
            "gateway_bridged": bridged,
            "passport": passport,
            "status": status,
            "swap_uds": swap_uds,
            "dtcs": dtcs,
            "officially_supported": bool(sup["verified"]),
            "support_warning": sup["warning"],
            "support_warning_tone": sup["tone"],
        }


def can_mrr_swap_status(
    port: str,
    *,
    interface: str = "slcan",
    bus: Any | None = None,
    via_gateway: bool = False,
    gateway_bridge: bool = False,
    gateway_channel: int = 2,
    sw_profile: str | None = None,
    include_metadata: bool = True,
    log_path: Path | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Read standard UDS SWaP / FeC status (`22 3C 00`, plus optional `3C0A` VCRN, `3C05` RSA key, `0600` coding) from 13 ACC Radar.

    Read-only standard UDS operation (no Security Access, no XCP, no gateway RAM-bridge required).
    Works identically on Generation 1 (`3Q0 907 572 B/C`) and Generation 2 (`5Q0 907 572 M/R/S`, `3QF 907 561 D`).
    """
    with _managed_mrr_session(
        port,
        interface=interface,
        log_path=log_path,
        bus=bus,
        via_gateway=via_gateway,
        gateway_bridge=gateway_bridge,
        gateway_channel=gateway_channel,
        needs_raw_extended_can=False,
        sw_profile=sw_profile,
        reporter=reporter,
    ) as (link, bridged):
        reporter.step(
            1,
            2,
            tr("can.mrr.reading_13_acc_radar_j428_passport"),
        )
        passport = link.read_passport()
        prof = mrr_detect_profile(passport, sw_version=sw_profile or "")
        gen = 1 if prof["mcu"] == "MPC5674K" else 2
        coding_raw = bytes.fromhex(str(passport["coding"])) if passport.get("coding") else None
        reporter.step(
            2,
            2,
            tr("can.mrr.reading_swap_fec_status_over_uds_22"),
        )
        swap_uds = link.read_swap_status_uds(
            include_metadata=include_metadata,
            coding_raw=coding_raw,
            generation=gen,
        )
        for feat in swap_uds.get("features") or []:
            reporter.info(
                f"FS-ID 0x{feat['fsid_hex']}: {feat['status_hex']} "
                f"({localized(feat['label_ru'], feat['label_en'])}) — {localized(feat['name_ru'], feat['name_en'])}"
            )
        if not swap_uds.get("features"):
            reporter.info(
                tr("can.mrr.no_installed_swap_fec_certificates_reported_did")
            )
        return {
            "ecu": "13_MRR",
            "ecu_kind": "mrr",
            "profile": prof["sw"],
            "profile_verified": bool(prof.get("verified", False)),
            "unit": prof["unit"],
            "family": prof["family"],
            "mcu": prof["mcu"],
            "generation": gen,
            "via_gateway": via_gateway,
            "gateway_bridged": bridged,
            "passport": passport,
            "swap_uds": swap_uds,
        }


def can_mrr_read_keys(
    port: str,
    *,
    interface: str = "slcan",
    bus: Any | None = None,
    via_gateway: bool = False,
    gateway_bridge: bool = False,
    gateway_channel: int = 2,
    sw_profile: str | None = None,
    session_dir: Path | None = None,
    log_path: Path | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Extract IKA, GFA, ECU_BOOT_SUM, and KS_META from 13 ACC Radar over XCP (DFLASH0 Fee + live SRAM mirrors)."""
    with _managed_mrr_session(
        port,
        interface=interface,
        log_path=log_path,
        bus=bus,
        via_gateway=via_gateway,
        gateway_bridge=gateway_bridge,
        gateway_channel=gateway_channel,
        needs_raw_extended_can=True,
        idle_limit=MRR_BRIDGE_FLASH_IDLE_LIMIT,
        sw_profile=sw_profile,
        reporter=reporter,
    ) as (link, bridged):
        reporter.step(1, 3, tr("can.mrr.reading_13_acc_radar_passport_status"))
        passport = link.read_passport()
        prof = mrr_detect_profile(passport, sw_version=sw_profile or "")
        sup = mrr_support_info(passport, sw_version=sw_profile or "")
        _require_bosch_mrr_platform(passport, sup)
        if sup["warning"]:
            reporter.warning(sup["warning"])
        status = link.read_status_dids()

        reporter.step(2, 3, tr("can.mrr.connecting_unlocking_xcp_0x1bfeba00"))
        xcp_info = link.ensure_xcp_enabled(reporter=reporter)

        reporter.step(
            3,
            3,
            tr("can.mrr.inspecting_code_flash_cp_swap_fsc_patch"),
        )
        if prof.get("verified") and prof.get("patches"):
            cflash_cp = link.xcp_inspect_live_cp_patch_state(profile=prof)
        else:
            cflash_cp = {
                "unit": prof["unit"],
                "sw": prof["sw"],
                "verified": False,
                "cp_patch_state": "unsupported_sw",
                "stock_points": 0,
                "patched_points": 0,
                "total_points": 0,
                "points": [],
            }
        if prof.get("verified") and prof.get("swap_config"):
            cflash_swap = link.xcp_inspect_live_swap_patch_state(profile=prof)
        else:
            cflash_swap = {
                "unit": prof["unit"],
                "sw": prof["sw"],
                "verified": False,
                "generation": 1 if prof["mcu"] == "MPC5674K" else 2,
                "swap_patch_state": "unsupported_sw",
                "stock_points": 0,
                "patched_points": 0,
                "total_points": 0,
                "points": [],
            }
        cflash_swap_rsa: dict[str, Any] = {
            "unit": prof["unit"],
            "sw": prof["sw"],
            "family": prof["family"],
            "mcu": prof["mcu"],
            "verified": False,
            "state": "unsupported_sw",
            "physical_address": None,
            "modulus_hex": None,
            "stock_modulus_hex": None,
        }
        key_pa = prof.get("swap_rsa_key_pa")
        stock_mod_hex = prof.get("swap_rsa_stock_modulus_hex")
        if prof.get("verified") and key_pa is not None and stock_mod_hex:
            with contextlib.suppress(Exception):
                raw_mod = link.xcp_read_memory(int(key_pa), 128)
                if len(raw_mod) == 128:
                    stock_mod_b = bytes.fromhex(str(stock_mod_hex))
                    if raw_mod == stock_mod_b:
                        mod_state = "stock"
                    elif raw_mod in (
                        MRR_GEN1_SWAP_STOCK_MODULUS,
                        MRR_GEN2_SWAP_SERIES_MODULUS,
                        MRR_GEN2_SWAP_DEV_MODULUS,
                    ):
                        mod_state = "known_vag"
                    else:
                        mod_state = "custom"
                    cflash_swap_rsa = {
                        "unit": prof["unit"],
                        "sw": prof["sw"],
                        "family": prof["family"],
                        "mcu": prof["mcu"],
                        "verified": True,
                        "state": mod_state,
                        "physical_address": f"0x{int(key_pa):08X}",
                        "modulus_hex": raw_mod.hex(),
                        "modulus_prefix_hex": raw_mod[:8].hex(),
                        "stock_modulus_hex": str(stock_mod_hex),
                        "affected_sectors": [
                            {"address": f"0x{a:08X}", "size": sz}
                            for a, sz in (prof.get("swap_rsa_affected_sectors") or ())
                        ],
                    }
        cflash_swap_rsa_check: dict[str, Any] = {
            "unit": prof["unit"],
            "sw": prof["sw"],
            "family": prof["family"],
            "mcu": prof["mcu"],
            "verified": False,
            "state": "unsupported_sw",
            "physical_address": None,
        }
        patch_spec = prof.get("swap_rsa_verify_patch")
        if prof.get("verified") and patch_spec:
            pa_chk, st_hex_chk, pt_hex_chk = int(patch_spec[0]), str(patch_spec[1]).lower(), str(patch_spec[2]).lower()
            st_b_chk = bytes.fromhex(st_hex_chk)
            pt_b_chk = bytes.fromhex(pt_hex_chk)
            with contextlib.suppress(Exception):
                raw_chk = link.xcp_read_memory(pa_chk, len(st_b_chk))
                if raw_chk == st_b_chk:
                    chk_state = "stock"
                elif raw_chk == pt_b_chk:
                    chk_state = "rsa_disabled"
                else:
                    chk_state = "unknown"
                cflash_swap_rsa_check = {
                    "unit": prof["unit"],
                    "sw": prof["sw"],
                    "family": prof["family"],
                    "mcu": prof["mcu"],
                    "verified": True,
                    "state": chk_state,
                    "physical_address": f"0x{pa_chk:08X}",
                    "actual_hex": raw_chk.hex(),
                    "stock_hex": st_hex_chk,
                    "patched_hex": pt_hex_chk,
                }
        dflash_res = link.xcp_read_fast_regions(
            [("dflash0", MRR_DFLASH_ADDR, MRR_DFLASH_SIZE)],
            profile=prof,
            reporter=reporter,
        )
        _, dflash_bytes, _, dflash_sec = dflash_res[0]
        fee_info = mrr_parse_dflash_fee(dflash_bytes)

        sram_mirrors: dict[str, Any] = {}
        if prof.get("verified"):
            for key_name, addr_field, length in (
                ("sram_ika_hex", "sram_ika_addr", 16),
                ("sram_ika_inv_hex", "sram_ika_inv_addr", 16),
                ("sram_gfa_hex", "sram_gfa_addr", 16),
                ("sram_ks_meta_hex", "sram_ks_meta_addr", 16),
                ("sram_ecu_boot_sum_hex", "sram_ecu_boot_sum_addr", 16),
                ("sram_cp_active_byte", "sram_cp_active_addr", 1),
                ("sram_cp_counter_u16", "sram_cp_counter_addr", 2),
            ):
                addr = prof.get(addr_field)
                if addr:
                    with contextlib.suppress(Exception):
                        raw = link.xcp_read_memory(int(addr), length)
                        if length == 1:
                            sram_mirrors[key_name] = raw[0]
                        elif length == 2:
                            sram_mirrors[key_name] = int.from_bytes(raw, "big")
                        else:
                            sram_mirrors[key_name] = raw.hex()

        dtcs: list[dict[str, Any]] | None = None
        try:
            dtcs = link.read_dtcs()
        except Exception as exc:  # noqa: BLE001
            reporter.warning(tr("can.mrr.could_not_read_dtcs_exc", exc=exc))

        swap_uds: dict[str, Any] | None = None
        try:
            gen = 1 if prof["mcu"] == "MPC5674K" else 2
            coding_raw = bytes.fromhex(str(passport["coding"])) if passport.get("coding") else None
            swap_uds = link.read_swap_status_uds(
                include_metadata=True,
                coding_raw=coding_raw,
                generation=gen,
            )
        except Exception as exc:  # noqa: BLE001
            reporter.warning(tr("can.mrr.could_not_read_swap_status_22_3c", exc=exc))

        ika_hex = fee_info.get("ika_hex") or sram_mirrors.get("sram_ika_hex")
        gfa_hex = fee_info.get("gfa_hex") or sram_mirrors.get("sram_gfa_hex")
        ecu_boot_sum_hex = fee_info.get("ecu_boot_sum_hex") or sram_mirrors.get("sram_ecu_boot_sum_hex")

        saved_files: dict[str, str] = {}
        if session_dir is not None:
            session_dir = Path(session_dir)
            session_dir.mkdir(parents=True, exist_ok=True)
            df_path = session_dir / "Dflash.bin"
            df_path.write_bytes(dflash_bytes)
            saved_files["dflash"] = str(df_path)
            keys_path = session_dir / "mrr_keys.json"
            saved_files["keys_json"] = str(keys_path)

        result = {
            "ecu": "13_MRR",
            "ecu_kind": "mrr",
            "profile": prof["sw"],
            "profile_verified": bool(prof.get("verified", False)),
            "officially_supported": bool(sup["verified"]),
            "support_warning": sup["warning"],
            "support_warning_tone": sup["tone"],
            "unit": prof["unit"],
            "family": prof["family"],
            "mcu": prof["mcu"],
            "via_gateway": via_gateway,
            "gateway_bridged": bridged,
            "passport": passport,
            "status": status,
            "swap_uds": swap_uds,
            "dtcs": dtcs,
            "xcp": xcp_info,
            "ika_hex": ika_hex,
            "gfa_hex": gfa_hex,
            "ecu_boot_sum_hex": ecu_boot_sum_hex,
            "ika_virgin": fee_info.get("ika_virgin"),
            "ika_personalized": fee_info.get("ika_personalized"),
            "gfa_learned": fee_info.get("gfa_learned"),
            "cp_counter": sram_mirrors.get("sram_cp_counter_u16", fee_info.get("cp_counter")),
            "cp_active": (
                bool(sram_mirrors["sram_cp_active_byte"])
                if "sram_cp_active_byte" in sram_mirrors
                else fee_info.get("cp_active")
            ),
            "ks_options_hex": fee_info.get("ks_options_hex"),
            "cp_patch_state": cflash_cp["cp_patch_state"],
            "cflash_cp": cflash_cp,
            "swap_patch_state": cflash_swap["swap_patch_state"],
            "cflash_swap": cflash_swap,
            "cflash_swap_rsa": cflash_swap_rsa,
            "cflash_swap_rsa_check": cflash_swap_rsa_check,
            "dflash_fee": fee_info,
            "sram_mirrors": sram_mirrors,
            "dflash_read_sec": round(dflash_sec, 3),
            "session_dir": str(session_dir) if session_dir is not None else None,
            "saved_files": saved_files,
        }
        if session_dir is not None:
            (session_dir / "mrr_keys.json").write_text(
                json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
            )

        if ika_hex:
            reporter.info(
                tr(
                    "can.mrr.radar_keys_extracted_ika_ika_hex_gfa",
                    ika_hex=ika_hex.upper(),
                    gfa_hex=(gfa_hex or '—').upper(),
                )
            )
        return result


def can_mrr_read_all(
    port: str,
    *,
    interface: str = "slcan",
    bus: Any | None = None,
    via_gateway: bool = False,
    gateway_bridge: bool = False,
    gateway_channel: int = 2,
    sw_profile: str | None = None,
    session_dir: Path | None = None,
    log_path: Path | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Read passport, status DIDs, IKA/GFA keys, and 64 KiB DFLASH0 from 13 ACC Radar in one session."""
    return can_mrr_read_keys(
        port,
        interface=interface,
        bus=bus,
        via_gateway=via_gateway,
        gateway_bridge=gateway_bridge,
        gateway_channel=gateway_channel,
        sw_profile=sw_profile,
        session_dir=session_dir,
        log_path=log_path,
        reporter=reporter,
    )


def can_mrr_write_keys(
    port: str,
    *,
    current_ika: bytes | str | None = None,
    new_ika: bytes | str | None = None,
    new_gfa: bytes | str | None = None,
    interface: str = "slcan",
    bus: Any | None = None,
    via_gateway: bool = False,
    gateway_bridge: bool = False,
    gateway_channel: int = 2,
    sw_profile: str | None = None,
    force: bool = False,
    reset_after: bool = True,
    log_path: Path | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Write personalized IKA (UDS 2E 00BE) and/or vehicle group key GFA (UDS 2E 00BD) to 13 ACC Radar.

    Because UDS 2E 00BE (IKA) erases GFA (FF*16) and immediately switches the active encryption key to `new_ika`,
    `00BE` is always written first under `current_ika` and `00BD` (GFA) is written second under the active IKA.
    If `current_ika` is omitted, it is automatically read from the radar via XCP first.
    """
    if new_ika is None and new_gfa is None:
        raise ValueError("At least one of new_ika or new_gfa must be provided")

    new_ika_bytes = _norm_key_16b(new_ika, "new_ika") if new_ika is not None else None
    new_gfa_bytes = _norm_key_16b(new_gfa, "new_gfa") if new_gfa is not None else None
    if new_ika_bytes is not None and mrr_is_virgin_ika(new_ika_bytes):
        raise ValueError("Refusing to write factory virgin IKA test key to 00BE")

    if isinstance(current_ika, str) and current_ika.strip().lower() in ("virgin", "default", "factory"):
        from contitool.core.mrr import MRR_VIRGIN_IKA

        current_ika = MRR_VIRGIN_IKA

    needs_xcp = current_ika is None
    if via_gateway:
        # Probe DIDs 0x0440 / 0x03DE over pure UDS first: Virgin radars resolve MRR_VIRGIN_IKA without XCP/RAM-bridge,
        # whereas CP-locked radars (>= 0x23) upgrade to the J533 bridge when available.
        with _managed_mrr_session(
            port,
            interface=interface,
            log_path=log_path,
            bus=bus,
            via_gateway=True,
            gateway_bridge=False,
            gateway_channel=gateway_channel,
            needs_raw_extended_can=False,
            sw_profile=sw_profile,
            reporter=reporter,
        ) as (probe_link, _):
            with contextlib.suppress(Exception):
                probe_st = probe_link.read_status_dids()
                if current_ika is None and probe_st.get("ika_virgin") is True:
                    from contitool.core.mrr import MRR_VIRGIN_IKA

                    current_ika = MRR_VIRGIN_IKA
                    needs_xcp = False
                if (probe_st.get("cp_counter") or 0) >= 0x23 and gateway_bridge:
                    needs_xcp = True
        if bus is None and interface != "dpdu":
            time.sleep(0.15)

    with _managed_mrr_session(
        port,
        interface=interface,
        log_path=log_path,
        bus=bus,
        via_gateway=via_gateway,
        gateway_bridge=gateway_bridge,
        gateway_channel=gateway_channel,
        needs_raw_extended_can=needs_xcp,
        sw_profile=sw_profile,
        reporter=reporter,
    ) as (link, bridged):
        passport = link.read_passport()
        status_before = link.read_status_dids()
        prof = mrr_detect_profile(passport, sw_version=sw_profile or "")

        if current_ika is not None:
            active_ika = _norm_key_16b(current_ika, "current_ika")
        elif status_before.get("ika_virgin") is True:
            from contitool.core.mrr import MRR_VIRGIN_IKA

            active_ika = MRR_VIRGIN_IKA
        else:
            sup = mrr_support_info(passport, sw_version=sw_profile or "")
            _require_bosch_mrr_platform(passport, sup)
            reporter.info(
                tr("can.mrr.current_ika_not_provided_automatically_reading")
            )
            link.ensure_xcp_enabled(reporter=reporter)
            df_res = link.xcp_read_fast_regions(
                [("dflash0", MRR_DFLASH_ADDR, MRR_DFLASH_SIZE)],
                profile=prof,
                reporter=reporter,
            )
            fee_info = mrr_parse_dflash_fee(df_res[0][1])
            auto_ika_hex = fee_info.get("ika_hex")
            if not auto_ika_hex and prof.get("verified") and prof.get("sram_ika_addr"):
                with contextlib.suppress(Exception):
                    auto_ika_hex = link.xcp_read_memory(int(prof["sram_ika_addr"]), 16).hex()
            if not auto_ika_hex:
                raise RuntimeError(
                    tr("can.mrr.could_not_determine_current_ika_dflash0_sram")
                )
            active_ika = bytes.fromhex(auto_ika_hex)

        # If cp_counter is in lockout state (0x23 / 0x25), clear it via XCP AuthSuccess trigger first
        cp_cnt_before = status_before.get("cp_counter", 0) or 0
        xcp_reachable = (not via_gateway) or bridged
        if cp_cnt_before >= 0x23 and xcp_reachable:
            _require_matching_mrr_sw_profile(passport, sw_profile, force=force)
        if (
            cp_cnt_before >= 0x23
            and xcp_reachable
            and prof.get("verified")
            and prof.get("sram_auth_success_trigger_addr")
        ):
            with contextlib.suppress(Exception):
                link.ensure_xcp_enabled(reporter=reporter)
                _mrr_reset_cp_counter_via_ks(link, prof, reporter=reporter)

        link.request_uds(b"\x10\x03", 0x50, timeout=1.5)
        written: dict[str, Any] = {}

        if new_ika_bytes is not None:
            reporter.info(
                tr("can.mrr.writing_new_ika_2e_00be_new_ika", new_ika_bytes=new_ika_bytes.hex().upper())
            )
            container_00be = mrr_build_cp_key_container(active_ika, new_ika_bytes, MRR_CP_KEY_TYPE_IKA)
            resp_be = link.request_uds(b"\x2E\x00\xBE" + container_00be, 0x6E, timeout=3.0)
            written["00BE"] = {
                "encrypted_under_ika_hex": active_ika.hex(),
                "new_ika_hex": new_ika_bytes.hex(),
                "container_hex": container_00be.hex(),
                "uds_response_hex": resp_be.hex(),
            }
            active_ika = new_ika_bytes

        if new_gfa_bytes is not None:
            reporter.info(
                tr("can.mrr.writing_vehicle_group_key_gfa_2e_00bd", new_gfa_bytes=new_gfa_bytes.hex().upper())
            )
            container_00bd = mrr_build_cp_key_container(active_ika, new_gfa_bytes, MRR_CP_KEY_TYPE_GFA)
            try:
                resp_bd = link.request_uds(b"\x2E\x00\xBD" + container_00bd, 0x6E, timeout=3.0)
            except Exception as exc:
                if "00BE" in written:
                    raise RuntimeError(
                        tr(
                            "can.mrr.warning_new_ika_2e_00be_was_already",
                            active_ika=active_ika.hex().upper(),
                            exc=exc,
                        )
                    ) from exc
                raise
            written["00BD"] = {
                "encrypted_under_ika_hex": active_ika.hex(),
                "new_gfa_hex": new_gfa_bytes.hex(),
                "container_hex": container_00bd.hex(),
                "uds_response_hex": resp_bd.hex(),
            }

        with contextlib.suppress(Exception):
            link.request_uds(b"\x14\xFF\xFF\xFF", 0x54, timeout=2.0)

        reset_confirmed = True
        if reset_after:
            reset_confirmed = _reset_and_wait_mrr(link, reset_subfn=0x02)
            if not reset_confirmed:
                reporter.warning(
                    tr("can.mrr.radar_did_not_answer_uds_10_01")
                )

        status_after = link.read_status_dids()
        dtcs_after: list[dict[str, Any]] | None = None
        with contextlib.suppress(Exception):
            dtcs_after = link.read_dtcs()
        return {
            "ecu": "13_MRR",
            "profile": prof["sw"],
            "via_gateway": via_gateway,
            "gateway_bridged": bridged,
            "written": written,
            "active_ika_hex": active_ika.hex(),
            "active_gfa_hex": new_gfa_bytes.hex() if new_gfa_bytes is not None else None,
            "gfa_cleared": bool("00BE" in written and "00BD" not in written),
            "reset_confirmed": reset_confirmed,
            "status_before": status_before,
            "status_after": status_after,
            "dtcs": dtcs_after,
        }


def _mrr_reset_cp_counter_via_ks(
    link: MrrCanLink,
    prof: dict[str, Any],
    *,
    reporter: OperationReporter = NULL_REPORTER,
) -> int | None:
    """Run KS_State_AuthSuccess with trigger=0 and wait for its DFLASH mirror update."""
    trigger_addr = prof.get("sram_auth_success_trigger_addr")
    if not trigger_addr:
        return None
    counter_addr = prof.get("sram_cp_counter_addr")
    state_addr = prof.get("sram_ks_state_addr")
    auth_success_fn = prof.get("sram_ks_auth_success_fn")
    ram_end = int(prof.get("ram_safe_end") or 0x4005E000)
    original_state: bytes | None = None
    original_trigger: bytes | None = None
    if state_addr and auth_success_fn:
        original_state = link.xcp_read_memory(int(state_addr), 4)
        original_trigger = link.xcp_read_memory(int(trigger_addr), 4)

    counter_after: int | None = None
    primary_exc = False
    try:
        if state_addr and auth_success_fn:
            # The cyclic 10 ms KS dispatcher may immediately transition state_addr / trigger_addr
            # before readback arrives; use verify=False on both writes to avoid spurious mismatch errors.
            link.xcp_write_ram(int(state_addr), int(auth_success_fn).to_bytes(4, "big"), verify=False, ram_end=ram_end)
            link.xcp_write_ram(int(trigger_addr), b"\x00" * 4, verify=False, ram_end=ram_end)
        else:
            link.xcp_write_ram(int(trigger_addr), (1).to_bytes(4, "big"), verify=False, ram_end=ram_end)

        is_fake_fn = getattr(link, "_is_fake_bus", None)
        fake_bus = (
            bool(is_fake_fn())
            if callable(is_fake_fn)
            else str(getattr(getattr(link.bus, "__class__", None), "__module__", "") or "").startswith(
                ("tests", "test_")
            )
        )
        for _ in range(60):
            reporter.check_cancelled()
            time.sleep(0.01 if fake_bus else 0.1)
            if not counter_addr:
                break
            raw_cnt = link.xcp_read_memory(int(counter_addr), 2)
            counter_after = int.from_bytes(raw_cnt, "big")
            if counter_after == 0:
                break
        if counter_after == 0 and not fake_bus:
            time.sleep(0.15)
    except BaseException:
        primary_exc = True
        raise
    finally:
        restore_err: Exception | None = None
        for r_addr, r_val in (
            (int(state_addr) if state_addr else None, original_state),
            (int(trigger_addr), original_trigger),
        ):
            if r_addr is not None and r_val is not None:
                try:
                    link.xcp_write_ram(r_addr, r_val, verify=False, ram_end=ram_end)
                except Exception as exc:  # noqa: BLE001
                    if restore_err is None:
                        restore_err = exc
        if restore_err is not None and not primary_exc:
            raise restore_err
    return counter_after


def can_mrr_reset_cp_counter(
    port: str,
    *,
    interface: str = "slcan",
    bus: Any | None = None,
    via_gateway: bool = False,
    gateway_bridge: bool = False,
    gateway_channel: int = 2,
    sw_profile: str | None = None,
    force: bool = False,
    reset_after: bool = True,
    log_path: Path | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Reset MRR Component Protection counter (`DID 0x03DE`) to `0x0000` in DFLASH0 Fee 0x2C2C and clear CP DTCs."""
    with _managed_mrr_session(
        port,
        interface=interface,
        log_path=log_path,
        bus=bus,
        via_gateway=via_gateway,
        gateway_bridge=gateway_bridge,
        gateway_channel=gateway_channel,
        needs_raw_extended_can=True,
        idle_limit=MRR_BRIDGE_FLASH_IDLE_LIMIT,
        sw_profile=sw_profile,
        reporter=reporter,
    ) as (link, bridged):
        passport = link.read_passport()
        sup = mrr_support_info(passport, sw_version=sw_profile or "")
        _require_bosch_mrr_platform(passport, sup)
        status_before = link.read_status_dids()
        _require_matching_mrr_sw_profile(passport, sw_profile, force=force)
        prof = mrr_detect_profile(passport, sw_version=sw_profile or "")
        trigger_addr = prof.get("sram_auth_success_trigger_addr")

        if not prof.get("verified") or not trigger_addr:
            raise RuntimeError(
                tr("can.mrr.sram_cp_counter_reset_not_available_unverified", sw=prof['sw'])
            )

        reporter.step(
            1,
            3,
            tr(
                "can.mrr.triggering_ks_state_authsuccess_0x_trigger_addr",
                trigger_addr=f'{int(trigger_addr):08X}',
            ),
        )
        link.ensure_xcp_enabled(reporter=reporter)
        sram_counter_after = _mrr_reset_cp_counter_via_ks(link, prof, reporter=reporter)

        reporter.step(2, 3, tr("can.mrr.clearing_dtcs_uds_14_ff_ff_ff"))
        with contextlib.suppress(Exception):
            link.request_uds(b"\x10\x03", 0x50, timeout=1.2)
            link.request_uds(b"\x14\xFF\xFF\xFF", 0x54, timeout=2.0)

        reset_confirmed = True
        if reset_after:
            reporter.step(3, 3, tr("can.mrr.rebooting_radar_uds_11_02_keyoffonreset"))
            reset_confirmed = _reset_and_wait_mrr(link, reset_subfn=0x02)
            if not reset_confirmed:
                reporter.warning(
                    tr("can.mrr.radar_did_not_respond_uds_10_01")
                )
            with contextlib.suppress(Exception):
                link.request_uds(b"\x10\x03", 0x50, timeout=1.2)
                link.request_uds(b"\x14\xFF\xFF\xFF", 0x54, timeout=2.0)

        status_after = link.read_status_dids()
        if status_after.get("cp_counter") != 0:
            raise RuntimeError(
                tr(
                    "can.mrr.ks_state_authsuccess_did_not_reset_did",
                    sram_counter_after=sram_counter_after,
                    cp_counter=status_after.get('cp_counter'),
                )
            )
        dtcs_after: list[dict[str, Any]] | None = None
        with contextlib.suppress(Exception):
            dtcs_after = link.read_dtcs()
        _warn_if_mrr_bench_dataset_mismatch(dtcs_after, reporter)
        return {
            "ecu": "13_MRR",
            "profile": prof["sw"],
            "via_gateway": via_gateway,
            "gateway_bridged": bridged,
            "trigger_address": f"0x{int(trigger_addr):08X}",
            "sram_counter_after": sram_counter_after,
            "reset_confirmed": reset_confirmed,
            "status_before": status_before,
            "status_after": status_after,
            "dtcs": dtcs_after,
        }


def can_mrr_read_memory(
    port: str,
    *,
    region: str = "dflash",
    address: int | None = None,
    length: int | None = None,
    fast: bool = True,
    interface: str = "slcan",
    bus: Any | None = None,
    via_gateway: bool = False,
    gateway_bridge: bool = False,
    gateway_channel: int = 2,
    sw_profile: str | None = None,
    session_dir: Path | None = None,
    output_path: Path | None = None,
    log_path: Path | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Read DFLASH0 (64 KiB), Bootloader (192 KiB), Application, full CodeFlash, SRAM, or custom address range."""
    with _managed_mrr_session(
        port,
        interface=interface,
        log_path=log_path,
        bus=bus,
        via_gateway=via_gateway,
        gateway_bridge=gateway_bridge,
        gateway_channel=gateway_channel,
        needs_raw_extended_can=True,
        idle_limit=MRR_BRIDGE_FLASH_IDLE_LIMIT,
        sw_profile=sw_profile,
        reporter=reporter,
    ) as (link, bridged):
        passport = link.read_passport()
        prof = mrr_detect_profile(passport, sw_version=sw_profile or "")
        sup = mrr_support_info(passport, sw_version=sw_profile or "")
        _require_bosch_mrr_platform(passport, sup)
        if sup["warning"]:
            reporter.warning(sup["warning"])
        link.ensure_xcp_enabled(reporter=reporter)

        reg_key = (region or "dflash").strip().lower()
        if (address is None) != (length is None):
            raise ValueError("Both address and length must be provided together for custom memory reads")
        specs: list[tuple[str, int, int, str]] = []
        if address is not None and length is not None:
            specs.append(("custom", int(address), int(length), f"mrr_0x{int(address):08X}_0x{int(length):X}.bin"))
        elif reg_key in ("dflash", "dflash0"):
            specs.append(("dflash0", MRR_DFLASH_ADDR, MRR_DFLASH_SIZE, "Dflash.bin"))
        elif reg_key in ("boot", "bootloader"):
            specs.append(("bootloader", MRR_BOOT_BASE, MRR_BOOT_SIZE, "Bootloader.bin"))
        elif reg_key in ("app", "application"):
            specs.append(("application", MRR_APP_BASE, int(prof["app_size"]), "Application.bin"))
        elif reg_key in ("cflash", "flash"):
            specs.append(("cflash", MRR_BOOT_BASE, int(prof["cflash_size"]), "Cflash.bin"))
        elif reg_key in ("sram", "ram"):
            specs.append(("sram", MRR_SRAM_ADDR, int(prof["sram_size"]), "Sram.bin"))
        elif reg_key == "all":
            specs.extend([
                ("cflash", MRR_BOOT_BASE, int(prof["cflash_size"]), "Cflash.bin"),
                ("dflash0", MRR_DFLASH_ADDR, MRR_DFLASH_SIZE, "Dflash.bin"),
                ("sram", MRR_SRAM_ADDR, int(prof["sram_size"]), "Sram.bin"),
            ])
        else:
            raise ValueError(f"Unknown MRR memory region: {region!r}")

        req_tuples = [(name, addr, sz) for name, addr, sz, _ in specs]
        started = time.monotonic()
        if fast:
            read_results = link.xcp_read_fast_regions(req_tuples, profile=prof, reporter=reporter)
            mode = "xcp-fast-can-burst" if link.last_read_used_fast else "xcp-short-upload"
        else:
            read_results = []
            for name, addr, sz in req_tuples:
                t0 = time.monotonic()
                data = link.xcp_read_memory(addr, sz, reporter=reporter, label=name)
                read_results.append((name, data, (sz + 6) // 7, time.monotonic() - t0))
            mode = "xcp-short-upload"

        total_elapsed = time.monotonic() - started
        regions_report: list[dict[str, Any]] = []
        dflash_analysis: dict[str, Any] | None = None
        cflash_analysis: dict[str, Any] | None = None
        cflash_swap_analysis: dict[str, Any] | None = None
        cflash_swap_rsa_analysis: dict[str, Any] | None = None
        cflash_swap_rsa_check_analysis: dict[str, Any] | None = None
        fblv_rsa_analysis: dict[str, Any] | None = None
        cflash_bytes_ref: bytes | None = None

        for (name, addr, sz, default_fname), (_, data, calls, burst_sec) in zip(specs, read_results):
            if name in ("cflash", "bootloader"):
                cflash_bytes_ref = data

        for (name, addr, sz, default_fname), (_, data, calls, burst_sec) in zip(specs, read_results):
            file_path: Path | None = None
            if output_path is not None and len(specs) == 1:
                file_path = Path(output_path)
            elif session_dir is not None:
                file_path = Path(session_dir) / default_fname
            if file_path is not None:
                file_path.parent.mkdir(parents=True, exist_ok=True)
                file_path.write_bytes(data)

            entry: dict[str, Any] = {
                "name": name,
                "address": f"0x{addr:08X}",
                "length": len(data),
                "chunks": calls,
                "sha256": hashlib.sha256(data).hexdigest(),
                "elapsed_sec": round(burst_sec, 3),
                "bytes_per_sec": round(len(data) / burst_sec) if burst_sec else 0,
                "file": str(file_path) if file_path else None,
            }
            if name == "dflash0" and len(data) == MRR_DFLASH_SIZE:
                dflash_analysis = mrr_parse_dflash_fee(data, cflash_or_boot_bytes=cflash_bytes_ref)
                entry["fee_analysis"] = dflash_analysis
            if name in ("cflash", "bootloader"):
                with contextlib.suppress(Exception):
                    fblv_rsa_analysis = mrr_inspect_fblv_rsa_state(data)
                    entry["fblv_rsa"] = fblv_rsa_analysis
            if name in ("cflash", "application") and len(data) in (prof["cflash_size"], prof["app_size"]):
                with contextlib.suppress(Exception):
                    cflash_analysis = mrr_inspect_cflash_cp_state(
                        data, profile=prof["sw"] if prof.get("verified") else None
                    )
                    entry["cp_state"] = cflash_analysis
                with contextlib.suppress(Exception):
                    cflash_swap_analysis = mrr_inspect_cflash_swap_state(
                        data, profile=prof["sw"] if prof.get("verified") else None
                    )
                    entry["swap_state"] = cflash_swap_analysis
                with contextlib.suppress(Exception):
                    cflash_swap_rsa_analysis = mrr_inspect_swap_rsa_key(
                        data, profile=prof["sw"] if prof.get("verified") else None
                    )
                    entry["swap_rsa"] = cflash_swap_rsa_analysis
                with contextlib.suppress(Exception):
                    cflash_swap_rsa_check_analysis = mrr_inspect_swap_rsa_check(
                        data, profile=prof["sw"] if prof.get("verified") else None
                    )
                    entry["swap_rsa_check"] = cflash_swap_rsa_check_analysis
            regions_report.append(entry)

        report_out = {
            "ecu": "13_MRR",
            "ecu_kind": "mrr",
            "profile": prof["sw"],
            "profile_verified": bool(prof.get("verified", False)),
            "officially_supported": bool(sup["verified"]),
            "support_warning": sup["warning"],
            "support_warning_tone": sup["tone"],
            "unit": prof["unit"],
            "family": prof["family"],
            "mcu": prof["mcu"],
            "mode": mode,
            "via_gateway": via_gateway,
            "gateway_bridged": bridged,
            "passport": passport,
            "total_elapsed_sec": round(total_elapsed, 3),
            "session_dir": str(session_dir) if session_dir is not None else None,
            "regions": regions_report,
            "dflash_fee": dflash_analysis,
            "cflash_cp": cflash_analysis,
            "cflash_swap": cflash_swap_analysis,
            "cflash_swap_rsa": cflash_swap_rsa_analysis,
            "cflash_swap_rsa_check": cflash_swap_rsa_check_analysis,
            "fblv_rsa": fblv_rsa_analysis,
        }
        if dflash_analysis:
            if dflash_analysis.get("ika_hex"):
                report_out["ika_hex"] = dflash_analysis["ika_hex"]
            if dflash_analysis.get("gfa_hex"):
                report_out["gfa_hex"] = dflash_analysis["gfa_hex"]
            if dflash_analysis.get("ecu_boot_sum_hex"):
                report_out["ecu_boot_sum_hex"] = dflash_analysis["ecu_boot_sum_hex"]
        if session_dir is not None:
            s_path = Path(session_dir)
            s_path.mkdir(parents=True, exist_ok=True)
            (s_path / "mrr_read_report.json").write_text(
                json.dumps(report_out, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
            )
        return report_out


def _flash_mrr_cp_mode(
    port: str,
    *,
    restore_stock: bool = False,
    app_image: bytes | Path | None = None,
    driver_image: bytes | Path | None = None,
    force: bool = False,
    interface: str = "slcan",
    bus: Any | None = None,
    via_gateway: bool = False,
    gateway_bridge: bool = False,
    gateway_channel: int = 2,
    sw_profile: str | None = None,
    session_dir: Path | None = None,
    log_path: Path | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Apply or revert the 7-point Code Flash CP-disable patch on a live MRR radar + reset CP counter + clear DTCs."""
    with _managed_mrr_session(
        port,
        interface=interface,
        log_path=log_path,
        bus=bus,
        via_gateway=via_gateway,
        gateway_bridge=gateway_bridge,
        gateway_channel=gateway_channel,
        needs_raw_extended_can=True,
        allow_native_gateway_fallback=False,
        idle_limit=MRR_BRIDGE_FLASH_IDLE_LIMIT,
        sw_profile=sw_profile,
        reporter=reporter,
    ) as (link, bridged):
        if via_gateway and not bridged:
            raise _err_mrr_flash_requires_fast_can()
        reporter.step(1, 5, tr("can.mrr.reading_13_acc_radar_passport_status"))
        passport = link.read_passport()
        sup = mrr_support_info(passport, sw_version=sw_profile or "")
        _require_bosch_mrr_platform(passport, sup)
        status_before = link.read_status_dids()
        _require_matching_mrr_sw_profile(passport, sw_profile, force=force)
        prof = mrr_detect_profile(passport, sw_version=sw_profile or "")

        if not prof.get("verified") or not prof.get("flash_write_supported"):
            raise RuntimeError(
                tr("can.mrr.live_xcp_code_flash_sector_flashing_supported", sw=prof['sw'])
            )

        reporter.step(2, 5, tr("can.mrr.connecting_unlocking_xcp"))
        link.ensure_xcp_enabled(reporter=reporter)

        drv_bytes: bytes | None = None
        if isinstance(driver_image, (bytes, bytearray, memoryview)):
            drv_bytes = bytes(driver_image)
        elif isinstance(driver_image, Path):
            drv_bytes = driver_image.read_bytes()

        orig_sectors: dict[int, bytes] | None = None
        if app_image is not None:
            raw_img = app_image.read_bytes() if isinstance(app_image, Path) else bytes(app_image)
            patched_img, patch_manifest = mrr_apply_cp_disable_patch(
                raw_img,
                restore_stock=restore_stock,
                profile=prof["sw"],
            )
            sectors = mrr_extract_cp_affected_sectors(patched_img, profile=prof["sw"])
        else:
            # Read only the affected C90FL sectors directly from the live radar, patch the 7 sites in place!
            reporter.info(
                tr("can.mrr.reading_target_code_flash_sectors_radar_place")
            )
            sector_specs = [(f"sec_0x{addr:06X}", addr, sz) for addr, sz in prof["cp_affected_sectors"]]
            sec_reads = link.xcp_read_fast_regions(sector_specs, profile=prof, reporter=reporter)
            sector_map: dict[int, bytearray] = {}
            orig_sectors = {}
            for (addr, sz), (_, sec_data, _, _) in zip(prof["cp_affected_sectors"], sec_reads):
                link.verify_region_checksum(addr, sec_data)
                orig_sectors[addr] = bytes(sec_data)
                sector_map[addr] = bytearray(sec_data)
                if session_dir is not None:
                    bkp_dir = Path(session_dir)
                    bkp_dir.mkdir(parents=True, exist_ok=True)
                    (bkp_dir / f"backup_sector_0x{addr:06X}.bin").write_bytes(sec_data)

            records: list[dict[str, Any]] = []
            for name, address, stock_hex, patched_hex in prof["patches"]:
                stock_b = bytes.fromhex(stock_hex)
                patched_b = bytes.fromhex(patched_hex)
                target_b = stock_b if restore_stock else patched_b
                hit_sec = None
                for sec_addr, sec_buf in sector_map.items():
                    if sec_addr <= address and address + len(stock_b) <= sec_addr + len(sec_buf):
                        hit_sec = (sec_addr, sec_buf)
                        break
                if hit_sec is None:
                    raise RuntimeError(f"Patch address 0x{address:08X} does not lie in affected sectors")
                sec_addr, sec_buf = hit_sec
                rel_off = address - sec_addr
                actual_b = bytes(sec_buf[rel_off:rel_off + len(stock_b)])
                if actual_b not in (stock_b, patched_b):
                    raise ValueError(
                        f"Unexpected bytes at 0x{address:08X}: got {actual_b.hex()}, "
                        f"expected {stock_hex} or {patched_hex}"
                    )
                sec_buf[rel_off:rel_off + len(target_b)] = target_b
                records.append({
                    "name": name,
                    "physical_address": f"0x{address:08X}",
                    "before": actual_b.hex(),
                    "after": target_b.hex(),
                    "changed": actual_b != target_b,
                })
            sectors = [(addr, bytes(buf)) for addr, buf in sector_map.items()]
            patch_manifest = {
                "unit": prof["unit"],
                "sw": prof["sw"],
                "mode": "restore_stock" if restore_stock else "cp_disable",
                "patch_count": len(records),
                "patches": records,
            }

        reporter.step(
            3,
            5,
            tr("can.mrr.flashing_modified_code_flash_sectors_via_xcp"),
        )
        flash_result = link.xcp_flash_write_sectors(
            sectors,
            driver_image=drv_bytes,
            profile=prof,
            skip_unchanged=not force,
            backup_dir=Path(session_dir) if session_dir is not None else None,
            pre_read_sectors=orig_sectors,
            reporter=reporter,
        )

        reporter.step(
            4,
            5,
            tr("can.mrr.resetting_cp_counter_did_0x03de_0x0000_dflash0"),
        )
        trigger_addr = prof.get("sram_auth_success_trigger_addr")
        sram_counter_after: int | None = None
        if trigger_addr:
            if restore_stock:
                with contextlib.suppress(Exception):
                    sram_counter_after = _mrr_reset_cp_counter_via_ks(link, prof, reporter=reporter)
            else:
                sram_counter_after = _mrr_reset_cp_counter_via_ks(link, prof, reporter=reporter)

        with contextlib.suppress(Exception):
            link.request_uds(b"\x10\x03", 0x50, timeout=1.2)
            link.request_uds(b"\x14\xFF\xFF\xFF", 0x54, timeout=2.0)

        reporter.step(
            5,
            5,
            tr("can.mrr.cold_reset_radar_uds_11_02_verifying"),
        )
        reset_ok = _reset_and_wait_mrr(link, reset_subfn=0x02)
        if not reset_ok:
            raise RuntimeError(
                tr("can.mrr.code_flash_sectors_were_programmed_verified_but")
            )
        with contextlib.suppress(Exception):
            link.request_uds(b"\x10\x03", 0x50, timeout=1.2)
            link.request_uds(b"\x14\xFF\xFF\xFF", 0x54, timeout=2.0)

        target_state = "stock" if restore_stock else "cp_disabled"
        cflash_cp_after: dict[str, Any] = {
            "unit": prof["unit"],
            "sw": prof["sw"],
            "cp_patch_state": target_state,
            "stock_points": len(prof["patches"]) if restore_stock else 0,
            "patched_points": 0 if restore_stock else len(prof["patches"]),
            "total_points": len(prof["patches"]),
            "points": [
                {
                    "name": rec["name"],
                    "physical_address": rec["physical_address"],
                    "actual_hex": rec["after"],
                    "state": target_state,
                }
                for rec in patch_manifest.get("patches", [])
            ],
        }
        status_after = link.read_status_dids()
        if not restore_stock and trigger_addr and status_after.get("cp_counter") != 0:
            raise RuntimeError(
                tr(
                    "can.mrr.code_flash_was_programmed_verified_but_did",
                    sram_counter_after=sram_counter_after,
                    cp_counter=status_after.get('cp_counter'),
                )
            )
        dtcs_after: list[dict[str, Any]] | None = None
        with contextlib.suppress(Exception):
            dtcs_after = link.read_dtcs()
        if not restore_stock:
            _warn_if_mrr_bench_dataset_mismatch(dtcs_after, reporter)
        return {
            "ecu": "13_MRR",
            "profile": prof["sw"],
            "unit": prof["unit"],
            "mode": "restore_cp_stock" if restore_stock else "apply_cp_disable",
            "via_gateway": via_gateway,
            "gateway_bridged": bridged,
            "reset_confirmed": reset_ok,
            "cp_patch_state": target_state,
            "sram_counter_after": sram_counter_after,
            "cflash_cp": cflash_cp_after,
            "patch_manifest": patch_manifest,
            "flash_result": flash_result,
            "status_before": status_before,
            "status_after": status_after,
            "dtcs": dtcs_after,
            "session_dir": str(session_dir) if session_dir is not None else None,
        }


def can_mrr_deactivate_cp(
    port: str,
    *,
    app_image: bytes | Path | None = None,
    driver_image: bytes | Path | None = None,
    force: bool = False,
    interface: str = "slcan",
    bus: Any | None = None,
    via_gateway: bool = False,
    gateway_bridge: bool = False,
    gateway_channel: int = 2,
    sw_profile: str | None = None,
    session_dir: Path | None = None,
    log_path: Path | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Deactivate Component Protection on a live 13 ACC Radar (7-point Code Flash patch + CP counter reset + DTC clear)."""
    return _flash_mrr_cp_mode(
        port,
        restore_stock=False,
        app_image=app_image,
        driver_image=driver_image,
        force=force,
        interface=interface,
        bus=bus,
        via_gateway=via_gateway,
        gateway_bridge=gateway_bridge,
        gateway_channel=gateway_channel,
        sw_profile=sw_profile,
        session_dir=session_dir,
        log_path=log_path,
        reporter=reporter,
    )


def can_mrr_restore_cp_stock(
    port: str,
    *,
    app_image: bytes | Path | None = None,
    driver_image: bytes | Path | None = None,
    force: bool = False,
    interface: str = "slcan",
    bus: Any | None = None,
    via_gateway: bool = False,
    gateway_bridge: bool = False,
    gateway_channel: int = 2,
    sw_profile: str | None = None,
    session_dir: Path | None = None,
    log_path: Path | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Restore stock Component Protection logic on a live 13 ACC Radar."""
    return _flash_mrr_cp_mode(
        port,
        restore_stock=True,
        app_image=app_image,
        driver_image=driver_image,
        force=force,
        interface=interface,
        bus=bus,
        via_gateway=via_gateway,
        gateway_bridge=gateway_bridge,
        gateway_channel=gateway_channel,
        sw_profile=sw_profile,
        session_dir=session_dir,
        log_path=log_path,
        reporter=reporter,
    )


def _flash_mrr_swap_mode(
    port: str,
    *,
    restore_stock: bool = False,
    package_index: int = 6,
    groups: tuple[int, int, int, int] = (8, 3, 4, 7),
    app_image: bytes | Path | None = None,
    driver_image: bytes | Path | None = None,
    force: bool = False,
    interface: str = "slcan",
    bus: Any | None = None,
    via_gateway: bool = False,
    gateway_bridge: bool = False,
    gateway_channel: int = 2,
    sw_profile: str | None = None,
    session_dir: Path | None = None,
    log_path: Path | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Apply or revert the direct Code Flash SWaP / FSC activation patch on a live MRR radar + clear DTCs + reboot."""
    with _managed_mrr_session(
        port,
        interface=interface,
        log_path=log_path,
        bus=bus,
        via_gateway=via_gateway,
        gateway_bridge=gateway_bridge,
        gateway_channel=gateway_channel,
        needs_raw_extended_can=True,
        allow_native_gateway_fallback=False,
        idle_limit=MRR_BRIDGE_FLASH_IDLE_LIMIT,
        sw_profile=sw_profile,
        reporter=reporter,
    ) as (link, bridged):
        if via_gateway and not bridged:
            raise _err_mrr_flash_requires_fast_can()
        reporter.step(1, 5, tr("can.mrr.reading_13_acc_radar_passport_status"))
        passport = link.read_passport()
        sup = mrr_support_info(passport, sw_version=sw_profile or "")
        _require_bosch_mrr_platform(passport, sup)
        status_before = link.read_status_dids()
        _require_matching_mrr_sw_profile(passport, sw_profile, force=force)
        prof = mrr_detect_profile(passport, sw_version=sw_profile or "")
        swap_cfg = prof.get("swap_config")

        if not prof.get("verified") or not prof.get("flash_write_supported") or not swap_cfg:
            raise RuntimeError(
                tr("can.mrr.live_xcp_code_flash_swap_fsc_sector", sw=prof['sw'])
            )

        gen = int(swap_cfg["generation"])
        if gen == 1 and not restore_stock and (package_index not in MRR_GEN1_SWAP_PACKAGES or package_index == 3):
            raise ValueError(
                f"Invalid Gen 1 SWaP package index {package_index}; allowed values: 0, 1, 2, 4, 5, 6"
            )
        if gen == 2 and not restore_stock:
            mrr_build_gen2_swap_group_stub(int(groups[0]), int(groups[1]), int(groups[2]), int(groups[3]))

        reporter.step(2, 5, tr("can.mrr.connecting_unlocking_xcp"))
        link.ensure_xcp_enabled(reporter=reporter)

        drv_bytes: bytes | None = None
        if isinstance(driver_image, (bytes, bytearray, memoryview)):
            drv_bytes = bytes(driver_image)
        elif isinstance(driver_image, Path):
            drv_bytes = driver_image.read_bytes()

        orig_sectors: dict[int, bytes] | None = None
        if app_image is not None:
            raw_img = app_image.read_bytes() if isinstance(app_image, Path) else bytes(app_image)
            patched_img, patch_manifest = mrr_apply_swap_patch(
                raw_img,
                restore_stock=restore_stock,
                profile=prof["sw"],
                package_index=package_index,
                groups=groups,
            )
            sectors = mrr_extract_swap_affected_sectors(patched_img, profile=prof["sw"])
        else:
            reporter.info(
                tr("can.mrr.reading_target_code_flash_sector_radar_place")
            )
            sector_specs = [(f"sec_0x{addr:06X}", addr, sz) for addr, sz in prof["swap_affected_sectors"]]
            sec_reads = link.xcp_read_fast_regions(sector_specs, profile=prof, reporter=reporter)
            sector_map: dict[int, bytearray] = {}
            orig_sectors = {}
            for (addr, sz), (_, sec_data, _, _) in zip(prof["swap_affected_sectors"], sec_reads):
                link.verify_region_checksum(addr, sec_data)
                orig_sectors[addr] = bytes(sec_data)
                sector_map[addr] = bytearray(sec_data)
                if session_dir is not None:
                    bkp_dir = Path(session_dir)
                    bkp_dir.mkdir(parents=True, exist_ok=True)
                    (bkp_dir / f"backup_sector_0x{addr:06X}.bin").write_bytes(sec_data)

            def _read_sector_bytes(address: int, length: int) -> bytes:
                for sec_addr, sec_buf in sector_map.items():
                    if sec_addr <= address and address + length <= sec_addr + len(sec_buf):
                        rel_off = address - sec_addr
                        return bytes(sec_buf[rel_off:rel_off + length])
                raise RuntimeError(f"SWaP patch address 0x{address:08X} does not lie in affected sectors")

            def _write_sector_bytes(address: int, payload: bytes) -> None:
                for sec_addr, sec_buf in sector_map.items():
                    if sec_addr <= address and address + len(payload) <= sec_addr + len(sec_buf):
                        rel_off = address - sec_addr
                        sec_buf[rel_off:rel_off + len(payload)] = payload
                        return
                raise RuntimeError(f"SWaP patch address 0x{address:08X} does not lie in affected sectors")

            patch_manifest = mrr_apply_swap_sites(
                prof,
                _read_sector_bytes,
                _write_sector_bytes,
                restore_stock=restore_stock,
                package_index=package_index,
                groups=groups,
            )
            sectors = [(addr, bytes(buf)) for addr, buf in sector_map.items()]

        reporter.step(
            3,
            5,
            tr("can.mrr.flashing_modified_code_flash_sector_via_xcp"),
        )
        flash_result = link.xcp_flash_write_sectors(
            sectors,
            driver_image=drv_bytes,
            profile=prof,
            skip_unchanged=not force,
            backup_dir=Path(session_dir) if session_dir is not None else None,
            pre_read_sectors=orig_sectors,
            reporter=reporter,
        )

        reporter.step(
            4,
            5,
            tr("can.mrr.clearing_dtcs_uds_14_ff_ff_ff"),
        )
        with contextlib.suppress(Exception):
            link.request_uds(b"\x10\x03", 0x50, timeout=1.2)
            link.request_uds(b"\x14\xFF\xFF\xFF", 0x54, timeout=2.0)

        reporter.step(
            5,
            5,
            tr("can.mrr.cold_reset_radar_uds_11_02_verifying_2"),
        )
        reset_ok = _reset_and_wait_mrr(link, reset_subfn=0x02)
        if not reset_ok:
            raise RuntimeError(
                tr("can.mrr.code_flash_sector_was_programmed_verified_but")
            )
        with contextlib.suppress(Exception):
            link.request_uds(b"\x10\x03", 0x50, timeout=1.2)
            link.request_uds(b"\x14\xFF\xFF\xFF", 0x54, timeout=2.0)

        target_state = "stock" if restore_stock else "swap_activated"
        total_pts = len(patch_manifest.get("patches", []))
        cflash_swap_after: dict[str, Any] = {
            "unit": prof["unit"],
            "sw": prof["sw"],
            "verified": True,
            "generation": gen,
            "swap_patch_state": target_state,
            "stock_points": total_pts if restore_stock else 0,
            "patched_points": 0 if restore_stock else total_pts,
            "total_points": total_pts,
            "package_index": patch_manifest.get("package_index"),
            "feature_level": patch_manifest.get("feature_level"),
            "groups": patch_manifest.get("groups"),
            "coding_byte12_13_hex": patch_manifest.get("coding_byte12_13_hex"),
            "active_fsids": patch_manifest.get("active_fsids", []),
            "points": [
                {
                    "name": rec["name"],
                    "physical_address": rec["physical_address"],
                    "actual_hex": rec["after"],
                    "state": target_state,
                }
                for rec in patch_manifest.get("patches", [])
            ],
        }
        if gen == 1 and not restore_stock and package_index in MRR_GEN1_SWAP_PACKAGES:
            pkg_meta = MRR_GEN1_SWAP_PACKAGES[package_index]
            cflash_swap_after["package_title_ru"] = pkg_meta["title_ru"]
            cflash_swap_after["package_title_en"] = pkg_meta["title_en"]
        elif gen == 2 and not restore_stock:
            g_tuple = (int(groups[0]), int(groups[1]), int(groups[2]), int(groups[3]))
            cflash_swap_after["group_details"] = mrr_describe_gen2_swap_groups(g_tuple)["group_details"]

        status_after = link.read_status_dids()
        swap_uds_after: dict[str, Any] | None = None
        with contextlib.suppress(Exception):
            coding_raw = bytes.fromhex(str(passport["coding"])) if passport.get("coding") else None
            swap_uds_after = link.read_swap_status_uds(
                include_metadata=True,
                coding_raw=coding_raw,
                generation=gen,
            )
        dtcs_after: list[dict[str, Any]] | None = None
        with contextlib.suppress(Exception):
            dtcs_after = link.read_dtcs()
        if not restore_stock:
            _warn_if_mrr_bench_dataset_mismatch(dtcs_after, reporter)
        return {
            "ecu": "13_MRR",
            "ecu_kind": "mrr",
            "profile": prof["sw"],
            "unit": prof["unit"],
            "generation": gen,
            "mode": "restore_swap_stock" if restore_stock else "apply_swap_activate",
            "via_gateway": via_gateway,
            "gateway_bridged": bridged,
            "reset_confirmed": reset_ok,
            "swap_patch_state": target_state,
            "cflash_swap": cflash_swap_after,
            "swap_uds": swap_uds_after,
            "patch_manifest": patch_manifest,
            "flash_result": flash_result,
            "status_before": status_before,
            "status_after": status_after,
            "dtcs": dtcs_after,
            "session_dir": str(session_dir) if session_dir is not None else None,
        }


def can_mrr_activate_swap(
    port: str,
    *,
    package_index: int = 6,
    groups: tuple[int, int, int, int] = (8, 3, 4, 7),
    app_image: bytes | Path | None = None,
    driver_image: bytes | Path | None = None,
    force: bool = False,
    interface: str = "slcan",
    bus: Any | None = None,
    via_gateway: bool = False,
    gateway_bridge: bool = False,
    gateway_channel: int = 2,
    sw_profile: str | None = None,
    session_dir: Path | None = None,
    log_path: Path | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Activate SWaP / FSC feature package (Gen 1) or 4-group set (Gen 2) directly in Code Flash on a live 13 ACC Radar."""
    return _flash_mrr_swap_mode(
        port,
        restore_stock=False,
        package_index=package_index,
        groups=groups,
        app_image=app_image,
        driver_image=driver_image,
        force=force,
        interface=interface,
        bus=bus,
        via_gateway=via_gateway,
        gateway_bridge=gateway_bridge,
        gateway_channel=gateway_channel,
        sw_profile=sw_profile,
        session_dir=session_dir,
        log_path=log_path,
        reporter=reporter,
    )


def can_mrr_restore_swap_stock(
    port: str,
    *,
    app_image: bytes | Path | None = None,
    driver_image: bytes | Path | None = None,
    force: bool = False,
    interface: str = "slcan",
    bus: Any | None = None,
    via_gateway: bool = False,
    gateway_bridge: bool = False,
    gateway_channel: int = 2,
    sw_profile: str | None = None,
    session_dir: Path | None = None,
    log_path: Path | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Restore stock SWaP / FSC evaluation logic in Code Flash on a live 13 ACC Radar."""
    return _flash_mrr_swap_mode(
        port,
        restore_stock=True,
        app_image=app_image,
        driver_image=driver_image,
        force=force,
        interface=interface,
        bus=bus,
        via_gateway=via_gateway,
        gateway_bridge=gateway_bridge,
        gateway_channel=gateway_channel,
        sw_profile=sw_profile,
        session_dir=session_dir,
        log_path=log_path,
        reporter=reporter,
    )


def _mrr_parse_download_max_block(resp: bytes) -> int:
    if len(resp) < 3 or resp[0] != 0x74:
        raise UnexpectedUdsResponse(f"Unexpected RequestDownload response: {resp.hex()}")
    lfid = resp[1]
    if lfid & 0x0F:
        raise UnexpectedUdsResponse(f"Invalid RequestDownload lengthFormatIdentifier: {resp.hex()}")
    n_bytes = lfid >> 4
    if not (1 <= n_bytes <= 4) or len(resp) != 2 + n_bytes:
        raise UnexpectedUdsResponse(f"Invalid maxNumberOfBlockLength encoding: {resp.hex()}")
    max_len = int.from_bytes(resp[2:], "big")
    if max_len < 3:
        raise UnexpectedUdsResponse(f"Advertised TransferData block length too small: {max_len}")
    return max_len


def _mrr_require_routine_ok(resp: bytes, routine_id: int, label: str) -> None:
    expected_prefix = bytes([0x71, 0x01, (routine_id >> 8) & 0xFF, routine_id & 0xFF])
    if len(resp) < 5 or not resp.startswith(expected_prefix):
        raise UnexpectedUdsResponse(f"{label}: unexpected RoutineControl response {resp.hex()}")
    if resp[4] != 0x00:
        raise RuntimeError(
            tr(
                "can.mrr.label_fblv_bootloader_returned_failure_code_0x",
                label=label,
                resp=f'{resp[4]:02X}',
                resp_2=resp.hex(),
            )
        )


def _mrr_upload_fblv_block(
    link: MrrCanLink,
    block: MrrFrfBlock,
    *,
    reporter: OperationReporter = NULL_REPORTER,
    progress_label: str = "",
) -> dict[str, Any]:
    req_dl = bytes([0x34, block.data_format & 0xFF, 0x41, block.block_id & 0xFF]) + block.uncompressed_size.to_bytes(4, "big")
    dl_resp = link.request_uds(req_dl, 0x74, timeout=10.0)
    advertised = _mrr_parse_download_max_block(dl_resp)
    eff_max = min(advertised, 0xFFF)
    payload_sz = eff_max - 2
    stream = block.stream
    total_len = len(stream)
    total_blocks = (total_len + payload_sz - 1) // payload_sz
    started = time.monotonic()

    sent = 0
    for idx, off in enumerate(range(0, total_len, payload_sz)):
        seq = (idx + 1) & 0xFF
        chunk = stream[off : off + payload_sz]
        resp = link.request_uds(bytes([0x36, seq]) + chunk, 0x76, timeout=30.0)
        if len(resp) < 2 or resp[1] != seq:
            raise UnexpectedUdsResponse(f"Unexpected TransferData response for seq 0x{seq:02X}: {resp.hex()}")
        sent += len(chunk)
        if idx == 0 or (idx + 1) % 4 == 0 or (idx + 1) == total_blocks:
            reporter.progress(
                sent,
                total_len,
                unit="B",
                detail=f"{progress_label} ({idx + 1}/{total_blocks})" if progress_label else f"{idx + 1}/{total_blocks}",
            )

    link.request_uds(b"\x37", 0x77, timeout=30.0)
    elapsed = max(0.001, time.monotonic() - started)
    return {
        "name": block.name,
        "block_id": f"0x{block.block_id:02X}",
        "data_format": f"0x{block.data_format:02X}",
        "request_download_response": dl_resp.hex(),
        "advertised_max_block_length": advertised,
        "transfer_payload_per_block": payload_sz,
        "transfer_blocks": total_blocks,
        "stream_bytes": total_len,
        "elapsed_sec": round(elapsed, 3),
        "bytes_per_sec": round(total_len / elapsed),
    }


def _warn_if_mrr_bench_dataset_mismatch(
    dtcs: list[dict[str, Any]] | None,
    reporter: OperationReporter,
) -> None:
    """Explain why active DTC 0x201000 (B201200 DATASET_MISMATCH) unmasks on bench once Dem inhibition clears (#237)."""
    if not dtcs:
        return
    if not any(d.get("code_int") == 0x201000 and d.get("active") for d in dtcs):
        return
    reporter.warning(
        tr("can.mrr.note_dtc_b201200_0x201000_implausible_data_set")
    )


def _enter_mrr_fblv_recovery_session(
    link: MrrCanLink,
    *,
    has_app_passport: bool = False,
    timeout: float = 30.0,
    reporter: OperationReporter = NULL_REPORTER,
) -> bytes:
    """Enter FBLv Programming Session (`10 02`) in recovery mode, catching short cold-boot / boot-loop windows.

    When an application sector (e.g. `0x140000`) was partially erased while the application validity marker remained
    intact, `MPC5674K/5675K` `FBLv` may jump to the broken application after a brief startup window and watchdog-reset
    in a loop. Rapidly polling `0x757: 02 10 02` (~15 ms interval) catches `FBLv` on power-on or the next reset cycle,
    handles `7F 10 78` pending responses, and drains any duplicate `50 02` before `27 11/12`.
    """
    link._fblv_recovery_uds_rx_count = 0
    if has_app_passport:
        with contextlib.suppress(*TRANSPORT_ERRORS, UdsNegativeResponse, UnexpectedUdsResponse):
            link.request_uds(b"\x10\x03", 0x50, timeout=2.0)
            link._fblv_recovery_uds_rx_count += 1
        resp = link.request_uds(b"\x10\x02", 0x50, timeout=timeout)
        link._fblv_recovery_uds_rx_count += 1
        return resp

    fake_bus = link._is_fake_bus()
    eff_timeout = min(timeout, 2.0) if fake_bus else timeout
    via_native_gw = bool(link.via_gateway and not link.via_bridge)
    if via_native_gw and not fake_bus:
        reporter.warning(
            tr("can.mrr.fblv_recovery_mode_running_through_native_j533")
        )
    reporter.info(
        tr("can.mrr.waiting_fblv_bootloader_polling_uds_10_02")
    )
    deadline = time.monotonic() + eff_timeout
    use_hw_uds = bool(link._should_use_hw_uds() or getattr(link, "_hw_uds", False))

    if use_hw_uds:
        while time.monotonic() < deadline:
            reporter.check_cancelled()
            if getattr(link.bus, "spent", False):
                raise TimeoutError("CAN adapter link lost while waiting for FBLv bootloader (10 02)")
            try:
                resp = link.request_uds(b"\x10\x02", 0x50, timeout=0.6)
                link._fblv_recovery_uds_rx_count += 1
                return resp
            except UdsNegativeResponse as exc:
                link._fblv_recovery_uds_rx_count += 1
                if exc.nrc in (0x22, 0x7E, 0x33):
                    with contextlib.suppress(*TRANSPORT_ERRORS, UdsNegativeResponse, UnexpectedUdsResponse):
                        link.request_uds(b"\x10\x03", 0x50, timeout=1.5)
                    return link.request_uds(b"\x10\x02", 0x50, timeout=min(10.0, max(1.0, deadline - time.monotonic())))
                time.sleep(0.05)
            except UnexpectedUdsResponse:
                link._fblv_recovery_uds_rx_count += 1
                time.sleep(0.01 if fake_bus else 0.05)
            except TRANSPORT_ERRORS:
                time.sleep(0.01 if fake_bus else 0.05)
        raise TimeoutError(
            tr("can.mrr.13_acc_radar_fblv_bootloader_did_not_2")
        )

    poll_interval = 0.005 if fake_bus else (0.035 if via_native_gw else 0.015)
    link.drain_rx(max_frames=64, quick=True)
    while time.monotonic() < deadline:
        reporter.check_cancelled()
        if getattr(link.bus, "spent", False):
            raise TimeoutError("CAN adapter link lost while waiting for FBLv bootloader (10 02)")
        link.send_frame(link.UDS_TX_ID, b"\x02\x10\x02", pad=0x55)
        step_end = min(deadline, time.monotonic() + poll_interval)
        while time.monotonic() < step_end:
            rem = max(0.001, step_end - time.monotonic())
            msg = link._recv_matching({link.UDS_RX_ID}, rem)
            if msg is None:
                break
            link._fblv_recovery_uds_rx_count += 1
            raw = bytes(msg.data)
            if len(raw) < 3 or (raw[0] & 0xF0) != 0x00:
                continue
            sf_len = raw[0] & 0x0F
            pdu = raw[1 : 1 + sf_len] if 2 <= sf_len <= len(raw) - 1 else raw[1:]
            if len(pdu) >= 2 and pdu[0] == 0x50 and pdu[1] == 0x02:
                if not fake_bus:
                    time.sleep(0.05)
                link.drain_rx(max_frames=64, quick=True)
                return pdu
            if len(pdu) >= 3 and pdu[0] == 0x7F and pdu[1] == 0x10:
                nrc = pdu[2]
                if nrc == 0x78:
                    # FBLv acknowledged 10 02 with responsePending — wait for final 50 02 without sending more 10 02
                    pend_deadline = time.monotonic() + P2_STAR_WAIT
                    while time.monotonic() < pend_deadline:
                        reporter.check_cancelled()
                        p_msg = link._recv_matching({link.UDS_RX_ID}, max(0.01, min(0.5, pend_deadline - time.monotonic())))
                        if p_msg is None:
                            continue
                        p_raw = bytes(p_msg.data)
                        if len(p_raw) < 3 or (p_raw[0] & 0xF0) != 0x00:
                            continue
                        p_len = p_raw[0] & 0x0F
                        p_pdu = p_raw[1 : 1 + p_len] if 2 <= p_len <= len(p_raw) - 1 else p_raw[1:]
                        if len(p_pdu) >= 2 and p_pdu[0] == 0x50 and p_pdu[1] == 0x02:
                            if not fake_bus:
                                time.sleep(0.05)
                            link.drain_rx(max_frames=64, quick=True)
                            return p_pdu
                        if len(p_pdu) >= 3 and p_pdu[0] == 0x7F and p_pdu[1] == 0x10 and p_pdu[2] == 0x78:
                            pend_deadline = time.monotonic() + P2_STAR_WAIT
                            continue
                    raise TimeoutError("Timed out waiting for FBLv 50 02 after 7F 10 78 responsePending")
                if nrc in (0x22, 0x7E, 0x33):
                    link.drain_rx(max_frames=32, quick=True)
                    with contextlib.suppress(*TRANSPORT_ERRORS, UdsNegativeResponse, UnexpectedUdsResponse):
                        link.request_uds(b"\x10\x03", 0x50, timeout=2.0)
                    return link.request_uds(b"\x10\x02", 0x50, timeout=min(30.0, max(2.0, deadline - time.monotonic())))
    raise TimeoutError(
        tr("can.mrr.13_acc_radar_fblv_bootloader_did_not")
    )


@contextlib.contextmanager
def _stil_uds_context(link: MrrCanLink) -> Iterator[None]:
    """Temporarily route `J533CanLink` ISO-TP framing onto Bosch STIL 5.6 (`0x7E0 -> 0x7E8`)."""
    prev_tx = link.UDS_TX_ID
    prev_rx = link.UDS_RX_ID
    link.UDS_TX_ID = MRR_STIL_TX_ID
    link.UDS_RX_ID = MRR_STIL_RX_ID
    try:
        yield
    finally:
        link.UDS_TX_ID = prev_tx
        link.UDS_RX_ID = prev_rx


def _compute_gs_usb_bittiming(
    cap: Any,
    target_bitrate: int,
    *,
    sample_point: float = 0.875,
) -> tuple[tuple[int, int, int, int, int], float]:
    """Compute `(prop_seg, phase_seg1, phase_seg2, sjw, brp)` and actual bit/s for a `gs_usb` device."""
    fclk = int(cap.fclk_can)
    tseg1_min = max(2, int(cap.tseg1_min))
    tseg1_max = int(cap.tseg1_max)
    tseg2_min = max(1, int(cap.tseg2_min))
    tseg2_max = int(cap.tseg2_max)
    brp_min = max(1, int(cap.brp_min))
    brp_max = int(cap.brp_max)
    brp_inc = max(1, int(getattr(cap, "brp_inc", 1) or 1))

    best: tuple[tuple[float, float, int], tuple[int, int, int, int, int], float] | None = None
    for tq in range(1 + tseg1_min + tseg2_min, 1 + tseg1_max + tseg2_max + 1):
        raw_brp = round(fclk / (float(target_bitrate) * tq))
        if brp_inc > 1:
            raw_brp = brp_min + round((raw_brp - brp_min) / brp_inc) * brp_inc
        if not (brp_min <= raw_brp <= brp_max):
            continue
        tseg1 = max(tseg1_min, min(tseg1_max, round(tq * sample_point) - 1))
        tseg2 = tq - 1 - tseg1
        if not (tseg2_min <= tseg2 <= tseg2_max):
            tseg2 = max(tseg2_min, min(tseg2_max, tseg2))
            tseg1 = tq - 1 - tseg2
            if not (tseg1_min <= tseg1 <= tseg1_max):
                continue
        actual = fclk / float(raw_brp * (1 + tseg1 + tseg2))
        actual_sp = (1 + tseg1) / float(1 + tseg1 + tseg2)
        err = (abs(actual - target_bitrate) / float(target_bitrate), abs(actual_sp - sample_point), raw_brp)
        if best is None or err < best[0]:
            best = (err, (1, tseg1 - 1, tseg2, 1, raw_brp), actual)
    if best is None:
        raise RuntimeError(f"gs_usb clock {fclk} Hz cannot synthesize target bitrate {target_bitrate} bit/s")
    return best[1], best[2]


def _supports_gs_usb_stil_wake(link: MrrCanLink) -> bool:
    gs_dev = getattr(link.bus, "gs_usb", None)
    return gs_dev is not None and getattr(gs_dev, "device_capability", None) is not None


def _gs_usb_reconfigure_bitrate(bus: Any, timing: tuple[int, int, int, int, int]) -> None:
    """Switch an active `GsUsbBus` bit timing in <2 ms without triggering a USB bus re-enumeration."""
    gs_dev = bus.gs_usb
    gs_dev.stop()
    gs_dev.set_timing(*timing)
    restart_fast = getattr(gs_dev, "restart_fast", None)
    if callable(restart_fast):
        restart_fast()
        return
    raw_usb = getattr(gs_dev, "gs_usb", None)
    if raw_usb is not None and callable(getattr(raw_usb, "ctrl_transfer", None)):
        flags = int(getattr(gs_dev, "device_flags", 0))
        raw_usb.ctrl_transfer(0x41, 2, 0, 0, struct.pack("<II", 1, flags))
    else:
        gs_dev.start()


def _probe_stil_10_84(link: MrrCanLink, *, wait_sec: float = 0.045) -> bool:
    """Send one `0x7E0: 02 10 84` Single Frame at 500 kbit/s and return True if `0x7E8` answers `50 84`."""
    link.send_frame(MRR_STIL_TX_ID, bytes((0x02, 0x10, MRR_STIL_SESSION_SUBFN)), pad=0x00)
    deadline = time.monotonic() + max(0.005, wait_sec)
    while time.monotonic() < deadline:
        rem = max(0.001, deadline - time.monotonic())
        msg = link._recv_matching({MRR_STIL_RX_ID}, rem)
        if msg is None:
            break
        raw = bytes(msg.data)
        if len(raw) >= 3 and (raw[0] & 0xF0) == 0x00:
            sf_len = raw[0] & 0x0F
            pdu = raw[1 : 1 + sf_len] if 2 <= sf_len <= len(raw) - 1 else raw[1:]
            if len(pdu) >= 2 and pdu[0] == 0x50 and pdu[1] == MRR_STIL_SESSION_SUBFN:
                return True
    return False


def _probe_fblv_10_02_once(link: MrrCanLink, *, wait_sec: float = 0.05) -> str | None:
    """Quick single-shot probe on `0x757 -> 0x7C1`: returns `'fblv'`, `'app'`, or `None`."""
    link.send_frame(link.UDS_TX_ID, b"\x02\x10\x02", pad=0x55)
    deadline = time.monotonic() + max(0.005, wait_sec)
    while time.monotonic() < deadline:
        rem = max(0.001, deadline - time.monotonic())
        msg = link._recv_matching({link.UDS_RX_ID}, rem)
        if msg is None:
            break
        raw = bytes(msg.data)
        if len(raw) < 3 or (raw[0] & 0xF0) != 0x00:
            continue
        sf_len = raw[0] & 0x0F
        pdu = raw[1 : 1 + sf_len] if 2 <= sf_len <= len(raw) - 1 else raw[1:]
        if len(pdu) >= 2 and pdu[0] == 0x50 and pdu[1] == 0x02:
            return "fblv"
        if len(pdu) >= 3 and pdu[0] == 0x7F and pdu[1] == 0x10:
            if pdu[2] == 0x78:
                pend_end = time.monotonic() + P2_STAR_WAIT
                while time.monotonic() < pend_end:
                    p_msg = link._recv_matching({link.UDS_RX_ID}, max(0.01, min(0.5, pend_end - time.monotonic())))
                    if p_msg is None:
                        continue
                    p_raw = bytes(p_msg.data)
                    if len(p_raw) >= 3 and (p_raw[0] & 0xF0) == 0x00:
                        p_len = p_raw[0] & 0x0F
                        p_pdu = p_raw[1 : 1 + p_len] if 2 <= p_len <= len(p_raw) - 1 else p_raw[1:]
                        if len(p_pdu) >= 2 and p_pdu[0] == 0x50 and p_pdu[1] == 0x02:
                            return "fblv"
                return None
            if pdu[2] in (0x22, 0x7E, 0x33):
                return "app"
    return None


def _enter_mrr_fblv_via_stil_on_link(
    link: MrrCanLink,
    *,
    part_number: str | None = None,
    timeout: float = 35.0,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Wake Bosch STIL 5.6 (1.475 ms pulse @ 3,390 bit/s), unlock VESPASIA LFSR, and jump into VAG FBLv (3Q/5Q only)."""
    if not mrr_is_stil_supported_part(part_number, allow_unknown=True):
        raise RuntimeError(tr("can.mrr.stil_only_3q_5q", part_number=part_number or "unknown"))
    if link.via_gateway:
        raise RuntimeError(tr("can.mrr.stil_requires_direct_bench"))

    fake_bus = link._is_fake_bus()
    probe_wait = 0.01 if fake_bus else 0.045
    link.drain_rx(max_frames=64, quick=True)

    # 1. Non-disruptive pre-probes at 500 kbit/s: already in STIL 5.6 (0x7E8) or already in VAG FBLv (0x7C1)?
    stil_awake = _probe_stil_10_84(link, wait_sec=probe_wait)
    wake_method = "already_in_stil"
    wake_bitrate_hz: float | None = None

    if not stil_awake:
        fblv_state = _probe_fblv_10_02_once(link, wait_sec=probe_wait)
        if fblv_state == "fblv":
            link.drain_rx(max_frames=64, quick=True)
            reporter.info(tr("can.mrr.stil_already_in_fblv"))
            return {
                "already_in_fblv": True,
                "wake_method": "already_in_fblv",
                "fblv_session_entered": True,
            }
        if fblv_state == "app":
            link.drain_rx(max_frames=32, quick=True)
            with contextlib.suppress(*TRANSPORT_ERRORS, UdsNegativeResponse, UnexpectedUdsResponse):
                link.request_uds(b"\x10\x03", 0x50, timeout=2.0)
            link.request_uds(b"\x10\x02", 0x50, timeout=10.0)
            reporter.info(tr("can.mrr.stil_already_in_fblv"))
            return {
                "already_in_fblv": True,
                "wake_method": "from_application",
                "fblv_session_entered": True,
            }

        # 2. Cold-boot 1.475 ms dominant pulse loop via gs_usb custom BRP (3,390 bit/s <-> 500 kbit/s)
        if not _supports_gs_usb_stil_wake(link):
            raise RuntimeError(tr("can.mrr.stil_requires_gs_usb", interface=link.interface))

        cap = link.bus.gs_usb.device_capability
        timing_low, actual_low_bps = _compute_gs_usb_bittiming(cap, MRR_STIL_WAKE_BITRATE)
        if not (MRR_STIL_WAKE_MIN_BITRATE <= actual_low_bps <= MRR_STIL_WAKE_MAX_BITRATE):
            raise RuntimeError(tr("can.mrr.stil_requires_gs_usb", interface=link.interface))
        timing_500k, _ = _compute_gs_usb_bittiming(cap, 500_000)
        wake_bitrate_hz = round(actual_low_bps, 2)

        eff_timeout = min(timeout, 1.5) if fake_bus else max(5.0, float(timeout))
        pulse_hold = 0.02 if fake_bus else 0.32
        reporter.info(tr("can.mrr.stil_sending_wake_pulse", bitrate=int(round(actual_low_bps))))

        deadline = time.monotonic() + eff_timeout
        wake_msg = can.Message(arbitration_id=0x000, is_extended_id=False, dlc=8, data=bytes(8))
        while time.monotonic() < deadline and not stil_awake:
            reporter.check_cancelled()
            try:
                _gs_usb_reconfigure_bitrate(link.bus, timing_low)
                link.bus.send(wake_msg, timeout=FRAME_SEND_TIMEOUT)
                hold_end = min(deadline, time.monotonic() + pulse_hold)
                while time.monotonic() < hold_end:
                    reporter.check_cancelled()
                    time.sleep(min(0.04, max(0.002, hold_end - time.monotonic())))
            finally:
                _gs_usb_reconfigure_bitrate(link.bus, timing_500k)
            link.drain_rx(max_frames=128, quick=True)
            for _ in range(2):
                if _probe_stil_10_84(link, wait_sec=0.01 if fake_bus else 0.04):
                    stil_awake = True
                    wake_method = "gs_usb_cold_pulse"
                    break

        if not stil_awake:
            raise TimeoutError(tr("can.mrr.stil_wake_timeout", timeout=int(round(eff_timeout))))

    # 3. Unlock STIL 5.6 (27 79/7A VESPASIA LFSR), upload 56 B PowerPC VLE jump stub (80 01), execute (80 04)
    link.drain_rx(max_frames=64, quick=True)
    with _stil_uds_context(link), link.no_link_recycle():
        seed_req = bytes((0x27, MRR_STIL_SA_SEED_SUBFN, 0x01)) + MRR_STIL_MAGIC_PASS
        seed_resp = link.request_uds(seed_req, 0x67, timeout=2.5, resend=False)
        if len(seed_resp) != 6 or seed_resp[1] != MRR_STIL_SA_SEED_SUBFN:
            raise UnexpectedUdsResponse(f"Unexpected Bosch STIL 5.6 seed response: {seed_resp.hex()}")
        seed = int.from_bytes(seed_resp[2:6], "big")
        if seed != 0:
            key = mrr_stil_compute_key(seed, 0x01)
            key_req = bytes((0x27, MRR_STIL_SA_KEY_SUBFN)) + key.to_bytes(4, "big")
            link.request_uds(key_req, 0x67, timeout=2.5, resend=False)

        stub = mrr_build_stil_jump_fblv_stub()
        dl_req = mrr_build_stil_download_init_request(stub, module_id=0x01, target_addr=0x00000000)
        dl_resp = link.request_uds(dl_req, 0xC0, timeout=3.0, resend=False)
        if len(dl_resp) < 7 or dl_resp[1] != 0x01 or dl_resp[2] != 0x01:
            raise UnexpectedUdsResponse(f"Unexpected Bosch STIL 5.6 80 01 download response: {dl_resp.hex()}")
        sram_addr = int.from_bytes(dl_resp[3:7], "big")

        reporter.info(
            tr(
                "can.mrr.stil_unlocked_jumping_fblv",
                seed=f"0x{seed:08X}",
                sram_addr=f"0x{sram_addr:08X}",
            )
        )
        link.send_frame(MRR_STIL_TX_ID, b"\x07\x80\x04\x01\x00\x00\x00\x00", pad=0x00)
        reply_msg = link._recv_matching({MRR_STIL_RX_ID}, 0.01 if fake_bus else 0.06)
        if reply_msg is not None:
            r_raw = bytes(reply_msg.data)
            if len(r_raw) >= 4 and (r_raw[0] & 0xF0) == 0x00:
                r_len = r_raw[0] & 0x0F
                r_pdu = r_raw[1 : 1 + r_len] if 1 <= r_len <= len(r_raw) - 1 else r_raw[1:]
                if len(r_pdu) >= 3 and r_pdu[0] == 0x7F and r_pdu[1] == 0x80:
                    raise UdsNegativeResponse(0x80, r_pdu[2])
                if len(r_pdu) >= 2 and r_pdu[0] == 0xC0 and r_pdu[1] == 0x04:
                    raise RuntimeError(tr("can.mrr.stil_fblv_sector_missing"))
            elif len(r_raw) >= 4 and (r_raw[0] & 0xF0) == 0x10 and r_raw[2] == 0xC0 and r_raw[3] == 0x04:
                raise RuntimeError(tr("can.mrr.stil_fblv_sector_missing"))

    # 4. Catch VAG FBLv on 0x757 -> 0x7C1 in Programming Session (10 02)
    if not fake_bus:
        time.sleep(0.03)
    _enter_mrr_fblv_recovery_session(
        link,
        has_app_passport=False,
        timeout=5.0,
        reporter=reporter,
    )
    reporter.info(tr("can.mrr.stil_fblv_ready"))
    return {
        "already_in_fblv": False,
        "wake_method": wake_method,
        "wake_bitrate_hz": wake_bitrate_hz,
        "stil_seed": f"0x{seed:08X}",
        "sram_stub_addr": f"0x{sram_addr:08X}",
        "fblv_session_entered": True,
    }


def can_mrr_stil_jump_fblv(
    port: str,
    *,
    part_number: str | None = None,
    timeout: float = 35.0,
    interface: str = "gs_usb",
    bus: Any | None = None,
    via_gateway: bool = False,
    sw_profile: str | None = None,
    session_dir: Path | None = None,
    log_path: Path | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Cold-boot a bricked 3Q0 / 3QF / 5Q0 / 5QF radar into Bosch STIL 5.6 and jump into VAG FBLv (`0x757 -> 0x7C1`)."""
    if not mrr_is_stil_supported_part(part_number, allow_unknown=True):
        raise RuntimeError(tr("can.mrr.stil_only_3q_5q", part_number=part_number or "unknown"))
    if via_gateway:
        raise RuntimeError(tr("can.mrr.stil_requires_direct_bench"))

    if session_dir is not None:
        session_dir.mkdir(parents=True, exist_ok=True)
        if log_path is None:
            log_path = session_dir / "can.jsonl"

    result: dict[str, Any] = {
        "ecu": "13_MRR",
        "ecu_kind": "mrr",
        "mode": "stil_jump_fblv",
        "part_number": part_number,
        "interface": interface,
        "complete": False,
        "session_dir": str(session_dir) if session_dir is not None else None,
    }
    try:
        with _managed_mrr_session(
            port,
            interface=interface,
            log_path=log_path,
            bus=bus,
            via_gateway=False,
            gateway_bridge=False,
            needs_raw_extended_can=False,
            sw_profile=sw_profile,
            reporter=reporter,
        ) as (link, _bridged):
            reporter.step(1, 1, tr("can.mrr.stil_sending_wake_pulse", bitrate=MRR_STIL_WAKE_BITRATE))
            stil_info = _enter_mrr_fblv_via_stil_on_link(
                link,
                part_number=part_number,
                timeout=timeout,
                reporter=reporter,
            )
            result["stil_recovery"] = stil_info
            result["complete"] = True
            reporter.success(tr("can.mrr.stil_fblv_ready"))
            return result
    except Exception as exc:
        result["error"] = str(exc)
        raise
    finally:
        if session_dir is not None:
            with contextlib.suppress(OSError):
                (session_dir / "mrr_stil_result.json").write_text(
                    json.dumps(result, ensure_ascii=False, indent=2) + "\n",
                    encoding="utf-8",
                )


def can_mrr_flash_frf(
    port: str,
    frf: MrrFrfImage | Path | bytes,
    *,
    allow_mismatch: bool = False,
    allow_unsigned: bool = False,
    recovery_mode: bool = False,
    stil_recovery: bool = False,
    clear_dtcs: bool = True,
    interface: str = "slcan",
    bus: Any | None = None,
    via_gateway: bool = False,
    sw_profile: str | None = None,
    session_dir: Path | None = None,
    log_path: Path | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Flash a factory-signed ODIS FRF / ODX-F container onto a 13 ACC Radar (3Q0 / 5Q0 / 3QF) over pure UDS 10 02.

    Works both on direct Extended CAN and through the J533 gateway UDS routing (no 29-bit XCP or RAM-bridge needed).
    Verifies RSA-1024 signatures, LZSS 0xA0 decompression, CRC-32, and MCU generation BEFORE erasing Code Flash.
    When `stil_recovery=True` (3Q/5Q direct bench via `gs_usb`), wakes Bosch STIL 5.6 and jumps into VAG FBLv first.
    """
    if isinstance(frf, MrrFrfImage):
        img = frf
    elif isinstance(frf, Path):
        img = mrr_read_frf(frf.read_bytes(), frf.name)
    elif isinstance(frf, (bytes, bytearray, memoryview)):
        img = mrr_read_frf(bytes(frf))
    else:
        raise TypeError(f"Unsupported frf input type: {type(frf).__name__}")

    if stil_recovery:
        if not mrr_is_stil_supported_part(img.part_number, allow_unknown=False):
            raise RuntimeError(tr("can.mrr.stil_only_3q_5q", part_number=img.part_number or "unknown"))
        if via_gateway:
            raise RuntimeError(tr("can.mrr.stil_requires_direct_bench"))
        recovery_mode = True

    if session_dir is not None:
        session_dir.mkdir(parents=True, exist_ok=True)
        if log_path is None:
            log_path = session_dir / "can.jsonl"

    result: dict[str, Any] = {
        "ecu": "13_MRR",
        "ecu_kind": "mrr",
        "mode": "flash_frf",
        "frf": img.summary(),
        "via_gateway": via_gateway,
        "recovery_mode": recovery_mode,
        "stil_recovery": stil_recovery,
        "allow_unsigned": allow_unsigned,
        "complete": False,
        "session_dir": str(session_dir) if session_dir is not None else None,
    }

    try:
        with _managed_mrr_session(
            port,
            interface=interface,
            log_path=log_path,
            bus=bus,
            via_gateway=via_gateway,
            gateway_bridge=False,
            needs_raw_extended_can=False,
            sw_profile=sw_profile,
            reporter=reporter,
        ) as (link, _bridged):
            # Step 1: Identify target & verify MCU / signature compatibility BEFORE touching flash
            reporter.step(
                1,
                6,
                tr(
                    "can.mrr.verifying_kind_compatibility_part_number_sw_version",
                    kind=img.kind,
                    part_number=img.part_number,
                    sw_version=img.sw_version,
                    mcu=img.mcu,
                ),
            )
            passport_before: dict[str, Any] = {}
            if not stil_recovery:
                try:
                    if recovery_mode:
                        # Fast read-only probe so a boot-looping / FBLv-stuck radar skips 10 s of DID timeouts
                        # without ever sending 10 01 (which could reset an ECU already locked in FBLv).
                        link.read_did(0xF187, timeout=0.5)
                    passport_before = link.read_passport()
                except Exception as exc:  # noqa: BLE001
                    if not recovery_mode:
                        raise RuntimeError(
                            tr("can.mrr.could_not_read_radar_passport_exc_if", exc=exc)
                        ) from exc
                    reporter.warning(
                        tr("can.mrr.application_passport_unavailable_exc_continuing", exc=exc)
                    )
            result["passport_before"] = passport_before

            hard_errs, soft_warns = mrr_frf_compatibility(
                img,
                passport_before,
                recovery_mode=recovery_mode,
                allow_unsigned=allow_unsigned,
            )
            result["compatibility"] = {"hard_errors": hard_errs, "warnings": soft_warns}
            if hard_errs:
                raise RuntimeError("; ".join(hard_errs))
            unsigned_warn_set = {
                tr("core.mrr.unsigned_driver_allowed_requires_fblv_patch"),
                tr("core.mrr.unsigned_app_allowed_requires_fblv_patch"),
            }
            mismatch_warns = [w for w in soft_warns if not (allow_unsigned and w in unsigned_warn_set)]
            if mismatch_warns and not allow_mismatch and not recovery_mode:
                raise RuntimeError(
                    tr("can.mrr.compatibility_warning_confirm_cross_flash")
                    + "; ".join(mismatch_warns)
                )
            for w in soft_warns:
                reporter.warning(w)

            in_programming_session = False
            flash_erased = False
            try:
                # Step 2: Enter Programming Session (10 02), unlock FBLv (27 11/12), write fingerprint (2E F1 5A)
                reporter.step(
                    2,
                    6,
                    tr("can.mrr.entering_fblv_programming_session_10_02_27"),
                )
                if stil_recovery:
                    result["stil_recovery_info"] = _enter_mrr_fblv_via_stil_on_link(
                        link,
                        part_number=img.part_number,
                        timeout=35.0,
                        reporter=reporter,
                    )
                elif recovery_mode:
                    auto_stil_eligible = (
                        not link.via_gateway
                        and _supports_gs_usb_stil_wake(link)
                        and mrr_is_stil_supported_part(img.part_number, allow_unknown=False)
                    )
                    initial_fblv_timeout = 5.0 if auto_stil_eligible else 30.0
                    link._fblv_recovery_uds_rx_count = 0
                    try:
                        _enter_mrr_fblv_recovery_session(
                            link,
                            has_app_passport=bool(passport_before),
                            timeout=initial_fblv_timeout,
                            reporter=reporter,
                        )
                    except TimeoutError:
                        # Check specifically for 0x7C1 (`UDS_RX_ID`) replies rather than `link.rx_frames`,
                        # because unrelated background CAN frames on the bench harness increment `rx_frames` (#415).
                        saw_uds_rx = int(getattr(link, "_fblv_recovery_uds_rx_count", 0)) > 0
                        if auto_stil_eligible and not saw_uds_rx:
                            reporter.warning(tr("can.mrr.stil_auto_fallback_notice"))
                            result["stil_recovery_info"] = _enter_mrr_fblv_via_stil_on_link(
                                link,
                                part_number=img.part_number,
                                timeout=35.0,
                                reporter=reporter,
                            )
                        elif auto_stil_eligible and saw_uds_rx:
                            _enter_mrr_fblv_recovery_session(
                                link,
                                has_app_passport=bool(passport_before),
                                timeout=25.0,
                                reporter=reporter,
                            )
                        else:
                            raise
                else:
                    link.request_uds(b"\x10\x03", 0x50, timeout=3.0)
                    link.request_uds(b"\x10\x02", 0x50, timeout=30.0)
                in_programming_session = True

                seed_resp = link.request_uds(b"\x27\x11", 0x67, timeout=5.0)
                if len(seed_resp) != 6 or seed_resp[1] != 0x11:
                    raise UnexpectedUdsResponse(f"Unexpected FBLv SecurityAccess seed response: {seed_resp.hex()}")
                seed = int.from_bytes(seed_resp[2:6], "big")
                if seed != 0:
                    key = mrr_fblv_compute_key(seed)
                    link.request_uds(b"\x27\x12" + key.to_bytes(4, "big"), 0x67, timeout=5.0)
                result["fblv_security_access"] = {"seed": f"0x{seed:08X}", "accepted": True}

                fp_resp = link.request_uds(b"\x2E\xF1\x5A" + bytes(9), 0x6E, timeout=5.0)
                if fp_resp != b"\x6E\xF1\x5A":
                    raise UnexpectedUdsResponse(f"Unexpected WriteFingerprint response: {fp_resp.hex()}")
                result["fingerprint_written"] = True

                # Step 3: Upload RAM Flash Driver DB_99ERASEROUTI & verify CheckMemory
                reporter.step(
                    3,
                    6,
                    tr("can.mrr.uploading_db_99eraserouti_flash_driver_into_sram"),
                )
                result["driver_upload"] = _mrr_upload_fblv_block(
                    link,
                    img.driver,
                    reporter=reporter,
                    progress_label="DB_99ERASEROUTI",
                )
                drv_sig_for_check = img.driver.signature
                if allow_unsigned and not img.app.rsa_valid and img.driver.rsa_valid and len(drv_sig_for_check) == 128:
                    # Probe FBLv RSA bypass BEFORE erasing Application Flash in Step 4: a patched FBLv returns 0
                    # immediately, whereas a stock FBLv rejects Step 3 CheckMemory without touching Code Flash.
                    drv_sig_for_check = bytes([drv_sig_for_check[0] ^ 0xFF]) + drv_sig_for_check[1:]
                drv_chk = link.request_uds(b"\x31\x01\x02\x02" + drv_sig_for_check, 0x71, timeout=60.0)
                _mrr_require_routine_ok(drv_chk, 0x0202, "DB_99ERASEROUTI CheckMemory")
                result["driver_check_memory_response"] = drv_chk.hex()

                # Step 4: Erase logical block 0x10 (Code Flash application)
                reporter.step(
                    4,
                    6,
                    tr("can.mrr.erasing_code_flash_application_31_01_ff"),
                )
                reporter.check_cancelled()
                with reporter.uninterruptible():
                    flash_erased = True
                    erase_resp = link.request_uds(b"\x31\x01\xFF\x00\x01\x10", 0x71, timeout=180.0)
                    _mrr_require_routine_ok(erase_resp, 0xFF00, "EraseMemory (block 0x10)")
                    result["erase_response"] = erase_resp.hex()

                    # Step 5: Stream DB_10FLASHDATA, verify RSA-1024 + CRC-32 & ProgrammingDependencies
                    reporter.step(
                        5,
                        6,
                        tr(
                            "can.mrr.programming_application_part_number_sw_version",
                            part_number=img.part_number,
                            sw_version=img.sw_version,
                            stream_count=len(img.app.stream) // 1024,
                            uncompressed_size=img.app.uncompressed_size // 1024,
                        ),
                    )
                    result["application_upload"] = _mrr_upload_fblv_block(
                        link,
                        img.app,
                        reporter=reporter,
                        progress_label=f"DB_10FLASHDATA ({img.sw_version})",
                    )

                    app_chk_req = b"\x31\x01\x02\x02" + img.app.signature + img.app.crc32.to_bytes(4, "big")
                    app_chk = link.request_uds(app_chk_req, 0x71, timeout=180.0)
                    result["application_check_memory_response"] = app_chk.hex()
                    _mrr_require_routine_ok(app_chk, 0x0202, "DB_10FLASHDATA CheckMemory (RSA-1024 + CRC-32)")
                    result["application_rsa_accepted"] = True

                    dep_resp = link.request_uds(b"\x31\x01\xFF\x01", 0x71, timeout=60.0)
                    _mrr_require_routine_ok(dep_resp, 0xFF01, "CheckProgrammingDependencies")
                    result["programming_dependencies_response"] = dep_resp.hex()

                    # Step 6: Hard Reset (11 01), wait for Application boot, clear DTCs & re-read passport/status
                    reporter.step(
                        6,
                        6,
                        tr("can.mrr.resetting_radar_11_01_verifying_application_boot"),
                    )
                    reset_resp_hex = ""
                    try:
                        r_resp = link.request_uds(b"\x11\x01", 0x51, timeout=5.0, resend=False)
                        reset_resp_hex = r_resp.hex()
                    except (*TRANSPORT_ERRORS, UnexpectedUdsResponse):
                        reset_resp_hex = "sent_no_reply"
                    in_programming_session = False
                    result["ecu_reset_response"] = reset_resp_hex
            finally:
                if in_programming_session and not flash_erased and not recovery_mode:
                    with contextlib.suppress(*TRANSPORT_ERRORS, UdsNegativeResponse, UnexpectedUdsResponse):
                        link.request_uds(b"\x11\x01", 0x51, timeout=3.0, resend=False)

            fake_bus = getattr(link.bus, "__class__", None).__module__.startswith("tests")
            if not fake_bus:
                time.sleep(1.5)
                link.drain_rx(max_frames=128, quick=True)
            booted = False
            deadline = time.monotonic() + (2.0 if fake_bus else 15.0)
            while time.monotonic() < deadline:
                try:
                    link.request_uds(b"\x10\x01", 0x50, timeout=0.8)
                    booted = True
                    break
                except (*TRANSPORT_ERRORS, UdsNegativeResponse, UnexpectedUdsResponse):
                    time.sleep(0.01 if fake_bus else 0.25)
            result["reset_confirmed"] = booted
            if not booted:
                raise RuntimeError(
                    tr("can.mrr.firmware_was_accepted_fblv_rsa_ok_but")
                )

            with contextlib.suppress(*TRANSPORT_ERRORS, UdsNegativeResponse, UnexpectedUdsResponse):
                sess = link.read_did(0xF186, timeout=1.0)
                if sess == b"\x02":
                    raise RuntimeError(
                        tr("can.mrr.after_reset_radar_stayed_fblv_bootloader_did")
                    )

            if clear_dtcs:
                with contextlib.suppress(Exception):
                    link.request_uds(b"\x10\x03", 0x50, timeout=1.5)
                    link.request_uds(b"\x14\xFF\xFF\xFF", 0x54, timeout=3.0)
                    link.request_uds(b"\x10\x01", 0x50, timeout=1.5)

            passport_after = link.read_passport()
            status_after = link.read_status_dids()
            swap_uds_after: dict[str, Any] | None = None
            with contextlib.suppress(Exception):
                coding_raw = bytes.fromhex(str(passport_after["coding"])) if passport_after.get("coding") else None
                swap_uds_after = link.read_swap_status_uds(
                    include_metadata=True,
                    coding_raw=coding_raw,
                    generation=img.generation,
                )
            dtcs_after: list[dict[str, Any]] | None = None
            with contextlib.suppress(Exception):
                dtcs_after = link.read_dtcs()

            result["passport_after"] = passport_after
            result["status_after"] = status_after
            result["swap_uds"] = swap_uds_after
            result["dtcs"] = dtcs_after
            result["complete"] = True

            old_sw = passport_before.get("sw_version") or "—"
            new_sw = passport_after.get("sw_version") or img.sw_version
            reporter.success(
                tr(
                    "can.mrr.kind_flashed_successfully_part_number_sw_old",
                    kind=img.kind,
                    part_number=passport_after.get('part_number') or img.part_number,
                    old_sw=old_sw,
                    new_sw=new_sw,
                )
            )
            return result
    except Exception as exc:
        result["error"] = str(exc)
        raise
    finally:
        if session_dir is not None:
            with contextlib.suppress(OSError):
                (session_dir / "mrr_frf_result.json").write_text(
                    json.dumps(result, ensure_ascii=False, indent=2) + "\n",
                    encoding="utf-8",
                )


def can_mrr_patch_fblv_rsa(
    port: str,
    *,
    restore_stock: bool = False,
    boot_image: bytes | Path | None = None,
    driver_image: bytes | Path | None = None,
    force: bool = False,
    interface: str = "slcan",
    bus: Any | None = None,
    via_gateway: bool = False,
    gateway_bridge: bool = False,
    gateway_channel: int = 2,
    sw_profile: str | None = None,
    session_dir: Path | None = None,
    log_path: Path | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Disable (or restore) the RSA-1024 signature check inside the live `FBLv` sector (0x00020000..0x0002FFFF)."""
    with _managed_mrr_session(
        port,
        interface=interface,
        log_path=log_path,
        bus=bus,
        via_gateway=via_gateway,
        gateway_bridge=gateway_bridge,
        gateway_channel=gateway_channel,
        needs_raw_extended_can=True,
        allow_native_gateway_fallback=False,
        idle_limit=MRR_BRIDGE_FLASH_IDLE_LIMIT,
        sw_profile=sw_profile,
        reporter=reporter,
    ) as (link, bridged):
        if via_gateway and not bridged:
            raise _err_mrr_flash_requires_fast_can()
        reporter.step(1, 5, tr("can.mrr.reading_13_acc_radar_passport_status"))
        passport = link.read_passport()
        sup = mrr_support_info(passport, sw_version=sw_profile or "")
        _require_bosch_mrr_platform(passport, sup)
        _require_matching_mrr_sw_profile(passport, sw_profile, force=force)
        prof = mrr_detect_profile(passport, sw_version=sw_profile or "")
        if not prof.get("verified") or not prof.get("flash_write_supported"):
            raise RuntimeError(
                tr("can.mrr.live_xcp_code_flash_swap_fsc_sector", sw=prof["sw"])
            )

        reporter.step(2, 5, tr("can.mrr.connecting_unlocking_xcp"))
        link.ensure_xcp_enabled(reporter=reporter)

        drv_bytes: bytes | None = None
        if isinstance(driver_image, (bytes, bytearray, memoryview)):
            drv_bytes = bytes(driver_image)
        elif isinstance(driver_image, Path):
            drv_bytes = driver_image.read_bytes()

        reporter.info(tr("can.mrr.reading_fblv_sector_radar_place"))
        sec_reads = link.xcp_read_fast_regions(
            [("fblv_0x020000", MRR_FBLV_SECTOR_ADDR, MRR_FBLV_SECTOR_SIZE)],
            profile=prof,
            reporter=reporter,
        )
        _, sec_data, _, _ = sec_reads[0]
        link.verify_region_checksum(MRR_FBLV_SECTOR_ADDR, sec_data)
        orig_sectors: dict[int, bytes] = {MRR_FBLV_SECTOR_ADDR: bytes(sec_data)}
        if session_dir is not None:
            bkp_dir = Path(session_dir)
            bkp_dir.mkdir(parents=True, exist_ok=True)
            (bkp_dir / "backup_sector_0x020000.bin").write_bytes(sec_data)

        if boot_image is not None:
            raw_img = boot_image.read_bytes() if isinstance(boot_image, Path) else bytes(boot_image)
            if len(raw_img) in (0x00180000, 0x00200000) and len(raw_img) != int(prof["cflash_size"]):
                raise ValueError(
                    f"Provided CFlash size (0x{len(raw_img):X}) does not match target radar {prof['mcu']} (0x{int(prof['cflash_size']):X})"
                )
            patched_img, patch_manifest = mrr_patch_fblv_rsa_check(raw_img, restore_stock=restore_stock)
            if len(patched_img) == MRR_FBLV_SECTOR_SIZE:
                fblv_sec = patched_img
            else:
                fblv_sec = patched_img[MRR_FBLV_SECTOR_ADDR : MRR_FBLV_SECTOR_ADDR + MRR_FBLV_SECTOR_SIZE]
            if not force:
                live_info = mrr_inspect_fblv_rsa_state(sec_data)
                fn_rel = int(live_info["verify_fn_file_offset"])
                if fblv_sec[:fn_rel] != sec_data[:fn_rel] or fblv_sec[fn_rel + 4 :] != sec_data[fn_rel + 4 :]:
                    raise ValueError(
                        "Provided Bootloader/FBLv image differs from the radar's live 0x00020000 sector outside the 4-byte RSA verify prologue (pass force=True to override)"
                    )
            sectors = [(MRR_FBLV_SECTOR_ADDR, fblv_sec)]
        else:
            patched_sec, patch_manifest = mrr_patch_fblv_rsa_check(sec_data, restore_stock=restore_stock)
            sectors = [(MRR_FBLV_SECTOR_ADDR, patched_sec)]

        reporter.step(3, 5, tr("can.mrr.flashing_modified_code_flash_sector_via_xcp"))
        flash_result = link.xcp_flash_write_sectors(
            sectors,
            driver_image=drv_bytes,
            profile=prof,
            skip_unchanged=not force,
            backup_dir=Path(session_dir) if session_dir is not None else None,
            pre_read_sectors=orig_sectors,
            reporter=reporter,
        )

        reporter.step(4, 5, tr("can.mrr.clearing_dtcs_uds_14_ff_ff_ff"))
        with contextlib.suppress(Exception):
            link.request_uds(b"\x10\x03", 0x50, timeout=1.2)
            link.request_uds(b"\x14\xFF\xFF\xFF", 0x54, timeout=2.0)

        reporter.step(5, 5, tr("can.mrr.cold_reset_radar_uds_11_02_verifying_2"))
        reset_ok = _reset_and_wait_mrr(link, reset_subfn=0x02)
        if not reset_ok:
            raise RuntimeError(tr("can.mrr.code_flash_sector_was_programmed_verified_but"))
        with contextlib.suppress(Exception):
            link.request_uds(b"\x10\x03", 0x50, timeout=1.2)
            link.request_uds(b"\x14\xFF\xFF\xFF", 0x54, timeout=2.0)

        fblv_after = mrr_inspect_fblv_rsa_state(sectors[0][1])
        dtcs_after: list[dict[str, Any]] | None = None
        with contextlib.suppress(Exception):
            dtcs_after = link.read_dtcs()
        return {
            "ecu": "13_MRR",
            "ecu_kind": "mrr",
            "profile": prof["sw"],
            "unit": prof["unit"],
            "mode": "restore_fblv_rsa_stock" if restore_stock else "disable_fblv_rsa",
            "via_gateway": via_gateway,
            "gateway_bridged": bridged,
            "reset_confirmed": reset_ok,
            "fblv_rsa": fblv_after,
            "patch_manifest": patch_manifest,
            "flash_result": flash_result,
            "dtcs": dtcs_after,
            "session_dir": str(session_dir) if session_dir is not None else None,
        }


def can_mrr_patch_swap_rsa_check(
    port: str,
    *,
    restore_stock: bool = False,
    app_image: bytes | Path | None = None,
    driver_image: bytes | Path | None = None,
    force: bool = False,
    interface: str = "slcan",
    bus: Any | None = None,
    via_gateway: bool = False,
    gateway_bridge: bool = False,
    gateway_channel: int = 2,
    sw_profile: str | None = None,
    session_dir: Path | None = None,
    log_path: Path | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Disable (or restore) FES SWaP RSA-1024 signature verification in Code Flash on a live 13 ACC Radar."""
    with _managed_mrr_session(
        port,
        interface=interface,
        log_path=log_path,
        bus=bus,
        via_gateway=via_gateway,
        gateway_bridge=gateway_bridge,
        gateway_channel=gateway_channel,
        needs_raw_extended_can=True,
        allow_native_gateway_fallback=False,
        idle_limit=MRR_BRIDGE_FLASH_IDLE_LIMIT,
        sw_profile=sw_profile,
        reporter=reporter,
    ) as (link, bridged):
        if via_gateway and not bridged:
            raise _err_mrr_flash_requires_fast_can()
        reporter.step(1, 5, tr("can.mrr.reading_13_acc_radar_passport_status"))
        passport = link.read_passport()
        sup = mrr_support_info(passport, sw_version=sw_profile or "")
        _require_bosch_mrr_platform(passport, sup)
        _require_matching_mrr_sw_profile(passport, sw_profile, force=force)
        prof = mrr_detect_profile(passport, sw_version=sw_profile or "")
        verify_sectors_cfg = prof.get("swap_rsa_verify_affected_sectors") or ()
        patch_spec = prof.get("swap_rsa_verify_patch")
        if (
            not prof.get("verified")
            or not prof.get("flash_write_supported")
            or not verify_sectors_cfg
            or not patch_spec
        ):
            raise RuntimeError(
                tr("can.mrr.live_xcp_code_flash_swap_fsc_sector", sw=prof["sw"])
            )

        reporter.step(2, 5, tr("can.mrr.connecting_unlocking_xcp"))
        link.ensure_xcp_enabled(reporter=reporter)

        drv_bytes: bytes | None = None
        if isinstance(driver_image, (bytes, bytearray, memoryview)):
            drv_bytes = bytes(driver_image)
        elif isinstance(driver_image, Path):
            drv_bytes = driver_image.read_bytes()

        orig_sectors: dict[int, bytes] | None = None
        if app_image is not None:
            raw_img = app_image.read_bytes() if isinstance(app_image, Path) else bytes(app_image)
            patched_img, patch_manifest = mrr_patch_swap_rsa_check(
                raw_img,
                restore_stock=restore_stock,
                profile=prof["sw"],
            )
            sectors = mrr_extract_swap_rsa_check_affected_sectors(patched_img, profile=prof["sw"])
            cflash_swap_rsa_check = mrr_inspect_swap_rsa_check(patched_img, profile=prof["sw"])
        else:
            reporter.info(tr("can.mrr.reading_target_code_flash_sector_radar_place"))
            sector_specs = [(f"sec_0x{addr:06X}", addr, sz) for addr, sz in verify_sectors_cfg]
            sec_reads = link.xcp_read_fast_regions(sector_specs, profile=prof, reporter=reporter)
            sec_addr, _sec_sz = verify_sectors_cfg[0]
            _, sec_data, _, _ = sec_reads[0]
            link.verify_region_checksum(sec_addr, sec_data)
            orig_sectors = {sec_addr: bytes(sec_data)}
            if session_dir is not None:
                bkp_dir = Path(session_dir)
                bkp_dir.mkdir(parents=True, exist_ok=True)
                (bkp_dir / f"backup_sector_0x{sec_addr:06X}.bin").write_bytes(sec_data)

            pa_int, stock_hex, patched_hex = (
                int(patch_spec[0]),
                str(patch_spec[1]).lower(),
                str(patch_spec[2]).lower(),
            )
            stock_b = bytes.fromhex(stock_hex)
            patched_b = bytes.fromhex(patched_hex)
            rel_off = pa_int - sec_addr
            if rel_off < 0 or rel_off + len(stock_b) > len(sec_data):
                raise RuntimeError(
                    f"SWaP RSA verify patch address 0x{pa_int:08X} lies outside sector 0x{sec_addr:08X} ({len(sec_data)} B)"
                )
            before_b = bytes(sec_data[rel_off : rel_off + len(stock_b)])
            if before_b not in (stock_b, patched_b):
                raise ValueError(
                    tr(
                        "core.mrr.swap_rsa_check_unexpected_bytes",
                        address=f"0x{pa_int:08X}",
                        actual=before_b.hex(),
                        stock=stock_hex,
                        patched=patched_hex,
                    )
                )
            target_b = stock_b if restore_stock else patched_b
            sec_buf = bytearray(sec_data)
            sec_buf[rel_off : rel_off + len(target_b)] = target_b
            patched_sec = bytes(sec_buf)
            sectors = [(sec_addr, patched_sec)]
            state_after = "stock" if restore_stock else "rsa_disabled"
            patch_manifest = {
                "unit": prof["unit"],
                "sw": prof["sw"],
                "family": prof["family"],
                "mcu": prof["mcu"],
                "mode": "restore_swap_rsa_check_stock" if restore_stock else "disable_swap_rsa_check",
                "physical_address": f"0x{pa_int:08X}",
                "before_hex": before_b.hex(),
                "after_hex": target_b.hex(),
                "changed": before_b != target_b,
                "changed_bytes": sum(a != b for a, b in zip(before_b, target_b)),
                "state": state_after,
            }
            cflash_swap_rsa_check = {
                "unit": prof["unit"],
                "sw": prof["sw"],
                "family": prof["family"],
                "mcu": prof["mcu"],
                "verified": True,
                "state": state_after,
                "physical_address": f"0x{pa_int:08X}",
                "actual_hex": target_b.hex(),
                "stock_hex": stock_hex,
                "patched_hex": patched_hex,
            }

        reporter.step(3, 5, tr("can.mrr.flashing_modified_code_flash_sector_via_xcp"))
        flash_result = link.xcp_flash_write_sectors(
            sectors,
            driver_image=drv_bytes,
            profile=prof,
            skip_unchanged=not force,
            backup_dir=Path(session_dir) if session_dir is not None else None,
            pre_read_sectors=orig_sectors,
            reporter=reporter,
        )

        reporter.step(4, 5, tr("can.mrr.clearing_dtcs_uds_14_ff_ff_ff"))
        with contextlib.suppress(Exception):
            link.request_uds(b"\x10\x03", 0x50, timeout=1.2)
            link.request_uds(b"\x14\xFF\xFF\xFF", 0x54, timeout=2.0)

        reporter.step(5, 5, tr("can.mrr.cold_reset_radar_uds_11_02_verifying_2"))
        reset_ok = _reset_and_wait_mrr(link, reset_subfn=0x02)
        if not reset_ok:
            raise RuntimeError(tr("can.mrr.code_flash_sector_was_programmed_verified_but"))
        with contextlib.suppress(Exception):
            link.request_uds(b"\x10\x03", 0x50, timeout=1.2)
            link.request_uds(b"\x14\xFF\xFF\xFF", 0x54, timeout=2.0)

        gen = int((prof.get("swap_config") or {}).get("generation") or (1 if prof.get("mcu") == "MPC5674K" else 2))
        swap_uds_after: dict[str, Any] | None = None
        with contextlib.suppress(Exception):
            coding_raw = bytes.fromhex(str(passport["coding"])) if passport.get("coding") else None
            swap_uds_after = link.read_swap_status_uds(
                include_metadata=True,
                coding_raw=coding_raw,
                generation=gen,
            )
        dtcs_after: list[dict[str, Any]] | None = None
        with contextlib.suppress(Exception):
            dtcs_after = link.read_dtcs()
        return {
            "ecu": "13_MRR",
            "ecu_kind": "mrr",
            "profile": prof["sw"],
            "unit": prof["unit"],
            "mode": "restore_swap_rsa_check_stock" if restore_stock else "disable_swap_rsa_check",
            "via_gateway": via_gateway,
            "gateway_bridged": bridged,
            "reset_confirmed": reset_ok,
            "cflash_swap_rsa_check": cflash_swap_rsa_check,
            "swap_uds": swap_uds_after,
            "patch_manifest": patch_manifest,
            "flash_result": flash_result,
            "dtcs": dtcs_after,
            "session_dir": str(session_dir) if session_dir is not None else None,
        }


def can_mrr_set_swap_rsa_key(
    port: str,
    *,
    modulus_128b: bytes | None = None,
    restore_stock: bool = False,
    app_image: bytes | Path | None = None,
    driver_image: bytes | Path | None = None,
    force: bool = False,
    interface: str = "slcan",
    bus: Any | None = None,
    via_gateway: bool = False,
    gateway_bridge: bool = False,
    gateway_channel: int = 2,
    sw_profile: str | None = None,
    session_dir: Path | None = None,
    log_path: Path | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Replace (or restore) the 128-byte SWaP RSA-1024 (e=3) public modulus in Code Flash on a live 13 ACC Radar."""
    if not restore_stock and modulus_128b is None:
        raise ValueError("modulus_128b is required when restore_stock is False")

    with _managed_mrr_session(
        port,
        interface=interface,
        log_path=log_path,
        bus=bus,
        via_gateway=via_gateway,
        gateway_bridge=gateway_bridge,
        gateway_channel=gateway_channel,
        needs_raw_extended_can=True,
        allow_native_gateway_fallback=False,
        idle_limit=MRR_BRIDGE_FLASH_IDLE_LIMIT,
        sw_profile=sw_profile,
        reporter=reporter,
    ) as (link, bridged):
        if via_gateway and not bridged:
            raise _err_mrr_flash_requires_fast_can()
        reporter.step(1, 5, tr("can.mrr.reading_13_acc_radar_passport_status"))
        passport = link.read_passport()
        sup = mrr_support_info(passport, sw_version=sw_profile or "")
        _require_bosch_mrr_platform(passport, sup)
        _require_matching_mrr_sw_profile(passport, sw_profile, force=force)
        prof = mrr_detect_profile(passport, sw_version=sw_profile or "")
        rsa_sectors_cfg = prof.get("swap_rsa_affected_sectors") or ()
        key_pa = prof.get("swap_rsa_key_pa")
        stock_hex = prof.get("swap_rsa_stock_modulus_hex")
        if (
            not prof.get("verified")
            or not prof.get("flash_write_supported")
            or not rsa_sectors_cfg
            or key_pa is None
            or not stock_hex
        ):
            raise RuntimeError(
                tr("can.mrr.live_xcp_code_flash_swap_fsc_sector", sw=prof["sw"])
            )

        target_mod = (
            bytes.fromhex(str(stock_hex))
            if restore_stock
            else bytes(modulus_128b or b"")
        )
        if len(target_mod) != 128:
            raise ValueError(f"RSA-1024 modulus must be 128 bytes, got {len(target_mod)}")
        if not restore_stock:
            n_int = int.from_bytes(target_mod, "big")
            if n_int.bit_length() != 1024 or (n_int & 1) == 0 or n_int % 3 == 0:
                raise ValueError("Invalid RSA-1024 (e = 3) modulus")

        reporter.step(2, 5, tr("can.mrr.connecting_unlocking_xcp"))
        link.ensure_xcp_enabled(reporter=reporter)

        drv_bytes: bytes | None = None
        if isinstance(driver_image, (bytes, bytearray, memoryview)):
            drv_bytes = bytes(driver_image)
        elif isinstance(driver_image, Path):
            drv_bytes = driver_image.read_bytes()

        orig_sectors: dict[int, bytes] | None = None
        if app_image is not None:
            raw_img = app_image.read_bytes() if isinstance(app_image, Path) else bytes(app_image)
            patched_img, patch_manifest = mrr_set_swap_rsa_key(
                raw_img,
                None if restore_stock else target_mod,
                restore_stock=restore_stock,
                profile=prof["sw"],
            )
            sectors = mrr_extract_swap_rsa_affected_sectors(patched_img, profile=prof["sw"])
            cflash_swap_rsa = mrr_inspect_swap_rsa_key(patched_img, profile=prof["sw"])
        else:
            reporter.info(tr("can.mrr.reading_target_code_flash_sector_radar_place"))
            sector_specs = [(f"sec_0x{addr:06X}", addr, sz) for addr, sz in rsa_sectors_cfg]
            sec_reads = link.xcp_read_fast_regions(sector_specs, profile=prof, reporter=reporter)
            sec_addr, sec_sz = rsa_sectors_cfg[0]
            _, sec_data, _, _ = sec_reads[0]
            link.verify_region_checksum(sec_addr, sec_data)
            orig_sectors = {sec_addr: bytes(sec_data)}
            if session_dir is not None:
                bkp_dir = Path(session_dir)
                bkp_dir.mkdir(parents=True, exist_ok=True)
                (bkp_dir / f"backup_sector_0x{sec_addr:06X}.bin").write_bytes(sec_data)

            pa_int = int(key_pa)
            rel_off = pa_int - sec_addr
            if rel_off < 0 or rel_off + 128 > len(sec_data):
                raise RuntimeError(
                    f"SWaP RSA modulus address 0x{pa_int:08X} lies outside sector 0x{sec_addr:08X} ({len(sec_data)} B)"
                )
            before_mod = bytes(sec_data[rel_off : rel_off + 128])
            sec_buf = bytearray(sec_data)
            sec_buf[rel_off : rel_off + 128] = target_mod
            patched_sec = bytes(sec_buf)
            sectors = [(sec_addr, patched_sec)]
            state_after = "stock" if target_mod == bytes.fromhex(str(stock_hex)) else "custom"
            patch_manifest = {
                "unit": prof["unit"],
                "sw": prof["sw"],
                "family": prof["family"],
                "mcu": prof["mcu"],
                "mode": "restore_swap_rsa_stock" if restore_stock else "set_swap_rsa_key",
                "physical_address": f"0x{pa_int:08X}",
                "before_modulus_hex": before_mod.hex(),
                "after_modulus_hex": target_mod.hex(),
                "changed": before_mod != target_mod,
                "changed_bytes": sum(a != b for a, b in zip(before_mod, target_mod)),
                "state": state_after,
            }
            cflash_swap_rsa = {
                "unit": prof["unit"],
                "sw": prof["sw"],
                "family": prof["family"],
                "mcu": prof["mcu"],
                "verified": True,
                "state": state_after,
                "physical_address": f"0x{pa_int:08X}",
                "modulus_hex": target_mod.hex(),
                "modulus_prefix_hex": target_mod[:8].hex(),
                "stock_modulus_hex": str(stock_hex),
            }

        reporter.step(3, 5, tr("can.mrr.flashing_modified_code_flash_sector_via_xcp"))
        flash_result = link.xcp_flash_write_sectors(
            sectors,
            driver_image=drv_bytes,
            profile=prof,
            skip_unchanged=not force,
            backup_dir=Path(session_dir) if session_dir is not None else None,
            pre_read_sectors=orig_sectors,
            reporter=reporter,
        )

        reporter.step(4, 5, tr("can.mrr.clearing_dtcs_uds_14_ff_ff_ff"))
        with contextlib.suppress(Exception):
            link.request_uds(b"\x10\x03", 0x50, timeout=1.2)
            link.request_uds(b"\x14\xFF\xFF\xFF", 0x54, timeout=2.0)

        reporter.step(5, 5, tr("can.mrr.cold_reset_radar_uds_11_02_verifying_2"))
        reset_ok = _reset_and_wait_mrr(link, reset_subfn=0x02)
        if not reset_ok:
            raise RuntimeError(tr("can.mrr.code_flash_sector_was_programmed_verified_but"))
        with contextlib.suppress(Exception):
            link.request_uds(b"\x10\x03", 0x50, timeout=1.2)
            link.request_uds(b"\x14\xFF\xFF\xFF", 0x54, timeout=2.0)

        gen = int((prof.get("swap_config") or {}).get("generation") or (1 if prof.get("mcu") == "MPC5674K" else 2))
        swap_uds_after: dict[str, Any] | None = None
        with contextlib.suppress(Exception):
            coding_raw = bytes.fromhex(str(passport["coding"])) if passport.get("coding") else None
            swap_uds_after = link.read_swap_status_uds(
                include_metadata=True,
                coding_raw=coding_raw,
                generation=gen,
            )
        dtcs_after: list[dict[str, Any]] | None = None
        with contextlib.suppress(Exception):
            dtcs_after = link.read_dtcs()
        return {
            "ecu": "13_MRR",
            "ecu_kind": "mrr",
            "profile": prof["sw"],
            "unit": prof["unit"],
            "mode": "restore_swap_rsa_stock" if restore_stock else "set_swap_rsa_key",
            "via_gateway": via_gateway,
            "gateway_bridged": bridged,
            "reset_confirmed": reset_ok,
            "cflash_swap_rsa": cflash_swap_rsa,
            "swap_uds": swap_uds_after,
            "patch_manifest": patch_manifest,
            "flash_result": flash_result,
            "dtcs": dtcs_after,
            "session_dir": str(session_dir) if session_dir is not None else None,
        }
