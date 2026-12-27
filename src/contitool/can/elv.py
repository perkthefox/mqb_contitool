"""VAG MQB 2B ELV / ESCL / J764 (Marquardt 3Q0 905 861) live CAN transport and UDS/WFS5 workflows.

Supports both direct Komfort CAN (`500 kbit/s`) and operation behind a `19 J533` gateway
(11-bit UDS `0x731 -> 0x79B` or 29-bit fallback `0x17FC0231 -> 0x17FE0231`, plus transparent
J533 Komfort CAN `ch0` bridge for 29-bit `0x1BFD8A0B -> 0x1BFD8A0A` Data Flash backup).
"""

from __future__ import annotations

from collections.abc import Iterator, Sequence
import contextlib
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import secrets
import struct
import time
from typing import Any

import can

from contitool.can.transport import (
    FRAME_SEND_TIMEOUT,
    TRANSPORT_ERRORS,
    J533CanLink,
    UdsNegativeResponse,
    UnexpectedUdsResponse,
)
from contitool.core.dtc import describe_elv, group as dtc_group, is_dtc_list_response, status_text as dtc_status_text
from contitool.core.elv import (
    ELV_CMD_RESET_IDAC,
    ELV_DEV_MEM_RX_ID,
    ELV_DEV_MEM_TX_ID,
    ELV_DFLASH_BASE_ADDR,
    ELV_DFLASH_COMPACT_SIZE,
    ELV_GATEWAY_71_CAN_ID,
    ELV_GATEWAY_71_ENGINE_STOPPED,
    ELV_KL_STATUS_CAN_ID,
    ELV_KN_STATUS_ID,
    ELV_NM_OWN_ID,
    ELV_NM_WAKE_ID,
    ELV_NM_WAKE_PAYLOAD,
    ELV_UDS_EXT_RX_ID,
    ELV_UDS_EXT_TX_ID,
    ELV_UDS_RX_ID,
    ELV_UDS_TX_ID,
    ELV_WFS_ELV_CAN_ID,
    ELV_WFS_KOMBI_CAN_ID,
    _norm_hex_bytes,
    _norm_vin17,
    _validate_u8,
    elv_bootloader_seed_to_key,
    elv_build_02e1_payload,
    elv_build_02e2_adapt_payload,
    elv_build_02e2_virgin_payload,
    elv_build_3c0_frame,
    elv_build_dev_mem_read_frame,
    elv_build_wfs5_01b_casc_request,
    elv_build_wfs5_01b_response,
    elv_crc32,
    elv_decode_status_dids,
    elv_detect_profile,
    elv_extract_cluster_material,
    elv_extract_seed10_from_pflash,
    elv_idac_state_label,
    elv_mode_label,
    elv_parse_dflash,
    elv_verify_02f9,
    elv_verify_wfs5_01a_reply,
)
from contitool.core.elv_spc import (
    ELV_SPC_DFLASH_BASE_ADDR,
    ELV_SPC_DFLASH_BLOCK_SIZE,
    ELV_SPC_DFLASH_END_ADDR,
    ELV_SPC_DFLASH_SIZE,
    ELV_SPC_EEE_BLOCK_HEADER_SIZE,
    ELV_SPC_EEE_MAX_DATA_ID,
    ELV_SPC_EEE_RECORD_PROG_COMPLETE,
    ELV_SPC_EEE_RECORD_TRANS_VALID,
    ELV_SPC_EEE_RECORD_VALID,
    ELV_SPC_SYSTEM_NAME,
    ELV_VARIANT_AUTO,
    ELV_VARIANT_SPC560D,
    ELV_VARIANTS,
    elv_spc_analyze_dflash,
    elv_spc_detect_variant,
    elv_spc_eee_record_stride,
    elv_spc_parse_dflash,
    elv_spc_refuse_foreign_variant,
    elv_spc_require_variant,
)
from contitool.core.fpke import fpke_enumerate_elv_cs_candidates, fpke_recover_elv_cs_from_02f9
from contitool.i18n import localized, source_pair, source_text, tr
from contitool.progress import NULL_REPORTER, OperationReporter

# Exact RX IDs from 2B ELV on Komfort CAN (ch0) for J533 gateway bridge GAFL filter
ELV_BRIDGE_RX_FILTER: tuple[tuple[int, bool], ...] = (
    (ELV_UDS_RX_ID, False),
    (ELV_UDS_EXT_RX_ID, True),
    (ELV_DEV_MEM_RX_ID, True),
    (ELV_WFS_ELV_CAN_ID, False),
)

# Live Komfort CAN frames emitted by an awake 2B ELV (OSEK-NM, KN_ELV, cyclic ELV_01 status 0x0656)
ELV_LIVE_WAKE_IDS: frozenset[int] = frozenset({ELV_NM_OWN_ID, ELV_KN_STATUS_ID, 0x0656})

ELV_PASSPORT_DIDS: tuple[tuple[str, int], ...] = (
    ("part_number", 0xF187),
    ("sw_version", 0xF189),
    ("hw_part_number", 0xF191),
    ("hw_version", 0xF1A3),
    ("fazit", 0xF17C),
    ("serial", 0xF18C),
    ("system_name", 0xF197),
    ("asam_odx", 0xF19E),
    ("asam_version", 0xF1A2),
    ("vin", 0xF190),
    ("coding", 0x0600),
    ("f1df", 0xF1DF),
)

ELV_STATUS_DIDS: tuple[int, ...] = (
    0x1105,  # WFS5 Mode (0x01 Virgin, 0x02 Adapted, 0xFF Plant)
    0x1108,  # Virgin test unlocks remaining (Block 2 bytes 6..7, uint16 BE)
    0x02ED,  # WFS5 mode/brand/version/PowerClass (10 B)
    0x02EE,  # WFS5 config/IDac locked flags (10 B)
    0x02EF,  # WFS5 lockout timers for 02E2/02E1 (6 B)
    0x02E0,  # Diagnostic random challenge C_diag (4 B)
    0x02F9,  # Diagnostic status + verification MAC (5 B)
    0x2C8B,  # Lock cycle counter (2 B)
    0x1109,  # Bolt unlock/lock travel times in 5 ms ticks (4 B)
)

# EEH triple-copy RAM scratch buffers for Block 34 (WFS5 / K_5, 56 B = 0x38 each) on SW 0032
ELV_RAM_BLOCK34_ADDRS: tuple[int, ...] = (0xFFFFD4D5, 0xFFFFD53D, 0xFFFFD5A5)
# Overlapping 8-byte capture windows inside Copy 0 (0xFFFFD4D5) during UDS 11 02 boot initialization:
#   A (+16, 0xFFFFD4E5): [VIN[16], K_5[0..6]]
#   B (+23, 0xFFFFD4EC): [K_5[6..13]]  (1B overlap: B[0] == A[7])
#   C (+30, 0xFFFFD4F3): [K_5[13..15], PowerClass, Config, Brand, Mode, pad0]  (1B overlap: C[0] == B[7])
ELV_RAM_BOOT_CHUNK_ADDRS: tuple[int, int, int] = (0xFFFFD4E5, 0xFFFFD4EC, 0xFFFFD4F3)

# EEH triple-copy RAM scratch buffers for Block 3 (56 B = 0x38 in 104 B = 0x68 slots) on ST SPC560D
# (SW 0020 / 0021 / 0040: slot 0 at 0x400019F1 is processed first during EEH_ReadAll before slot 1/2).
ELV_SPC_RAM_BLOCK3_ADDRS: tuple[int, ...] = (0x4000_19F1, 0x4000_1A59, 0x4000_1AC1)
ELV_SPC_RAM_BOOT_CHUNK_ADDRS: tuple[int, int, int] = (0x4000_1A01, 0x4000_1A08, 0x4000_1A0F)
# Non-overlapping 8-byte K_5 halves inside SPC560D Block 3 (+0x11 = K_5[0..7], +0x19 = K_5[8..15]):
ELV_SPC_RAM_K5_CHUNK_ADDRS: tuple[int, int] = (0x4000_1A02, 0x4000_1A0A)


def _clean_ascii(raw: bytes) -> str:
    return "".join(chr(b) for b in raw if 0x20 <= b < 0x7F).strip()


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


def _is_in_memory_bus(link: J533CanLink) -> bool:
    bus = getattr(link, "bus", None)
    if bus is None or not callable(getattr(bus, "recv", None)):
        return True
    return hasattr(bus, "rx_queue") and not hasattr(bus, "serialPortOrig")


class ElvCanLink(J533CanLink):
    """CAN link for 2B ELV / J764: 11-bit UDS `0x731/0x79B` (29-bit fallback `0x17FC0231/0x17FE0231`) and 29-bit memory read."""

    UDS_TX_ID = ELV_UDS_TX_ID
    UDS_RX_ID = ELV_UDS_RX_ID
    UDS_FC_PAD = 0x55
    ENGINE_STOPPED_REFRESH_S = 0.025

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
        use_extended_uds: bool = False,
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
        self._engine_stopped_keepalive: bool = False
        self._engine_stopped_refresh_s: float = self.ENGINE_STOPPED_REFRESH_S
        self._last_engine_stopped_tx: float = 0.0
        self._sending_engine_stopped: bool = False
        if use_extended_uds:
            self.UDS_TX_ID = ELV_UDS_EXT_TX_ID
            self.UDS_RX_ID = ELV_UDS_EXT_RX_ID
        else:
            self.UDS_TX_ID = ELV_UDS_TX_ID
            self.UDS_RX_ID = ELV_UDS_RX_ID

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
        """Send UDS request on `0x731/0x79B`, routing via `uds_session` on `uds_only`/`nonraw` D-PDU buses."""
        if self._should_use_hw_uds():
            with self.uds_session() as active:
                if not active and getattr(self.bus, "uds_only", False):
                    refusal = str(getattr(self.bus, "uds_refusal", "") or "").strip()
                    detail = f" ({refusal})" if refusal else ""
                    raise TimeoutError(
                        tr(
                            "can.elv.d_pdu_adapter_could_not_open_hardware",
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

    def send_frame(self, identifier: int, data: bytes | bytearray, pad: int | None = None) -> None:
        if (
            identifier == self.UDS_TX_ID
            and self._engine_stopped_keepalive
            and not self._sending_engine_stopped
            and (time.monotonic() - self._last_engine_stopped_tx) >= self._engine_stopped_refresh_s
        ):
            self._send_engine_stopped_once()
        raw = bytes(data)
        if pad is not None and len(raw) < 8:
            raw += bytes([pad & 0xFF]) * (8 - len(raw))
        msg = can.Message(arbitration_id=identifier, data=raw, is_extended_id=bool(identifier > 0x7FF))
        self._write_trace("tx", identifier, msg.dlc, raw)
        self.bus.send(msg, timeout=FRAME_SEND_TIMEOUT)
        self.tx_frames += 1

    def receive_flow_control(self, timeout: float = 2.0) -> tuple[int, int]:
        res = super().receive_flow_control(timeout=timeout)
        if self._engine_stopped_keepalive and not self._sending_engine_stopped:
            self._send_engine_stopped_once()
        return res

    def send_raw_frame(self, identifier: int, data: bytes | bytearray, *, pad: int | None = None) -> None:
        self.send_frame(identifier, data, pad=pad)

    def send_elv_wake_burst(self, count: int = 3) -> None:
        """Broadcast Komfort CAN OSEK-NM wakeup (`0x1B000010`) so a sleeping bench ELV wakes up.

        Real Marquardt `3Q0 905 861` cold wakeup latency observed on hardware is ~85-148 ms.
        On live buses, send `0x1B000010` spaced ~35 ms apart while polling for live ELV frames
        (`0x1B000031`, `0x17F00031`, `0x0656`), returning early once the ECU is awake or after
        ~0.24 s (<= 0.26 s).
        """
        if self._hw_uds or self._should_use_hw_uds():
            return
        n_frames = max(1, count)
        if _is_in_memory_bus(self):
            for _ in range(n_frames):
                with contextlib.suppress(*TRANSPORT_ERRORS):
                    self.send_raw_frame(ELV_NM_WAKE_ID, ELV_NM_WAKE_PAYLOAD)
            return

        wake_interval = 0.035
        max_wait = 0.24
        poll_slice = 0.015
        settle_s = 0.03

        start = time.monotonic()
        deadline = start + max_wait
        sent = 0
        next_tx = start

        while True:
            now = time.monotonic()
            if sent < n_frames and now >= next_tx:
                with contextlib.suppress(*TRANSPORT_ERRORS):
                    self.send_raw_frame(ELV_NM_WAKE_ID, ELV_NM_WAKE_PAYLOAD)
                sent += 1
                next_tx = time.monotonic() + wake_interval
                now = time.monotonic()

            rem = deadline - now
            if rem <= 0:
                break

            wait = min(poll_slice, rem)
            if sent < n_frames:
                to_next = next_tx - now
                if to_next <= 0:
                    continue
                wait = min(wait, to_next)

            t_before = time.monotonic()
            try:
                msg = self.bus.recv(timeout=wait)
            except TRANSPORT_ERRORS:
                msg = None
            if msg is None:
                if (time.monotonic() - t_before) < 0.001:
                    rem_after = deadline - time.monotonic()
                    if rem_after > 0:
                        time.sleep(min(wait, rem_after))
                continue

            raw = bytes(msg.data)
            self.rx_frames += 1
            self._write_trace("rx", msg.arbitration_id, msg.dlc, raw)
            if msg.arbitration_id in ELV_LIVE_WAKE_IDS:
                time.sleep(settle_s)
                return

    def _send_engine_stopped_once(self) -> None:
        """Send one `0x3DC Gateway_71` engine-stopped frame with re-entrancy protection."""
        if self._sending_engine_stopped:
            return
        self._sending_engine_stopped = True
        try:
            with contextlib.suppress(*TRANSPORT_ERRORS):
                self.send_raw_frame(ELV_GATEWAY_71_CAN_ID, ELV_GATEWAY_71_ENGINE_STOPPED)
                self._last_engine_stopped_tx = time.monotonic()
        finally:
            self._sending_engine_stopped = False

    def send_engine_stopped_burst(self, count: int = 4) -> None:
        """Send `0x3DC Gateway_71` (`01 00 00 00 00 00 00 00`) engine-stopped frames required before `2E 02E2`."""
        total = max(1, count)
        in_mem = _is_in_memory_bus(self)
        for idx in range(total):
            self._send_engine_stopped_once()
            if not in_mem and idx + 1 < total:
                time.sleep(0.025)

    def send_02e2_preconditions(self, count: int = 4, *, min_spacing: float = 0.020) -> None:
        """Interleave `0x3C0` (`KL_S=0, KL_15=0`, rolling BZ) and 8-byte `0x3DC` immediately before `2E 02E2`.

        Maintains `min_spacing` between pairs on fast adapters (so ELV's 5 ms CAN tick observes rolling BZ)
        without adding trailing wait after the final pair or extra delay on slow D-PDU adapters.
        """
        total = max(1, count)
        in_mem = _is_in_memory_bus(self)
        for idx in range(total):
            t0 = time.monotonic()
            self.send_kl_status(idx & 0x0F, kl_s=False, kl_15=False)
            self._send_engine_stopped_once()
            if not in_mem and idx + 1 < total and min_spacing > 0.0:
                rem = min_spacing - (time.monotonic() - t0)
                if rem > 0.0:
                    time.sleep(rem)

    @contextlib.contextmanager
    def keep_engine_stopped_alive(
        self,
        *,
        refresh_interval: float = 0.025,
        send_initial_burst: bool = True,
    ) -> Iterator[None]:
        """Interleave single-threaded `0x3DC Gateway_71` refreshes during slow multi-frame `2E 02E2` transfers.

        Marquardt `3Q0 905 861` SW `0032` (`0x0002827A`) times out `0x3DC` after 75 ms (15 x 5 ms ticks).
        """
        if self.via_gateway or self._hw_uds or self._should_use_hw_uds():
            yield
            return
        if send_initial_burst:
            self.send_engine_stopped_burst()
        prev_keepalive = self._engine_stopped_keepalive
        prev_refresh = self._engine_stopped_refresh_s
        self._engine_stopped_keepalive = True
        self._engine_stopped_refresh_s = max(0.0, float(refresh_interval))
        try:
            yield
        finally:
            self._engine_stopped_keepalive = prev_keepalive
            self._engine_stopped_refresh_s = prev_refresh

    def send_kl_status(
        self,
        bz: int,
        *,
        kl_s: bool = False,
        kl_15: bool = False,
        kl_50: bool = False,
    ) -> None:
        """Send one E2E-valid `0x3C0 Klemmen_Status_01` frame."""
        frame = elv_build_3c0_frame(bz=bz, kl_s=kl_s, kl_15=kl_15, kl_50=kl_50)
        self.send_raw_frame(ELV_KL_STATUS_CAN_ID, frame)

    def probe_uds_channel(self, *, timeout: float = 0.8) -> tuple[bool, bool]:
        """Try 11-bit UDS (`0x731/0x79B`), falling back to 29-bit UDS (`0x17FC0231/0x17FE0231`).

        Returns `(responding, in_bootloader)`.
        """
        orig_tx, orig_rx = self.UDS_TX_ID, self.UDS_RX_ID
        if self._hw_uds:
            candidates: tuple[tuple[int, int], ...] = ((orig_tx, orig_rx),)
        else:
            candidates = (
                (ELV_UDS_TX_ID, ELV_UDS_RX_ID),
                (ELV_UDS_EXT_TX_ID, ELV_UDS_EXT_RX_ID),
            )
        for tx_id, rx_id in candidates:
            self.UDS_TX_ID = tx_id
            self.UDS_RX_ID = rx_id
            try:
                self.request_uds(b"\x10\x03", 0x50, timeout=timeout)
                return True, False
            except UdsNegativeResponse as exc:
                if exc.nrc in (0x12, 0x7E, 0x7F):
                    # Bootloader refuses 10 03 or stays in default/programming session
                    with contextlib.suppress(*TRANSPORT_ERRORS, UdsNegativeResponse, UnexpectedUdsResponse):
                        self.request_uds(b"\x10\x01", 0x50, timeout=min(0.5, timeout))
                    return True, True
                with contextlib.suppress(*TRANSPORT_ERRORS, UdsNegativeResponse, UnexpectedUdsResponse):
                    self.request_uds(b"\x10\x01", 0x50, timeout=min(0.5, timeout))
                return True, False
            except (*TRANSPORT_ERRORS, UnexpectedUdsResponse):
                continue
        self.UDS_TX_ID = orig_tx if self._hw_uds else ELV_UDS_TX_ID
        self.UDS_RX_ID = orig_rx if self._hw_uds else ELV_UDS_RX_ID
        return False, False

    def dev_read_memory(
        self,
        addr: int,
        length: int = 8,
        *,
        timeout: float = 0.35,
        retries: int = 4,
    ) -> bytes:
        """Read 1..8 bytes via `0x1BFD8A0B -> 0x1BFD8A0A` (`FUN_ram_00025a62`)."""
        req = elv_build_dev_mem_read_frame(addr, length)
        last_exc: Exception | None = None
        for attempt in range(max(1, retries)):
            try:
                if attempt > 0:
                    self.drain_rx(quick=True)
                self._maybe_recycle_tx()
                self.send_raw_frame(ELV_DEV_MEM_TX_ID, req)
                msg = self.receive_frame(ELV_DEV_MEM_RX_ID, timeout=timeout)
                data = bytes(msg.data)
                if len(data) < length:
                    raise TimeoutError(
                        tr(
                            "can.elv.short_elv_memory_read_reply_0x_addr",
                            addr=f'{addr:08X}',
                            data_count=len(data),
                            length=length,
                        )
                    )
                return data[:length]
            except TRANSPORT_ERRORS as exc:
                if getattr(exc, "delivery_uncertain", False) or (retries <= 1 and isinstance(exc, can.CanError)):
                    raise
                last_exc = exc
                if attempt + 1 < retries and not _is_in_memory_bus(self):
                    time.sleep(0.01)
        raise TimeoutError(
            tr("can.elv.no_reply_elv_memory_read_0x_addr", addr=f'{addr:08X}', last_exc=last_exc)
        )

    def _drain_dev_mem_quiet(self, *, quiet_window: float, max_wait: float) -> int:
        if not callable(getattr(getattr(self, "bus", None), "recv", None)):
            return 0
        return self.drain_until_quiet(ELV_DEV_MEM_RX_ID, quiet_window=quiet_window, max_wait=max_wait)

    def _read_backup_chunk(
        self,
        base_addr: int,
        out: bytearray,
        off: int,
        timeout: float,
        *,
        verified_ranges: tuple[range, ...] = (),
        max_recoveries: int = 4,
    ) -> bytes:
        """Read one 8-byte DataFlash backup chunk with a wide primary window and canary-verified drop recovery.

        `0x1BFD8A0A` replies contain 8 raw data bytes with no echoed address. Waiting `max(1.6, 4 * timeout)` on the
        initial request lets USB / driver latency spikes complete without resending. When a frame is genuinely lost on
        CAN or USB-CDC (`TimeoutError`), we drain `0x1BFD8A0A` until quiet, retry `base_addr + off`, and verify RX FIFO
        alignment against a previously read offset in `out` whose stored 8 bytes differ from the candidate reply
        (`canary_reply == expected_canary`), followed by a second clean read of `base_addr + off`.
        """
        addr = base_addr + off
        wait_s = max(1.6, 4.0 * timeout)
        with self._untagged_read():
            try:
                return self.dev_read_memory(addr, 8, timeout=wait_s, retries=1)
            except TimeoutError as first_exc:
                last_exc: Exception = first_exc

            search_ranges = (range(0, off, 8), *verified_ranges)
            for _ in range(max(1, max_recoveries)):
                if not _is_in_memory_bus(self) and not self.via_gateway:
                    with contextlib.suppress(*TRANSPORT_ERRORS):
                        self.send_elv_wake_burst(count=2)
                    time.sleep(0.015)
                self._drain_dev_mem_quiet(quiet_window=0.08, max_wait=0.5)
                try:
                    candidate = self.dev_read_memory(addr, 8, timeout=wait_s, retries=1)
                except TimeoutError as exc:
                    last_exc = exc
                    continue

                canary_off: int | None = None
                expected_canary = b""
                for rng in search_ranges:
                    for c_off in rng:
                        c_bytes = bytes(out[c_off : c_off + 8])
                        if c_bytes != candidate:
                            canary_off = c_off
                            expected_canary = c_bytes
                            break
                    if canary_off is not None:
                        break

                if canary_off is not None:
                    try:
                        canary_reply = self.dev_read_memory(base_addr + canary_off, 8, timeout=wait_s, retries=1)
                    except TimeoutError as exc:
                        last_exc = exc
                        continue
                    if canary_reply != expected_canary:
                        # A late duplicate reply shifted the RX FIFO by one frame — flush the trailing frame and retry.
                        self._drain_dev_mem_quiet(quiet_window=0.12, max_wait=0.6)
                        last_exc = TimeoutError(
                            f"ELV RX FIFO resync needed at 0x{addr:08X} (canary 0x{base_addr + canary_off:08X} mismatch)"
                        )
                        continue
                    try:
                        verify_reply = self.dev_read_memory(addr, 8, timeout=wait_s, retries=1)
                    except TimeoutError as exc:
                        last_exc = exc
                        continue
                    if verify_reply == candidate:
                        return candidate
                    self._drain_dev_mem_quiet(quiet_window=0.12, max_wait=0.6)
                    last_exc = TimeoutError(f"Inconsistent ELV retry readback at 0x{addr:08X}")
                else:
                    # No distinct canary bytes read yet (e.g. offset 0): verify quiet bus before and after a second read.
                    if self._drain_dev_mem_quiet(quiet_window=0.12, max_wait=0.5) > 0:
                        continue
                    try:
                        verify_reply = self.dev_read_memory(addr, 8, timeout=wait_s, retries=1)
                    except TimeoutError as exc:
                        last_exc = exc
                        continue
                    if verify_reply == candidate and (
                        self._drain_dev_mem_quiet(quiet_window=0.08, max_wait=0.4) == 0
                    ):
                        return candidate
                    last_exc = TimeoutError(f"Unverified ELV retry readback at 0x{addr:08X}")

            raise last_exc

    def read_dflash_32k(
        self,
        *,
        reporter: OperationReporter = NULL_REPORTER,
        timeout: float = 0.4,
        passport: dict[str, Any] | None = None,
    ) -> bytes:
        """Read the full 32 KiB Data Flash (`0xFCFF8000..0xFCFFFFFF`) in 4096 x 8-byte frames."""
        if passport is not None:
            elv_spc_refuse_foreign_variant(
                passport,
                action_ru=source_text("labels.can.elv.32_kb_data_flash_read_0xfcff8000_was", "ru"),
                action_en=source_text("labels.can.elv.32_kb_data_flash_read_0xfcff8000_was", "en"),
            )
        out = bytearray(ELV_DFLASH_COMPACT_SIZE)
        total_chunks = ELV_DFLASH_COMPACT_SIZE // 8
        self.drain_rx(quick=True)
        in_mem = _is_in_memory_bus(self)
        if not in_mem:
            self.drain_until_quiet(ELV_DEV_MEM_RX_ID, quiet_window=0.03, max_wait=0.25)

        with self.suspend_rx_trace():
            # Fast-fail probe (#127, #129): check Pool 0 header (0xFCFF8000, 32 B) and, if all 0x00,
            # Pool 1 header (0xFCFFC000, 32 B). In Renesas EEELib Data Flash (3Q0 905 861 SW 0032),
            # an active pool starts with non-zero directory entries and an erased pool is 0xFF — never
            # all 0x00 across both pools. Aborting here avoids wasting ~2 minutes reading 4096 zero frames.
            reporter.check_cancelled()
            pool0_hdr = bytearray()
            for idx in range(4):
                off = idx * 8
                chunk = self._read_backup_chunk(ELV_DFLASH_BASE_ADDR, out, off, timeout)
                out[off : off + 8] = chunk
                pool0_hdr.extend(chunk)
            prefetched = range(0)
            if not any(pool0_hdr):
                pool1_base_off = ELV_DFLASH_COMPACT_SIZE // 2  # 0x4000
                prefetched = range(pool1_base_off, pool1_base_off + 32, 8)
                for off in prefetched:
                    out[off : off + 8] = self._read_backup_chunk(
                        ELV_DFLASH_BASE_ADDR,
                        out,
                        off,
                        timeout,
                        verified_ranges=(range(pool1_base_off, off, 8),),
                    )
                if not any(out[pool1_base_off : pool1_base_off + 32]):
                    pn = str((passport or {}).get("part_number") or "").strip()
                    sw = str((passport or {}).get("sw_version") or "").strip()
                    if pn and sw:
                        unit = tr("can.elv.pn_sw_sw", pn=pn, sw=sw)
                    elif pn:
                        unit = f' {pn}'
                    elif sw:
                        unit = tr("can.elv.sw_sw", sw=sw)
                    else:
                        unit = ''
                    raise RuntimeError(
                        tr(
                            "can.elv.2b_elv_unit_unit_returned_all_zeros",
                            unit=unit,
                            elv_dflash_base_addr=f'{ELV_DFLASH_BASE_ADDR:08X}',
                            elv_dflash_base_addr_2=f'{ELV_DFLASH_BASE_ADDR + pool1_base_off:08X}',
                        )
                    )

            extra_verified = (prefetched,) if prefetched else ()
            last_nm_wake_t = time.monotonic()
            for idx in range(4, total_chunks):
                if idx % 32 == 0:
                    reporter.check_cancelled()
                now_nm = time.monotonic()
                if not in_mem and idx > 0 and ((idx % 512) == 0 or (now_nm - last_nm_wake_t) >= 2.0):
                    with contextlib.suppress(*TRANSPORT_ERRORS):
                        self.send_raw_frame(ELV_NM_WAKE_ID, ELV_NM_WAKE_PAYLOAD)
                    last_nm_wake_t = time.monotonic()
                    time.sleep(0.003)
                off = idx * 8
                if off not in prefetched:
                    out[off : off + 8] = self._read_backup_chunk(
                        ELV_DFLASH_BASE_ADDR,
                        out,
                        off,
                        timeout,
                        verified_ranges=extra_verified,
                    )
                if (idx + 1) % 256 == 0 or (idx + 1) == total_chunks:
                    reporter.progress(
                        (idx + 1) * 8,
                        ELV_DFLASH_COMPACT_SIZE,
                        unit="B",
                        detail=tr("can.elv.reading_elv_data_flash"),
                    )
        if not in_mem:
            with contextlib.suppress(*TRANSPORT_ERRORS):
                self.send_raw_frame(ELV_NM_WAKE_ID, ELV_NM_WAKE_PAYLOAD)
        return bytes(out)

    def read_dflash_spc64k(
        self,
        *,
        reporter: OperationReporter = NULL_REPORTER,
        timeout: float = 0.4,
    ) -> bytes:
        """Read the full 64 KiB SPC560D Data Flash (`0x00800000..0x0080FFFF`) in 8192 x 8-byte frames.

        Call this only after `elv_spc_require_variant` has confirmed the SPC560D variant: the ELV
        dereferences the requested address directly, so a wrong base address resets the unit.
        """
        out = bytearray(ELV_SPC_DFLASH_SIZE)
        total_chunks = ELV_SPC_DFLASH_SIZE // 8
        self.drain_rx(quick=True)
        in_mem = _is_in_memory_bus(self)
        if not in_mem:
            self.drain_until_quiet(ELV_DEV_MEM_RX_ID, quiet_window=0.03, max_wait=0.25)

        with self.suspend_rx_trace():
            # Fast-fail probe: read the first 64 B of block 0. An erased SPC560D Data Flash reads
            # back as 0xFF, so 64 zero bytes mean either a blocked memory readout or a wrong variant.
            reporter.check_cancelled()
            probe = bytearray()
            for idx in range(8):
                off = idx * 8
                chunk = self._read_backup_chunk(ELV_SPC_DFLASH_BASE_ADDR, out, off, timeout)
                out[off : off + 8] = chunk
                probe.extend(chunk)
            if not any(probe):
                raise RuntimeError(
                    tr(
                        "can.elv.elv_returned_all_zeros_0x00_memory_read",
                        elv_spc_dflash_base_addr=f'{ELV_SPC_DFLASH_BASE_ADDR:08X}',
                    )
                )

            last_nm_wake_t = time.monotonic()
            for idx in range(8, total_chunks):
                if idx % 32 == 0:
                    reporter.check_cancelled()
                now_nm = time.monotonic()
                if not in_mem and idx > 0 and ((idx % 512) == 0 or (now_nm - last_nm_wake_t) >= 2.0):
                    with contextlib.suppress(*TRANSPORT_ERRORS):
                        self.send_raw_frame(ELV_NM_WAKE_ID, ELV_NM_WAKE_PAYLOAD)
                    last_nm_wake_t = time.monotonic()
                    time.sleep(0.003)
                off = idx * 8
                chunk = self._read_backup_chunk(ELV_SPC_DFLASH_BASE_ADDR, out, off, timeout)
                out[off : off + 8] = chunk
                if (idx + 1) % 256 == 0 or (idx + 1) == total_chunks:
                    reporter.progress(
                        (idx + 1) * 8,
                        ELV_SPC_DFLASH_SIZE,
                        unit="B",
                        detail=tr("can.elv.reading_elv_data_flash_spc560d"),
                    )
        if not in_mem:
            with contextlib.suppress(*TRANSPORT_ERRORS):
                self.send_raw_frame(ELV_NM_WAKE_ID, ELV_NM_WAKE_PAYLOAD)
        return bytes(out)


def _warn_dpdu_29bit_elv(reporter: OperationReporter) -> None:
    reporter.warning(
        tr("can.elv.29_bit_d_pdu_rawmode_2b_elv")
    )


@contextlib.contextmanager
def _managed_elv_session(
    port: str,
    *,
    interface: str = "slcan",
    log_path: Path | None = None,
    bus: Any | None = None,
    via_gateway: bool = False,
    gateway_bridge: bool = False,
    gateway_channel: int = 0,
    needs_raw_komfort: bool = False,
    bridge_error_msg: str | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> Iterator[tuple[ElvCanLink, bool]]:
    """Open an `ElvCanLink` over direct Komfort CAN or behind J533 gateway (with optional ch0 bridge for 29-bit frames)."""
    if not via_gateway or not needs_raw_komfort:
        if needs_raw_komfort and interface == "dpdu":
            _warn_dpdu_29bit_elv(reporter)
        with ElvCanLink(
            port,
            interface=interface,
            log_path=log_path,
            bus=bus,
            via_gateway=via_gateway,
        ) as link:
            if needs_raw_komfort and (
                bool(getattr(link.bus, "uds_only", False)) or bool(getattr(link.bus, "nonraw", None))
            ):
                raise RuntimeError(
                    tr("can.elv.direct_bench_operations_2b_elv_raw_0x3dc")
                )
            if not needs_raw_komfort and link._should_use_hw_uds():
                with link.uds_session() as active:
                    if not active:
                        refusal = str(getattr(link.bus, "uds_refusal", "") or "").strip()
                        detail = f" ({refusal})" if refusal else ""
                        raise RuntimeError(
                            tr(
                                "can.elv.d_pdu_adapter_could_not_open_hardware_2",
                                uds_tx_id=f'{link.UDS_TX_ID:03X}',
                                uds_rx_id=f'{link.UDS_RX_ID:03X}',
                                detail=detail,
                            )
                        )
                    yield link, False
                return
            if needs_raw_komfort and bus is None and interface == "dpdu":
                from contitool.can.bridge import ensure_dpdu_rx_allowlist

                ensure_dpdu_rx_allowlist(interface, link.bus, ELV_BRIDGE_RX_FILTER)
            if not via_gateway:
                link.send_elv_wake_burst()
            yield link, False
        return

    if not gateway_bridge:
        raise RuntimeError(
            bridge_error_msg
            or tr("can.elv.reading_32_kb_elv_data_flash_29")
        )

    if interface == "dpdu":
        _warn_dpdu_29bit_elv(reporter)

    from contitool.can.bridge import j533_can_bridge

    with j533_can_bridge(
        port,
        interface=interface,
        target_channel=gateway_channel,
        log_path=None,
        bus=bus,
        target_rx_filter=ELV_BRIDGE_RX_FILTER,
        reporter=reporter,
    ) as bridge:
        with ElvCanLink(
            port,
            interface=interface,
            log_path=log_path,
            bus=bridge.bus,
            via_gateway=False,
        ) as br_link:
            br_link.send_elv_wake_burst()
            yield br_link, True


def _read_elv_passport_and_status(
    link: ElvCanLink,
    *,
    read_dtcs: bool = True,
) -> tuple[dict[str, Any], dict[str, Any], dict[int, bytes], list[dict[str, Any]] | None]:
    ok, in_bl = link.probe_uds_channel(timeout=0.9)
    if not ok:
        if not link.via_gateway:
            link.send_elv_wake_burst(count=4)
            ok, in_bl = link.probe_uds_channel(timeout=1.1)
        if not ok:
            raise RuntimeError(
                tr("can.elv.steering_column_lock_elv_2b_0x731_0x79b")
            )

    passport: dict[str, Any] = {
        "in_bootloader": in_bl,
        "uds_tx_id": f"0x{link.UDS_TX_ID:X}",
        "uds_rx_id": f"0x{link.UDS_RX_ID:X}",
    }
    raw_dids: dict[int, bytes] = {}

    for key, did in ELV_PASSPORT_DIDS:
        try:
            raw = link.request_uds(bytes([0x22, (did >> 8) & 0xFF, did & 0xFF]), 0x62, timeout=1.2)[3:]
        except (*TRANSPORT_ERRORS, UdsNegativeResponse, UnexpectedUdsResponse):
            continue
        raw_dids[did] = raw
        if key == "coding":
            passport["coding_hex"] = raw.hex().upper()
        elif key == "f1df":
            passport["f1df_hex"] = raw.hex().upper()
            if raw:
                passport["in_bootloader"] = bool(raw[0] & 0x04)
        else:
            val = _clean_ascii(raw)
            if val:
                passport[key] = val

    for did in ELV_STATUS_DIDS:
        try:
            raw = link.request_uds(bytes([0x22, (did >> 8) & 0xFF, did & 0xFF]), 0x62, timeout=1.2)[3:]
        except (*TRANSPORT_ERRORS, UdsNegativeResponse, UnexpectedUdsResponse):
            continue
        raw_dids[did] = raw

    status = elv_decode_status_dids(raw_dids)

    dtcs: list[dict[str, Any]] | None = None
    if read_dtcs:
        dtcs = _read_elv_dtcs_in_session(link)

    return passport, status, raw_dids, dtcs


def _read_elv_dtcs_in_session(link: ElvCanLink) -> list[dict[str, Any]] | None:
    raw_resp: bytes | None = None
    used_mask: int | None = None
    for mask in (0x09, 0xFF):
        try:
            raw_resp = link.request_uds(bytes([0x19, 0x02, mask]), 0x59, timeout=1.5)
            used_mask = mask
            break
        except (*TRANSPORT_ERRORS, UdsNegativeResponse, UnexpectedUdsResponse):
            continue
    # Only a complete 59 02 response with no DTC records confirms an empty list.
    if raw_resp is None or not is_dtc_list_response(raw_resp):
        return None
    body = raw_resp[3:]
    out: list[dict[str, Any]] = []
    for off in range(0, len(body) - 3, 4):
        code = (body[off] << 16) | (body[off + 1] << 8) | body[off + 2]
        st = body[off + 3]
        grp = dtc_group(st)
        if used_mask == 0xFF and grp == "untested":
            continue
        disp, desc = describe_elv(code)
        out.append(
            {
                "code": code,
                "code_hex": f"{code:06X}",
                "display": disp,
                "description": desc,
                "status": st,
                "status_hex": f"0x{st:02X}",
                "group": grp,
                "status_text": dtc_status_text(st),
            }
        )
    return out


def _verify_live_02f9(
    link: ElvCanLink,
    k5: bytes,
    passport: dict[str, Any],
    raw_dids: dict[int, bytes],
) -> dict[str, Any]:
    """Perform a read-only `22 02E0 -> 22 02F9` cryptographic verification against the live ELV."""
    fazit_val: bytes | str = raw_dids.get(0xF17C, b"")
    vin_val: bytes | str = raw_dids.get(0xF190, b"")
    did_02ed = raw_dids.get(0x02ED, b"")
    did_02ee = raw_dids.get(0x02EE, b"")

    # Re-read fresh raw F17C/F190/02ED/02EE if any piece was absent or stale
    if not fazit_val:
        with contextlib.suppress(*TRANSPORT_ERRORS, UdsNegativeResponse, UnexpectedUdsResponse):
            got = link.request_uds(b"\x22\xf1\x7c", 0x62, timeout=1.2)[3:]
            if got:
                raw_dids[0xF17C] = got
                fazit_val = got
    if not fazit_val:
        fazit_val = passport.get("fazit", "")

    if not vin_val:
        with contextlib.suppress(*TRANSPORT_ERRORS, UdsNegativeResponse, UnexpectedUdsResponse):
            got = link.request_uds(b"\x22\xf1\x90", 0x62, timeout=1.2)[3:]
            if got:
                raw_dids[0xF190] = got
                vin_val = got
    if not vin_val:
        vin_val = passport.get("vin", "") or ("-" * 17)

    if len(did_02ed) != 10:
        with contextlib.suppress(*TRANSPORT_ERRORS, UdsNegativeResponse, UnexpectedUdsResponse):
            did_02ed = link.request_uds(b"\x22\x02\xed", 0x62, timeout=1.2)[3:]
            if len(did_02ed) == 10:
                raw_dids[0x02ED] = did_02ed
    if len(did_02ee) != 10:
        with contextlib.suppress(*TRANSPORT_ERRORS, UdsNegativeResponse, UnexpectedUdsResponse):
            did_02ee = link.request_uds(b"\x22\x02\xee", 0x62, timeout=1.2)[3:]
            if len(did_02ee) == 10:
                raw_dids[0x02EE] = did_02ee

    if not (fazit_val and len(did_02ed) == 10 and len(did_02ee) == 10):
        return {
            "verified": False,
            "match": False,
            "reason": tr("can.elv.missing_fazit_02ed_02ee_02f9_check"),
        }

    try:
        c_diag = link.request_uds(b"\x22\x02\xe0", 0x62, timeout=1.2)[3:]
        resp_02f9 = link.request_uds(b"\x22\x02\xf9", 0x62, timeout=1.5)[3:]
    except (*TRANSPORT_ERRORS, UdsNegativeResponse, UnexpectedUdsResponse) as exc:
        return {"verified": False, "match": False, "reason": str(exc)}

    if len(c_diag) < 4 or len(resp_02f9) < 5:
        return {
            "verified": False,
            "match": False,
            "reason": tr(
                "can.elv.short_02e0_c_diag_count_b_02f9",
                c_diag_count=len(c_diag),
                resp_02f9_count=len(resp_02f9),
            ),
        }

    check = elv_verify_02f9(
        k5,
        resp_02f9[:5],
        fazit=fazit_val,
        vin=vin_val,
        did_02ed=did_02ed,
        did_02ee=did_02ee,
        c_diag=c_diag[:4],
    )
    if not check.get("match"):
        # `02ED` / `02EE` in `raw_dids` may be stale across `11 02` resets (slave status byte changes on reboot).
        with contextlib.suppress(*TRANSPORT_ERRORS, UdsNegativeResponse, UnexpectedUdsResponse):
            fresh_ed = link.request_uds(b"\x22\x02\xed", 0x62, timeout=1.2)[3:]
            fresh_ee = link.request_uds(b"\x22\x02\xee", 0x62, timeout=1.2)[3:]
            fresh_c = link.request_uds(b"\x22\x02\xe0", 0x62, timeout=1.2)[3:]
            fresh_f9 = link.request_uds(b"\x22\x02\xf9", 0x62, timeout=1.5)[3:]
            if len(fresh_ed) == 10 and len(fresh_ee) == 10 and len(fresh_c) >= 4 and len(fresh_f9) >= 5:
                raw_dids[0x02ED] = fresh_ed
                raw_dids[0x02EE] = fresh_ee
                retry_check = elv_verify_02f9(
                    k5,
                    fresh_f9[:5],
                    fazit=fazit_val,
                    vin=vin_val,
                    did_02ed=fresh_ed,
                    did_02ee=fresh_ee,
                    c_diag=fresh_c[:4],
                )
                retry_check["verified"] = True
                retry_check["c_diag_hex"] = fresh_c[:4].hex().upper()
                return retry_check
    check["verified"] = True
    check["c_diag_hex"] = c_diag[:4].hex().upper()
    return check


def _extract_block33_record_image(parsed: dict[str, Any] | None, *, spc: bool = False) -> bytes | None:
    """Return `[payload][flags][BE CRC-32]` of the resting EEH scratch record (`0x07F9` on SPC560D, `0x0789` on V850)."""
    if not isinstance(parsed, dict):
        return None
    target_vaddr = 0x07F9 if spc else 0x0789
    for rec in parsed.get("records") or ():
        if rec.get("vaddr") == target_vaddr and rec.get("crc_ok") and rec.get("data_hex"):
            try:
                raw = bytes.fromhex(str(rec["data_hex"]))
            except ValueError:
                return None
            if len(raw) < 48:
                return None
            fl = rec.get("flags")
            scrc = rec.get("stored_crc")
            if fl is not None and scrc is not None:
                with contextlib.suppress(ValueError, TypeError, struct.error):
                    return raw + bytes([int(fl) & 0xFF]) + struct.pack(">I", int(scrc) & 0xFFFF_FFFF)
            return raw
    return None


def _extract_spc_block8_record_image(parsed: dict[str, Any] | None) -> bytes | None:
    """Return `[payload][flags][BE CRC-32]` of SPC560D Block 8 (`0x03D9` / `0x0391` / `0x0421`, resting in Copy 1 & Copy 2)."""
    if not isinstance(parsed, dict):
        return None
    for target_vaddr in (0x03D9, 0x0391, 0x0421):
        for rec in parsed.get("records") or ():
            if rec.get("vaddr") == target_vaddr and rec.get("crc_ok") and rec.get("data_hex"):
                try:
                    raw = bytes.fromhex(str(rec["data_hex"]))
                except ValueError:
                    return None
                if len(raw) < 64:
                    return None
                fl = rec.get("flags")
                scrc = rec.get("stored_crc")
                if fl is not None and scrc is not None:
                    with contextlib.suppress(ValueError, TypeError, struct.error):
                        return raw + bytes([int(fl) & 0xFF]) + struct.pack(">I", int(scrc) & 0xFFFF_FFFF)
                return raw
    return None


def _extract_block33_bytes(parsed: dict[str, Any] | None, *, spc: bool = False) -> bytes | None:
    """Return the unencrypted resting EEH scratch payload (`Block 33` `0x07F9` on SPC560D, `0x0789` on V850) if CRC-valid."""
    if not isinstance(parsed, dict):
        return None
    target_vaddr = 0x07F9 if spc else 0x0789
    for rec in parsed.get("records") or ():
        if rec.get("vaddr") == target_vaddr and rec.get("crc_ok") and rec.get("data_hex"):
            try:
                raw = bytes.fromhex(str(rec["data_hex"]))
            except ValueError:
                return None
            if len(raw) >= 48:
                return raw
    return None


def _buf_has_valid_spc_eeh_record(buf: bytes) -> bool:
    """Return True if `buf` starts with a CRC-32-valid SPC560D EEH record (16/32/48/64 B payload + flags + BE CRC-32)."""
    for plain_len in (64, 48, 32, 16):
        if len(buf) < plain_len + 5:
            continue
        payload = buf[:plain_len]
        flags = buf[plain_len]
        if (flags & 0x01) != 0x01 or (flags & 0xF0) != 0:
            continue
        if payload == b"\x00" * plain_len or payload == b"\xff" * plain_len:
            continue
        stored_crc = struct.unpack_from(">I", buf, plain_len + 1)[0]
        if stored_crc == elv_crc32(payload + bytes([flags])):
            return True
    return False


def _locate_spc_eeh_ram_scratch(
    link: ElvCanLink,
    parsed: dict[str, Any] | None,
    *,
    reporter: OperationReporter = NULL_REPORTER,
    default_slot0: int = ELV_SPC_RAM_BLOCK3_ADDRS[0],
    stage1_bufs: dict[int, bytes] | None = None,
) -> tuple[int, bool]:
    """Verify default SPC560D EEH staging slot (`0x400019F1`) or dynamically locate it in SRAM across SW revisions.

    Returns `(slot0_addr, shifted)` where `shifted` is True only when a non-default `.bss` location was
    confirmed by matching resting Block 33 (`0x07F9` in Copy 0) or twin resting Block 8 (`0x03D9` in Copy 1 & 2).
    """
    b33_img = _extract_block33_record_image(parsed, spc=True)
    b8_img = _extract_spc_block8_record_image(parsed)

    def _read_72(base_addr: int) -> bytes | None:
        buf = bytearray()
        cached_56 = (stage1_bufs or {}).get(base_addr)
        if cached_56 is not None and len(cached_56) >= 56:
            buf.extend(cached_56[:56])
            start_off = 56
        else:
            start_off = 0
        for off in range(start_off, 72, 8):
            try:
                buf.extend(link.dev_read_memory(base_addr + off, 8, timeout=0.25, retries=2))
            except (*TRANSPORT_ERRORS, ValueError):
                return None
        return bytes(buf)

    buf0 = _read_72(default_slot0)
    if buf0 is None:
        return default_slot0, False
    if (
        (b33_img is not None and buf0[: len(b33_img)] == b33_img)
        or (b8_img is not None and buf0[: len(b8_img)] == b8_img)
        or _buf_has_valid_spc_eeh_record(buf0)
    ):
        return default_slot0, False

    buf1 = _read_72(default_slot0 + 0x68)
    if buf1 is not None and (
        (b8_img is not None and buf1[: len(b8_img)] == b8_img)
        or _buf_has_valid_spc_eeh_record(buf1)
    ):
        return default_slot0, False

    if (b33_img is None or len(b33_img) < 69) and (b8_img is None or len(b8_img) < 69):
        return default_slot0, False

    in_mem = _is_in_memory_bus(link)
    last_nm_t = time.monotonic()
    # Stay strictly above the blocked encrypted EEH mirror (0x400010F5..0x4000115E).
    windows = (
        (0x4000_1600, 0x4000_2000),
        (0x4000_1200, 0x4000_3000),
    )
    read_cache: dict[int, bytes] = {}
    for win_lo, win_hi in windows:
        buf = bytearray()
        consec_fail = 0
        for addr in range(win_lo, win_hi, 8):
            reporter.check_cancelled()
            if not in_mem and (time.monotonic() - last_nm_t) >= 2.0:
                with contextlib.suppress(*TRANSPORT_ERRORS):
                    link.send_raw_frame(ELV_NM_WAKE_ID, ELV_NM_WAKE_PAYLOAD)
                last_nm_t = time.monotonic()
            cached = read_cache.get(addr)
            if cached is None:
                try:
                    cached = link.dev_read_memory(addr, 8, timeout=0.25, retries=1)
                    consec_fail = 0
                except (*TRANSPORT_ERRORS, ValueError):
                    cached = b"\x00" * 8
                    consec_fail += 1
                    if consec_fail >= 6:
                        break
                read_cache[addr] = cached
            buf.extend(cached)
        raw_win = bytes(buf)

        if b33_img is not None and len(b33_img) >= 69:
            needle_off = 24
            needle = b33_img[needle_off:]
            search_pos = 0
            while True:
                hit = raw_win.find(needle, search_pos)
                if hit < 0:
                    break
                prefix_pos = hit - needle_off
                if prefix_pos >= 0 and raw_win[prefix_pos : prefix_pos + len(b33_img)] == b33_img:
                    cand_base = win_lo + prefix_pos
                    if 0x4000_1200 <= cand_base <= 0x4000_3D00:
                        return cand_base, cand_base != default_slot0
                search_pos = hit + 1

        if b8_img is not None and len(b8_img) >= 69:
            search_pos = 0
            while True:
                hit = raw_win.find(b8_img, search_pos)
                if hit < 0:
                    break
                twin = hit + 0x68
                if twin + len(b8_img) <= len(raw_win) and raw_win[twin : twin + len(b8_img)] == b8_img:
                    cand_slot0 = win_lo + hit - 0x68
                    if 0x4000_1200 <= cand_slot0 <= 0x4000_3D00:
                        return cand_slot0, cand_slot0 != default_slot0
                search_pos = hit + 1

    return default_slot0, False


def _locate_v850_eeh_ram_scratch(
    link: ElvCanLink,
    parsed: dict[str, Any] | None,
    *,
    reporter: OperationReporter = NULL_REPORTER,
) -> int | None:
    """Locate V850 EEH Copy 0 scratch buffer in `.sbss` by matching resting Block 33 (`0x0789` + CRC-32 trailer)."""
    b33_img = _extract_block33_record_image(parsed, spc=False)
    if b33_img is None or len(b33_img) < 56:
        return None
    # Use the distinctive tail (including non-zero sentinel bytes + flags + 32-bit CRC) to avoid all-zero prefix ambiguity
    needle_off = 24 if len(b33_img) >= 69 else 0
    needle = b33_img[needle_off:]
    in_mem = _is_in_memory_bus(link)
    last_nm_t = time.monotonic()

    # Scan radially: narrow +-384 B window around SW 0032's 0xFFFFD4D5 first, then wider .sbss 0xFFFFCC00..0xFFFFD840
    windows = (
        (0xFFFF_D350, 0xFFFF_D660),
        (0xFFFF_CC00, 0xFFFF_D840),
    )
    read_cache: dict[int, bytes] = {}
    for win_lo, win_hi in windows:
        buf = bytearray()
        for addr in range(win_lo, win_hi, 8):
            reporter.check_cancelled()
            if not in_mem and (time.monotonic() - last_nm_t) >= 2.0:
                with contextlib.suppress(*TRANSPORT_ERRORS):
                    link.send_raw_frame(ELV_NM_WAKE_ID, ELV_NM_WAKE_PAYLOAD)
                last_nm_t = time.monotonic()
            cached = read_cache.get(addr)
            if cached is None:
                try:
                    cached = link.dev_read_memory(addr, 8, timeout=0.30, retries=2)
                except (*TRANSPORT_ERRORS, ValueError):
                    cached = b"\x00" * 8
                read_cache[addr] = cached
            buf.extend(cached)
        hit = bytes(buf).find(needle)
        if hit >= 0:
            cand_base = win_lo + hit - needle_off
            if 0xFFFF_B500 <= cand_base <= 0xFFFF_D770:
                # Verify full prefix matches b33_img[:24] as well
                prefix_pos = hit - needle_off
                if prefix_pos >= 0 and bytes(buf[prefix_pos : prefix_pos + len(b33_img)]) == b33_img:
                    return cand_base
    return None


def _build_spc_k5_filters(
    parsed: dict[str, Any] | None,
    dflash_bytes: bytes | None,
    *,
    passport: dict[str, Any] | None = None,
    raw_dids: dict[int, bytes] | None = None,
) -> tuple[
    tuple[set[bytes], set[bytes]],
    tuple[set[bytes], set[bytes]],
    tuple[set[bytes], set[bytes]],
    list[tuple[int, int]],
]:
    """Collect known on-flash 8-byte slices at K_5 offsets (17, 25) and unencrypted Block 3 CRC-32 trailers."""
    known: tuple[set[bytes], set[bytes]] = (set(), set())
    early: tuple[set[bytes], set[bytes]] = (set(), set())
    later_raw: tuple[set[bytes], set[bytes]] = (set(), set())
    b3_trailers: list[tuple[int, int]] = []
    offs = (17, 25)

    def _add_b3_trailer(flags_val: int, stored_crc_val: int) -> None:
        item = (flags_val & 0xFF, stored_crc_val & 0xFFFF_FFFF)
        if item not in b3_trailers:
            b3_trailers.append(item)

    def _register_slot(data_id: int, slot_104: bytes) -> None:
        img = slot_104[:0x68].ljust(0x68, b"\xff")
        for idx, off in enumerate(offs):
            sl = img[off : off + 8]
            if sl not in (b"\xff" * 8, b"\x00" * 8):
                known[idx].add(sl)
                if data_id <= 10:
                    early[idx].add(sl)
                else:
                    later_raw[idx].add(sl)
            for k in range(1, 8):
                part = sl[:k] + (b"\xff" * (8 - k))
                if part not in (b"\xff" * 8, b"\x00" * 8):
                    known[idx].add(part)

    if parsed is None and dflash_bytes and len(dflash_bytes) == ELV_SPC_DFLASH_SIZE:
        with contextlib.suppress(Exception):
            parsed = elv_spc_parse_dflash(dflash_bytes)

    if isinstance(parsed, dict):
        for rec in parsed.get("records") or ():
            did = int(rec.get("data_id") or 0)
            if not (1 <= did <= ELV_SPC_EEE_MAX_DATA_ID):
                continue
            if did in (8, 9, 10) and rec.get("present", True):
                if rec.get("flags") is not None and rec.get("stored_crc") is not None:
                    with contextlib.suppress(ValueError, TypeError):
                        _add_b3_trailer(int(rec["flags"]), int(rec["stored_crc"]))
            if did not in (8, 9, 10) and rec.get("crc_ok") and rec.get("data_hex") and rec.get("stored_crc") is not None:
                try:
                    pt = bytes.fromhex(str(rec["data_hex"]))
                    fl = int(rec.get("flags") or 0) & 0xFF
                    crc_b = struct.pack(">I", int(rec["stored_crc"]) & 0xFFFF_FFFF)
                    _register_slot(did, pt + bytes([fl]) + crc_b + b"\xff\xff\xff")
                except (ValueError, TypeError, struct.error):
                    pass
            if dflash_bytes and len(dflash_bytes) == ELV_SPC_DFLASH_SIZE and rec.get("raw64k_offset_hex"):
                try:
                    roff = int(str(rec["raw64k_offset_hex"]), 16)
                    vlen = int(rec.get("vlen") or 0)
                    if 0 <= roff and roff + 8 + vlen <= len(dflash_bytes) and 8 <= vlen <= 0x68:
                        raw_slot = dflash_bytes[roff + 8 : roff + 8 + vlen]
                        if did not in (8, 9, 10) or (len(raw_slot) >= 49 and (raw_slot[48] & 0x06) == 0x02):
                            _register_slot(did, raw_slot)
                except (ValueError, TypeError):
                    pass

    valid_b3_by_did: dict[int, tuple[int, int]] = {}
    fallback_b3_by_did: dict[int, tuple[int, int]] = {}
    if dflash_bytes and len(dflash_bytes) == ELV_SPC_DFLASH_SIZE:
        for blk_base in range(0, ELV_SPC_DFLASH_SIZE, ELV_SPC_DFLASH_BLOCK_SIZE):
            pos = blk_base + ELV_SPC_EEE_BLOCK_HEADER_SIZE
            blk_end = blk_base + ELV_SPC_DFLASH_BLOCK_SIZE
            while pos + 8 <= blk_end:
                st, did, dsize = struct.unpack_from(">IHH", dflash_bytes, pos)
                if st == 0xFFFF_FFFF and did == 0xFFFF and dsize == 0xFFFF:
                    break
                if not (1 <= did <= ELV_SPC_EEE_MAX_DATA_ID and 8 <= dsize <= 0x100):
                    break
                stride = elv_spc_eee_record_stride(dsize)
                if pos + stride > blk_end:
                    break
                if dsize <= 0x68:
                    raw_slot = dflash_bytes[pos + 8 : pos + 8 + dsize]
                    if did not in (8, 9, 10) or (len(raw_slot) >= 49 and (raw_slot[48] & 0x06) == 0x02):
                        _register_slot(did, raw_slot)
                    if did in (8, 9, 10) and dsize == 56:
                        tr_pair = (raw_slot[48], struct.unpack_from(">I", raw_slot, 49)[0])
                        if st == ELV_SPC_EEE_RECORD_VALID:
                            valid_b3_by_did[did] = tr_pair
                        elif st in (ELV_SPC_EEE_RECORD_PROG_COMPLETE, ELV_SPC_EEE_RECORD_TRANS_VALID):
                            fallback_b3_by_did[did] = tr_pair
                pos += stride

    if not b3_trailers:
        src_b3 = valid_b3_by_did or fallback_b3_by_did
        for did3 in (8, 9, 10):
            if did3 in src_b3:
                _add_b3_trailer(*src_b3[did3])

    # Pre-filter known decrypted Block 0 fields (F191 hw_part_number @ +25..+33, F197 system_name @ +13..+25)
    # when Block 0 is AES-encrypted with a custom seed10 on SW 0021 / 0040.
    hw_pn_b = b""
    if isinstance(raw_dids, dict) and raw_dids.get(0xF191):
        hw_pn_b = bytes(raw_dids[0xF191])
    elif isinstance(passport, dict) and passport.get("hw_part_number"):
        hw_pn_b = str(passport["hw_part_number"]).encode("ascii", errors="ignore")
    if hw_pn_b:
        hw_sl = hw_pn_b[:11].ljust(11, b" ")[:8]
        if hw_sl not in (b"\xff" * 8, b"\x00" * 8):
            known[1].add(hw_sl)
            early[1].add(hw_sl)

    sys_b = b""
    if isinstance(raw_dids, dict) and raw_dids.get(0xF197):
        sys_b = bytes(raw_dids[0xF197])
    elif isinstance(passport, dict) and passport.get("system_name"):
        sys_b = str(passport["system_name"]).encode("ascii", errors="ignore")
    if sys_b:
        sys_sl = sys_b[:12].ljust(12, b" ")[4:12]
        if sys_sl not in (b"\xff" * 8, b"\x00" * 8):
            known[0].add(sys_sl)
            early[0].add(sys_sl)

    post_b3: tuple[set[bytes], set[bytes]] = (
        later_raw[0] - early[0],
        later_raw[1] - early[1],
    )
    return known, early, post_b3, b3_trailers


def _verify_spc_k5_against_trailers(
    k5_16: bytes,
    *,
    vin_candidates: Sequence[bytes],
    pc: int,
    brand: int,
    mode: int,
    cfg_bit7: int | None,
    b3_trailers: Sequence[tuple[int, int]],
) -> int | None:
    """Return matching Block 3 `config` byte if `k5_16` reproduces any stored SPC560D Block 3 CRC-32 trailer."""
    valid_vins = [v for v in vin_candidates if len(v) == 17]
    if len(k5_16) != 16 or not valid_vins or not b3_trailers:
        return None
    if cfg_bit7 is not None:
        bit7 = cfg_bit7 & 0x80
        cfg_order = [
            bit7,
            *[c for c in range(256) if c != bit7 and (c & 0x80) == bit7],
            *[c for c in range(256) if (c & 0x80) != bit7],
        ]
    else:
        cfg_order = [0x80, 0x00, *[c for c in range(256) if c not in (0x00, 0x80)]]

    buf = bytearray(49)
    buf[17:33] = k5_16
    buf[33] = pc & 0xFF
    buf[35] = brand & 0xFF
    buf[36] = mode & 0xFF
    for vin_b in valid_vins:
        buf[0:17] = vin_b
        for fl, scrc in b3_trailers:
            buf[48] = fl & 0xFF
            for pad_byte in (0x00, 0xFF):
                buf[37:48] = bytes([pad_byte]) * 11
                for cfg in cfg_order:
                    buf[34] = cfg
                    if elv_crc32(buf) == scrc:
                        return cfg
    return None


def _only_encrypted_eeh_failed(parsed: dict[str, Any]) -> bool:
    """Return True when all unencrypted EEH records passed CRC-32 and only AES-encrypted records failed."""
    total = int(parsed.get("crc_total_count") or 0)
    valid = int(parsed.get("crc_valid_count") or 0)
    enc_total = int(parsed.get("encrypted_crc_total_count") or 0)
    enc_valid = int(parsed.get("encrypted_crc_valid_count") or 0)
    unenc_total = total - enc_total
    unenc_valid = valid - enc_valid
    return (
        not bool(parsed.get("all_crc_ok"))
        and enc_total > 0
        and not bool(parsed.get("encrypted_crc_ok", True))
        and unenc_total > 0
        and unenc_valid == unenc_total
    )


def _apply_ram_recovery_to_parsed(parsed: dict[str, Any], ram_rec: dict[str, Any]) -> None:
    """Populate `parsed['ram_recovery']` and `parsed['block34']` with `22 02F9`-verified Block 34 fields."""
    parsed["ram_recovery"] = ram_rec
    parsed["block34"].update(
        {
            "slot_a_hex": ram_rec["slot_a_hex"],
            "config": ram_rec["config"],
            "config_hex": ram_rec["config_hex"],
            "power_class": ram_rec["power_class"],
            "power_class_hex": ram_rec["power_class_hex"],
            "brand": ram_rec["brand"],
            "brand_hex": ram_rec["brand_hex"],
            "mode": ram_rec["mode"],
            "mode_hex": f"0x{ram_rec['mode']:02X}",
            "mode_label": elv_mode_label(ram_rec["mode"]),
            "vin": ram_rec["vin"],
            "ram_recovered": True,
            "crc_ok": False,
        }
    )


def _apply_wfs5_idp_recovery_to_parsed(parsed: dict[str, Any], rec: dict[str, Any]) -> None:
    """Populate `parsed['wfs5_idp_recovery']` and `parsed['block04']` with WFS5-verified `IDp` (and `IDac`)."""
    parsed["wfs5_idp_recovery"] = dict(rec)
    idac_state = rec.get("idac_state")
    b04_upd: dict[str, Any] = {
        "idp_hex": str(rec.get("idp_hex") or "").upper(),
        "wfs5_recovered": True,
        "crc_ok": False,
    }
    if rec.get("idac_hex"):
        b04_upd["idac_hex"] = str(rec["idac_hex"]).upper()
    if idac_state is not None:
        b04_upd["idac_state"] = int(idac_state)
        b04_upd["idac_state_hex"] = f"0x{int(idac_state):02X}"
        b04_upd["idac_state_label"] = elv_idac_state_label(int(idac_state))
    parsed["block04"].update(b04_upd)


def _send_02e1_reset_idac(link: ElvCanLink, k5: bytes) -> tuple[bytes, bytes]:
    """Execute `22 02E0 -> 2E 02E1 [CRC16] 04 80` to clear learned `IDac` (`0xAA/0x55 -> 0x00`)."""
    with contextlib.suppress(*TRANSPORT_ERRORS, UdsNegativeResponse, UnexpectedUdsResponse):
        link.request_uds(b"\x10\x03", 0x50, timeout=1.2)
    c_diag = link.request_uds(b"\x22\x02\xe0", 0x62, timeout=1.5)[3:7]
    if len(c_diag) != 4 or c_diag == b"\x00\x00\x00\x00":
        raise RuntimeError(
            tr("can.elv.invalid_did_0x02e0_challenge_c_diag", c_diag=c_diag.hex().upper())
        )
    cmd, arg = ELV_CMD_RESET_IDAC
    payload_4 = elv_build_02e1_payload(k5, c_diag, cmd=cmd, arg=arg)
    link.request_uds(b"\x2e\x02\xe1" + payload_4, 0x6E, timeout=4.0)
    if not _is_in_memory_bus(link):
        time.sleep(0.14)
    return c_diag, payload_4


def _probe_wfs5_casc_once(
    link: ElvCanLink,
    k5: bytes,
    power_class: int,
    idac_2b: bytes,
    *,
    exclude_r: bytes | None = None,
    timeout: float = 0.7,
) -> dict[str, Any]:
    """Send one autonomous `0x01B` `'casc'` frame and verify ELV's `0x01A` Type 3 reply (`FUN_ram_000272aa`)."""
    in_mem = _is_in_memory_bus(link)
    while True:
        r_chal = secrets.token_bytes(4)
        if r_chal != b"\x00\x00\x00\x00" and r_chal != exclude_r:
            break
    frame_01b = elv_build_wfs5_01b_casc_request(k5, power_class, r_chal, idac_2b)
    link.drain_rx(quick=True)
    link.send_raw_frame(ELV_WFS_KOMBI_CAN_ID, frame_01b)

    raw_01a: bytes | None = None
    if in_mem:
        for _ in range(32):
            msg = link.bus.recv(timeout=0.0)
            if msg is None:
                break
            raw = bytes(msg.data)
            link.rx_frames += 1
            link._write_trace("rx", msg.arbitration_id, msg.dlc, raw)
            if msg.arbitration_id == ELV_WFS_ELV_CAN_ID and len(raw) >= 8 and raw[0] == 0x03:
                raw_01a = raw[:8]
                break
    else:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            rem = deadline - time.monotonic()
            msg = link.bus.recv(timeout=min(0.025, max(0.005, rem)))
            if msg is None:
                continue
            raw = bytes(msg.data)
            link.rx_frames += 1
            link._write_trace("rx", msg.arbitration_id, msg.dlc, raw)
            if msg.arbitration_id == ELV_WFS_ELV_CAN_ID and len(raw) >= 8 and raw[0] == 0x03:
                raw_01a = raw[:8]
                break

    if raw_01a is None:
        return {
            "replied": False,
            "ok": False,
            "mac_match": False,
            "auth_granted": False,
            "state_byte": None,
            "recovered_idp_hex": "",
            "r_challenge": r_chal,
            "r_challenge_hex": r_chal.hex().upper(),
            "raw_01a_hex": "",
        }

    ver = elv_verify_wfs5_01a_reply(k5, power_class, raw_01a, r_challenge=r_chal)
    return {
        "replied": True,
        "ok": bool(ver["ok"]),
        "mac_match": bool(ver["mac_match"]),
        "auth_granted": bool(ver["auth_granted"]),
        "state_byte": int(ver["state_byte"]),
        "recovered_idp_hex": str(ver["recovered_idp_hex"]).upper() if ver["ok"] else "",
        "r_challenge": r_chal,
        "r_challenge_hex": r_chal.hex().upper(),
        "raw_01a_hex": raw_01a.hex().upper(),
    }


def _recover_idp_via_wfs5_casc(
    link: ElvCanLink,
    *,
    k5: bytes,
    power_class: int,
    mode: int | None,
    bolt_state: int | None,
    idac_locked: bool | None,
    cluster_idac: bytes | str | None = None,
    allow_reset_idac: bool = False,
    lock_cluster_idac: bool = False,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Recover ELV's 2-byte partner MAC `IDp` over Komfort CAN via `0x01B` `'casc'` -> `0x01A` Type 3.

    Requires 2 independent random challenges (`R1 != R2`) matching both the 16-bit WFS5 MAC and the
    recovered 2-byte `IDp` (`2^-48` false-positive bound) before accepting the result.
    - When `idac_locked is True` and `cluster_idac` is supplied: strictly read-only (zero ECU writes).
    - When `idac_locked is False` (unlearned) or `allow_reset_idac=True`: performs the 2-step `0x00 -> 0x55 -> 0xAA`
      probe and restores `idac_state -> 0x00` via `2E 02E1 (04 80)` in a `finally` block unless `lock_cluster_idac=True`.
    """
    in_mem = _is_in_memory_bus(link)
    if (
        bool(link.via_gateway)
        or bool(getattr(link, "_hw_uds", False))
        or bool(getattr(link.bus, "uds_only", False))
    ):
        return {
            "ok": False,
            "reason": "no_raw_komfort",
            "message": tr("can.elv.reading_idp_elv_mac_via_0x01b_0x01a"),
        }

    if mode != 2:
        return {
            "ok": False,
            "reason": "not_adapted_mode",
            "message": tr(
                "can.elv.wfs5_0x01b_0x01a_handshake_requires_adapted_mode",
                elv_mode_label=elv_mode_label(mode),
            ),
        }

    if bolt_state == 0xC3:
        return {
            "ok": False,
            "reason": "bolt_unlocked",
            "message": tr("can.elv.elv_steering_bolt_unlocked_0xc3_sw_0032"),
        }

    cand_idac_b: bytes | None = (
        _norm_hex_bytes(cluster_idac, 2, "cluster_idac") if cluster_idac is not None and str(cluster_idac).strip() else None
    )

    # ── Path A: Read-only probe when IDac is locked (0xAA) and candidate cluster_idac is supplied ──
    preflight: dict[str, Any] | None = None
    if idac_locked is True and cand_idac_b is not None:
        p1 = _probe_wfs5_casc_once(link, k5, power_class, cand_idac_b)
        if not p1["replied"] and not in_mem:
            time.sleep(0.08)
            p1 = _probe_wfs5_casc_once(link, k5, power_class, cand_idac_b)
        preflight = p1
        if p1["ok"]:
            if not in_mem:
                time.sleep(0.05)
            p2 = _probe_wfs5_casc_once(link, k5, power_class, cand_idac_b, exclude_r=p1["r_challenge"])
            if p2["ok"] and p2["recovered_idp_hex"] == p1["recovered_idp_hex"]:
                return {
                    "ok": True,
                    "verified": True,
                    "source": "wfs5_01b_casc_readonly",
                    "idp_hex": p1["recovered_idp_hex"],
                    "idac_hex": cand_idac_b.hex().upper(),
                    "idac_state": 0xAA,
                    "mutated": False,
                    "reset_idac_before": False,
                    "idac_restored_unlearned": False,
                }
        if not allow_reset_idac:
            if not p1["replied"]:
                return {
                    "ok": False,
                    "reason": "no_01a_reply",
                    "message": tr("can.elv.elv_did_not_reply_0x01a_type_3_3"),
                }
            if p1["state_byte"] == 0x00:
                return {
                    "ok": False,
                    "reason": "bolt_unlocked_or_key_rejected",
                    "state_byte": p1["state_byte"],
                    "message": tr("can.elv.elv_replied_0x01a_type_3_status_0x00_3"),
                }
            return {
                "ok": False,
                "reason": "idac_mismatch",
                "state_byte": p1["state_byte"],
                "message": tr(
                    "can.elv.supplied_idac_cand_idac_b_did_not",
                    cand_idac_b=cand_idac_b.hex().upper(),
                    state_byte=f"{p1['state_byte']:02X}",
                ),
            }

    # ── Path B: Unlearned (0x00) or explicitly approved 2E 02E1 reset -> 2-step learn probe -> restore 0x00 ──
    if idac_locked is not False and not allow_reset_idac:
        return {
            "ok": False,
            "reason": "idac_locked_need_idac_or_reset",
            "message": tr("can.elv.elv_locked_cluster_idac_0xaa_supply_known"),
        }

    # Read-only preflight before any 2E 02E1 reset: never clear a locked IDac if the 0x01B/0x01A
    # channel is unreachable or the steering bolt is unlocked (state_byte == 0x00).
    if idac_locked is True:
        if preflight is None:
            preflight = _probe_wfs5_casc_once(link, k5, power_class, b"\x00\x00")
            if not preflight["replied"] and not in_mem:
                time.sleep(0.08)
                preflight = _probe_wfs5_casc_once(link, k5, power_class, b"\x00\x00")
            if preflight["ok"]:
                if not in_mem:
                    time.sleep(0.05)
                p2 = _probe_wfs5_casc_once(link, k5, power_class, b"\x00\x00", exclude_r=preflight["r_challenge"])
                if p2["ok"] and p2["recovered_idp_hex"] == preflight["recovered_idp_hex"]:
                    return {
                        "ok": True,
                        "verified": True,
                        "source": "wfs5_01b_casc_readonly",
                        "idp_hex": preflight["recovered_idp_hex"],
                        "idac_hex": "0000",
                        "idac_state": 0xAA,
                        "mutated": False,
                        "reset_idac_before": False,
                        "idac_restored_unlearned": False,
                    }
        if not preflight["replied"]:
            return {
                "ok": False,
                "reason": "no_01a_reply",
                "mutated": False,
                "message": tr("can.elv.elv_did_not_reply_0x01a_type_3_2"),
            }
        if preflight["state_byte"] == 0x00:
            return {
                "ok": False,
                "reason": "bolt_unlocked_or_key_rejected",
                "state_byte": preflight["state_byte"],
                "mutated": False,
                "message": tr("can.elv.elv_replied_0x01a_type_3_status_0x00_2"),
            }

    did_reset_before = False
    if idac_locked is not False:
        reporter.info(
            tr("can.elv.resetting_old_cluster_pairing_2e_02e1_0xaa")
        )
        _send_02e1_reset_idac(link, k5)
        did_reset_before = True

    probe_idac = cand_idac_b if cand_idac_b is not None else b"\x00\x00"
    should_restore = not (lock_cluster_idac and cand_idac_b is not None)
    idp_found = ""
    last_probe: dict[str, Any] = {}
    restore_ok: bool | None = None

    try:
        # Step 1: 0x00 -> 0x55 (or 0x55 -> 0xAA if ELV was already at 0x55)
        p1 = _probe_wfs5_casc_once(link, k5, power_class, probe_idac)
        last_probe = p1
        if not in_mem:
            time.sleep(0.10)

        if p1["ok"]:
            p_conf = _probe_wfs5_casc_once(link, k5, power_class, probe_idac, exclude_r=p1["r_challenge"])
            last_probe = p_conf
            if p_conf["ok"] and p_conf["recovered_idp_hex"] == p1["recovered_idp_hex"]:
                idp_found = p1["recovered_idp_hex"]
        elif p1["replied"] and p1["state_byte"] == 0x04:
            # Step 2: 0x55 -> 0xAA (must use fresh R2 != R1) -> ELV reveals IDp in 0x01A Type 3
            p2 = _probe_wfs5_casc_once(link, k5, power_class, probe_idac, exclude_r=p1["r_challenge"])
            last_probe = p2
            if not in_mem:
                time.sleep(0.10)
            if p2["ok"]:
                # Step 3: Independent confirmation challenge R3 != R2 (2^-48 false-positive bound)
                p3 = _probe_wfs5_casc_once(link, k5, power_class, probe_idac, exclude_r=p2["r_challenge"])
                last_probe = p3
                if p3["ok"] and p3["recovered_idp_hex"] == p2["recovered_idp_hex"]:
                    idp_found = p2["recovered_idp_hex"]
    finally:
        if should_restore:
            try:
                _send_02e1_reset_idac(link, k5)
                restore_ok = True
                with contextlib.suppress(*TRANSPORT_ERRORS, UdsNegativeResponse, UnexpectedUdsResponse):
                    raw_02ee = link.request_uds(b"\x22\x02\xee", 0x62, timeout=1.2)[3:]
                    if len(raw_02ee) >= 2:
                        restore_ok = not bool(raw_02ee[1] & 0x40)
            except Exception as exc:  # noqa: BLE001
                restore_ok = False
                reporter.warning(
                    tr("can.elv.failed_restore_idac_back_auto_learn_0x00", exc=exc)
                )

    if idp_found:
        return {
            "ok": True,
            "verified": True,
            "source": "wfs5_01b_casc_learn_restore" if should_restore else "wfs5_01b_casc_learn_lock",
            "idp_hex": idp_found,
            "idac_hex": "0000" if should_restore else probe_idac.hex().upper(),
            "idac_state": 0x00 if should_restore else 0xAA,
            "mutated": True,
            "reset_idac_before": did_reset_before,
            "idac_restored_unlearned": should_restore,
            "restore_ok": restore_ok,
        }

    st_b = last_probe.get("state_byte")
    if not last_probe.get("replied"):
        msg = tr("can.elv.elv_did_not_reply_0x01a_type_3")
        reason = "no_01a_reply"
    elif st_b == 0x00:
        msg = tr("can.elv.elv_replied_0x01a_type_3_status_0x00")
        reason = "bolt_unlocked_or_key_rejected"
    else:
        msg = tr(
            "can.elv.could_not_verify_idp_via_0x01b_0x01a",
            state=(f'0x{st_b:02X}' if st_b is not None else tr("common.none")),
        )
        reason = "wfs5_probe_failed"
    return {
        "ok": False,
        "reason": reason,
        "state_byte": st_b,
        "mutated": True,
        "reset_idac_before": did_reset_before,
        "idac_restored_unlearned": should_restore,
        "restore_ok": restore_ok,
        "message": msg,
    }


def _try_recover_block34_from_ram(
    link: ElvCanLink,
    passport: dict[str, Any],
    raw_dids: dict[int, bytes],
    *,
    parsed: dict[str, Any] | None = None,
    dflash_bytes: bytes | None = None,
    reporter: OperationReporter = NULL_REPORTER,
    allow_reset: bool = True,
) -> tuple[dict[str, Any] | None, dict[str, Any] | None, dict[str, Any]]:
    """Read EEH Block 34 / SPC560D Block 3 RAM service buffers (passive + post-`11 02` init window) and verify via `22 02F9`."""
    diag: dict[str, Any] = {
        "eligible": False,
        "stage1_tried": False,
        "stage1_responded": False,
        "stage2_tried": False,
        "resets_tried": 0,
        "reset_nrc": None,
        "chunks_captured": 0,
        "first_replies": [],
        "verify_02f9_mismatch": False,
        "recovered": False,
        "source": None,
    }
    is_spc = elv_spc_detect_variant(passport)["variant"] == ELV_VARIANT_SPC560D
    sw_ver = str(passport.get("sw_version") or "").strip()
    meta_upper = f"{passport.get('system_name') or ''} {passport.get('asam_odx') or ''}".upper()
    other_vendor = any(tok in meta_upper for tok in ("KOSTAL", "HUF", "VALEO", "TRW", "ZF", "BOSCH"))
    if (
        other_vendor
        or bool(passport.get("in_bootloader"))
        or bool(getattr(link, "_hw_uds", False))
        or bool(getattr(link.bus, "uds_only", False))
    ):
        return None, None, diag

    scratch_addrs: tuple[int, ...] = ELV_SPC_RAM_BLOCK3_ADDRS if is_spc else ELV_RAM_BLOCK34_ADDRS
    boot_chunk_addrs: tuple[int, int, int] = ELV_SPC_RAM_BOOT_CHUNK_ADDRS if is_spc else ELV_RAM_BOOT_CHUNK_ADDRS

    diag["eligible"] = True
    diag["stage1_tried"] = True

    # ── Stage 1: Passive read of triple-copy EEH RAM scratch buffers ──
    buf0_raw: bytes | None = None
    stage1_bufs: dict[int, bytes] = {}
    for buf_idx, base_addr in enumerate(scratch_addrs):
        raw_buf = bytearray()
        read_failed = False
        for off in range(0, 56, 8):
            try:
                chunk = link.dev_read_memory(base_addr + off, 8, timeout=0.25, retries=2)
            except (*TRANSPORT_ERRORS, ValueError):
                if buf_idx == 0 and off == 0:
                    return None, None, diag
                read_failed = True
                break
            diag["stage1_responded"] = True
            raw_buf.extend(chunk)
        if read_failed or len(raw_buf) != 56:
            continue

        buf = bytes(raw_buf)
        stage1_bufs[base_addr] = buf
        if buf_idx == 0:
            buf0_raw = buf
        flags = buf[48]
        if ((flags & 0x0F) != 0x0B) if is_spc else ((flags & 0x0B) != 0x0B):
            continue
        if struct.unpack_from(">I", buf, 49)[0] != elv_crc32(buf[:48] + bytes([flags])):
            continue

        k5 = buf[17:33]
        pc = buf[33]
        cfg = buf[34]
        brand = buf[35]
        mode = buf[36]
        vin = _clean_ascii(buf[0:17])

        chk = _verify_live_02f9(link, k5, passport, raw_dids)
        if chk.get("verified") is True and chk.get("match") is True:
            rec_info = {
                "source": "ram_eeh_scratch",
                "addr_hex": f"0x{base_addr:08X}",
                "vin": vin,
                "slot_a_hex": k5.hex().upper(),
                "power_class": pc,
                "power_class_hex": f"0x{pc:02X}",
                "config": cfg,
                "config_hex": f"0x{cfg:02X}",
                "brand": brand,
                "brand_hex": f"0x{brand:02X}",
                "mode": mode,
                "k5_verified_02f9": True,
            }
            diag["recovered"] = True
            diag["source"] = "ram_eeh_scratch"
            return rec_info, chk, diag

    if is_spc and diag["stage1_responded"]:
        spc_slot0, spc_shifted = _locate_spc_eeh_ram_scratch(
            link,
            parsed,
            reporter=reporter,
            stage1_bufs=stage1_bufs,
        )
        if spc_shifted:
            scratch_addrs = (spc_slot0, spc_slot0 + 0x68, spc_slot0 + 0xD0)
            boot_chunk_addrs = (spc_slot0 + 0x10, spc_slot0 + 0x17, spc_slot0 + 0x1E)
            diag["discovered_scratch_addr_hex"] = f"0x{spc_slot0:08X}"
            for r_idx, r_base in enumerate(scratch_addrs):
                r_buf = bytearray()
                r_fail = False
                for off in range(0, 56, 8):
                    try:
                        r_buf.extend(link.dev_read_memory(r_base + off, 8, timeout=0.25, retries=2))
                    except (*TRANSPORT_ERRORS, ValueError):
                        r_fail = True
                        break
                if r_fail or len(r_buf) != 56:
                    continue
                rb = bytes(r_buf)
                stage1_bufs[r_base] = rb
                if r_idx == 0:
                    buf0_raw = rb
                fl_r = rb[48]
                if (fl_r & 0x0F) == 0x0B and struct.unpack_from(">I", rb, 49)[0] == elv_crc32(rb[:48] + bytes([fl_r])):
                    k5_r = rb[17:33]
                    chk_r = _verify_live_02f9(link, k5_r, passport, raw_dids)
                    if chk_r.get("verified") is True and chk_r.get("match") is True:
                        rec_r = {
                            "source": "ram_eeh_scratch",
                            "addr_hex": f"0x{r_base:08X}",
                            "vin": _clean_ascii(rb[0:17]),
                            "slot_a_hex": k5_r.hex().upper(),
                            "power_class": rb[33],
                            "power_class_hex": f"0x{rb[33]:02X}",
                            "config": rb[34],
                            "config_hex": f"0x{rb[34]:02X}",
                            "brand": rb[35],
                            "brand_hex": f"0x{rb[35]:02X}",
                            "mode": rb[36],
                            "k5_verified_02f9": True,
                        }
                        diag["recovered"] = True
                        diag["source"] = "ram_eeh_scratch"
                        return rec_r, chk_r, diag

    # ── Stage 2: UDS 11 02 (KeyOffOnReset) post-init EEH buffer read ──
    # After startup completes, V850 SW 0031/0032 overwrites Copy 0 (0xFFFFD4D5) with Block 33 (0x0789).
    # On non-0032 V850 revisions (e.g. SW 0031), confirm Copy 0 holds resting Block 33 or auto-locate it in .sbss.
    if not is_spc and diag["stage1_responded"] and sw_ver != "0032":
        b33_check = _extract_block33_bytes(parsed, spc=False)
        if b33_check is not None and (buf0_raw is None or buf0_raw[:56] != b33_check[:56]):
            found_scratch = _locate_v850_eeh_ram_scratch(link, parsed, reporter=reporter)
            if found_scratch is not None:
                scratch_addrs = (found_scratch, found_scratch + 0x68, found_scratch + 0xD0)
                boot_chunk_addrs = (found_scratch + 16, found_scratch + 23, found_scratch + 30)
                diag["discovered_scratch_addr_hex"] = f"0x{found_scratch:08X}"
                buf0_raw = None
                for r_idx, r_base in enumerate(scratch_addrs):
                    r_buf = bytearray()
                    r_fail = False
                    for off in range(0, 56, 8):
                        try:
                            r_buf.extend(link.dev_read_memory(r_base + off, 8, timeout=0.25, retries=2))
                        except (*TRANSPORT_ERRORS, ValueError):
                            r_fail = True
                            break
                    if r_fail or len(r_buf) != 56:
                        continue
                    rb = bytes(r_buf)
                    stage1_bufs[r_base] = rb
                    if r_idx == 0:
                        buf0_raw = rb
                    fl_r = rb[48]
                    if (fl_r & 0x0B) == 0x0B and struct.unpack_from(">I", rb, 49)[0] == elv_crc32(rb[:48] + bytes([fl_r])):
                        k5_r = rb[17:33]
                        chk_r = _verify_live_02f9(link, k5_r, passport, raw_dids)
                        if chk_r.get("verified") is True and chk_r.get("match") is True:
                            rec_r = {
                                "source": "ram_eeh_scratch",
                                "addr_hex": f"0x{r_base:08X}",
                                "vin": _clean_ascii(rb[0:17]),
                                "slot_a_hex": k5_r.hex().upper(),
                                "power_class": rb[33],
                                "power_class_hex": f"0x{rb[33]:02X}",
                                "config": rb[34],
                                "config_hex": f"0x{rb[34]:02X}",
                                "brand": rb[35],
                                "brand_hex": f"0x{rb[35]:02X}",
                                "mode": rb[36],
                                "k5_verified_02f9": True,
                            }
                            diag["recovered"] = True
                            diag["source"] = "ram_eeh_scratch"
                            return rec_r, chk_r, diag

    # During the ~50..90 ms EEL_CMD_REFRESH / EEL_CMD_CLEANUP initialization phase after UDS 11 02,
    # CAN diagnostics are active while Copy 0 still holds freshly loaded Block 34.
    if not allow_reset or not diag["stage1_responded"]:
        return None, None, diag

    diag["stage2_tried"] = True
    in_mem = _is_in_memory_bus(link)
    reporter.info(
        tr("can.elv.resting_eeh_ram_scratch_buffer_was_overwritten")
    )

    # Ensure live UDS reference DIDs (F190 / 02ED / 02EE) are available for cross-checks
    for ref_did, min_len in ((0xF190, 17), (0x02ED, 10), (0x02EE, 10)):
        if len(raw_dids.get(ref_did, b"")) < min_len:
            with contextlib.suppress(*TRANSPORT_ERRORS, UdsNegativeResponse, UnexpectedUdsResponse):
                got_d = link.request_uds(bytes([0x22, (ref_did >> 8) & 0xFF, ref_did & 0xFF]), 0x62, timeout=1.2)[3:]
                if len(got_d) >= min_len:
                    raw_dids[ref_did] = got_d

    vin_17 = raw_dids.get(0xF190, b"")[:17]
    if len(vin_17) < 17 and len(str(passport.get("vin") or "")) == 17:
        vin_17 = str(passport["vin"]).encode("ascii")
    expected_vin_last: int | None = vin_17[16] if len(vin_17) == 17 else None
    did_02ed = raw_dids.get(0x02ED, b"")
    did_02ee = raw_dids.get(0x02EE, b"")

    def _recv_mem_reply(timeout_s: float) -> bytes | None:
        if in_mem:
            for _ in range(32):
                msg = link.bus.recv(timeout=0.0)
                if msg is None:
                    return None
                raw = bytes(msg.data)
                link.rx_frames += 1
                link._write_trace("rx", msg.arbitration_id, msg.dlc, raw)
                if msg.arbitration_id == ELV_DEV_MEM_RX_ID and len(raw) >= 8:
                    return raw[:8]
            return None
        deadline = time.monotonic() + timeout_s
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0.0:
                return None
            msg = link.bus.recv(timeout=min(0.008, rem))
            if msg is None:
                continue
            raw = bytes(msg.data)
            link.rx_frames += 1
            link._write_trace("rx", msg.arbitration_id, msg.dlc, raw)
            if msg.arbitration_id == ELV_DEV_MEM_RX_ID and len(raw) >= 8:
                return raw[:8]

    if is_spc:
        # SPC560D 2-chunk early-boot EEH_ReadAll capture (+0x11 = K_5[0:8], +0x19 = K_5[8:16])
        # paired with offline verification against unencrypted Block 3 (data_id 8..10) CRC-32 trailers.
        spc_stale_by_slot: dict[int, list[bytes | None]] = {}
        for slot_addr in scratch_addrs[:2]:
            s_buf = stage1_bufs.get(slot_addr)
            if s_buf is not None and len(s_buf) >= 33:
                spc_stale_by_slot[slot_addr] = [s_buf[17:25], s_buf[25:33]]
            else:
                stale_pair: list[bytes | None] = [None, None]
                for i, off in enumerate((0x11, 0x19)):
                    with contextlib.suppress(*TRANSPORT_ERRORS, ValueError):
                        stale_pair[i] = link.dev_read_memory(slot_addr + off, 8, timeout=0.25, retries=2)
                spc_stale_by_slot[slot_addr] = stale_pair

        spc_known_k5, spc_early_k5, spc_post_b3_k5, spc_b3_trailers = _build_spc_k5_filters(
            parsed,
            dflash_bytes,
            passport=passport,
            raw_dids=raw_dids,
        )
        b33_spc = _extract_block33_bytes(parsed, spc=True)
        if b33_spc is not None and len(b33_spc) >= 33:
            spc_known_k5[0].add(b33_spc[17:25])
            spc_known_k5[1].add(b33_spc[25:33])

        vin_cands: list[bytes] = []
        if len(vin_17) == 17:
            vin_cands.append(vin_17)
        if (len(did_02ed) >= 1 and did_02ed[0] == 0x01) or not vin_cands:
            for v_fb in (b"-" * 17, b"\xff" * 17, b"\x00" * 17):
                if v_fb not in vin_cands:
                    vin_cands.append(v_fb)

        def _validate_spc_k5_chunk(idx: int, data: bytes, slot_addr: int) -> bool:
            if len(data) != 8 or data in (b"\xff" * 8, b"\x00" * 8):
                return False
            stale_pair = spc_stale_by_slot.get(slot_addr)
            if stale_pair is not None and stale_pair[idx] is not None and data == stale_pair[idx]:
                return False
            if data in spc_known_k5[idx]:
                return False
            if idx == 0 and data[4:8] == b"\xff\xff\xff\xff":
                return False
            return True

        def _is_spc_post_b3_k5(idx: int, data: bytes) -> bool:
            # Only exact known post-Block-3 records (Blocks 7, 8, 9..33) confirm EEH_ReadAll passed Block 3;
            # never match generic `data[4:8] == 0xFFFFFFFF` because Block 2 (24 B, loaded right before Block 3)
            # and pre-reset Block 33 both carry 0xFFFFFFFF in bytes 21..24.
            return data in spc_post_b3_k5[idx]

        spc_cands: tuple[list[bytes], list[bytes]] = ([], [])
        tested_pairs: set[tuple[bytes, bytes]] = set()
        can_verify_crc = bool(spc_b3_trailers) and bool(vin_cands) and len(did_02ed) >= 4
        cfg_bit7: int | None = (did_02ee[1] & 0x80) if len(did_02ee) >= 2 else None
        live_02f9_tries = 0
        max_spc_resets = 20
        max_spc_slot0_no_progress = 8
        max_spc_no_progress = 8
        resets_used = 0
        no_progress_streak = 0
        active_slot_idx = 0
        last_slot_base = scratch_addrs[0]

        def _build_spc_rec_info(k5_val: bytes, cfg_val: int, addr_base: int) -> dict[str, Any]:
            pc_val = did_02ed[3] if len(did_02ed) >= 4 else 0
            brand_val = did_02ed[1] if len(did_02ed) >= 2 else 0
            mode_val = (
                did_02ed[0]
                if len(did_02ed) >= 1
                else (raw_dids[0x1105][0] if raw_dids.get(0x1105) else 0)
            )
            vin_str = _clean_ascii(vin_17) if vin_17 else str(passport.get("vin") or "")
            return {
                "source": "ram_boot_window_1102",
                "addr_hex": f"0x{addr_base:08X}",
                "vin": vin_str,
                "slot_a_hex": k5_val.hex().upper(),
                "power_class": pc_val,
                "power_class_hex": f"0x{pc_val:02X}",
                "config": cfg_val,
                "config_hex": f"0x{cfg_val:02X}",
                "brand": brand_val,
                "brand_hex": f"0x{brand_val:02X}",
                "mode": mode_val,
                "resets_used": resets_used,
                "k5_verified_02f9": True,
            }

        for reset_idx in range(1, max_spc_resets + 1):
            reporter.check_cancelled()
            if not spc_cands[0]:
                target_idx = 0
            elif not spc_cands[1]:
                target_idx = 1
            else:
                target_idx = (reset_idx - 1) % 2

            if active_slot_idx == 0 and reset_idx > 12:
                active_slot_idx = 1
                no_progress_streak = 0
            slot_base = scratch_addrs[active_slot_idx]
            last_slot_base = slot_base
            chunk_addr = slot_base + (0x11 if target_idx == 0 else 0x19)

            link._maybe_recycle_tx()
            link.drain_rx(quick=True)

            reset_ok = False
            for attempt in range(2):
                try:
                    link.request_uds(b"\x11\x02", 0x51, timeout=1.5)
                    reset_ok = True
                    break
                except UdsNegativeResponse as exc:
                    if attempt == 0 and not in_mem and exc.nrc in (0x21, 0x22, 0x37):
                        time.sleep(0.15)
                        continue
                    diag["reset_nrc"] = f"0x{exc.nrc:02X}"
                    reporter.warning(
                        tr("can.elv.elv_rejected_uds_11_02_keyoffonreset_nrc", nrc=f"{exc.nrc:02X}")
                    )
                    return None, None, diag
                except (*TRANSPORT_ERRORS, UnexpectedUdsResponse) as exc:
                    diag["last_reset_error"] = str(exc)
                    if attempt == 0 and not in_mem:
                        time.sleep(0.25)
                        if not link.via_gateway:
                            with contextlib.suppress(*TRANSPORT_ERRORS):
                                link.send_elv_wake_burst(2)
                        continue
                    break

            if not reset_ok:
                break

            resets_used = reset_idx
            diag["resets_tried"] = resets_used
            reset_t0 = time.perf_counter()
            cands_before = len(spc_cands[0]) + len(spc_cands[1])

            if not in_mem:
                # SPC560D SWT timeout is ~7.8 ms and Block 3 runs near the start of EEH_ReadAll (~12..25 ms).
                # Step the initial guard delay by 170 us across resets using perf_counter spin-pacing so Windows
                # 15.6 ms OS timer ticks cannot oversleep past the Block 3 window.
                init_guard_s = 0.0045 + ((reset_idx - 1) % 5) * 0.00017
                guard_end = reset_t0 + init_guard_s
                while time.perf_counter() < guard_end:
                    pass
            link.drain_rx(quick=True)

            with link.no_link_recycle():
                matched_in_reset: list[bytes] = []
                recorded_first_hex: str | None = None
                recorded_last_hex: str | None = None
                spc_tx_sent = 0
                spc_rx_seen = 0
                req_target = elv_build_dev_mem_read_frame(chunk_addr, 8)

                if in_mem:
                    for _ in range(48):
                        link.send_raw_frame(ELV_DEV_MEM_TX_ID, req_target)
                        spc_tx_sent += 1
                        got = _recv_mem_reply(0.0)
                        if got is None:
                            continue
                        spc_rx_seen += 1
                        if recorded_first_hex is None:
                            recorded_first_hex = got.hex().upper()
                        recorded_last_hex = got.hex().upper()
                        if _validate_spc_k5_chunk(target_idx, got, slot_base):
                            if got not in matched_in_reset:
                                matched_in_reset.append(got)
                            if got not in spc_cands[target_idx]:
                                spc_cands[target_idx].append(got)
                            continue
                        if _is_spc_post_b3_k5(target_idx, got):
                            break
                else:
                    # SPC560D EEH_Task (0x00023558, Alarm 7) and 42B responder (0x00023CA2, Alarm 2) both run on
                    # a 1.0 ms OS tick; decrypted Block 3 plaintext lives in 0x400019F1..0x40001AC1 for 1 tick
                    # (~1.0 ms) between State 4 (0x0002236E) and Block 4 State 0 memset (0x00021C16).
                    # Poll non-blockingly (`recv(timeout=0.0)`) so Windows pyserial never sleeps 1.5..2.5 ms over
                    # the 1.0 ms window, and cover up to 350 ms for SWT reset + bootloader CRC + C90FL_EEE_Init.
                    poll_deadline = reset_t0 + 0.350
                    last_tx_t = 0.0
                    last_rx_t = 0.0
                    active_tx_base = 0
                    active_rx_base = 0
                    was_live = False
                    saw_boot_activity = False
                    saw_post_b3 = False
                    post_b3_drain_until = 0.0
                    stale_pair_cur = spc_stale_by_slot.get(slot_base)
                    stale_cur = (
                        stale_pair_cur[target_idx]
                        if stale_pair_cur is not None and target_idx < len(stale_pair_cur)
                        else None
                    )
                    stream_pace_s = 0.00086 + ((reset_idx - 1) % 5) * 0.00004
                    with link.suspend_rx_trace():
                        while time.perf_counter() < poll_deadline:
                            now = time.perf_counter()
                            if saw_post_b3 and now >= post_b3_drain_until:
                                break
                            flexcan_live = spc_rx_seen > 0 and (now - last_rx_t) < 0.005
                            if not flexcan_live:
                                was_live = False
                            if not saw_post_b3:
                                if not flexcan_live:
                                    probe_gap = 0.0018 if spc_tx_sent < 3 else 0.0022
                                    tx_due = (now - last_tx_t) >= probe_gap
                                else:
                                    active_inflight = (spc_tx_sent - active_tx_base) - (spc_rx_seen - active_rx_base)
                                    if active_inflight < 4:
                                        pace_s = stream_pace_s
                                    elif active_inflight < 8:
                                        pace_s = 0.0014
                                    else:
                                        pace_s = 0.0028
                                    tx_due = (now - last_tx_t) >= pace_s
                                if tx_due:
                                    try:
                                        link.send_raw_frame(ELV_DEV_MEM_TX_ID, req_target)
                                        spc_tx_sent += 1
                                        last_tx_t = time.perf_counter()
                                    except TRANSPORT_ERRORS:
                                        time.sleep(0.001)

                            drained_any = False
                            while True:
                                if time.perf_counter() >= poll_deadline:
                                    break
                                msg = link.bus.recv(timeout=0.0)
                                if msg is None:
                                    break
                                drained_any = True
                                raw = bytes(msg.data)
                                link.rx_frames += 1
                                if msg.arbitration_id != ELV_DEV_MEM_RX_ID or len(raw) < 8:
                                    continue
                                got = raw[:8]
                                rx_now = time.perf_counter()
                                if not was_live:
                                    was_live = True
                                    active_tx_base = max(0, spc_tx_sent - 1)
                                    active_rx_base = spc_rx_seen
                                spc_rx_seen += 1
                                last_rx_t = rx_now
                                if recorded_first_hex is None:
                                    recorded_first_hex = got.hex().upper()
                                recorded_last_hex = got.hex().upper()
                                if stale_cur is None or got != stale_cur:
                                    saw_boot_activity = True
                                if _validate_spc_k5_chunk(target_idx, got, slot_base):
                                    saw_boot_activity = True
                                    if got not in matched_in_reset:
                                        matched_in_reset.append(got)
                                    if got not in spc_cands[target_idx]:
                                        spc_cands[target_idx].append(got)
                                elif (
                                    not saw_post_b3
                                    and saw_boot_activity
                                    and (rx_now - reset_t0) >= 0.011
                                    and _is_spc_post_b3_k5(target_idx, got)
                                ):
                                    saw_post_b3 = True
                                    post_b3_drain_until = min(poll_deadline, rx_now + 0.004)
                            if not drained_any:
                                spin_end = min(poll_deadline, time.perf_counter() + 0.00012)
                                while time.perf_counter() < spin_end:
                                    pass

                        if spc_tx_sent > spc_rx_seen:
                            pending = spc_tx_sent - spc_rx_seen
                            flush_deadline = time.perf_counter() + 0.0045
                            while pending > 0 and time.perf_counter() < flush_deadline:
                                rem_f = flush_deadline - time.perf_counter()
                                if rem_f <= 0.0:
                                    break
                                msg_f = link.bus.recv(timeout=min(0.0008, rem_f))
                                if msg_f is None:
                                    continue
                                raw_f = bytes(msg_f.data)
                                link.rx_frames += 1
                                if msg_f.arbitration_id == ELV_DEV_MEM_RX_ID and len(raw_f) >= 8:
                                    pending -= 1
                                    spc_rx_seen += 1
                                    got_f = raw_f[:8]
                                    recorded_last_hex = got_f.hex().upper()
                                    if _validate_spc_k5_chunk(target_idx, got_f, slot_base):
                                        if got_f not in matched_in_reset:
                                            matched_in_reset.append(got_f)
                                        if got_f not in spc_cands[target_idx]:
                                            spc_cands[target_idx].append(got_f)

                    for cand_rx in matched_in_reset:
                        link._write_trace("rx", ELV_DEV_MEM_RX_ID, 8, cand_rx)

                diag["first_replies"].append(
                    {
                        "reset": reset_idx,
                        "target": target_idx,
                        "addr_hex": f"0x{chunk_addr:08X}",
                        "reply": recorded_first_hex,
                        "last_reply": recorded_last_hex,
                        "rx_count": spc_rx_seen,
                        "matched": bool(matched_in_reset),
                    }
                )

            if not in_mem:
                link._drain_dev_mem_quiet(quiet_window=0.015, max_wait=0.06)
                rem_settle = 0.095 - (time.perf_counter() - reset_t0)
                time.sleep(max(0.025, rem_settle))
            link.drain_rx(quick=True)

            diag["chunks_captured"] = (1 if spc_cands[0] else 0) + (1 if spc_cands[1] else 0)
            diag["spc_candidate_counts"] = [len(spc_cands[0]), len(spc_cands[1])]
            cands_after = len(spc_cands[0]) + len(spc_cands[1])
            if cands_after > cands_before:
                no_progress_streak = 0
            else:
                no_progress_streak += 1

            if spc_cands[0] and spc_cands[1]:
                for cand_a in spc_cands[0]:
                    for cand_b in spc_cands[1]:
                        pair = (cand_a, cand_b)
                        if pair in tested_pairs:
                            continue
                        tested_pairs.add(pair)
                        k5 = cand_a + cand_b
                        matched_cfg: int | None = None
                        if can_verify_crc:
                            matched_cfg = _verify_spc_k5_against_trailers(
                                k5,
                                vin_candidates=vin_cands,
                                pc=did_02ed[3],
                                brand=did_02ed[1],
                                mode=did_02ed[0],
                                cfg_bit7=cfg_bit7,
                                b3_trailers=spc_b3_trailers,
                            )
                            if matched_cfg is None:
                                continue
                            diag["crc_trailer_verified"] = True
                        elif live_02f9_tries >= 8:
                            continue

                        reporter.check_cancelled()
                        live_02f9_tries += 1
                        if not in_mem and not link.via_gateway:
                            with contextlib.suppress(*TRANSPORT_ERRORS):
                                link.send_elv_wake_burst(1)
                        chk = _verify_live_02f9(link, k5, passport, raw_dids)
                        if chk.get("verified") is True and chk.get("match") is True:
                            eff_cfg = matched_cfg if matched_cfg is not None else (cfg_bit7 if cfg_bit7 is not None else 0x80)
                            rec_info = _build_spc_rec_info(k5, eff_cfg, slot_base)
                            diag["recovered"] = True
                            diag["source"] = "ram_boot_window_1102"
                            return rec_info, chk, diag
                        diag["verify_02f9_mismatch"] = True

            if active_slot_idx == 0 and no_progress_streak >= max_spc_slot0_no_progress:
                active_slot_idx = 1
                no_progress_streak = 0
                continue
            if no_progress_streak >= max_spc_no_progress:
                break

        # Fallback: if Block 3 on flash used non-standard padding bytes (neither 0x00*11 nor 0xFF*11),
        # directly check up to 4 candidate pairs via live UDS 22 02F9 before giving up.
        if can_verify_crc and not diag.get("crc_trailer_verified") and spc_cands[0] and spc_cands[1]:
            fallback_pairs = [(a, b) for a in spc_cands[0] for b in spc_cands[1]][:4]
            for cand_a, cand_b in fallback_pairs:
                reporter.check_cancelled()
                k5 = cand_a + cand_b
                if not in_mem and not link.via_gateway:
                    with contextlib.suppress(*TRANSPORT_ERRORS):
                        link.send_elv_wake_burst(1)
                chk = _verify_live_02f9(link, k5, passport, raw_dids)
                if chk.get("verified") is True and chk.get("match") is True:
                    eff_cfg = cfg_bit7 if cfg_bit7 is not None else 0x80
                    rec_info = _build_spc_rec_info(k5, eff_cfg, last_slot_base)
                    diag["recovered"] = True
                    diag["source"] = "ram_boot_window_1102"
                    return rec_info, chk, diag
                diag["verify_02f9_mismatch"] = True

        return None, None, diag

    # Resting stale chunks (from Stage 1 primary buffer or fresh read) + resting block reference chunks
    stale_chunks: list[bytes | None] = [None, None, None]
    if buf0_raw is not None and len(buf0_raw) >= 38:
        stale_chunks = [buf0_raw[16:24], buf0_raw[23:31], buf0_raw[30:38]]
    else:
        for i, addr in enumerate(boot_chunk_addrs):
            with contextlib.suppress(*TRANSPORT_ERRORS, ValueError):
                stale_chunks[i] = link.dev_read_memory(addr, 8, timeout=0.25, retries=2)

    b33_raw = _extract_block33_bytes(parsed, spc=False)
    b33_chunks: tuple[bytes | None, bytes | None, bytes | None] = (
        (b33_raw[16:24], b33_raw[23:31], b33_raw[30:38]) if b33_raw is not None else (None, None, None)
    )

    captured: list[bytes | None] = [None, None, None]

    def _validate_chunk(idx: int, data: bytes) -> bool:
        if len(data) != 8:
            return False
        if data == b"\xff" * 8 or data == b"\x00" * 8:
            return False
        if stale_chunks[idx] is not None and data == stale_chunks[idx]:
            return False
        if b33_chunks[idx] is not None and data == b33_chunks[idx]:
            return False
        if idx == 0:
            if expected_vin_last is not None and data[0] != expected_vin_last:
                return False
            return True
        if idx == 1:
            if captured[0] is not None and data[0] != captured[0][7]:
                return False
            if captured[2] is not None and data[7] != captured[2][0]:
                return False
            return True
        if idx == 2:
            if captured[1] is not None and data[0] != captured[1][7]:
                return False
            if len(did_02ed) >= 4:
                if data[3] != did_02ed[3] or data[5] != did_02ed[1] or data[6] != did_02ed[0]:
                    return False
            if len(did_02ee) >= 2:
                if (data[4] & 0x80) != (did_02ee[1] & 0x80):
                    return False
            return True
        return False

    is_high_latency_vci = str(getattr(link, "interface", "") or "").lower() in ("dpdu", "j2534")
    max_resets = 8 if is_high_latency_vci else 5
    max_no_progress = 4 if is_high_latency_vci else 3
    resets_used = 0
    no_progress_streak = 0

    for reset_idx in range(1, max_resets + 1):
        reporter.check_cancelled()
        target_idx = next((i for i in range(3) if captured[i] is None), None)
        if target_idx is None:
            break

        link._maybe_recycle_tx()
        link.drain_rx(quick=True)

        reset_ok = False
        for attempt in range(2):
            try:
                link.request_uds(b"\x11\x02", 0x51, timeout=1.5)
                reset_ok = True
                break
            except UdsNegativeResponse as exc:
                diag["reset_nrc"] = f"0x{exc.nrc:02X}"
                reporter.warning(
                    tr("can.elv.elv_rejected_uds_11_02_keyoffonreset_nrc", nrc=f'{exc.nrc:02X}')
                )
                return None, None, diag
            except (*TRANSPORT_ERRORS, UnexpectedUdsResponse) as exc:
                diag["last_reset_error"] = str(exc)
                if attempt == 0 and not in_mem:
                    time.sleep(0.25)
                    if not link.via_gateway:
                        with contextlib.suppress(*TRANSPORT_ERRORS):
                            link.send_elv_wake_burst(2)
                    continue
                break

        if not reset_ok:
            break

        resets_used = reset_idx
        diag["resets_tried"] = resets_used
        reset_t0 = time.monotonic()
        chunks_before = sum(1 for c in captured if c is not None)

        if not in_mem:
            # Wait ~40 ms on V850 SW 0031/0032 so the 10 ms ECU reset task completes before polling begins;
            # on higher-latency D-PDU/J2534 adapters, step the start offset across resets to hit 50..90 ms.
            if is_high_latency_vci:
                time.sleep(0.036 + ((reset_idx - 1) % 4) * 0.006)
            else:
                time.sleep(0.040)
        link.drain_rx(quick=True)

        with link.no_link_recycle():
            matched_first: bytes | None = None
            recorded_first_hex: str | None = None
            req_target = elv_build_dev_mem_read_frame(boot_chunk_addrs[target_idx], 8)

            if in_mem:
                for _ in range(16):
                    link.send_raw_frame(ELV_DEV_MEM_TX_ID, req_target)
                    got = _recv_mem_reply(0.0)
                    if got is None:
                        continue
                    if recorded_first_hex is None:
                        recorded_first_hex = got.hex().upper()
                    if _validate_chunk(target_idx, got):
                        matched_first = got
                        break
                    # In-memory bus already past boot window
                    break
            else:
                reply_wait_s = 0.036 if is_high_latency_vci else 0.012
                boot_window_s = 0.180 if is_high_latency_vci else 0.120
                poll_deadline = time.monotonic() + 2.5
                while time.monotonic() < poll_deadline:
                    try:
                        link.send_raw_frame(ELV_DEV_MEM_TX_ID, req_target)
                    except TRANSPORT_ERRORS:
                        time.sleep(0.015)
                        continue
                    got = _recv_mem_reply(reply_wait_s)
                    if got is None:
                        continue
                    if recorded_first_hex is None:
                        recorded_first_hex = got.hex().upper()
                    if _validate_chunk(target_idx, got):
                        matched_first = got
                        break
                    # Ignore any late pre-reset reply within boot_window_s; after that ECU already passed boot window
                    if (time.monotonic() - reset_t0) >= boot_window_s:
                        break

            diag["first_replies"].append(
                {
                    "reset": reset_idx,
                    "target": target_idx,
                    "reply": recorded_first_hex,
                    "matched": matched_first is not None,
                }
            )

            if matched_first is not None:
                captured[target_idx] = matched_first
                diag["chunks_captured"] = sum(1 for c in captured if c is not None)
                prev_values = {matched_first}

                # Immediately read remaining chunks back-to-back in the same boot initialization window
                for next_idx in range(target_idx + 1, 3):
                    if captured[next_idx] is not None:
                        continue
                    req_next = elv_build_dev_mem_read_frame(boot_chunk_addrs[next_idx], 8)
                    try:
                        link.send_raw_frame(ELV_DEV_MEM_TX_ID, req_next)
                    except TRANSPORT_ERRORS:
                        break

                    got_next: bytes | None = None
                    if in_mem:
                        for _ in range(4):
                            cand = _recv_mem_reply(0.0)
                            if cand is None:
                                break
                            if cand in prev_values and not _validate_chunk(next_idx, cand):
                                continue
                            got_next = cand
                            break
                    else:
                        chain_deadline = time.monotonic() + 0.14
                        while time.monotonic() < chain_deadline:
                            cand = _recv_mem_reply(max(0.005, chain_deadline - time.monotonic()))
                            if cand is None:
                                break
                            if cand in prev_values and not _validate_chunk(next_idx, cand):
                                continue
                            got_next = cand
                            break

                    if got_next is not None and _validate_chunk(next_idx, got_next):
                        captured[next_idx] = got_next
                        prev_values.add(got_next)
                        diag["chunks_captured"] = sum(1 for c in captured if c is not None)
                    else:
                        break

        if not in_mem:
            time.sleep(0.18)
        link.drain_rx(quick=True)

        chunks_after = sum(1 for c in captured if c is not None)
        if chunks_after > chunks_before:
            no_progress_streak = 0
        else:
            no_progress_streak += 1

        if all(c is not None for c in captured):
            c_a, c_b, c_c = captured[0], captured[1], captured[2]
            assert c_a is not None and c_b is not None and c_c is not None
            k5 = c_a[1:8] + c_b[1:8] + c_c[1:3]
            pc = c_c[3]
            cfg = c_c[4]
            brand = c_c[5]
            mode = c_c[6]
            if not in_mem and not link.via_gateway:
                with contextlib.suppress(*TRANSPORT_ERRORS):
                    link.send_elv_wake_burst(1)
            chk = _verify_live_02f9(link, k5, passport, raw_dids)
            if chk.get("verified") is True and chk.get("match") is True:
                vin_str = _clean_ascii(vin_17) if vin_17 else str(passport.get("vin") or "")
                rec_info = {
                    "source": "ram_boot_window_1102",
                    "addr_hex": f"0x{scratch_addrs[0]:08X}",
                    "vin": vin_str,
                    "slot_a_hex": k5.hex().upper(),
                    "power_class": pc,
                    "power_class_hex": f"0x{pc:02X}",
                    "config": cfg,
                    "config_hex": f"0x{cfg:02X}",
                    "brand": brand,
                    "brand_hex": f"0x{brand:02X}",
                    "mode": mode,
                    "resets_used": resets_used,
                    "k5_verified_02f9": True,
                }
                diag["recovered"] = True
                diag["source"] = "ram_boot_window_1102"
                return rec_info, chk, diag

            diag["verify_02f9_mismatch"] = True
            captured = [None, None, None]
            diag["chunks_captured"] = 0
            no_progress_streak += 1

        if no_progress_streak >= max_no_progress:
            break

    return None, None, diag


# ── SPC560D EEH RAM staging capture for AES-encrypted blocks (unknown Shadow Flash seed10) ──
# The 42B address filter (FUN_0001E3FE) blocks the EEH RAM mirrors of the encrypted logical blocks
# (0x400010F5..0x4000115E) but not the three 0x68-byte staging slots, where the NvM layer decrypts
# every record in place (FUN_00021C16 -> FUN_00021EB0 / FUN_00022084) before copying it to the mirror.
# The decrypted record stays in the slot for one OS tick (~1.0 ms) between State 4 (FUN_0002236E) and
# the next block's State 0 memset, so streaming 42B reads at a fixed slot offset after 11 02 yields the
# plaintext of every logical block in EEH_ReadAll order.
ELV_SPC_RAM_STAGING_SLOTS: tuple[int, ...] = ELV_SPC_RAM_BLOCK3_ADDRS
ELV_SPC_RAM_STAGING_SLOT_SIZE: int = 0x68


def _spc_pending_encrypted_blocks(
    parsed: dict[str, Any],
    *,
    include_block0: bool = False,
) -> dict[int, dict[str, Any]]:
    """Group AES-encrypted, CRC-32-failing EEH records of a parsed 64 KiB dump by logical block.

    Block 0 (96 B / 12 chunks, public UDS identity) is skipped by default because its fields are
    already read via live UDS DIDs and 12 unknown chunks exceed the combinatorial assembly budget.
    """
    blocks: dict[int, dict[str, Any]] = {}
    for rec in parsed.get("records") or ():
        if not rec.get("present"):
            continue
        flags = int(rec.get("flags", 0)) & 0xFF
        if (flags & 0x06) != 0x02 or rec.get("crc_ok"):
            continue
        vlen = int(rec.get("vlen") or 0)
        plain_len = vlen - 8
        if plain_len <= 0 or plain_len % 16 != 0 or vlen > ELV_SPC_RAM_STAGING_SLOT_SIZE:
            continue
        blk = int(rec.get("block_id", -1))
        if not include_block0 and (blk == 0 or plain_len > 48):
            continue
        entry = blocks.setdefault(
            blk,
            {
                "block_id": blk,
                "vlen": vlen,
                "plain_len": plain_len,
                "offsets": list(range(0, plain_len, 8)),
                "copies": {},
            },
        )
        entry["copies"][int(rec["data_id"])] = {
            "flags": flags,
            "stored_crc": int(rec.get("stored_crc", 0)) & 0xFFFF_FFFF,
        }
    return blocks


def _spc_assemble_block_plaintext(
    target: dict[str, Any],
    cands: dict[int, list[bytes]],
    *,
    known_chunks: dict[int, bytes] | None = None,
    max_combos: int = 200_000,
) -> tuple[bytes, int] | None:
    """Assemble one block plaintext from per-offset RAM candidates, verified by a copy's CRC-32 trailer.

    Returns (plaintext, data_id) of the copy whose stored CRC32(plaintext || flags) matched, or None
    when no combination verifies within max_combos leaves.
    """
    plain_len = int(target["plain_len"])
    offsets: list[int] = list(target["offsets"])
    known = dict(known_chunks or {})
    per_off: list[list[bytes]] = []
    est_combos = 1
    for off in offsets:
        fixed = known.get(off)
        if fixed is not None:
            per_off.append([fixed[:8]])
        else:
            opts = [c[:8] for c in cands.get(off, ()) if len(c) >= 8]
            if not opts:
                return None
            per_off.append(opts)
            est_combos *= len(opts)
            if est_combos > max_combos:
                return None

    buf = bytearray(plain_len)
    for did, copy in sorted(target["copies"].items()):
        tail = bytes([int(copy["flags"]) & 0xFF])
        stored_crc = int(copy["stored_crc"])
        combos = 0
        overflow = False

        def _walk(idx: int) -> bytes | None:
            nonlocal combos, overflow
            if overflow:
                return None
            if idx == len(offsets):
                combos += 1
                if combos > max_combos:
                    overflow = True
                    return None
                return bytes(buf) if elv_crc32(bytes(buf) + tail) == stored_crc else None
            off = offsets[idx]
            for cand in per_off[idx]:
                buf[off : off + 8] = cand
                got = _walk(idx + 1)
                if got is not None:
                    return got
            return None

        found = _walk(0)
        if found is not None:
            return found, did
        if overflow:
            return None
    return None


def _try_recover_encrypted_eeh_from_ram(
    link: ElvCanLink,
    parsed: dict[str, Any],
    *,
    passport: dict[str, Any] | None = None,
    raw_dids: dict[int, bytes] | None = None,
    dflash_bytes: bytes | None = None,
    reporter: OperationReporter = NULL_REPORTER,
    allow_reset: bool = True,
    max_resets: int = 12,
    target_blocks: Sequence[int] | set[int] | None = None,
) -> dict[str, Any]:
    """Capture plaintext of AES-encrypted EEH blocks (2, 3, 4, 5) from SPC560D staging slots after 11 02.

    The 42B address filter blocks the RAM mirrors of the encrypted blocks (0x400010F5..0x4000115E) but
    not the three 0x68-byte staging slots where the NvM layer decrypts each record in place. One slot
    offset is streamed per reset; raw on-flash ciphertexts and unencrypted record trailers are filtered
    out, and per-offset candidates are assembled and verified against each copy's CRC-32 trailer.
    """
    diag: dict[str, Any] = {
        "eligible": False,
        "resets_tried": 0,
        "reset_nrc": None,
        "slot_addr_hex": f"0x{ELV_SPC_RAM_STAGING_SLOTS[0]:08X}",
        "blocks_pending": [],
        "blocks_recovered": {},
        "offsets": [],
        "candidate_counts": {},
        "reason": None,
    }
    out: dict[str, Any] = {"plaintext_by_did": {}, "diag": diag}
    if not allow_reset:
        diag["reason"] = "reset_not_allowed"
        return out
    if bool(getattr(link, "_hw_uds", False)) or bool(getattr(link.bus, "uds_only", False)):
        diag["reason"] = "uds_only"
        return out

    all_targets = _spc_pending_encrypted_blocks(parsed)
    if target_blocks is not None:
        wanted = {int(b) for b in target_blocks}
        all_targets = {blk: t for blk, t in all_targets.items() if blk in wanted}
    if not all_targets:
        diag["reason"] = "nothing_pending"
        return out

    diag["eligible"] = True
    diag["blocks_pending"] = sorted(all_targets)
    targets = {blk: dict(t) for blk, t in all_targets.items()}
    resolved: dict[int, tuple[bytes, int]] = {}

    slot0, slot_shifted = _locate_spc_eeh_ram_scratch(link, parsed, reporter=reporter)
    slot_addrs = (slot0, slot0 + 0x68, slot0 + 0xD0)
    diag["slot_addr_hex"] = f"0x{slot0:08X}"
    if slot_shifted:
        diag["discovered_scratch_addr_hex"] = f"0x{slot0:08X}"

    offsets_all = sorted({off for t in all_targets.values() for off in t["offsets"]})
    diag["offsets"] = [f"0x{off:02X}" for off in offsets_all]

    # Separate filters so raw AES ciphertexts and unencrypted record trailers ([flags][CRC32][FFFFFF])
    # are strictly excluded, while unencrypted record payloads remain available for Pass 2 collision
    # recovery (e.g. real-dump Block 2 +0x00 == Block 33 +0x00 == 00000000000000FF).
    cipher_by_off: dict[int, set[bytes]] = {off: set() for off in offsets_all}
    known_slot_by_off: dict[int, set[bytes]] = {off: set() for off in offsets_all}
    known_payload_by_off: dict[int, set[bytes]] = {off: set() for off in offsets_all}
    early_payload_by_off: dict[int, set[bytes]] = {off: set() for off in offsets_all}
    post_enc_by_off: dict[int, set[bytes]] = {off: set() for off in offsets_all}

    def _reg_cipher(raw_slot: bytes) -> None:
        img = raw_slot[:ELV_SPC_RAM_STAGING_SLOT_SIZE].ljust(ELV_SPC_RAM_STAGING_SLOT_SIZE, b"\xff")
        for off in offsets_all:
            sl = img[off : off + 8]
            if sl not in (b"\xff" * 8, b"\x00" * 8):
                cipher_by_off[off].add(sl)

    for rec in parsed.get("records") or ():
        if not rec.get("present"):
            continue
        blk_id = int(rec.get("block_id", -1))
        flags = int(rec.get("flags", 0)) & 0xFF
        is_enc = (flags & 0x06) == 0x02
        if is_enc and dflash_bytes and len(dflash_bytes) == ELV_SPC_DFLASH_SIZE and rec.get("raw64k_offset_hex"):
            with contextlib.suppress(ValueError, TypeError):
                roff = int(str(rec["raw64k_offset_hex"]), 16)
                vlen = int(rec.get("vlen") or 0)
                if 0 <= roff and roff + 8 + vlen <= len(dflash_bytes) and 8 <= vlen <= ELV_SPC_RAM_STAGING_SLOT_SIZE:
                    _reg_cipher(dflash_bytes[roff + 8 : roff + 8 + vlen])
        if rec.get("crc_ok") and not is_enc:
            try:
                pt = bytes.fromhex(str(rec.get("data_hex") or ""))
            except ValueError:
                continue
            scrc = rec.get("stored_crc")
            if scrc is not None:
                with contextlib.suppress(ValueError, TypeError, struct.error):
                    trailer = bytes([flags]) + struct.pack(">I", int(scrc) & 0xFFFF_FFFF) + b"\xff\xff\xff"
                    full_img = (pt + trailer).ljust(ELV_SPC_RAM_STAGING_SLOT_SIZE, b"\xff")
                    for off in offsets_all:
                        sl = full_img[off : off + 8]
                        if sl not in (b"\xff" * 8, b"\x00" * 8):
                            known_slot_by_off[off].add(sl)
                            if blk_id >= 7:
                                post_enc_by_off[off].add(sl)
            for off in offsets_all:
                chunk = pt[off : off + 8]
                if len(chunk) == 8 and chunk not in (b"\xff" * 8, b"\x00" * 8):
                    known_slot_by_off[off].add(chunk)
                    known_payload_by_off[off].add(chunk)
                    if blk_id < 7:
                        early_payload_by_off[off].add(chunk)
                    else:
                        post_enc_by_off[off].add(chunk)

    # Also register historical on-flash encrypted ciphertexts from the 64 KiB C90FL_EEE ring.
    if dflash_bytes and len(dflash_bytes) == ELV_SPC_DFLASH_SIZE:
        for blk_base in range(0, ELV_SPC_DFLASH_SIZE, ELV_SPC_DFLASH_BLOCK_SIZE):
            pos = blk_base + ELV_SPC_EEE_BLOCK_HEADER_SIZE
            blk_end = blk_base + ELV_SPC_DFLASH_BLOCK_SIZE
            while pos + 8 <= blk_end:
                st, did, dsize = struct.unpack_from(">IHH", dflash_bytes, pos)
                if st == 0xFFFF_FFFF and did == 0xFFFF and dsize == 0xFFFF:
                    break
                if not (1 <= did <= ELV_SPC_EEE_MAX_DATA_ID and 8 <= dsize <= 0x100):
                    break
                stride = elv_spc_eee_record_stride(dsize)
                if pos + stride > blk_end:
                    break
                if 16 <= dsize <= ELV_SPC_RAM_STAGING_SLOT_SIZE:
                    raw_slot = dflash_bytes[pos + 8 : pos + 8 + dsize]
                    fl_off = dsize - 8
                    if fl_off >= 0 and (raw_slot[fl_off] & 0x06) == 0x02:
                        _reg_cipher(raw_slot)
                pos += stride

    for off in offsets_all:
        post_enc_by_off[off] -= early_payload_by_off[off]
        post_enc_by_off[off] -= cipher_by_off[off]
        # Only high-entropy post-Block-5 slices (>= 3 distinct byte values) can confirm EEH_ReadAll
        # passed Blocks 2..5; low-entropy slices like 00000000000000FF (Block 2 +0x00 == Block 33 +0x00)
        # must never trigger an early exit before Block 3 / Block 4 load.
        post_enc_by_off[off] = {sl for sl in post_enc_by_off[off] if len(set(sl)) >= 3}

    # Live UDS hints for Block 3 (VIN @ 0..16, PC @ 33, brand @ 35, mode @ 36).
    known_chunks: dict[int, dict[int, bytes]] = {}
    vin = bytes((raw_dids or {}).get(0xF190, b""))[:17]
    if len(vin) < 17 and passport and len(str(passport.get("vin") or "")) == 17:
        vin = str(passport["vin"]).encode("ascii")
    if len(vin) == 17 and 3 in all_targets:
        known_chunks[3] = {0: vin[0:8], 8: vin[8:16]}
    did_02ed = bytes((raw_dids or {}).get(0x02ED, b""))

    # Resting slot content (last block of the previous EEH_ReadAll) per slot base.
    stale_by_slot: dict[int, dict[int, set[bytes]]] = {}
    for s_addr in slot_addrs[:2]:
        s_map: dict[int, set[bytes]] = {off: set() for off in offsets_all}
        for off in offsets_all:
            with contextlib.suppress(*TRANSPORT_ERRORS, ValueError):
                s_map[off].add(bytes(link.dev_read_memory(s_addr + off, 8, timeout=0.25, retries=2)))
        stale_by_slot[s_addr] = s_map
    stale_all_by_off: dict[int, set[bytes]] = {
        off: set().union(*(s_map[off] for s_map in stale_by_slot.values())) for off in offsets_all
    }

    cands: dict[int, list[bytes]] = {off: [] for off in offsets_all}
    seen_known_payload: dict[int, list[bytes]] = {off: [] for off in offsets_all}
    extras_by_off: dict[int, list[bytes]] = {
        off: [b"\xff" * 8, b"\x00" * 8, *sorted(stale_all_by_off[off])] for off in offsets_all
    }

    def _add_candidate(off: int, chunk: bytes, s_addr: int) -> bool:
        if len(chunk) != 8 or chunk in (b"\xff" * 8, b"\x00" * 8):
            return False
        if chunk in cipher_by_off[off] or chunk in stale_by_slot[s_addr][off]:
            return False
        if chunk in known_slot_by_off[off]:
            if chunk in known_payload_by_off[off] and chunk not in seen_known_payload[off]:
                seen_known_payload[off].append(chunk)
            return False
        if chunk not in cands[off]:
            cands[off].append(chunk)
            return True
        return False

    def _merged_cands(*, include_known_payload: bool = False) -> dict[int, list[bytes]]:
        merged: dict[int, list[bytes]] = {}
        for off in offsets_all:
            items = list(cands[off])
            for extra in extras_by_off[off]:
                if extra not in items:
                    items.append(extra)
            if include_known_payload:
                for kp in seen_known_payload[off]:
                    if kp not in items:
                        items.append(kp)
                for kp in sorted(known_payload_by_off[off]):
                    if kp not in items:
                        items.append(kp)
            merged[off] = items
        return merged

    def _narrow_b3_cands(merged: dict[int, list[bytes]]) -> dict[int, list[bytes]]:
        narrowed = dict(merged)
        narrowed[0x28] = [b"\xff" * 8, b"\x00" * 8]
        if len(vin) == 17:
            v16 = vin[16]
            f10 = [c for c in merged.get(0x10, ()) if len(c) == 8 and c[0] == v16]
            if f10:
                narrowed[0x10] = f10
        if len(did_02ed) >= 4:
            exp_mode, exp_brand, exp_pc = did_02ed[0], did_02ed[1], did_02ed[3]
            f20 = [
                c
                for c in merged.get(0x20, ())
                if len(c) == 8
                and c[1] == exp_pc
                and c[3] == exp_brand
                and c[4] == exp_mode
                and c[5:8] in (b"\x00\x00\x00", b"\xff\xff\xff")
            ]
            if f20:
                narrowed[0x20] = f20
        return narrowed

    def _try_resolve() -> bool:
        resolved_any = False
        merged_p1 = _merged_cands(include_known_payload=False)
        merged_p2: dict[int, list[bytes]] | None = None
        for blk in sorted(targets):
            target = targets[blk]
            hint = known_chunks.get(blk)
            got: tuple[bytes, int] | None = None
            if blk == 3:
                # Pass 1a: narrowed by live UDS VIN[16] + 02ED (PC/brand/mode) + padding at +0x28.
                got = _spc_assemble_block_plaintext(target, _narrow_b3_cands(merged_p1), known_chunks=hint)
                if got is None:
                    got = _spc_assemble_block_plaintext(target, merged_p1, known_chunks=hint)
                if got is None and hint:
                    got = _spc_assemble_block_plaintext(target, merged_p1, max_combos=200_000)
            else:
                got = _spc_assemble_block_plaintext(target, merged_p1, known_chunks=hint)

            # Pass 2: collision fallback including unencrypted record payloads (e.g. Block 2 +0x00 == Block 33 +0x00).
            if got is None:
                if merged_p2 is None:
                    merged_p2 = _merged_cands(include_known_payload=True)
                p2_src = _narrow_b3_cands(merged_p2) if blk == 3 else merged_p2
                got = _spc_assemble_block_plaintext(target, p2_src, known_chunks=hint, max_combos=50_000)
                if got is None and blk == 3:
                    got = _spc_assemble_block_plaintext(target, merged_p2, known_chunks=hint, max_combos=50_000)

            if got is None:
                continue
            pt, did = got
            resolved[blk] = (pt, did)
            diag["blocks_recovered"][str(blk)] = {
                "data_ids": sorted(target["copies"]),
                "verified_data_id": did,
                "plain_len": int(target["plain_len"]),
            }
            del targets[blk]
            resolved_any = True
        return resolved_any

    in_mem = _is_in_memory_bus(link)
    priority_order = (0x10, 0x18, 0x20, 0x00, 0x08, 0x28)
    poll_counts: dict[int, int] = {off: 0 for off in offsets_all}
    active_slot_idx = 0
    no_progress_streak = 0
    zero_rx_streak = 0
    unlock_b3_vin_offsets = False

    def _needed_offsets() -> list[int]:
        need: set[int] = set()
        for blk, t in targets.items():
            hint = known_chunks.get(blk) or {}
            for off in t["offsets"]:
                if blk == 3 and off == 0x28:
                    # Block 3 +0x28 is always pure 0x00*8 or 0xFF*8 padding (already in extras_by_off).
                    continue
                if blk == 3 and off in hint and not unlock_b3_vin_offsets:
                    continue
                need.add(off)
        return sorted(
            need,
            key=lambda o: (poll_counts.get(o, 0), priority_order.index(o) if o in priority_order else 99, o),
        )

    min_core_polls = 4 if len(vin) == 17 else 2
    for reset_idx in range(1, max_resets + 1):
        if not targets:
            break
        if 3 in targets and not unlock_b3_vin_offsets and all(poll_counts.get(o, 0) >= min_core_polls for o in (0x10, 0x18, 0x20)):
            unlock_b3_vin_offsets = True
        needed = _needed_offsets()
        if not needed:
            break
        off = needed[0]
        poll_counts[off] = poll_counts.get(off, 0) + 1

        if no_progress_streak >= 3:
            active_slot_idx = (active_slot_idx + 1) % 2
            no_progress_streak = 0
        slot = slot_addrs[active_slot_idx]
        addr = slot + off

        reporter.check_cancelled()
        link._maybe_recycle_tx()
        link.drain_rx(quick=True)

        reset_ok = False
        for attempt in range(2):
            try:
                link.request_uds(b"\x11\x02", 0x51, timeout=1.5)
                reset_ok = True
                break
            except UdsNegativeResponse as exc:
                if attempt == 0 and not in_mem and exc.nrc in (0x21, 0x22, 0x37):
                    time.sleep(0.15)
                    continue
                diag["reset_nrc"] = f"0x{exc.nrc:02X}"
                diag["reason"] = f"reset_nrc_0x{exc.nrc:02X}"
                break
            except (*TRANSPORT_ERRORS, UnexpectedUdsResponse) as exc:
                diag["last_reset_error"] = str(exc)
                if attempt == 0 and not in_mem:
                    time.sleep(0.25)
                    if not link.via_gateway:
                        with contextlib.suppress(*TRANSPORT_ERRORS):
                            link.send_elv_wake_burst(2)
                    continue
                break
        if not reset_ok:
            break

        diag["resets_tried"] = reset_idx
        reset_t0 = time.perf_counter()

        is_solo_serial_bench = not bool(getattr(link, "via_gateway", False)) and str(
            getattr(link, "interface", "") or ""
        ).strip().lower() in ("slcan", "canhacker")
        if not in_mem:
            if is_solo_serial_bench:
                # On a 2-node direct bench bus (slcan/canhacker + ELV), nobody ACKs CAN frames while SPC560D FlexCAN is
                # in hardware reset; step guard across 6.0..14.5 ms so all 3 bxCAN TX mailboxes do not clog early (#464).
                init_guard_s = 0.0060 + ((reset_idx - 1) % 6) * 0.0017
            else:
                init_guard_s = 0.0045 + ((reset_idx - 1) % 5) * 0.00017
            guard_end = reset_t0 + init_guard_s
            while time.perf_counter() < guard_end:
                pass
        link.drain_rx(quick=True)

        req = elv_build_dev_mem_read_frame(addr, 8)
        tx_sent = 0
        rx_seen = 0
        new_cands_in_reset = 0

        with link.no_link_recycle():
            if in_mem:
                for _ in range(48):
                    link.send_raw_frame(ELV_DEV_MEM_TX_ID, req)
                    tx_sent += 1
                    for _ in range(32):
                        msg = link.bus.recv(timeout=0.0)
                        if msg is None:
                            break
                        raw = bytes(msg.data)
                        link.rx_frames += 1
                        if getattr(msg, "arbitration_id", None) != ELV_DEV_MEM_RX_ID or len(raw) < 8:
                            continue
                        rx_seen += 1
                        if _add_candidate(off, raw[:8], slot):
                            new_cands_in_reset += 1
                        break
            else:
                poll_deadline = reset_t0 + 0.350
                last_tx_t = 0.0
                last_rx_t = 0.0
                active_tx_base = 0
                active_rx_base = 0
                was_live = False
                saw_boot_activity = False
                saw_post_enc = False
                post_drain_until = 0.0
                stale_set = stale_by_slot[slot][off]
                post_set = post_enc_by_off[off]
                pace_s = 0.00086 + ((reset_idx - 1) % 5) * 0.00004
                with link.suspend_rx_trace():
                    while time.perf_counter() < poll_deadline:
                        now = time.perf_counter()
                        if saw_post_enc and now >= post_drain_until:
                            break
                        flexcan_live = rx_seen > 0 and (now - last_rx_t) < 0.005
                        if not flexcan_live:
                            was_live = False
                        if not saw_post_enc:
                            if not flexcan_live:
                                if is_solo_serial_bench and rx_seen == 0:
                                    gap = 0.0034
                                else:
                                    gap = 0.0018 if tx_sent < 3 else 0.0022
                            else:
                                active_inflight = (tx_sent - active_tx_base) - (rx_seen - active_rx_base)
                                gap = pace_s if active_inflight < 4 else (0.0014 if active_inflight < 8 else 0.0028)
                            if (now - last_tx_t) >= gap:
                                try:
                                    link.send_raw_frame(ELV_DEV_MEM_TX_ID, req)
                                    tx_sent += 1
                                    last_tx_t = time.perf_counter()
                                except TRANSPORT_ERRORS:
                                    time.sleep(0.001)

                        drained_any = False
                        while True:
                            if time.perf_counter() >= poll_deadline:
                                break
                            msg = link.bus.recv(timeout=0.0)
                            if msg is None:
                                break
                            drained_any = True
                            raw = bytes(msg.data)
                            link.rx_frames += 1
                            if getattr(msg, "arbitration_id", None) != ELV_DEV_MEM_RX_ID or len(raw) < 8:
                                continue
                            got = raw[:8]
                            rx_now = time.perf_counter()
                            if not was_live:
                                was_live = True
                                active_tx_base = max(0, tx_sent - 1)
                                active_rx_base = rx_seen
                            rx_seen += 1
                            last_rx_t = rx_now
                            if got not in stale_set:
                                saw_boot_activity = True
                            if _add_candidate(off, got, slot):
                                new_cands_in_reset += 1
                            elif (
                                not saw_post_enc
                                and saw_boot_activity
                                and (rx_now - reset_t0) >= 0.011
                                and got in post_set
                            ):
                                saw_post_enc = True
                                post_drain_until = min(poll_deadline, rx_now + 0.004)
                        if not drained_any:
                            spin_end = min(poll_deadline, time.perf_counter() + 0.00012)
                            while time.perf_counter() < spin_end:
                                pass

                    if tx_sent > rx_seen:
                        flush_deadline = time.perf_counter() + 0.0045
                        while time.perf_counter() < flush_deadline:
                            rem_f = flush_deadline - time.perf_counter()
                            if rem_f <= 0.0:
                                break
                            msg_f = link.bus.recv(timeout=min(0.0008, rem_f))
                            if msg_f is None:
                                continue
                            raw_f = bytes(msg_f.data)
                            link.rx_frames += 1
                            if getattr(msg_f, "arbitration_id", None) == ELV_DEV_MEM_RX_ID and len(raw_f) >= 8:
                                rx_seen += 1
                                if _add_candidate(off, raw_f[:8], slot):
                                    new_cands_in_reset += 1

        if rx_seen == 0:
            zero_rx_streak += 1
            if not in_mem and zero_rx_streak >= 2:
                diag["reason"] = "no_dev_mem_reply"
                break
        else:
            zero_rx_streak = 0

        resolved_now = _try_resolve()
        if resolved_now or new_cands_in_reset > 0:
            no_progress_streak = 0
        else:
            no_progress_streak += 1

        if not in_mem:
            link._drain_dev_mem_quiet(quiet_window=0.015, max_wait=0.06)
            rem_settle = 0.095 - (time.perf_counter() - reset_t0)
            time.sleep(max(0.025, rem_settle))
        link.drain_rx(quick=True)

    # Final resolve attempt in case Pass 2 collisions resolve after loop exit.
    if targets:
        _try_resolve()

    diag["candidate_counts"] = {f"0x{off:02X}": len(cands[off]) for off in offsets_all}
    if resolved:
        diag["reason"] = "recovered"
    elif diag["reason"] is None:
        diag["reason"] = "not_recovered"
    reporter.can_log(
        f"[ELV SPC560D RAM] reason={diag['reason']} slot={diag['slot_addr_hex']} "
        f"resets={diag['resets_tried']}/{max_resets} cands={diag['candidate_counts']} "
        f"recovered={sorted(diag['blocks_recovered'])}"
    )
    for blk, (pt, _did) in resolved.items():
        for did in all_targets[blk]["copies"]:
            out["plaintext_by_did"][did] = pt
    return out


def _reparse_spc_with_known_plaintext(
    dflash_bytes: bytes,
    seed10: bytes | str | None,
    known_plaintext: dict[int, bytes],
    *,
    previous: dict[str, Any],
) -> dict[str, Any]:
    """Re-parse a 64 KiB SPC560D dump with RAM-captured plaintexts verified against each record's CRC-32 trailer."""
    fresh = elv_spc_parse_dflash(dflash_bytes, seed10=seed10, known_plaintext=known_plaintext)
    for key in ("ram_recovery", "ram_recovery_diag", "ram_block_capture_diag", "wfs5_idp_recovery"):
        if key in previous:
            fresh[key] = previous[key]
    return fresh


def _dflash_integrity_error(parsed: dict[str, Any], *, action_ru: str, action_en: str) -> RuntimeError:
    """Build a fail-closed DFLASH CRC error with a bilingual `seed10` hint if encrypted blocks failed."""
    msg = tr(
        "can.elv.dflash_integrity_check_failed_crc_valid_count",
        crc_valid_count=parsed['crc_valid_count'],
        crc_total_count=parsed['crc_total_count'],
        action=localized(action_ru, action_en),
    )
    if not parsed.get("encrypted_crc_ok", True):
        sep = "" if msg.endswith(".") else "."
        msg += tr("can.elv.sep_aes_encrypted_blocks_could_not_be", sep=sep)
    return RuntimeError(msg)


# ────────────────────────────── Public High-Level Workflows ──────────────────────────────


def can_elv_status(
    port: str,
    *,
    interface: str = "slcan",
    via_gateway: bool = False,
    gateway_bridge: bool = False,
    gateway_channel: int = 0,
    read_dtcs: bool = True,
    log_path: Path | None = None,
    bus: Any | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Read live UDS passport, WFS5/actuator status DIDs, and optionally DTCs from `2B ELV`."""
    reporter.step(1, 1, tr("can.elv.reading_elv_2b_passport_status"))
    with _managed_elv_session(
        port,
        interface=interface,
        log_path=log_path,
        bus=bus,
        via_gateway=via_gateway,
        gateway_bridge=gateway_bridge,
        gateway_channel=gateway_channel,
        needs_raw_komfort=False,
        reporter=reporter,
    ) as (link, _used_bridge):
        passport, status, _raw, dtcs = _read_elv_passport_and_status(link, read_dtcs=read_dtcs)
        if read_dtcs and dtcs is None:
            reporter.warning(tr("can.elv.dtc_unconfirmed"))
    prof = elv_detect_profile(passport)
    if prof["warning"]:
        reporter.warning(prof["warning"])
    return {
        "ecu_kind": "elv",
        "diag_addr": "2B",
        "via_gateway": via_gateway,
        "gateway_bridge": gateway_bridge,
        "passport": passport,
        "status": status,
        "dtcs": dtcs,
        "profile": prof,
        "officially_supported": bool(prof["verified"]),
        "support_warning": prof["warning"],
    }


def can_elv_recover_cs_via_02f9(
    port: str,
    *,
    ecu_cs: bytes | str,
    tcu_cs: bytes | str,
    crc_a_le: bytes | str | int,
    interface: str = "slcan",
    via_gateway: bool = False,
    gateway_bridge: bool = False,
    gateway_channel: int = 0,
    log_path: Path | None = None,
    bus: Any | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Recover the exact factory 16-byte `2B ELV CS` (`Slot A`) over CAN via read-only `UDS 22 02F9`.

    Given `ECU CS (01)`, `TCU CS (02)`, and `CRC-32(Slot A)` from the cluster dump, only 256 mathematical
    candidates exist for `ELV CS`. One standard read-only `UDS 22 02E0 -> 22 02F9` query over OBD-II
    (`via_gateway=True`, `0x731 -> 0x79B`) or direct Komfort CAN pinpoints the unique factory `ELV CS`
    without opening the steering column lock or reading its Data Flash.
    """
    # Validate CS overlap and pre-check 256-candidate GF(2) solvability before touching CAN
    candidates = fpke_enumerate_elv_cs_candidates(ecu_cs, tcu_cs, crc_a_le)

    reporter.step(
        1,
        2,
        tr(
            "Чтение паспорта 2B ELV и счётчика c_diag / MAC (22 02E0 -> 22 02F9)...",
            "Reading 2B ELV passport and c_diag / MAC (22 02E0 -> 22 02F9)...",
        ),
    )
    with _managed_elv_session(
        port,
        interface=interface,
        log_path=log_path,
        bus=bus,
        via_gateway=via_gateway,
        gateway_bridge=gateway_bridge,
        gateway_channel=gateway_channel,
        needs_raw_komfort=False,
        reporter=reporter,
    ) as (link, _used_bridge):
        passport, status, raw_dids, _dtcs = _read_elv_passport_and_status(link, read_dtcs=False)
        if passport.get("in_bootloader"):
            raise RuntimeError(
                tr(
                    "Защёлка 2B ELV находится в режиме бутлоадера (DID 0x02F9 недоступен). Перезагрузите ELV в приложение.",
                    "2B ELV is currently in bootloader mode (DID 0x02F9 unavailable). Reset ELV back to application mode.",
                )
            )

        fazit_val: bytes | str = raw_dids.get(0xF17C, b"") or str(passport.get("fazit") or "")
        vin_val: bytes | str = raw_dids.get(0xF190, b"") or str(passport.get("vin") or ("-" * 17))
        did_02ed = raw_dids.get(0x02ED, b"")
        did_02ee = raw_dids.get(0x02EE, b"")
        if not fazit_val or len(did_02ed) != 10 or len(did_02ee) != 10:
            raise RuntimeError(
                tr(
                    "2B ELV не вернула обязательные DID для расчёта 02F9 (F17C FAZIT, 02ED, 02EE).",
                    "2B ELV did not return required DIDs for 02F9 verification (F17C FAZIT, 02ED, 02EE).",
                )
            )

        reporter.step(
            2,
            2,
            tr(
                f"Криптографический подбор ELV CS среди {len(candidates)} кандидатов CRC-32(Slot A)...",
                f"Cryptographically matching ELV CS across {len(candidates)} CRC-32(Slot A) candidates...",
            ),
        )
        last_err: Exception | None = None
        c_diag = b""
        resp_02f9 = b""
        rec: dict[str, Any] | None = None
        for _attempt in range(2):
            try:
                c_diag = link.request_uds(b"\x22\x02\xe0", 0x62, timeout=1.2)[3:]
                resp_02f9 = link.request_uds(b"\x22\x02\xf9", 0x62, timeout=1.5)[3:]
            except UdsNegativeResponse as exc:
                raise RuntimeError(
                    tr(
                        f"2B ELV отклонила чтение DID 02E0/02F9 (NRC 0x{exc.nrc:02X}).",
                        f"2B ELV rejected DID 02E0/02F9 read (NRC 0x{exc.nrc:02X}).",
                    )
                ) from exc
            if len(c_diag) < 4 or len(resp_02f9) < 5:
                raise RuntimeError(
                    tr(
                        f"Некорректная длина ответа 02E0 ({len(c_diag)} Б) или 02F9 ({len(resp_02f9)} Б).",
                        f"Unexpected response length for 02E0 ({len(c_diag)} B) or 02F9 ({len(resp_02f9)} B).",
                    )
                )
            try:
                rec = fpke_recover_elv_cs_from_02f9(
                    ecu_cs,
                    tcu_cs,
                    crc_a_le,
                    response_02f9=resp_02f9[:5],
                    fazit=fazit_val,
                    vin=vin_val,
                    did_02ed=did_02ed,
                    did_02ee=did_02ee,
                    c_diag=c_diag[:4],
                )
                break
            except ValueError as exc:
                last_err = exc
                # Re-read 02ED / 02EE once in case slave status byte changed mid-query
                with contextlib.suppress(*TRANSPORT_ERRORS, UdsNegativeResponse, UnexpectedUdsResponse):
                    got_ed = link.request_uds(b"\x22\x02\xed", 0x62, timeout=1.2)[3:]
                    if len(got_ed) == 10:
                        did_02ed = got_ed
                    got_ee = link.request_uds(b"\x22\x02\xee", 0x62, timeout=1.2)[3:]
                    if len(got_ee) == 10:
                        did_02ee = got_ee

        if rec is None:
            assert last_err is not None
            raise RuntimeError(str(last_err)) from last_err

    reporter.info(
        tr(
            f"ELV CS успешно подобран и подтверждён по 22 02F9: {rec['elv_cs_hex']}",
            f"ELV CS recovered and verified via 22 02F9: {rec['elv_cs_hex']}",
        )
    )
    return {
        "ecu_kind": "elv",
        "diag_addr": "2B",
        "via_gateway": via_gateway,
        "elv_cs_hex": rec["elv_cs_hex"],
        "candidates_tested": rec["candidates_tested"],
        "did_02f9_hex": rec["did_02f9_hex"],
        "c_diag_hex": c_diag[:4].hex().upper(),
        "vin": _clean_ascii(vin_val) if isinstance(vin_val, (bytes, bytearray)) else str(vin_val),
        "fazit": _clean_ascii(fazit_val) if isinstance(fazit_val, (bytes, bytearray)) else str(fazit_val),
        "passport": passport,
        "status": status,
    }


def can_elv_clear_dtc(
    port: str,
    *,
    interface: str = "slcan",
    via_gateway: bool = False,
    gateway_bridge: bool = False,
    gateway_channel: int = 0,
    log_path: Path | None = None,
    bus: Any | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Clear all fault codes (`UDS 14 FF FF FF`) on `2B ELV` and re-read active DTCs."""
    reporter.step(1, 2, tr("can.elv.clearing_elv_fault_codes_14_ff_ff"))
    with _managed_elv_session(
        port,
        interface=interface,
        log_path=log_path,
        bus=bus,
        via_gateway=via_gateway,
        gateway_bridge=gateway_bridge,
        gateway_channel=gateway_channel,
        needs_raw_komfort=False,
        reporter=reporter,
    ) as (link, _used_bridge):
        ok, _ = link.probe_uds_channel(timeout=0.9)
        if not ok and not link.via_gateway and not link._hw_uds:
            link.send_elv_wake_burst(count=4)
            ok, _ = link.probe_uds_channel(timeout=1.1)
        if not ok:
            raise RuntimeError(tr("can.elv.elv_2b_not_responding_uds"))
        link.request_uds(b"\x14\xff\xff\xff", 0x54, timeout=2.0)
        reporter.step(2, 2, tr("can.elv.checking_remaining_dtcs"))
        remaining = _read_elv_dtcs_in_session(link)
        if remaining is None:
            raise RuntimeError(tr("can.elv.dtc_unconfirmed"))
    return {
        "cleared": True,
        "remaining_count": len(remaining),
        "dtcs": remaining,
    }


def can_elv_reset_b2000(
    port: str,
    *,
    hard_reset: bool = True,
    interface: str = "slcan",
    via_gateway: bool = False,
    gateway_bridge: bool = False,
    gateway_channel: int = 0,
    log_path: Path | None = None,
    bus: Any | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Reset permanent `B200000` / `B11F7xx` ASIL-D latches on `2Q0 / 3Q0 B-C` (`SPC560D`) ELVs over UDS (`10 4F -> 14 FF FF FF`).

    Verified in `EV_ELVMarqMQBA0` (`SW 0020`, `SW 0021`, `SW 0040`):
      1. `UDS 10 4F` enters Marquardt's EOL/Development session without `0x27` SecurityAccess (`0x000117CC`).
      2. After >=60 ms so cyclic task `0x0001EE08` propagates `*0x40000609 = 0x4F`, `UDS 14 FF FF FF`
         bypasses DEM `0x08` permanent flags (`0x00014BC6`) and invokes `0x00021A46`, zeroing all 25 ASIL-D
         counters (`0x00` / `0xFF` complements) and queuing `Block 33` (`NvM 0x66`, `dataID = 46`) to Data Flash.
      3. Holding session `0x4F` alive (`3E 00`) for ~750 ms lets `0x0002185C` commit `Blocks 9..29` & `Block 33`
         to `C90FL_EEE` before `UDS 11 02` (`KeyOffOnReset`, `0x00011892`) reboots `SPC560D` + `RL78` with Stage 3/5 RAM latches cleared.
    """
    reporter.step(1, 4, tr("can.elv.b2000_step1_probing_elv_reading_dtcs"))
    with _managed_elv_session(
        port,
        interface=interface,
        log_path=log_path,
        bus=bus,
        via_gateway=via_gateway,
        gateway_bridge=gateway_bridge,
        gateway_channel=gateway_channel,
        needs_raw_komfort=False,
        reporter=reporter,
    ) as (link, used_bridge):
        in_mem = _is_in_memory_bus(link)
        ok, in_bl = link.probe_uds_channel(timeout=0.9)
        if not ok and not link.via_gateway and not link._hw_uds:
            link.send_elv_wake_burst(count=4)
            ok, in_bl = link.probe_uds_channel(timeout=1.1)
        if not ok:
            raise RuntimeError(tr("can.elv.elv_2b_not_responding_uds"))
        if in_bl:
            raise RuntimeError(tr("can.elv.b2000_cannot_reset_in_bootloader"))

        passport: dict[str, str] = {}
        for k_key, did in (
            ("part_number", 0xF187),
            ("sw_version", 0xF189),
            ("hw_part_number", 0xF191),
            ("system_name", 0xF197),
            ("asam_odx", 0xF19E),
        ):
            with contextlib.suppress(*TRANSPORT_ERRORS, UdsNegativeResponse, UnexpectedUdsResponse):
                raw_d = link.request_uds(bytes([0x22, (did >> 8) & 0xFF, did & 0xFF]), 0x62, timeout=0.9)[3:]
                txt_d = _clean_ascii(raw_d)
                if txt_d:
                    passport[k_key] = txt_d

        det_variant = elv_spc_detect_variant(passport)
        before_dtcs = _read_elv_dtcs_in_session(link)
        if before_dtcs is None:
            reporter.warning(tr("can.elv.dtc_unconfirmed"))

        reporter.step(2, 4, tr("can.elv.b2000_step2_entering_10_4f_clearing_block33"))
        in_4f = False
        hard_reset_ok = False
        try:
            with reporter.uninterruptible():
                try:
                    sess_resp = link.request_uds(b"\x10\x4f", 0x50, timeout=2.0)
                except UdsNegativeResponse as exc:
                    raise RuntimeError(
                        tr("can.elv.b2000_session_4f_rejected", nrc=f"0x{exc.nrc:02X}")
                    ) from exc
                if len(sess_resp) < 2 or sess_resp[1] != 0x4F:
                    raise UnexpectedUdsResponse(f"Unexpected UDS 10 4F response: {sess_resp.hex()}")
                in_4f = True

                # Wait >=75 ms (+ one 3E 00 roundtrip) so cyclic task 0x0001EE08 updates *0x40000609 = 0x4F before 14 FF FF FF
                if not in_mem:
                    time.sleep(0.08)
                with contextlib.suppress(*TRANSPORT_ERRORS, UdsNegativeResponse, UnexpectedUdsResponse):
                    link.request_uds(b"\x3e\x00", 0x7E, timeout=1.0)

                link.request_uds(b"\x14\xff\xff\xff", 0x54, timeout=4.0)

                reporter.step(3, 4, tr("can.elv.b2000_step3_committing_nvm_rebooting"))
                # Keep session 0x4F alive for ~750 ms while background NvM manager (0x0002185C) commits Blocks 9..29 & Block 33
                for _ in range(3):
                    if not in_mem:
                        time.sleep(0.25)
                    with contextlib.suppress(*TRANSPORT_ERRORS, UdsNegativeResponse, UnexpectedUdsResponse):
                        link.request_uds(b"\x3e\x00", 0x7E, timeout=1.0)

                if hard_reset:
                    # SPC560D Application Mode (`0x00011892`) only accepts `11 02` (KeyOffOnReset); `11 01` returns NRC 0x12.
                    try:
                        link.request_uds(b"\x11\x02", 0x51, timeout=3.0)
                        hard_reset_ok = True
                    except UdsNegativeResponse as exc_1102:
                        if exc_1102.nrc == 0x12:
                            try:
                                link.request_uds(b"\x11\x01", 0x51, timeout=3.0)
                                hard_reset_ok = True
                            except UdsNegativeResponse as exc_1101:
                                reporter.warning(
                                    tr("can.elv.b2000_ecu_reset_rejected", nrc=f"0x{exc_1101.nrc:02X}")
                                )
                            except (*TRANSPORT_ERRORS, UnexpectedUdsResponse):
                                pass
                        else:
                            reporter.warning(
                                tr("can.elv.b2000_ecu_reset_rejected", nrc=f"0x{exc_1102.nrc:02X}")
                            )
                    except (*TRANSPORT_ERRORS, UnexpectedUdsResponse):
                        pass

                    if hard_reset_ok:
                        in_4f = False
                        if not in_mem:
                            time.sleep(0.45)
                        post_ok = False
                        for attempt in range(3):
                            if not in_mem and not link.via_gateway and not link._hw_uds:
                                link.send_elv_wake_burst(count=3 if attempt == 0 else 4)
                                time.sleep(0.05)
                            post_ok, _ = link.probe_uds_channel(timeout=1.2)
                            if post_ok:
                                break
                            if not in_mem:
                                time.sleep(0.25)
                        if not post_ok:
                            raise RuntimeError(tr("can.elv.elv_2b_not_responding_uds"))
                if not hard_reset_ok:
                    with contextlib.suppress(*TRANSPORT_ERRORS, UdsNegativeResponse, UnexpectedUdsResponse):
                        link.request_uds(b"\x10\x01", 0x50, timeout=1.5)
                        in_4f = False
        finally:
            if in_4f and not hard_reset_ok:
                with contextlib.suppress(*TRANSPORT_ERRORS, UdsNegativeResponse, UnexpectedUdsResponse):
                    link.request_uds(b"\x10\x01", 0x50, timeout=1.2)

        reporter.step(4, 4, tr("can.elv.checking_remaining_dtcs"))
        remaining = _read_elv_dtcs_in_session(link)
        if remaining is None:
            raise RuntimeError(tr("can.elv.dtc_unconfirmed"))

    b2000_left = any(str(d.get("display") or "").upper().startswith("B2000") for d in remaining)
    if b2000_left:
        reporter.warning(tr("can.elv.b2000_still_present_hardware_fault_likely"))
    else:
        reporter.info(tr("can.elv.b2000_reset_complete_remaining", count=len(remaining)))

    return {
        "cleared": True,
        "b2000_reset": True,
        "session_4f_accepted": True,
        "hard_reset_performed": hard_reset_ok,
        "used_bridge": used_bridge,
        "passport": passport,
        "variant": det_variant.get("variant"),
        "before_count": len(before_dtcs) if before_dtcs is not None else None,
        "before_dtcs": before_dtcs,
        "remaining_count": len(remaining),
        "b2000_remaining": b2000_left,
        "dtcs": remaining,
    }


def can_elv_write_coding(
    port: str,
    *,
    coding: bytes | str,
    wsc: bytes | str | None = None,
    coding_date: bytes | str | None = None,
    interface: str = "slcan",
    via_gateway: bool = False,
    gateway_bridge: bool = False,
    gateway_channel: int = 0,
    log_path: Path | None = None,
    bus: Any | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Write 8-byte Coding (`UDS 2E 0600`) to `2B ELV` (`10 03` -> `2E F198` -> `2E 0600` -> `22 0600`)."""
    coding_b = _norm_hex_bytes(coding, 8, "coding")
    if (coding_b[0] & 0x88) == 0x80:
        raise ValueError(tr("can.elv.invalid_elv_coding_byte0_bit7_requires_bit3"))
    wsc_b = _norm_hex_bytes(wsc, 6, "wsc") if wsc is not None else None
    date_b = _norm_hex_bytes(coding_date, 3, "coding_date") if coding_date is not None else None

    reporter.step(1, 3, tr("can.elv.reading_elv_passport_status"))
    with _managed_elv_session(
        port,
        interface=interface,
        log_path=log_path,
        bus=bus,
        via_gateway=via_gateway,
        gateway_bridge=gateway_bridge,
        gateway_channel=gateway_channel,
        needs_raw_komfort=False,
        reporter=reporter,
    ) as (link, used_bridge):
        passport, status, raw_dids, _ = _read_elv_passport_and_status(link, read_dtcs=False)
        prev_coding = raw_dids.get(0x0600, b"")
        eff_wsc = wsc_b
        if eff_wsc is None:
            with contextlib.suppress(*TRANSPORT_ERRORS, UdsNegativeResponse, UnexpectedUdsResponse):
                got_wsc = link.request_uds(b"\x22\xf1\x98", 0x62, timeout=1.2)[3:]
                if len(got_wsc) == 6 and got_wsc not in (b"\x00" * 6, b"\xff" * 6):
                    eff_wsc = got_wsc
        if eff_wsc is None:
            eff_wsc = bytes.fromhex("0002A8E614BF")

        reporter.step(2, 3, tr("can.elv.writing_elv_coding_2e_0600"))
        link.request_uds(b"\x10\x03", 0x50, timeout=1.5)
        link.request_uds(b"\x2e\xf1\x98" + eff_wsc, 0x6E, timeout=2.0)
        if date_b is not None:
            with contextlib.suppress(*TRANSPORT_ERRORS, UdsNegativeResponse, UnexpectedUdsResponse):
                link.request_uds(b"\x2e\xf1\x99" + date_b, 0x6E, timeout=2.0)
        link.request_uds(b"\x2e\x06\x00" + coding_b, 0x6E, timeout=3.0)

        reporter.step(3, 3, tr("can.elv.verifying_elv_coding_22_0600"))
        post_coding = link.request_uds(b"\x22\x06\x00", 0x62, timeout=1.5)[3:]
        passport["coding_hex"] = post_coding.hex().upper()

    ok = post_coding == coding_b
    return {
        "ecu_kind": "elv",
        "diag_addr": "2B",
        "ok": ok,
        "via_gateway": via_gateway,
        "used_bridge": used_bridge,
        "previous_coding_hex": prev_coding.hex().upper(),
        "coding_hex": post_coding.hex().upper(),
        "wsc_hex": eff_wsc.hex().upper(),
        "passport": passport,
        "status": status,
    }


def can_elv_read_dflash(
    port: str,
    *,
    out_dir: Path | str | None = None,
    seed10: bytes | str | None = None,
    pflash_path: Path | str | None = None,
    cluster_idac: bytes | str | None = None,
    allow_ram_reset_recovery: bool = True,
    interface: str = "slcan",
    via_gateway: bool = False,
    gateway_bridge: bool = False,
    gateway_channel: int = 0,
    verify_02f9: bool = True,
    read_dtcs: bool = True,
    log_path: Path | None = None,
    bus: Any | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Read full 32 KiB Data Flash (`0xFCFF8000..0xFCFFFFFF`) over CAN, verify 47/47 CRCs and live `22 02F9` MAC."""
    eff_seed10: bytes | None = None
    if pflash_path is not None:
        eff_seed10 = elv_extract_seed10_from_pflash(Path(pflash_path).read_bytes())
    elif seed10 is not None:
        eff_seed10 = _norm_hex_bytes(seed10, 10, "seed10")
    eff_cluster_idac: bytes | None = (
        _norm_hex_bytes(cluster_idac, 2, "cluster_idac")
        if cluster_idac is not None and str(cluster_idac).strip()
        else None
    )

    t0 = time.monotonic()
    with _managed_elv_session(
        port,
        interface=interface,
        log_path=log_path,
        bus=bus,
        via_gateway=via_gateway,
        gateway_bridge=gateway_bridge,
        gateway_channel=gateway_channel,
        needs_raw_komfort=True,
        reporter=reporter,
    ) as (link, used_bridge):
        reporter.step(1, 3, tr("can.elv.reading_elv_passport_status"))
        passport, status, raw_dids, dtcs = _read_elv_passport_and_status(link, read_dtcs=read_dtcs)
        if read_dtcs and dtcs is None:
            reporter.warning(tr("can.elv.dtc_unconfirmed"))
        prof = elv_detect_profile(passport)
        if prof["warning"]:
            reporter.warning(prof["warning"])

        reporter.step(2, 3, tr("can.elv.reading_elv_data_flash_32_kb_over"))
        dflash_bytes = link.read_dflash_32k(reporter=reporter, passport=passport)
        parsed = elv_parse_dflash(dflash_bytes, seed10=eff_seed10)
        if parsed.get("seed10_detected"):
            seed10_hex = str(parsed.get("seed10_hex") or "")
            if eff_seed10 is not None:
                reporter.info(
                    tr(
                        "can.elv.applied_pflash_explicit_seed10_seed10_hex",
                        seed10_hex=seed10_hex,
                        crc_valid_count=parsed['crc_valid_count'],
                        crc_total_count=parsed['crc_total_count'],
                    )
                )
            else:
                reporter.info(
                    tr(
                        "can.elv.non_default_uniform_seed10_seed10_hex_auto",
                        seed10_hex=seed10_hex,
                        crc_valid_count=parsed['crc_valid_count'],
                        crc_total_count=parsed['crc_total_count'],
                    )
                )

        reporter.step(3, 3, tr("can.elv.verifying_crc_32_47_47_live_02f9"))
        check_02f9: dict[str, Any] = {"verified": False, "match": False}
        b34 = parsed["block34"]
        slot_a_hex = str(b34.get("slot_a_hex") or "")
        b34_ok = bool(b34.get("crc_ok", len(slot_a_hex) == 32))
        if b34_ok:
            if verify_02f9 and len(slot_a_hex) == 32:
                check_02f9 = _verify_live_02f9(link, bytes.fromhex(slot_a_hex), passport, raw_dids)
                if check_02f9.get("match"):
                    reporter.info(
                        tr(
                            "can.elv.live_22_02f9_mac_verified_actual_mac",
                            actual_mac_hex=check_02f9['actual_mac_hex'],
                        )
                    )
                elif check_02f9.get("verified"):
                    reporter.warning(
                        tr(
                            "can.elv.22_02f9_mac_mismatch_expected_expected_mac",
                            expected_mac_hex=check_02f9['expected_mac_hex'],
                            actual_mac_hex=check_02f9['actual_mac_hex'],
                        )
                    )
        else:
            ram_rec: dict[str, Any] | None = None
            chk: dict[str, Any] | None = None
            ram_diag: dict[str, Any] | None = None
            if verify_02f9:
                ram_rec, chk, ram_diag = _try_recover_block34_from_ram(
                    link,
                    passport,
                    raw_dids,
                    parsed=parsed,
                    reporter=reporter,
                    allow_reset=allow_ram_reset_recovery,
                )
                parsed["ram_recovery_diag"] = ram_diag
            if ram_rec is not None and chk is not None:
                _apply_ram_recovery_to_parsed(parsed, ram_rec)
                check_02f9 = dict(chk)
                check_02f9["ram_recovered"] = True
                reporter.warning(
                    tr(
                        "can.elv.encrypted_data_flash_blocks_failed_crc_32",
                        crc_valid_count=parsed['crc_valid_count'],
                        crc_total_count=parsed['crc_total_count'],
                    )
                )
                if ram_rec.get("source") == "ram_boot_window_1102":
                    n_rst = int(ram_rec.get("resets_used") or 1)
                    reporter.info(
                        tr(
                            "can.elv.k_5_block_34_recovered_ram_during",
                            n_rst=n_rst,
                            addr_hex=ram_rec['addr_hex'],
                            actual_mac_hex=check_02f9['actual_mac_hex'],
                        )
                    )
                else:
                    reporter.info(
                        tr(
                            "can.elv.k_5_block_34_recovered_live_eeh",
                            addr_hex=ram_rec['addr_hex'],
                            actual_mac_hex=check_02f9['actual_mac_hex'],
                        )
                    )
                mode_wfs5 = status.get("mode") if status.get("mode") is not None else ram_rec.get("mode")
                pc_wfs5 = status.get("power_class") if status.get("power_class") is not None else ram_rec.get("power_class")
                if (
                    not parsed["block04"].get("crc_ok")
                    and not link.via_gateway
                    and mode_wfs5 == 2
                    and pc_wfs5 is not None
                ):
                    bolt_st = parsed["block31"].get("bolt_state")
                    if status.get("idac_locked") is True and eff_cluster_idac is not None:
                        idp_rec = _recover_idp_via_wfs5_casc(
                            link,
                            k5=bytes.fromhex(ram_rec["slot_a_hex"]),
                            power_class=int(pc_wfs5),
                            mode=2,
                            bolt_state=bolt_st,
                            idac_locked=True,
                            cluster_idac=eff_cluster_idac,
                            allow_reset_idac=False,
                            lock_cluster_idac=False,
                            reporter=reporter,
                        )
                        if idp_rec.get("ok") and idp_rec.get("idp_hex"):
                            _apply_wfs5_idp_recovery_to_parsed(parsed, idp_rec)
                            reporter.info(
                                tr(
                                    "can.elv.idp_elv_mac_idp_hex_idac_idac",
                                    idp_hex=idp_rec['idp_hex'],
                                    idac_hex=idp_rec['idac_hex'],
                                )
                            )
                        else:
                            parsed["wfs5_idp_recovery_diag"] = idp_rec
                            if idp_rec.get("message"):
                                reporter.info(str(idp_rec["message"]))
                    elif status.get("idac_locked") is True and eff_cluster_idac is None:
                        reporter.info(
                            tr("can.elv.read_idp_elv_mac_read_only_open")
                        )
                    elif status.get("idac_locked") is False:
                        reporter.info(
                            tr("can.elv.cluster_idac_unlearned_0x00_use_read_idp")
                        )
            else:
                check_02f9 = {"verified": False, "match": False, "skipped_reason": "block34_crc_failed"}
                reporter.warning(
                    tr(
                        "can.elv.32_kb_data_flash_read_succeeded_crc",
                        crc_valid_count=parsed['crc_valid_count'],
                        crc_total_count=parsed['crc_total_count'],
                    )
                )

    elapsed = round(time.monotonic() - t0, 2)
    saved_files: dict[str, str] = {}
    if out_dir is not None:
        target_dir = Path(out_dir)
        target_dir.mkdir(parents=True, exist_ok=True)
        bin_path = target_dir / "elv_dflash_32k.bin"
        bin_path.write_bytes(dflash_bytes)
        saved_files["dflash"] = str(bin_path)

        rep_obj: dict[str, Any] = {
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "elapsed_sec": elapsed,
            "via_gateway": via_gateway,
            "used_bridge": used_bridge,
            "passport": passport,
            "profile": prof,
            "officially_supported": bool(prof["verified"]),
            "support_warning": prof["warning"],
            "status": status,
            "dflash_sha256": parsed["sha256"],
            "dflash_size": len(dflash_bytes),
            "active_pool": parsed["active_pool"],
            "pool0_counter": parsed["pool0_counter"],
            "pool1_counter": parsed["pool1_counter"],
            "crc_valid_count": parsed["crc_valid_count"],
            "crc_total_count": parsed["crc_total_count"],
            "all_crc_ok": parsed["all_crc_ok"],
            "triple_copy_ok": parsed["triple_copy_ok"],
            "seed10_hex": parsed.get("seed10_hex"),
            "seed10_detected": bool(parsed.get("seed10_detected", False)),
            "encrypted_crc_valid_count": parsed.get("encrypted_crc_valid_count"),
            "encrypted_crc_total_count": parsed.get("encrypted_crc_total_count"),
            "encrypted_crc_ok": parsed.get("encrypted_crc_ok"),
            "identity": parsed["identity"],
            "block34": parsed["block34"],
            "block04": parsed["block04"],
            "block02": parsed["block02"],
            "block31": parsed["block31"],
            "block32": parsed["block32"],
            "verify_02f9": check_02f9,
            "dtcs": dtcs,
        }
        if parsed.get("ram_recovery"):
            rep_obj["ram_recovery"] = parsed["ram_recovery"]
        if parsed.get("ram_recovery_diag"):
            rep_obj["ram_recovery_diag"] = parsed["ram_recovery_diag"]
        if parsed.get("wfs5_idp_recovery"):
            rep_obj["wfs5_idp_recovery"] = parsed["wfs5_idp_recovery"]
        if parsed.get("wfs5_idp_recovery_diag"):
            rep_obj["wfs5_idp_recovery_diag"] = parsed["wfs5_idp_recovery_diag"]
        rep_path = target_dir / "elv_report.json"
        rep_path.write_text(json.dumps(rep_obj, indent=2, ensure_ascii=False), encoding="utf-8")
        saved_files["report"] = str(rep_path)

    return {
        "ecu_kind": "elv",
        "diag_addr": "2B",
        "via_gateway": via_gateway,
        "used_bridge": used_bridge,
        "elapsed_sec": elapsed,
        "passport": passport,
        "profile": prof,
        "officially_supported": bool(prof["verified"]),
        "support_warning": prof["warning"],
        "status": status,
        "dflash_bytes": dflash_bytes,
        "dflash_parsed": parsed,
        "verify_02f9": check_02f9,
        "dtcs": dtcs,
        "saved_files": saved_files,
    }


def can_elv_read_dflash_spc(
    port: str,
    *,
    out_dir: Path | str | None = None,
    variant: str = ELV_VARIANT_AUTO,
    seed10: bytes | str | None = None,
    pflash_path: Path | str | None = None,
    cluster_idac: bytes | str | None = None,
    allow_ram_reset_recovery: bool = True,
    interface: str = "slcan",
    via_gateway: bool = False,
    gateway_bridge: bool = False,
    gateway_channel: int = 0,
    verify_02f9: bool = True,
    read_dtcs: bool = True,
    log_path: Path | None = None,
    bus: Any | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Read the full 64 KiB Data Flash (`0x00800000..0x0080FFFF`) of an ST SPC560D 2B ELV over CAN, decode EEH NvM records, and verify live `22 02F9` MAC."""
    if variant not in ELV_VARIANTS:
        allowed = ", ".join(ELV_VARIANTS)
        raise ValueError(
            tr("can.elv.unknown_elv_variant_variant_allowed_allowed", variant=f"{variant!r}", allowed=allowed)
        )
    explicit = None if variant == ELV_VARIANT_AUTO else variant

    eff_seed10: bytes | None = None
    if pflash_path is not None:
        eff_seed10 = elv_extract_seed10_from_pflash(Path(pflash_path).read_bytes())
    elif seed10 is not None:
        eff_seed10 = _norm_hex_bytes(seed10, 10, "seed10")
    eff_cluster_idac: bytes | None = (
        _norm_hex_bytes(cluster_idac, 2, "cluster_idac")
        if cluster_idac is not None and str(cluster_idac).strip()
        else None
    )

    t0 = time.monotonic()
    check_02f9: dict[str, Any] = {"verified": False, "match": False}
    with _managed_elv_session(
        port,
        interface=interface,
        log_path=log_path,
        bus=bus,
        via_gateway=via_gateway,
        gateway_bridge=gateway_bridge,
        gateway_channel=gateway_channel,
        needs_raw_komfort=True,
        reporter=reporter,
    ) as (link, used_bridge):
        reporter.step(1, 3, tr("can.elv.reading_elv_passport_detecting_variant"))
        passport, status, raw_dids, dtcs = _read_elv_passport_and_status(link, read_dtcs=read_dtcs)
        if read_dtcs and dtcs is None:
            reporter.warning(tr("can.elv.dtc_unconfirmed"))
        verdict = elv_spc_require_variant(passport, expected=ELV_VARIANT_SPC560D, explicit=explicit)
        if verdict.get("explicit"):
            reporter.warning(
                tr("can.elv.spc560d_variant_was_forced_unit_identification_does")
            )
        else:
            reporter.info(
                tr(
                    "can.elv.elv_variant_confirmed_st_spc560d_marquardt_elv",
                    elv_spc_system_name=ELV_SPC_SYSTEM_NAME,
                    items=", ".join(verdict["evidence"]),
                    elv_spc_dflash_base_addr=f"{ELV_SPC_DFLASH_BASE_ADDR:08X}",
                    elv_spc_dflash_end_addr=f"{ELV_SPC_DFLASH_END_ADDR:08X}",
                )
            )

        reporter.step(2, 3, tr("can.elv.reading_spc560d_elv_data_flash_64_kb"))
        dflash_bytes = link.read_dflash_spc64k(reporter=reporter)
        raw_analysis = elv_spc_analyze_dflash(dflash_bytes, seed10=eff_seed10)
        parsed: dict[str, Any] | None = (
            dict(raw_analysis["dflash_parsed"])
            if isinstance(raw_analysis.get("dflash_parsed"), dict)
            else None
        )
        analysis = {k: v for k, v in raw_analysis.items() if k not in ("dflash_parsed", "records")}
        if analysis["all_erased"]:
            reporter.warning(
                tr("can.elv.all_four_data_flash_blocks_read_back")
            )
        elif parsed is None and analysis.get("note"):
            reporter.warning(str(analysis["note"]))

        captured_b3 = False
        capture_aborted = False
        if (
            parsed is not None
            and allow_ram_reset_recovery
            and _only_encrypted_eeh_failed(parsed)
            and _spc_pending_encrypted_blocks(parsed)
        ):
            n_pending = len(_spc_pending_encrypted_blocks(parsed))
            reporter.info(
                tr("can.elv.spc560d_trying_ram_staging_capture_for_n_encrypted", n=n_pending)
            )
            eff_max_resets = 12 if _is_in_memory_bus(link) else (24 if getattr(link, "interface", "") == "slcan" else 18)
            capture = _try_recover_encrypted_eeh_from_ram(
                link,
                parsed,
                passport=passport,
                raw_dids=raw_dids,
                dflash_bytes=dflash_bytes,
                reporter=reporter,
                allow_reset=allow_ram_reset_recovery,
                max_resets=eff_max_resets,
            )
            parsed["ram_block_capture_diag"] = capture["diag"]
            capture_aborted = bool(
                capture["diag"].get("reset_nrc")
                or capture["diag"].get("reason") in ("no_dev_mem_reply", "uds_only")
            )
            n_recovered = len(capture["diag"]["blocks_recovered"])
            if capture["plaintext_by_did"]:
                parsed = _reparse_spc_with_known_plaintext(
                    dflash_bytes, eff_seed10, capture["plaintext_by_did"], previous=parsed
                )
                parsed["ram_block_capture_diag"] = capture["diag"]
                captured_b3 = bool(parsed["block34"].get("ram_recovered"))
                if captured_b3:
                    b34_now = parsed["block34"]
                    parsed["ram_recovery"] = {
                        "source": "ram_boot_window_1102",
                        "addr_hex": str(
                            capture["diag"].get("slot_addr_hex")
                            or f"0x{ELV_SPC_RAM_STAGING_SLOTS[0]:08X}"
                        ),
                        "vin": b34_now.get("vin", ""),
                        "slot_a_hex": b34_now.get("slot_a_hex", ""),
                        "power_class": b34_now.get("power_class"),
                        "power_class_hex": b34_now.get("power_class_hex"),
                        "config": b34_now.get("config"),
                        "config_hex": b34_now.get("config_hex"),
                        "brand": b34_now.get("brand"),
                        "brand_hex": b34_now.get("brand_hex"),
                        "mode": b34_now.get("mode"),
                        "resets_used": capture["diag"]["resets_tried"],
                        "k5_verified_02f9": False,
                    }
                reporter.info(
                    tr(
                        "can.elv.spc560d_ram_staging_capture_recovered_n_of_m_blocks",
                        n=n_recovered,
                        m=n_pending,
                        resets=capture["diag"]["resets_tried"],
                    )
                )
            else:
                reporter.warning(tr("can.elv.spc560d_ram_staging_capture_recovered_nothing"))

        reporter.step(3, 3, tr("can.elv.saving_dump_report"))
        if parsed is not None:
            if parsed.get("seed10_detected"):
                seed10_hex = str(parsed.get("seed10_hex") or "")
                if eff_seed10 is not None:
                    reporter.info(
                        tr(
                            "can.elv.applied_pflash_explicit_seed10_seed10_hex",
                            seed10_hex=seed10_hex,
                            crc_valid_count=parsed["crc_valid_count"],
                            crc_total_count=parsed["crc_total_count"],
                        )
                    )
                else:
                    reporter.info(
                        tr(
                            "can.elv.non_default_uniform_seed10_seed10_hex_auto",
                            seed10_hex=seed10_hex,
                            crc_valid_count=parsed["crc_valid_count"],
                            crc_total_count=parsed["crc_total_count"],
                        )
                    )
            b34 = parsed["block34"]
            slot_a_hex = str(b34.get("slot_a_hex") or "")
            if (b34.get("crc_ok") or b34.get("ram_recovered")) and len(slot_a_hex) == 32:
                if verify_02f9:
                    check_02f9 = _verify_live_02f9(link, bytes.fromhex(slot_a_hex), passport, raw_dids)
                    if captured_b3:
                        check_02f9["ram_recovered"] = True
                        if isinstance(parsed.get("ram_recovery"), dict):
                            parsed["ram_recovery"]["k5_verified_02f9"] = bool(check_02f9.get("match"))
                    if check_02f9.get("match"):
                        reporter.info(
                            tr(
                                "can.elv.live_22_02f9_mac_verified_actual_mac",
                                actual_mac_hex=check_02f9["actual_mac_hex"],
                            )
                        )
                    elif check_02f9.get("verified"):
                        reporter.warning(
                            tr(
                                "can.elv.22_02f9_mac_mismatch_expected_expected_mac",
                                expected_mac_hex=check_02f9["expected_mac_hex"],
                                actual_mac_hex=check_02f9["actual_mac_hex"],
                            )
                        )
                if (
                    not parsed["block04"].get("crc_ok")
                    and not parsed["block04"].get("ram_recovered")
                    and not link.via_gateway
                    and status.get("mode") == 2
                    and status.get("power_class") is not None
                    and status.get("idac_locked") is True
                    and eff_cluster_idac is not None
                ):
                    idp_rec = _recover_idp_via_wfs5_casc(
                        link,
                        k5=bytes.fromhex(slot_a_hex),
                        power_class=int(status["power_class"]),
                        mode=2,
                        bolt_state=parsed["block31"].get("bolt_state"),
                        idac_locked=True,
                        cluster_idac=eff_cluster_idac,
                        allow_reset_idac=False,
                        lock_cluster_idac=False,
                        reporter=reporter,
                    )
                    if idp_rec.get("ok") and idp_rec.get("idp_hex"):
                        _apply_wfs5_idp_recovery_to_parsed(parsed, idp_rec)
            elif verify_02f9:
                ram_rec: dict[str, Any] | None = None
                chk: dict[str, Any] | None = None
                ram_diag: dict[str, Any] | None = None
                if _only_encrypted_eeh_failed(parsed) and not capture_aborted:
                    ram_rec, chk, ram_diag = _try_recover_block34_from_ram(
                        link,
                        passport,
                        raw_dids,
                        parsed=parsed,
                        dflash_bytes=dflash_bytes,
                        reporter=reporter,
                        allow_reset=allow_ram_reset_recovery,
                    )
                    parsed["ram_recovery_diag"] = ram_diag
                if ram_rec is not None and chk is not None:
                    _apply_ram_recovery_to_parsed(parsed, ram_rec)
                    check_02f9 = dict(chk)
                    check_02f9["ram_recovered"] = True
                    reporter.warning(
                        tr(
                            "can.elv.encrypted_data_flash_blocks_failed_crc_32",
                            crc_valid_count=parsed["crc_valid_count"],
                            crc_total_count=parsed["crc_total_count"],
                        )
                    )
                    if ram_rec.get("source") == "ram_boot_window_1102":
                        n_rst = int(ram_rec.get("resets_used") or 1)
                        reporter.info(
                            tr(
                                "can.elv.k_5_block_34_recovered_ram_during",
                                n_rst=n_rst,
                                addr_hex=ram_rec["addr_hex"],
                                actual_mac_hex=check_02f9["actual_mac_hex"],
                            )
                        )
                    else:
                        reporter.info(
                            tr(
                                "can.elv.k_5_block_34_recovered_live_eeh",
                                addr_hex=ram_rec["addr_hex"],
                                actual_mac_hex=check_02f9["actual_mac_hex"],
                            )
                        )
                    mode_wfs5 = status.get("mode") if status.get("mode") is not None else ram_rec.get("mode")
                    pc_wfs5 = status.get("power_class") if status.get("power_class") is not None else ram_rec.get("power_class")
                    if (
                        not parsed["block04"].get("crc_ok")
                        and not parsed["block04"].get("ram_recovered")
                        and not link.via_gateway
                        and mode_wfs5 == 2
                        and pc_wfs5 is not None
                        and status.get("idac_locked") is True
                        and eff_cluster_idac is not None
                    ):
                        idp_rec = _recover_idp_via_wfs5_casc(
                            link,
                            k5=bytes.fromhex(ram_rec["slot_a_hex"]),
                            power_class=int(pc_wfs5),
                            mode=2,
                            bolt_state=parsed["block31"].get("bolt_state"),
                            idac_locked=True,
                            cluster_idac=eff_cluster_idac,
                            allow_reset_idac=False,
                            lock_cluster_idac=False,
                            reporter=reporter,
                        )
                        if idp_rec.get("ok") and idp_rec.get("idp_hex"):
                            _apply_wfs5_idp_recovery_to_parsed(parsed, idp_rec)
                else:
                    check_02f9 = {"verified": False, "match": False, "skipped_reason": "block34_crc_failed"}
                    reporter.warning(
                        tr(
                            "can.elv.64_kb_spc560d_shadow_seed10_encrypted_blocks",
                            crc_valid_count=parsed["crc_valid_count"],
                            crc_total_count=parsed["crc_total_count"],
                        )
                    )

    elapsed = round(time.monotonic() - t0, 2)
    saved_files: dict[str, str] = {}
    if out_dir is not None:
        target_dir = Path(out_dir)
        target_dir.mkdir(parents=True, exist_ok=True)
        bin_path = target_dir / "elv_dflash_spc64k.bin"
        bin_path.write_bytes(dflash_bytes)
        saved_files["dflash"] = str(bin_path)

        rep_obj: dict[str, Any] = {
            "ecu_kind": "elv",
            "diag_addr": "2B",
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "elapsed_sec": elapsed,
            "variant": ELV_VARIANT_SPC560D,
            "variant_verdict": verdict,
            "via_gateway": via_gateway,
            "used_bridge": used_bridge,
            "passport": passport,
            "status": status,
            "dflash_sha256": analysis["sha256"],
            "dflash_size": len(dflash_bytes),
            "dflash_analysis": analysis,
            "verify_02f9": check_02f9,
            "dtcs": dtcs,
        }
        if parsed is not None:
            rep_obj["active_pool"] = parsed["active_pool"]
            rep_obj["pool0_counter"] = parsed["pool0_counter"]
            rep_obj["pool1_counter"] = parsed["pool1_counter"]
            rep_obj["crc_valid_count"] = parsed["crc_valid_count"]
            rep_obj["crc_total_count"] = parsed["crc_total_count"]
            rep_obj["all_crc_ok"] = parsed["all_crc_ok"]
            rep_obj["triple_copy_ok"] = parsed["triple_copy_ok"]
            rep_obj["seed10_hex"] = parsed.get("seed10_hex")
            rep_obj["seed10_detected"] = bool(parsed.get("seed10_detected", False))
            rep_obj["encrypted_crc_valid_count"] = parsed.get("encrypted_crc_valid_count")
            rep_obj["encrypted_crc_total_count"] = parsed.get("encrypted_crc_total_count")
            rep_obj["encrypted_crc_ok"] = parsed.get("encrypted_crc_ok")
            rep_obj["identity"] = parsed["identity"]
            rep_obj["block34"] = parsed["block34"]
            rep_obj["block04"] = parsed["block04"]
            rep_obj["block02"] = parsed["block02"]
            rep_obj["block31"] = parsed["block31"]
            rep_obj["block32"] = parsed["block32"]
            rep_obj["block33"] = parsed["block33"]
            rep_obj["stored_dtcs"] = parsed["stored_dtcs"]
            if parsed.get("ram_captured_count"):
                rep_obj["ram_captured_count"] = parsed["ram_captured_count"]
                rep_obj["ram_captured_blocks"] = parsed.get("ram_captured_blocks") or []
                rep_obj["ram_captured_plaintext"] = parsed.get("ram_captured_plaintext") or {}
            if parsed.get("ram_recovery"):
                rep_obj["ram_recovery"] = parsed["ram_recovery"]
            if parsed.get("ram_recovery_diag"):
                rep_obj["ram_recovery_diag"] = parsed["ram_recovery_diag"]
            if parsed.get("ram_block_capture_diag"):
                rep_obj["ram_block_capture_diag"] = parsed["ram_block_capture_diag"]
            if parsed.get("wfs5_idp_recovery"):
                rep_obj["wfs5_idp_recovery"] = parsed["wfs5_idp_recovery"]
        rep_path = target_dir / "elv_spc_report.json"
        rep_path.write_text(json.dumps(rep_obj, indent=2, ensure_ascii=False), encoding="utf-8")
        saved_files["report"] = str(rep_path)

    return {
        "ecu_kind": "elv",
        "variant": ELV_VARIANT_SPC560D,
        "diag_addr": "2B",
        "via_gateway": via_gateway,
        "used_bridge": used_bridge,
        "elapsed_sec": elapsed,
        "passport": passport,
        "status": status,
        "variant_verdict": verdict,
        "dflash_bytes": dflash_bytes,
        "dflash_analysis": analysis,
        "dflash_parsed": parsed,
        "verify_02f9": check_02f9,
        "dtcs": dtcs,
        "saved_files": saved_files,
    }


def can_elv_read_idp(
    port: str,
    *,
    current_k5: bytes | str | None = None,
    power_class: int | None = None,
    cluster_idac: bytes | str | None = None,
    allow_reset_idac: bool = False,
    lock_cluster_idac: bool = False,
    seed10: bytes | str | None = None,
    interface: str = "slcan",
    via_gateway: bool = False,
    gateway_bridge: bool = False,
    gateway_channel: int = 0,
    log_path: Path | None = None,
    bus: Any | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Read ELV's 2-byte partner MAC `IDp` over Komfort CAN via WFS5 `0x01B` `'casc'` -> `0x01A` Type 3.

    Supports:
      - Strictly read-only probe when `idac_state == 0xAA` and `cluster_idac` is supplied.
      - Unlearned (`0x00`) or explicitly approved `allow_reset_idac=True` (`2E 02E1` reset -> 2-step probe -> restore `0x00`).
    """
    if current_k5 is not None:
        _norm_key_16b(current_k5, "current_k5")
    if power_class is not None:
        _validate_u8(power_class, "power_class")
    cand_idac_b: bytes | None = (
        _norm_hex_bytes(cluster_idac, 2, "cluster_idac")
        if cluster_idac is not None and str(cluster_idac).strip()
        else None
    )

    with _managed_elv_session(
        port,
        interface=interface,
        log_path=log_path,
        bus=bus,
        via_gateway=via_gateway,
        gateway_bridge=gateway_bridge,
        gateway_channel=gateway_channel,
        needs_raw_komfort=True,
        bridge_error_msg=tr("can.elv.reading_idp_elv_mac_via_wfs5_0x01b_2"),
        reporter=reporter,
    ) as (link, used_bridge):
        reporter.step(1, 2, tr("can.elv.reading_status_verifying_k_5_22_02f9"))
        passport, status, raw_dids, _ = _read_elv_passport_and_status(link, read_dtcs=False)
        prof = elv_detect_profile(passport)
        if prof["warning"]:
            reporter.warning(prof["warning"])

        bolt_state: int | None = None
        cur_k5: bytes
        if current_k5 is not None:
            cur_k5 = _norm_key_16b(current_k5, "current_k5")
            pre_check = _verify_live_02f9(link, cur_k5, passport, raw_dids)
            if not (pre_check.get("verified") is True and pre_check.get("match") is True):
                raise RuntimeError(
                    tr("can.elv.current_k_5_failed_live_22_02f9_2")
                )
        else:
            cur_k5, pre_parsed, _ = _backup_and_resolve_current_k5(
                link,
                current_k5=None,
                backup_dir=None,
                passport=passport,
                status=status,
                raw_dids=raw_dids,
                reporter=reporter,
                seed10=seed10,
                need_idp=True,
            )
            if pre_parsed is not None:
                bolt_state = pre_parsed["block31"].get("bolt_state")
                b04_pre = pre_parsed["block04"]
                if (b04_pre.get("crc_ok") or b04_pre.get("ram_recovered")) and b04_pre.get("idp_hex"):
                    return {
                        "ok": True,
                        "verified": True,
                        "source": "dflash_block04" if b04_pre.get("crc_ok") else "ram_staging_capture",
                        "k5_hex": cur_k5.hex().upper(),
                        "idp_hex": b04_pre["idp_hex"],
                        "idac_hex": b04_pre.get("idac_hex", ""),
                        "idac_state": b04_pre.get("idac_state"),
                        "mutated": False,
                        "reset_idac_before": False,
                        "idac_restored_unlearned": False,
                        "used_bridge": used_bridge,
                        "passport": passport,
                        "status": status,
                    }

        pc_val = power_class if power_class is not None else status.get("power_class")
        if pc_val is None:
            raise RuntimeError(
                tr("can.elv.could_not_determine_powerclass_did_0x02ed_wfs5")
            )

        reporter.step(2, 2, tr("can.elv.reading_idp_elv_mac_via_wfs5_0x01b"))
        rec = _recover_idp_via_wfs5_casc(
            link,
            k5=cur_k5,
            power_class=int(pc_val),
            mode=status.get("mode"),
            bolt_state=bolt_state,
            idac_locked=status.get("idac_locked"),
            cluster_idac=cand_idac_b,
            allow_reset_idac=allow_reset_idac,
            lock_cluster_idac=lock_cluster_idac,
            reporter=reporter,
        )
        if not rec.get("ok"):
            raise RuntimeError(str(rec.get("message") or tr("can.elv.failed_read_idp_via_wfs5")))

        post_passport, post_status, _, _ = _read_elv_passport_and_status(link, read_dtcs=False)
        reporter.info(
            tr("can.elv.idp_elv_mac_idp_hex_confirmed_across", idp_hex=rec['idp_hex'])
        )

    rec["k5_hex"] = cur_k5.hex().upper()
    rec["used_bridge"] = used_bridge
    rec["passport"] = post_passport
    rec["status"] = post_status
    rec["profile"] = prof
    return rec


def _backup_and_resolve_current_k5(
    link: ElvCanLink,
    *,
    current_k5: bytes | str | None,
    backup_dir: Path | str | None,
    passport: dict[str, Any],
    status: dict[str, Any],
    raw_dids: dict[int, bytes],
    reporter: OperationReporter,
    seed10: bytes | str | None = None,
    need_idp: bool = False,
) -> tuple[bytes, dict[str, Any] | None, dict[str, str]]:
    """Resolve current `K_5` (reading DFLASH + optional SW 0032 RAM recovery if omitted) and save a pre-write backup."""
    saved_files: dict[str, str] = {}
    parsed: dict[str, Any] | None = None
    dflash_bytes: bytes | None = None

    det_variant = elv_spc_detect_variant(passport)
    if det_variant["variant"] == ELV_VARIANT_SPC560D:
        need_spc_dflash = (current_k5 is None or backup_dir is not None) and not link.via_gateway and not link._hw_uds
        if need_spc_dflash:
            try:
                spc_bytes = link.read_dflash_spc64k(reporter=reporter)
            except (*TRANSPORT_ERRORS, RuntimeError) as exc:
                if current_k5 is None:
                    evidence = ", ".join(det_variant["evidence"]) or ELV_SPC_SYSTEM_NAME
                    raise RuntimeError(
                        tr(
                            "can.elv.connected_elv_st_spc560d_unit_marquardt_elv",
                            elv_spc_system_name=ELV_SPC_SYSTEM_NAME,
                            evidence=evidence,
                        )
                    ) from exc
                reporter.warning(
                    tr("can.elv.could_not_complete_64_kb_spc560d_data", exc=exc)
                )
            else:
                raw_spc_an = elv_spc_analyze_dflash(spc_bytes, seed10=seed10)
                if isinstance(raw_spc_an.get("dflash_parsed"), dict):
                    parsed = dict(raw_spc_an["dflash_parsed"])
                if (
                    parsed is not None
                    and current_k5 is None
                    and not parsed["block34"].get("crc_ok")
                    and _only_encrypted_eeh_failed(parsed)
                ):
                    capture_aborted = False
                    cap_blocks = (3, 4) if need_idp else (3,)
                    pending_cap = [b for b in _spc_pending_encrypted_blocks(parsed) if b in cap_blocks]
                    if pending_cap:
                        reporter.info(
                            tr("can.elv.spc560d_trying_ram_staging_capture_for_n_encrypted", n=len(pending_cap))
                        )
                        eff_max_resets = (
                            12 if _is_in_memory_bus(link) else (24 if getattr(link, "interface", "") == "slcan" else 18)
                        )
                        capture = _try_recover_encrypted_eeh_from_ram(
                            link,
                            parsed,
                            passport=passport,
                            raw_dids=raw_dids,
                            dflash_bytes=spc_bytes,
                            reporter=reporter,
                            allow_reset=True,
                            max_resets=eff_max_resets,
                            target_blocks=cap_blocks,
                        )
                        parsed["ram_block_capture_diag"] = capture["diag"]
                        capture_aborted = bool(
                            capture["diag"].get("reset_nrc")
                            or capture["diag"].get("reason") in ("no_dev_mem_reply", "uds_only")
                        )
                        if capture["plaintext_by_did"]:
                            parsed = _reparse_spc_with_known_plaintext(
                                spc_bytes, seed10, capture["plaintext_by_did"], previous=parsed
                            )
                            parsed["ram_block_capture_diag"] = capture["diag"]
                            if parsed["block34"].get("ram_recovered"):
                                b34_now = parsed["block34"]
                                parsed["ram_recovery"] = {
                                    "source": "ram_boot_window_1102",
                                    "addr_hex": str(
                                        capture["diag"].get("slot_addr_hex")
                                        or f"0x{ELV_SPC_RAM_STAGING_SLOTS[0]:08X}"
                                    ),
                                    "vin": b34_now.get("vin", ""),
                                    "slot_a_hex": b34_now.get("slot_a_hex", ""),
                                    "power_class": b34_now.get("power_class"),
                                    "power_class_hex": b34_now.get("power_class_hex"),
                                    "config": b34_now.get("config"),
                                    "config_hex": b34_now.get("config_hex"),
                                    "brand": b34_now.get("brand"),
                                    "brand_hex": b34_now.get("brand_hex"),
                                    "mode": b34_now.get("mode"),
                                    "resets_used": capture["diag"]["resets_tried"],
                                    "k5_verified_02f9": False,
                                }
                                reporter.info(
                                    tr(
                                        "can.elv.current_k_5_recovered_ecu_ram_source",
                                        source="ram_staging_capture",
                                    )
                                )
                    if not parsed["block34"].get("ram_recovered") and not capture_aborted:
                        ram_rec, _chk, ram_diag = _try_recover_block34_from_ram(
                            link,
                            passport,
                            raw_dids,
                            parsed=parsed,
                            dflash_bytes=spc_bytes,
                            reporter=reporter,
                            allow_reset=True,
                        )
                        parsed["ram_recovery_diag"] = ram_diag
                        if ram_rec is not None:
                            _apply_ram_recovery_to_parsed(parsed, ram_rec)
                            reporter.info(
                                tr("can.elv.current_k_5_recovered_ecu_ram_source", source=ram_rec["source"])
                            )
                spc_an = {k: v for k, v in raw_spc_an.items() if k not in ("dflash_parsed", "records")}
                if backup_dir is not None:
                    bdir = Path(backup_dir)
                    bdir.mkdir(parents=True, exist_ok=True)
                    bin_p = bdir / "elv_dflash_spc64k_backup.bin"
                    bin_p.write_bytes(spc_bytes)
                    rep_p = bdir / "elv_spc_backup_report.json"
                    bkp_spc: dict[str, Any] = {
                        "ecu_kind": "elv",
                        "diag_addr": "2B",
                        "variant": ELV_VARIANT_SPC560D,
                        "variant_verdict": det_variant,
                        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
                        "dflash_sha256": spc_an["sha256"],
                        "dflash_size": len(spc_bytes),
                        "dflash_analysis": spc_an,
                        "passport": passport,
                        "status": status,
                    }
                    if parsed is not None:
                        bkp_spc["crc_valid_count"] = parsed["crc_valid_count"]
                        bkp_spc["crc_total_count"] = parsed["crc_total_count"]
                        bkp_spc["all_crc_ok"] = parsed["all_crc_ok"]
                        bkp_spc["block34"] = parsed["block34"]
                        bkp_spc["block04"] = parsed["block04"]
                        bkp_spc["block02"] = parsed["block02"]
                        bkp_spc["block31"] = parsed["block31"]
                        bkp_spc["block33"] = parsed["block33"]
                        if parsed.get("ram_captured_count"):
                            bkp_spc["ram_captured_count"] = parsed["ram_captured_count"]
                            bkp_spc["ram_captured_blocks"] = parsed.get("ram_captured_blocks") or []
                            bkp_spc["ram_captured_plaintext"] = parsed.get("ram_captured_plaintext") or {}
                        if parsed.get("ram_recovery"):
                            bkp_spc["ram_recovery"] = parsed["ram_recovery"]
                        if parsed.get("ram_recovery_diag"):
                            bkp_spc["ram_recovery_diag"] = parsed["ram_recovery_diag"]
                        if parsed.get("ram_block_capture_diag"):
                            bkp_spc["ram_block_capture_diag"] = parsed["ram_block_capture_diag"]
                    rep_p.write_text(
                        json.dumps(bkp_spc, indent=2, ensure_ascii=False),
                        encoding="utf-8",
                    )
                    saved_files["backup_dflash"] = str(bin_p)
                    saved_files["backup_report"] = str(rep_p)
                    reporter.info(
                        tr("can.elv.spc560d_data_flash_backup_64_kb_saved", bin_p=bin_p)
                    )
        if current_k5 is None:
            b34_spc = (parsed or {}).get("block34") or {}
            if not (
                (b34_spc.get("crc_ok") or b34_spc.get("ram_recovered"))
                and len(str(b34_spc.get("slot_a_hex") or "")) == 32
            ):
                evidence = ", ".join(det_variant["evidence"]) or ELV_SPC_SYSTEM_NAME
                if parsed is not None and _only_encrypted_eeh_failed(parsed):
                    raise RuntimeError(
                        tr(
                            "can.elv.connected_elv_spc560d_custom_shadow_seed10",
                            elv_spc_system_name=ELV_SPC_SYSTEM_NAME,
                            evidence=evidence,
                            crc_valid_count=parsed["crc_valid_count"],
                            crc_total_count=parsed["crc_total_count"],
                        )
                    )
                raise RuntimeError(
                    tr(
                        "can.elv.connected_elv_st_spc560d_unit_marquardt_elv",
                        elv_spc_system_name=ELV_SPC_SYSTEM_NAME,
                        evidence=evidence,
                    )
                )

    v850_ambiguous_blocked = det_variant["variant"] is None and bool(
        det_variant.get("conflict")
        or any(pn.startswith("2Q0905861") for pn in det_variant["part_numbers"])
    )
    if v850_ambiguous_blocked:
        if current_k5 is None:
            elv_spc_refuse_foreign_variant(
                passport,
                action_ru=source_text("labels.can.elv.automatic_k_5_readout_0xfcff8000_was_cancelled", "ru"),
                action_en=source_text("labels.can.elv.automatic_k_5_readout_0xfcff8000_was_cancelled", "en"),
            )
        elif backup_dir is not None and not link.via_gateway and not link._hw_uds:
            reporter.warning(
                tr("can.elv.pre_write_data_flash_backup_skipped_because")
            )

    need_dflash = (
        det_variant["variant"] != ELV_VARIANT_SPC560D
        and not v850_ambiguous_blocked
        and (current_k5 is None or (backup_dir is not None and not link.via_gateway and not link._hw_uds))
    )
    if need_dflash:
        try:
            dflash_bytes = link.read_dflash_32k(reporter=reporter, passport=passport)
        except TRANSPORT_ERRORS:
            if current_k5 is None:
                raise
            # If user explicitly passed current_k5 (e.g., UDS-only without 29-bit channel), backup is best-effort
            reporter.warning(
                tr("can.elv.could_not_complete_29_bit_data_flash")
            )
            dflash_bytes = None
        if dflash_bytes is not None:
            parsed = elv_parse_dflash(dflash_bytes, seed10=seed10)
            if not parsed["all_crc_ok"]:
                if _only_encrypted_eeh_failed(parsed):
                    if current_k5 is not None:
                        reporter.warning(
                            tr(
                                "can.elv.data_flash_backup_read_crc_valid_count",
                                crc_valid_count=parsed['crc_valid_count'],
                                crc_total_count=parsed['crc_total_count'],
                            )
                        )
                    else:
                        ram_rec, _chk, ram_diag = _try_recover_block34_from_ram(
                            link,
                            passport,
                            raw_dids,
                            parsed=parsed,
                            reporter=reporter,
                            allow_reset=True,
                        )
                        parsed["ram_recovery_diag"] = ram_diag
                        if ram_rec is not None:
                            _apply_ram_recovery_to_parsed(parsed, ram_rec)
                            reporter.info(
                                tr("can.elv.current_k_5_recovered_ecu_ram_source", source=ram_rec['source'])
                            )
                        else:
                            raise _dflash_integrity_error(
                                parsed,
                                action_ru=source_text("labels.can.elv.write_aborted", "ru"),
                                action_en=source_text("labels.can.elv.write_aborted", "en"),
                            )
                else:
                    raise _dflash_integrity_error(
                        parsed,
                        action_ru=source_text("labels.can.elv.write_aborted", "ru"),
                        action_en=source_text("labels.can.elv.write_aborted", "en"),
                    )

    if dflash_bytes is not None and parsed is not None and backup_dir is not None:
        bdir = Path(backup_dir)
        bdir.mkdir(parents=True, exist_ok=True)
        bin_p = bdir / "elv_dflash_32k_backup.bin"
        bin_p.write_bytes(dflash_bytes)
        rep_p = bdir / "elv_backup_report.json"
        bkp_payload: dict[str, Any] = {
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "dflash_sha256": parsed["sha256"],
            "crc_valid_count": parsed["crc_valid_count"],
            "crc_total_count": parsed["crc_total_count"],
            "all_crc_ok": parsed["all_crc_ok"],
            "passport": passport,
            "status": status,
            "block34": parsed["block34"],
            "block04": parsed["block04"],
            "block02": parsed["block02"],
            "block31": parsed["block31"],
        }
        if parsed.get("ram_recovery"):
            bkp_payload["ram_recovery"] = parsed["ram_recovery"]
        if parsed.get("ram_recovery_diag"):
            bkp_payload["ram_recovery_diag"] = parsed["ram_recovery_diag"]
        rep_p.write_text(
            json.dumps(bkp_payload, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
        saved_files["backup_dflash"] = str(bin_p)
        saved_files["backup_report"] = str(rep_p)
        reporter.info(tr("can.elv.data_flash_backup_saved_bin_p", bin_p=bin_p))

    if current_k5 is not None:
        cur_k5 = _norm_key_16b(current_k5, "current_k5")
    else:
        assert parsed is not None
        slot_a_hex = parsed["block34"]["slot_a_hex"]
        if len(slot_a_hex) != 32:
            raise RuntimeError(tr("can.elv.failed_extract_current_k_5_data_flash"))
        cur_k5 = bytes.fromhex(slot_a_hex)

    # Confirm key matches live ECU before sending a mutating 02E2/02E1 write (fail-closed to avoid 02EF lockouts)
    pre_check = _verify_live_02f9(link, cur_k5, passport, raw_dids)
    if not (pre_check.get("verified") is True and pre_check.get("match") is True):
        if pre_check.get("verified") is True:
            raise RuntimeError(
                tr(
                    "can.elv.current_k_5_failed_live_22_02f9",
                    expected_mac_hex=pre_check['expected_mac_hex'],
                    actual_mac_hex=pre_check['actual_mac_hex'],
                )
            )
        reason = pre_check.get("reason") or tr("can.elv.unknown_reason")
        raise RuntimeError(
            tr("can.elv.could_not_verify_current_k_5_via", reason=reason)
        )

    if isinstance((parsed or {}).get("ram_recovery"), dict):
        parsed["ram_recovery"]["k5_verified_02f9"] = True  # type: ignore[index]

    return cur_k5, parsed, saved_files


def can_elv_adapt(
    port: str,
    *,
    new_vin: str,
    new_k5: bytes | str,
    new_power_class: int,
    current_k5: bytes | str | None = None,
    seed10: bytes | str | None = None,
    cfg_byte: int = 0x80,
    brand_byte: int = 0x01,
    backup_dir: Path | str | None = None,
    interface: str = "slcan",
    via_gateway: bool = False,
    gateway_bridge: bool = False,
    gateway_channel: int = 0,
    log_path: Path | None = None,
    bus: Any | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Adapt ELV to a target vehicle over CAN via `UDS 2E 02E2` (`VIN`, `K_5`, `PowerClass`, `IDac -> 0x00`)."""
    norm_vin = _norm_vin17(new_vin).decode("ascii")
    target_k5 = _norm_key_16b(new_k5, "new_k5")
    pc_u8 = _validate_u8(new_power_class, "new_power_class")
    cfg_u8 = _validate_u8(cfg_byte, "cfg_byte")
    brand_u8 = _validate_u8(brand_byte, "brand_byte")
    if current_k5 is not None:
        _norm_key_16b(current_k5, "current_k5")
    needs_raw = (
        current_k5 is None
        or (not via_gateway)
        or (backup_dir is not None and via_gateway and gateway_bridge)
    )

    with _managed_elv_session(
        port,
        interface=interface,
        log_path=log_path,
        bus=bus,
        via_gateway=via_gateway,
        gateway_bridge=gateway_bridge,
        gateway_channel=gateway_channel,
        needs_raw_komfort=needs_raw,
        bridge_error_msg=tr("can.elv.adapting_elv_behind_gateway_without_current_k"),
        reporter=reporter,
    ) as (link, used_bridge):
        reporter.step(1, 4, tr("can.elv.reading_passport_backup_verifying_current_k_5"))
        passport, status, raw_dids, _ = _read_elv_passport_and_status(link, read_dtcs=False)
        prof = elv_detect_profile(passport)
        if prof["warning"]:
            reporter.warning(prof["warning"])
        if status.get("mode") == 0xFF:
            raise RuntimeError(
                tr("can.elv.elv_plant_mode_0xff_switch_virgin_2e")
            )
        if status.get("lockout_02e2_timer", 0):
            raise RuntimeError(
                tr(
                    "can.elv.wfs5_02e2_lockout_timer_active_lockout_02e2",
                    lockout_02e2_timer=status['lockout_02e2_timer'],
                )
            )

        cur_k5, pre_parsed, saved_files = _backup_and_resolve_current_k5(
            link,
            current_k5=current_k5,
            backup_dir=backup_dir,
            passport=passport,
            status=status,
            raw_dids=raw_dids,
            reporter=reporter,
            seed10=seed10,
        )

        reporter.step(2, 4, tr("can.elv.sending_engine_stopped_precondition_0x3dc_gateway"))
        if not link.via_gateway:
            link.send_02e2_preconditions()

        reporter.step(3, 4, tr("can.elv.writing_wfs5_adaptation_uds_2e_02e2_52"))
        payload_52 = elv_build_02e2_adapt_payload(
            cur_k5,
            new_vin=norm_vin,
            new_k5=target_k5,
            new_power_class=pc_u8,
            cfg_byte=cfg_u8,
            brand_byte=brand_u8,
        )
        with link.keep_engine_stopped_alive(send_initial_burst=False):
            link.request_uds(b"\x2e\x02\xe2" + payload_52, 0x6E, timeout=5.0)
        if not _is_in_memory_bus(link):
            time.sleep(0.15)

        reporter.step(4, 4, tr("can.elv.verifying_post_adaptation_state_02f9_mac"))
        post_passport, post_status, post_raw, _ = _read_elv_passport_and_status(link, read_dtcs=False)
        post_02f9 = _verify_live_02f9(link, target_k5, post_passport, post_raw)

        idp_hex = pre_parsed["block04"]["idp_hex"] if pre_parsed else ""
        idp_source = "dflash_block04" if idp_hex else ""
        bolt_st = pre_parsed["block31"].get("bolt_state") if pre_parsed else None
        if (
            not idp_hex
            and post_status.get("mode") == 0x02
            and post_02f9.get("match") is True
            and not link.via_gateway
            and bolt_st != 0xC3
        ):
            idp_rec = _recover_idp_via_wfs5_casc(
                link,
                k5=target_k5,
                power_class=pc_u8,
                mode=2,
                bolt_state=bolt_st,
                idac_locked=False,
                allow_reset_idac=False,
                lock_cluster_idac=False,
                reporter=reporter,
            )
            if idp_rec.get("ok") and idp_rec.get("idp_hex"):
                idp_hex = str(idp_rec["idp_hex"]).upper()
                idp_source = str(idp_rec.get("source") or "wfs5_01b_casc_learn_restore")
                reporter.info(
                    tr("can.elv.idp_elv_mac_idp_hex_auto_recovered", idp_hex=idp_hex)
                )
                post_passport, post_status, post_raw, _ = _read_elv_passport_and_status(link, read_dtcs=False)

    return {
        "ok": bool(
            post_status.get("mode") == 0x02
            and post_passport.get("vin") == norm_vin
            and post_status.get("power_class") == pc_u8
            and post_02f9.get("verified") is True
            and post_02f9.get("match") is True
        ),
        "operation": "adapt",
        "used_bridge": used_bridge,
        "profile": prof,
        "officially_supported": bool(prof["verified"]),
        "support_warning": prof["warning"],
        "new_vin": norm_vin,
        "new_k5_hex": target_k5.hex().upper(),
        "new_power_class": pc_u8,
        "idp_hex": idp_hex,
        "idp_source": idp_source,
        "post_passport": post_passport,
        "post_status": post_status,
        "verify_02f9": post_02f9,
        "saved_files": saved_files,
    }


def can_elv_adapt_from_cluster(
    port: str,
    fpke_dflash: bytes,
    *,
    fpke_cflash: bytes | None = None,
    current_k5: bytes | str | None = None,
    seed10: bytes | str | None = None,
    cfg_byte: int = 0x80,
    brand_byte: int = 0x01,
    backup_dir: Path | str | None = None,
    interface: str = "slcan",
    via_gateway: bool = False,
    gateway_bridge: bool = False,
    gateway_channel: int = 0,
    log_path: Path | None = None,
    bus: Any | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Extract target vehicle `VIN`, `Slot A / K_5`, and `PowerClass` from an FPK_E dump and adapt ELV over CAN."""
    mat = elv_extract_cluster_material(fpke_dflash, fpke_cflash)
    if mat.get("slot_a_crc_ok") is False:
        raise RuntimeError(
            tr("can.elv.slot_k_5_key_fpk_e_cluster")
        )
    if not mat["vin"] or len(mat["vin"]) != 17:
        raise ValueError(tr("can.elv.fpk_e_dump_has_no_valid_17"))
    if not mat["slot_a_hex"] or len(mat["slot_a_hex"]) != 32:
        raise ValueError(tr("can.elv.fpk_e_dump_has_no_slot_k"))
    if mat["power_class"] is None:
        raise ValueError(tr("can.elv.fpk_e_dump_has_no_powerclass"))

    res = can_elv_adapt(
        port,
        new_vin=mat["vin"],
        new_k5=mat["slot_a_hex"],
        new_power_class=int(mat["power_class"]),
        current_k5=current_k5,
        seed10=seed10,
        cfg_byte=cfg_byte,
        brand_byte=brand_byte,
        backup_dir=backup_dir,
        interface=interface,
        via_gateway=via_gateway,
        gateway_bridge=gateway_bridge,
        gateway_channel=gateway_channel,
        log_path=log_path,
        bus=bus,
        reporter=reporter,
    )
    res["cluster_material"] = mat
    return res


def can_elv_virginize(
    port: str,
    *,
    current_k5: bytes | str | None = None,
    virgin_k5: bytes | str | None = None,
    seed10: bytes | str | None = None,
    backup_dir: Path | str | None = None,
    interface: str = "slcan",
    via_gateway: bool = False,
    gateway_bridge: bool = False,
    gateway_channel: int = 0,
    log_path: Path | None = None,
    bus: Any | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Reset an adapted ELV (`Mode 2`) back to `Virgin` (`Mode 1`) over CAN via `UDS 2E 02E2` (`FUN_ram_00027ad0`)."""
    if current_k5 is not None:
        _norm_key_16b(current_k5, "current_k5")
    if virgin_k5 is not None:
        _norm_key_16b(virgin_k5, "virgin_k5")
    needs_raw = (
        current_k5 is None
        or (not via_gateway)
        or (backup_dir is not None and via_gateway and gateway_bridge)
    )

    with _managed_elv_session(
        port,
        interface=interface,
        log_path=log_path,
        bus=bus,
        via_gateway=via_gateway,
        gateway_bridge=gateway_bridge,
        gateway_channel=gateway_channel,
        needs_raw_komfort=needs_raw,
        bridge_error_msg=tr("can.elv.resetting_elv_virgin_behind_gateway_without_current"),
        reporter=reporter,
    ) as (link, used_bridge):
        reporter.step(1, 4, tr("can.elv.reading_passport_backup_verifying_current_k_5"))
        passport, status, raw_dids, _ = _read_elv_passport_and_status(link, read_dtcs=False)
        prof = elv_detect_profile(passport)
        if prof["warning"]:
            reporter.warning(prof["warning"])
        if status.get("mode") == 0xFF:
            raise RuntimeError(
                tr("can.elv.elv_plant_mode_0xff_use_2e_1105")
            )
        if status.get("lockout_02e2_timer", 0):
            raise RuntimeError(
                tr(
                    "can.elv.wfs5_02e2_lockout_timer_active_lockout_02e2_2",
                    lockout_02e2_timer=status['lockout_02e2_timer'],
                )
            )

        cur_k5, pre_parsed, saved_files = _backup_and_resolve_current_k5(
            link,
            current_k5=current_k5,
            backup_dir=backup_dir,
            passport=passport,
            status=status,
            raw_dids=raw_dids,
            reporter=reporter,
            seed10=seed10,
        )
        vk5 = _norm_key_16b(virgin_k5, "virgin_k5") if virgin_k5 is not None else cur_k5

        reporter.step(2, 4, tr("can.elv.sending_engine_stopped_precondition_0x3dc_gateway"))
        if not link.via_gateway:
            link.send_02e2_preconditions()

        reporter.step(3, 4, tr("can.elv.resetting_elv_virgin_mode_1_uds_2e"))
        payload_52 = elv_build_02e2_virgin_payload(cur_k5, virgin_k5=vk5)
        with link.keep_engine_stopped_alive(send_initial_burst=False):
            link.request_uds(b"\x2e\x02\xe2" + payload_52, 0x6E, timeout=5.0)
        if not _is_in_memory_bus(link):
            time.sleep(0.15)

        reporter.step(4, 4, tr("can.elv.verifying_virgin_state_mode_1_vin"))
        post_passport, post_status, post_raw, _ = _read_elv_passport_and_status(link, read_dtcs=False)
        post_02f9 = _verify_live_02f9(link, vk5, post_passport, post_raw)

    return {
        "ok": bool(post_status.get("mode") == 0x01 and post_02f9.get("verified") is True and post_02f9.get("match") is True),
        "operation": "virginize",
        "used_bridge": used_bridge,
        "profile": prof,
        "officially_supported": bool(prof["verified"]),
        "support_warning": prof["warning"],
        "virgin_k5_hex": vk5.hex().upper(),
        "idp_hex": pre_parsed["block04"]["idp_hex"] if pre_parsed else "",
        "post_passport": post_passport,
        "post_status": post_status,
        "verify_02f9": post_02f9,
        "saved_files": saved_files,
    }


def can_elv_reset_idac(
    port: str,
    *,
    current_k5: bytes | str | None = None,
    seed10: bytes | str | None = None,
    backup_dir: Path | str | None = None,
    interface: str = "slcan",
    via_gateway: bool = False,
    gateway_bridge: bool = False,
    gateway_channel: int = 0,
    log_path: Path | None = None,
    bus: Any | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Reset learned cluster `IDac` (`0xAA -> 0x00`) in Mode 2 via `22 02E0 -> 2E 02E1` (`cmd=0x04, arg=0x80`)."""
    if current_k5 is not None:
        _norm_key_16b(current_k5, "current_k5")
    needs_raw = current_k5 is None or (backup_dir is not None and via_gateway and gateway_bridge)

    with _managed_elv_session(
        port,
        interface=interface,
        log_path=log_path,
        bus=bus,
        via_gateway=via_gateway,
        gateway_bridge=gateway_bridge,
        gateway_channel=gateway_channel,
        needs_raw_komfort=needs_raw,
        bridge_error_msg=tr("can.elv.resetting_idac_behind_gateway_without_current_k"),
        reporter=reporter,
    ) as (link, used_bridge):
        reporter.step(1, 3, tr("can.elv.reading_status_verifying_current_k_5"))
        passport, status, raw_dids, _ = _read_elv_passport_and_status(link, read_dtcs=False)
        prof = elv_detect_profile(passport)
        if prof["warning"]:
            reporter.warning(prof["warning"])
        if status.get("mode") != 0x02:
            raise RuntimeError(
                tr("can.elv.reset_idac_2e_02e1_cmd_04_arg", mode_label=status.get('mode_label'))
            )
        if status.get("lockout_02e1_timer", 0):
            raise RuntimeError(
                tr(
                    "can.elv.wfs5_02e1_lockout_timer_active_lockout_02e1",
                    lockout_02e1_timer=status['lockout_02e1_timer'],
                )
            )

        cur_k5, _pre_parsed, saved_files = _backup_and_resolve_current_k5(
            link,
            current_k5=current_k5,
            backup_dir=backup_dir,
            passport=passport,
            status=status,
            raw_dids=raw_dids,
            reporter=reporter,
            seed10=seed10,
        )

        reporter.step(2, 3, tr("can.elv.requesting_22_02e0_challenge_sending_2e_02e1"))
        c_diag = link.request_uds(b"\x22\x02\xe0", 0x62, timeout=1.5)[3:7]
        cmd, arg = ELV_CMD_RESET_IDAC
        payload_4 = elv_build_02e1_payload(cur_k5, c_diag, cmd=cmd, arg=arg)
        link.request_uds(b"\x2e\x02\xe1" + payload_4, 0x6E, timeout=4.0)
        if not _is_in_memory_bus(link):
            time.sleep(0.1)

        reporter.step(3, 3, tr("can.elv.verifying_cleared_idac_status_did_0x02ee"))
        post_passport, post_status, _post_raw, _ = _read_elv_passport_and_status(link, read_dtcs=False)

        idp_hex = _pre_parsed["block04"]["idp_hex"] if _pre_parsed else ""
        idp_source = "dflash_block04" if idp_hex else ""
        bolt_st = _pre_parsed["block31"].get("bolt_state") if _pre_parsed else None
        pc_cur = post_status.get("power_class") if post_status.get("power_class") is not None else status.get("power_class")
        if (
            not idp_hex
            and not bool(post_status.get("idac_locked", True))
            and pc_cur is not None
            and not link.via_gateway
            and bolt_st != 0xC3
        ):
            idp_rec = _recover_idp_via_wfs5_casc(
                link,
                k5=cur_k5,
                power_class=int(pc_cur),
                mode=2,
                bolt_state=bolt_st,
                idac_locked=False,
                allow_reset_idac=False,
                lock_cluster_idac=False,
                reporter=reporter,
            )
            if idp_rec.get("ok") and idp_rec.get("idp_hex"):
                idp_hex = str(idp_rec["idp_hex"]).upper()
                idp_source = str(idp_rec.get("source") or "wfs5_01b_casc_learn_restore")
                reporter.info(
                    tr("can.elv.idp_elv_mac_idp_hex_auto_recovered", idp_hex=idp_hex)
                )
                post_passport, post_status, _post_raw, _ = _read_elv_passport_and_status(link, read_dtcs=False)

    return {
        "ok": not bool(post_status.get("idac_locked", True)),
        "operation": "reset_idac",
        "used_bridge": used_bridge,
        "profile": prof,
        "officially_supported": bool(prof["verified"]),
        "support_warning": prof["warning"],
        "c_diag_hex": c_diag.hex().upper(),
        "payload_02e1_hex": payload_4.hex().upper(),
        "idp_hex": idp_hex,
        "idp_source": idp_source,
        "post_passport": post_passport,
        "post_status": post_status,
        "saved_files": saved_files,
    }


_ELV_PRECONDITION_LABELS: dict[int, tuple[str, str]] = {
    0x01: source_pair("labels.can.elv.engine_running_rpm_0"),
    0x02: source_pair("labels.can.elv.wfs5_kl15_authorization_not_active_0x3c0_0x01a"),
    0x03: source_pair("labels.can.elv.transmission_input_speed_not_zero"),
    0x05: source_pair("labels.can.elv.vehicle_moving_speed_0"),
    0x81: source_pair("labels.can.elv.10_minute_bootloader_security_lockout_active_0xa7"),
}


def _decode_precondition_codes(body: bytes) -> list[str]:
    out: list[str] = []
    for code in body:
        if code == 0x00:
            continue
        pair = _ELV_PRECONDITION_LABELS.get(code)
        if pair is not None:
            out.append(f"0x{code:02X}: {localized(pair[0], pair[1])}")
        else:
            out.append(f"0x{code:02X}")
    return out


def _read_elv_mode(link: ElvCanLink) -> int | None:
    """Best-effort read of WFS5 mode (`0x01` Virgin, `0x02` Adapted, `0xFF` Plant) from DID `0x1105` / `0x02ED`."""
    for did in (0x1105, 0x02ED):
        try:
            resp = link.request_uds(bytes([0x22, (did >> 8) & 0xFF, did & 0xFF]), 0x62, timeout=0.9)
            if len(resp) >= 4:
                return resp[3]
        except (*TRANSPORT_ERRORS, UdsNegativeResponse, UnexpectedUdsResponse):
            continue
    return None


def _request_31_01_02_03_with_wfs5(
    link: ElvCanLink,
    *,
    k5: bytes | None,
    power_class: int | None,
    idac: bytes | None,
    expected_idp: bytes | None = None,
    send_kl15: bool = False,
    bz: int = 0,
    timeout: float = 2.8,
) -> tuple[bytes, int, bool | None, dict[str, Any] | None]:
    """Run `10 03` -> `31 01 02 03` while maintaining `0x3C0 KL15=1` and answering ELV `0x01A` Type 1 with `0x01B`.

    Matches `FUN_ram_0002052e` / `FUN_ram_000205b4` / `FUN_ram_000274de` / `FUN_ram_00026f94`:
    in Adapted Mode 2, `31 01 02 03` returns `7F 31 78` (ResponsePending) and triggers ELV to transmit
    `0x01A` Type 1 (`01 P0 P1 P2 P3 00 00 00`) ONLY while `KL15 == 1` (`0x3C0`) is active with valid CRC-8 + BZ.
    Answering with `0x01B` (`elv_build_wfs5_01b_response`) sets `DAT_ram_ffffbfdc |= 0x11` -> `DAT_ram_ffffb4ed = 1`
    so ELV returns empty `71 01 02 03` and permits `10 02` (as long as `KL15` stays ON).
    """
    in_mem = _is_in_memory_bus(link)
    do_wfs5 = (
        not link.via_gateway
        and k5 is not None
        and power_class is not None
        and idac is not None
    )

    if not link.via_gateway and (do_wfs5 or send_kl15):
        if not in_mem:
            with contextlib.suppress(*TRANSPORT_ERRORS):
                link.send_raw_frame(ELV_NM_WAKE_ID, ELV_NM_WAKE_PAYLOAD)
        # Establish valid KL15=1 (clears E2E/timeout flag DAT_ram_ffffb36f -> 0, sets DAT_ram_ffffb36e -> 1)
        burst = 3 if in_mem else 10
        for _ in range(burst):
            link.send_kl_status(bz & 0x0F, kl_s=True, kl_15=True)
            bz = (bz + 1) & 0x0F
            if not in_mem:
                time.sleep(0.035)

    link.request_uds(b"\x10\x03", 0x50, timeout=1.5)

    if not do_wfs5:
        resp_pre = link.request_uds(b"\x31\x01\x02\x03", 0x71, timeout=12.0)
        return bytes(resp_pre[4:]), bz, None, None

    assert k5 is not None and power_class is not None and idac is not None
    link.drain_rx(quick=True)
    link.send_raw_frame(link.UDS_TX_ID, b"\x04\x31\x01\x02\x03", pad=link.UDS_FC_PAD)

    r_chal: bytes | None = None
    p_chal: bytes | None = None
    type1_replies = 0
    type2_ver: dict[str, Any] | None = None
    final_uds: bytes | None = None

    # ISO-TP multi-frame reassembly state for UDS_RX_ID
    mf_buf = bytearray()
    mf_expected = 0
    mf_next_sn = 1

    t0 = time.monotonic()
    last_3c0 = t0
    while time.monotonic() - t0 < timeout:
        now = time.monotonic()
        if not in_mem and (now - last_3c0) >= 0.035:
            link.send_kl_status(bz & 0x0F, kl_s=True, kl_15=True)
            bz = (bz + 1) & 0x0F
            last_3c0 = now

        msg = link.bus.recv(timeout=0.01 if not in_mem else 0.05)
        if msg is None:
            if in_mem:
                # Advance BZ once if mock bus didn't respond immediately
                link.send_kl_status(bz & 0x0F, kl_s=True, kl_15=True)
                bz = (bz + 1) & 0x0F
            continue

        raw = bytes(msg.data)
        link.rx_frames += 1
        link._write_trace("rx", msg.arbitration_id, msg.dlc, raw)

        if msg.arbitration_id == ELV_WFS_ELV_CAN_ID and len(raw) >= 8:
            mtype = raw[0]
            if mtype == 0x01 and type1_replies < 2:
                p_chal = raw[1:5]
                r_chal = secrets.token_bytes(4)
                resp_01b = elv_build_wfs5_01b_response(k5, power_class, p_chal, r_chal, idac)
                link.send_raw_frame(ELV_WFS_KOMBI_CAN_ID, resp_01b)
                type1_replies += 1
            elif mtype == 0x02 and p_chal is not None and r_chal is not None:
                type2_ver = elv_verify_wfs5_01a_reply(
                    k5,
                    power_class,
                    raw,
                    r_challenge=r_chal,
                    p_challenge=p_chal,
                    expected_idp=expected_idp,
                )
            continue

        if msg.arbitration_id != link.UDS_RX_ID or not raw:
            continue

        pci_type = (raw[0] >> 4) & 0x0F
        uds_pdu: bytes | None = None
        if pci_type == 0:
            sf_len = raw[0] & 0x0F
            if not (1 <= sf_len <= 7) or len(raw) < 1 + sf_len:
                continue
            uds_pdu = raw[1 : 1 + sf_len]
        elif pci_type == 1:
            if len(raw) != 8:
                continue
            cand_expected = ((raw[0] & 0x0F) << 8) | raw[1]
            if cand_expected <= 6:
                continue
            mf_expected = cand_expected
            mf_buf = bytearray(raw[2:])
            mf_next_sn = 1
            link.send_raw_frame(link.UDS_TX_ID, b"\x30\x00\x00", pad=link.UDS_FC_PAD)
            continue
        elif pci_type == 2 and mf_expected > 0:
            if (raw[0] & 0x0F) == (mf_next_sn & 0x0F):
                need = min(7, mf_expected - len(mf_buf))
                if len(raw) < 1 + need:
                    continue
                mf_buf.extend(raw[1 : 1 + need])
                mf_next_sn = (mf_next_sn + 1) & 0x0F
                if len(mf_buf) >= mf_expected:
                    uds_pdu = bytes(mf_buf[:mf_expected])
                    mf_expected = 0
            if uds_pdu is None:
                continue
        else:
            continue

        if not uds_pdu:
            continue
        if len(uds_pdu) >= 3 and uds_pdu[0] == 0x7F and uds_pdu[1] == 0x31 and uds_pdu[2] == 0x78:
            continue  # ResponsePending while ELV runs WFS5 0x01A/0x01B challenge
        if len(uds_pdu) >= 3 and uds_pdu[0] == 0x7F and uds_pdu[1] == 0x31:
            raise UdsNegativeResponse(0x31, uds_pdu[2], uds_pdu)
        if uds_pdu[0] == 0x71:
            final_uds = uds_pdu
            break
        raise UnexpectedUdsResponse(f"Unexpected UDS response to 31 01 02 03: {uds_pdu.hex()}")

    if final_uds is None:
        raise TimeoutError(
            tr("can.elv.timed_out_waiting_elv_response_31_01")
        )

    body = final_uds[4:]
    precond_ok = len(body) == 0 or body == b"\x00"
    wfs5_info: dict[str, Any] = {
        "p_challenge_hex": p_chal.hex().upper() if p_chal is not None else "",
        "r_challenge_hex": r_chal.hex().upper() if r_chal is not None else "",
        "type1_replies": type1_replies,
    }
    if type2_ver is not None:
        wfs5_info.update(type2_ver)
        wfs5_ok: bool | None = bool(type2_ver.get("ok"))
    elif p_chal is not None:
        # When steering bolt is unlocked (`DAT_ram_ffffb2d3 == 0`), FUN_ram_00026f94 accepts 0x01B,
        # sets `bfdc |= 0x11` -> `DAT_ram_ffffb4ed = 1` and finishes `31 01 02 03` with empty body
        # without emitting a Type 2 frame.
        wfs5_info["type"] = 1
        wfs5_info["auth_granted"] = precond_ok
        wfs5_ok = precond_ok
    else:
        # Already authorized or Virgin/Plant mode where ELV did not need to issue 0x01A Type 1
        wfs5_info["auth_granted"] = precond_ok
        wfs5_ok = True if precond_ok else False

    return body, bz, wfs5_ok, wfs5_info


def can_elv_check_bootloader(
    port: str,
    *,
    current_k5: bytes | str | None = None,
    power_class: int | None = None,
    idac: bytes | str | None = None,
    enter_programming: bool = False,
    interface: str = "slcan",
    via_gateway: bool = False,
    gateway_bridge: bool = False,
    gateway_channel: int = 0,
    log_path: Path | None = None,
    bus: Any | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Check programming preconditions (`31 01 02 03`), and optionally verify WFS5 `0x01A/0x01B` + `10 02` + `27 11/12` + `11 01`."""
    has_wfs5_creds = current_k5 is not None and power_class is not None and idac is not None
    needs_raw = bool(has_wfs5_creds or (enter_programming and (not via_gateway or gateway_bridge)))
    result: dict[str, Any] = {
        "preconditions_ok": False,
        "preconditions_raw_hex": "",
        "preconditions_reasons": [],
        "wfs5_handshake_ok": None,
        "programming_session_ok": None,
        "security_access_ok": None,
        "returned_to_app": None,
    }

    with _managed_elv_session(
        port,
        interface=interface,
        log_path=log_path,
        bus=bus,
        via_gateway=via_gateway,
        gateway_bridge=gateway_bridge,
        gateway_channel=gateway_channel,
        needs_raw_komfort=needs_raw,
        bridge_error_msg=tr("can.elv.wfs5_can_authorization_0x3c0_0x01a_0x01b_behind"),
        reporter=reporter,
    ) as (link, used_bridge):
        result["used_bridge"] = used_bridge
        total_steps = 3 if enter_programming else 1
        reporter.step(1, total_steps, tr("can.elv.connecting_elv_checking_wfs5_mode"))
        ok, in_bl = link.probe_uds_channel(timeout=0.9)
        if not ok and not link.via_gateway and not link._hw_uds:
            link.send_elv_wake_burst(count=4)
            ok, in_bl = link.probe_uds_channel(timeout=1.1)
        if not ok:
            raise RuntimeError(tr("can.elv.elv_2b_not_responding_uds"))
        result["initially_in_bootloader"] = in_bl

        k5_b: bytes | None = _norm_key_16b(current_k5, "current_k5") if current_k5 is not None else None
        pc_val: int | None = _validate_u8(power_class, "power_class") if power_class is not None else None
        idac_b: bytes | None = None
        if idac is not None:
            idac_b = bytes(idac) if isinstance(idac, (bytes, bytearray, memoryview)) else bytes.fromhex("".join(str(idac).split()))
            if len(idac_b) != 2:
                raise ValueError(f"idac must be 2 bytes (4 hex digits), got {len(idac_b)} bytes")
        idp_b: bytes | None = None

        mode = None if in_bl else _read_elv_mode(link)
        result["mode"] = mode

        if not in_bl:
            bl_passport: dict[str, str] = {}
            for k_key, did in (
                ("part_number", 0xF187),
                ("sw_version", 0xF189),
                ("hw_part_number", 0xF191),
                ("system_name", 0xF197),
                ("asam_odx", 0xF19E),
            ):
                with contextlib.suppress(*TRANSPORT_ERRORS, UdsNegativeResponse, UnexpectedUdsResponse):
                    raw_d = link.request_uds(bytes([0x22, (did >> 8) & 0xFF, did & 0xFF]), 0x62, timeout=0.9)[3:]
                    txt_d = _clean_ascii(raw_d)
                    if txt_d:
                        bl_passport[k_key] = txt_d
            if bl_passport:
                bl_prof = elv_detect_profile(bl_passport)
                result["officially_supported"] = bool(bl_prof["verified"])
                result["support_warning"] = bl_prof["warning"]
                if bl_prof["warning"]:
                    reporter.warning(bl_prof["warning"])

        pre_idac_state: int | None = None
        pre_idac_locked: bool | None = None
        if not in_bl and mode == 2:
            with contextlib.suppress(*TRANSPORT_ERRORS, UdsNegativeResponse, UnexpectedUdsResponse):
                raw_02ee = link.request_uds(b"\x22\x02\xee", 0x62, timeout=0.9)[3:]
                if len(raw_02ee) >= 2:
                    pre_idac_locked = bool(raw_02ee[1] & 0x40)

        # In Adapted Mode 2, `10 02` strictly requires WFS5 `0x01A` Type 1 <-> `0x01B` with `KL15=1`.
        # If credentials were not passed (e.g. GUI before reading DFLASH, or CLI), auto-read DFLASH on raw Komfort CAN.
        if (
            enter_programming
            and not in_bl
            and mode == 2
            and (k5_b is None or pc_val is None or idac_b is None)
        ):
            if link.via_gateway:
                raise RuntimeError(
                    tr("can.elv.entering_bootloader_adapted_elv_mode_2_requires")
                )
            reporter.info(
                tr("can.elv.adapted_elv_mode_2_auto_reading_k")
            )
            if elv_spc_detect_variant(bl_passport)["variant"] == ELV_VARIANT_SPC560D:
                dflash_bytes = link.read_dflash_spc64k(reporter=reporter)
                parsed = elv_spc_parse_dflash(dflash_bytes)
            else:
                dflash_bytes = link.read_dflash_32k(reporter=reporter, passport=bl_passport or None)
                parsed = elv_parse_dflash(dflash_bytes)
            if not parsed["all_crc_ok"]:
                raise _dflash_integrity_error(
                    parsed,
                    action_ru=source_text("labels.can.elv.wfs5_authorization_aborted", "ru"),
                    action_en=source_text("labels.can.elv.wfs5_authorization_aborted", "en"),
                )
            pre_idac_state = parsed["block04"]["idac_state"]
            slot_a_hex = parsed["block34"]["slot_a_hex"]
            if k5_b is None and len(slot_a_hex) == 32:
                k5_b = bytes.fromhex(slot_a_hex)
            if pc_val is None and parsed["block34"]["power_class"] is not None:
                pc_val = _validate_u8(int(parsed["block34"]["power_class"]), "power_class")
            if idac_b is None and len(parsed["block04"]["idac_hex"]) == 4:
                idac_b = bytes.fromhex(parsed["block04"]["idac_hex"])
            if len(parsed["block04"]["idp_hex"]) == 4:
                idp_b = bytes.fromhex(parsed["block04"]["idp_hex"])

        # Bench WFS5 0x01A/0x01B handshake with IDac=0000 on an unlearned Mode 2 ELV would auto-lock IDac=0x0000 (0xAA).
        # Track this so we automatically reset IDac state back to 0x00 via 22 02E0 -> 2E 02E1 (04 80) after returning to App.
        idac_was_unlearned = pre_idac_state == 0x00 or (pre_idac_state is None and pre_idac_locked is False)
        should_restore_unlearned_idac = bool(
            not in_bl
            and mode == 2
            and idac_was_unlearned
            and idac_b == b"\x00\x00"
            and k5_b is not None
        )

        def _restore_idac_unlearned() -> bool:
            assert k5_b is not None
            try:
                with contextlib.suppress(*TRANSPORT_ERRORS, UdsNegativeResponse, UnexpectedUdsResponse):
                    link.request_uds(b"\x10\x03", 0x50, timeout=1.2)
                c_diag = link.request_uds(b"\x22\x02\xe0", 0x62, timeout=1.5)[3:7]
                if len(c_diag) != 4 or c_diag == b"\x00\x00\x00\x00":
                    raise RuntimeError(f"Invalid DID 0x02E0 challenge: {c_diag.hex()}")
                cmd, arg = ELV_CMD_RESET_IDAC
                p4 = elv_build_02e1_payload(k5_b, c_diag, cmd=cmd, arg=arg)
                link.request_uds(b"\x2e\x02\xe1" + p4, 0x6E, timeout=4.0)
                reporter.info(
                    tr("can.elv.automatically_restored_idac_state_back_0x00_auto")
                )
                return True
            except Exception as exc:  # noqa: BLE001
                reporter.warning(
                    tr("can.elv.could_not_automatically_restore_idac_state_back", exc=exc)
                )
                return False

        bz = 0
        kl15_held = False
        reset_sent = False
        wfs5_ran = False
        idac_restored = False
        try:
            if not in_bl:
                if enter_programming:
                    reporter.step(
                        2,
                        total_steps,
                        tr("can.elv.wfs5_authorization_0x3c0_kl15_1_31_01"),
                    )
                try:
                    use_wfs5_creds = mode != 1 and mode != 0xFF
                    will_send_kl15 = enter_programming or (
                        use_wfs5_creds and k5_b is not None and pc_val is not None and idac_b is not None
                    )
                    if (
                        not link.via_gateway
                        and use_wfs5_creds
                        and k5_b is not None
                        and pc_val is not None
                        and idac_b is not None
                    ):
                        wfs5_ran = True
                    body, bz, wfs5_ok, wfs5_info = _request_31_01_02_03_with_wfs5(
                        link,
                        k5=k5_b if use_wfs5_creds else None,
                        power_class=pc_val if use_wfs5_creds else None,
                        idac=idac_b if use_wfs5_creds else None,
                        expected_idp=idp_b,
                        send_kl15=enter_programming,
                        bz=bz,
                    )
                    kl15_held = not link.via_gateway and will_send_kl15
                    result["preconditions_raw_hex"] = body.hex().upper()
                    result["preconditions_ok"] = len(body) == 0 or body == b"\x00"
                    result["preconditions_reasons"] = _decode_precondition_codes(body)
                    result["wfs5_handshake_ok"] = wfs5_ok
                    if wfs5_info is not None:
                        result["wfs5_handshake"] = wfs5_info
                except UdsNegativeResponse as exc:
                    result["preconditions_error"] = f"NRC 0x{exc.nrc:02X}"

            if not enter_programming:
                return result

            if not in_bl and not result["preconditions_ok"]:
                reasons = ", ".join(result["preconditions_reasons"]) or result.get("preconditions_error") or result["preconditions_raw_hex"] or "unknown"
                raise RuntimeError(
                    tr("can.elv.programming_preconditions_31_01_02_03_not", reasons=reasons)
                )

            reporter.step(
                3,
                total_steps,
                tr("can.elv.entering_bootloader_10_02_testing_securityaccess_27"),
            )
            if not in_bl:
                # Keep KL15=1 fresh on 0x3C0 right before 10 02 — turning KL15 off clears `DAT_ram_ffffbfdc & 0x10`!
                if not link.via_gateway:
                    link.send_kl_status(bz & 0x0F, kl_s=True, kl_15=True)
                    bz = (bz + 1) & 0x0F
                link.request_uds(b"\x10\x02", 0x50, timeout=4.5)
            result["programming_session_ok"] = True

            resp_seed = link.request_uds(b"\x27\x11", 0x67, timeout=2.0)
            if len(resp_seed) >= 6:
                seed_u32 = struct.unpack_from(">I", resp_seed, 2)[0]
                key_u32 = elv_bootloader_seed_to_key(seed_u32)
                result["bootloader_seed_hex"] = f"{seed_u32:08X}"
                result["bootloader_key_hex"] = f"{key_u32:08X}"
                if seed_u32 != 0:
                    link.request_uds(b"\x27\x12" + struct.pack(">I", key_u32), 0x67, timeout=2.0)
                result["security_access_ok"] = True

            # Bootloader ECUReset (`FUN_ram_00008502`) ONLY accepts subfunction `0x01` (HardReset); `0x02` returns NRC 0x12.
            reset_sent = True
            with contextlib.suppress(*TRANSPORT_ERRORS, UdsNegativeResponse, UnexpectedUdsResponse):
                link.request_uds(b"\x11\x01", 0x51, timeout=3.0)
            if not _is_in_memory_bus(link):
                time.sleep(0.35)
                link.send_elv_wake_burst(2)
                time.sleep(0.05)
            post_ok, post_in_bl = link.probe_uds_channel(timeout=1.0)
            result["returned_to_app"] = bool(post_ok and not post_in_bl)
            if should_restore_unlearned_idac and wfs5_ran and result["returned_to_app"]:
                result["idac_auto_restored"] = _restore_idac_unlearned()
                idac_restored = True
        finally:
            if result.get("programming_session_ok") is True and not reset_sent:
                # Never leave ELV stuck in Bootloader Programming Session if 27 11/12 fails
                with contextlib.suppress(*TRANSPORT_ERRORS, UdsNegativeResponse, UnexpectedUdsResponse):
                    link.request_uds(b"\x11\x01", 0x51, timeout=3.0)
                if not _is_in_memory_bus(link):
                    time.sleep(0.35)
                    link.send_elv_wake_burst(2)
                    time.sleep(0.05)
            if kl15_held and not link.via_gateway:
                for _ in range(3):
                    with contextlib.suppress(*TRANSPORT_ERRORS):
                        link.send_kl_status(bz & 0x0F, kl_s=False, kl_15=False)
                    bz = (bz + 1) & 0x0F
                    if not _is_in_memory_bus(link):
                        time.sleep(0.02)
            if should_restore_unlearned_idac and wfs5_ran and not idac_restored:
                post_ok, post_in_bl = link.probe_uds_channel(timeout=1.0)
                if post_ok and not post_in_bl:
                    result["idac_auto_restored"] = _restore_idac_unlearned()
                    idac_restored = True

    return result
