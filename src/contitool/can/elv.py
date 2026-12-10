"""VAG MQB 2B ELV / ESCL / J764 (Marquardt 3Q0 905 861) live CAN transport and UDS/WFS5 workflows.

Supports both direct Komfort CAN (`500 kbit/s`) and operation behind a `19 J533` gateway
(11-bit UDS `0x731 -> 0x79B` or 29-bit fallback `0x17FC0231 -> 0x17FE0231`, plus transparent
J533 Komfort CAN `ch0` bridge for 29-bit `0x1BFD8A0B -> 0x1BFD8A0A` Data Flash backup).
"""

from __future__ import annotations

from collections.abc import Iterator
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
from contitool.core.dtc import describe_elv, group as dtc_group, status_text as dtc_status_text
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
    ELV_SPC_DFLASH_END_ADDR,
    ELV_SPC_DFLASH_SIZE,
    ELV_SPC_SYSTEM_NAME,
    ELV_VARIANT_AUTO,
    ELV_VARIANT_SPC560D,
    ELV_VARIANTS,
    elv_spc_analyze_dflash,
    elv_spc_detect_variant,
    elv_spc_refuse_foreign_variant,
    elv_spc_require_variant,
)
from contitool.i18n import tr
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
    return hasattr(link.bus, "rx_queue") and not hasattr(link.bus, "serialPortOrig")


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
                            f"Адаптер D-PDU не смог открыть аппаратный канал UDS ISO-TP для 2B ELV "
                            f"(0x{self.UDS_TX_ID:03X} → 0x{self.UDS_RX_ID:03X}){detail}.",
                            f"D-PDU adapter could not open a hardware UDS ISO-TP link for 2B ELV "
                            f"(0x{self.UDS_TX_ID:03X} → 0x{self.UDS_RX_ID:03X}){detail}.",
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
                            f"Короткий ответ чтения памяти ELV по адресу 0x{addr:08X}: получено {len(data)} из {length} Б",
                            f"Short ELV memory read reply at 0x{addr:08X}: got {len(data)} of {length} bytes",
                        )
                    )
                return data[:length]
            except (*TRANSPORT_ERRORS, TimeoutError) as exc:
                last_exc = exc
                if not _is_in_memory_bus(self):
                    time.sleep(0.01)
        raise TimeoutError(
            tr(
                f"Нет ответа от ELV на чтение памяти 0x{addr:08X} (0x1BFD8A0B → 0x1BFD8A0A): {last_exc}",
                f"No reply from ELV for memory read at 0x{addr:08X} (0x1BFD8A0B → 0x1BFD8A0A): {last_exc}",
            )
        )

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
                action_ru="чтение 32 КБ Data Flash по адресу 0xFCFF8000 отменено.",
                action_en="the 32 KB Data Flash read at 0xFCFF8000 was cancelled.",
            )
        out = bytearray(ELV_DFLASH_COMPACT_SIZE)
        total_chunks = ELV_DFLASH_COMPACT_SIZE // 8
        self.drain_rx(quick=True)
        in_mem = _is_in_memory_bus(self)

        # Fast-fail probe (#127, #129): check Pool 0 header (0xFCFF8000, 32 B) and, if all 0x00,
        # Pool 1 header (0xFCFFC000, 32 B). In Renesas EEELib Data Flash (3Q0 905 861 SW 0032),
        # an active pool starts with non-zero directory entries and an erased pool is 0xFF — never
        # all 0x00 across both pools. Aborting here avoids wasting ~2 minutes reading 4096 zero frames.
        reporter.check_cancelled()
        pool0_hdr = bytearray()
        for idx in range(4):
            off = idx * 8
            chunk = self.dev_read_memory(ELV_DFLASH_BASE_ADDR + off, 8, timeout=timeout)
            out[off : off + 8] = chunk
            pool0_hdr.extend(chunk)
        if not any(pool0_hdr):
            pool1_base_off = ELV_DFLASH_COMPACT_SIZE // 2  # 0x4000
            pool1_hdr = bytearray()
            for idx in range(4):
                off = pool1_base_off + idx * 8
                chunk = self.dev_read_memory(ELV_DFLASH_BASE_ADDR + off, 8, timeout=timeout)
                pool1_hdr.extend(chunk)
            if not any(pool1_hdr):
                pn = str((passport or {}).get("part_number") or "").strip()
                sw = str((passport or {}).get("sw_version") or "").strip()
                if pn and sw:
                    unit_ru = f" {pn} (ПО {sw})"
                    unit_en = f" {pn} (SW {sw})"
                elif pn:
                    unit_ru = f" {pn}"
                    unit_en = f" {pn}"
                elif sw:
                    unit_ru = f" (ПО {sw})"
                    unit_en = f" (SW {sw})"
                else:
                    unit_ru = ""
                    unit_en = ""
                raise RuntimeError(
                    tr(
                        f"Блок 2B ELV{unit_ru} вернул одни нули (0x00) на чтение памяти 0x1BFD8A0B → 0x1BFD8A0A "
                        f"(магия «42B», адреса Pool 0 0x{ELV_DFLASH_BASE_ADDR:08X} и Pool 1 "
                        f"0x{ELV_DFLASH_BASE_ADDR + pool1_base_off:08X}) — чтение прервано досрочно. "
                        "Прошивка этого блока либо блокирует чтение памяти по CAN, либо использует другую "
                        "магию/адрес чтения, либо построена на другом MCU, отличном от проверенного "
                        "Marquardt 3Q0 905 861 (ПО 0032).",
                        f"2B ELV unit{unit_en} returned all zeros (0x00) on memory read 0x1BFD8A0B → 0x1BFD8A0A "
                        f"(magic “42B”, Pool 0 0x{ELV_DFLASH_BASE_ADDR:08X} and Pool 1 "
                        f"0x{ELV_DFLASH_BASE_ADDR + pool1_base_off:08X}) — read aborted early. "
                        "This unit's firmware either blocks memory readout over CAN, uses a different dev-read "
                        "magic/address, or uses a different MCU than the verified Marquardt 3Q0 905 861 (SW 0032).",
                    )
                )

        for idx in range(4, total_chunks):
            if idx % 32 == 0:
                reporter.check_cancelled()
            if not in_mem and idx > 0 and (idx % 512) == 0:
                with contextlib.suppress(*TRANSPORT_ERRORS):
                    self.send_raw_frame(ELV_NM_WAKE_ID, ELV_NM_WAKE_PAYLOAD)
            off = idx * 8
            addr = ELV_DFLASH_BASE_ADDR + off
            chunk = self.dev_read_memory(addr, 8, timeout=timeout)
            out[off : off + 8] = chunk
            if (idx + 1) % 256 == 0 or (idx + 1) == total_chunks:
                reporter.progress(
                    (idx + 1) * 8,
                    ELV_DFLASH_COMPACT_SIZE,
                    unit="B",
                    detail=tr("Чтение Data Flash ELV", "Reading ELV Data Flash"),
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

        # Fast-fail probe: read the first 64 B of block 0. An erased SPC560D Data Flash reads
        # back as 0xFF, so 64 zero bytes mean either a blocked memory readout or a wrong variant.
        reporter.check_cancelled()
        probe = bytearray()
        for idx in range(8):
            off = idx * 8
            chunk = self.dev_read_memory(ELV_SPC_DFLASH_BASE_ADDR + off, 8, timeout=timeout)
            out[off : off + 8] = chunk
            probe.extend(chunk)
        if not any(probe):
            raise RuntimeError(
                tr(
                    f"Блок ELV вернул одни нули (0x00) на чтение памяти 0x1BFD8A0B → 0x1BFD8A0A "
                    f"по адресу 0x{ELV_SPC_DFLASH_BASE_ADDR:08X} — чтение прервано досрочно. "
                    "Стёртая Data Flash читается как 0xFF, поэтому нули означают либо блокировку "
                    "чтения памяти прошивкой, либо неверный вариант блока.",
                    f"ELV returned all zeros (0x00) for memory read 0x1BFD8A0B → 0x1BFD8A0A at "
                    f"0x{ELV_SPC_DFLASH_BASE_ADDR:08X} — read aborted early. An erased Data Flash "
                    "reads back as 0xFF, so zeros mean either firmware blocks memory readout or the "
                    "unit variant is wrong.",
                )
            )

        for idx in range(8, total_chunks):
            if idx % 32 == 0:
                reporter.check_cancelled()
            if not in_mem and idx > 0 and (idx % 512) == 0:
                with contextlib.suppress(*TRANSPORT_ERRORS):
                    self.send_raw_frame(ELV_NM_WAKE_ID, ELV_NM_WAKE_PAYLOAD)
            off = idx * 8
            chunk = self.dev_read_memory(ELV_SPC_DFLASH_BASE_ADDR + off, 8, timeout=timeout)
            out[off : off + 8] = chunk
            if (idx + 1) % 256 == 0 or (idx + 1) == total_chunks:
                reporter.progress(
                    (idx + 1) * 8,
                    ELV_SPC_DFLASH_SIZE,
                    unit="B",
                    detail=tr("Чтение Data Flash ELV (SPC560D)", "Reading ELV Data Flash (SPC560D)"),
                )
        if not in_mem:
            with contextlib.suppress(*TRANSPORT_ERRORS):
                self.send_raw_frame(ELV_NM_WAKE_ID, ELV_NM_WAKE_PAYLOAD)
        return bytes(out)


def _warn_dpdu_29bit_elv(reporter: OperationReporter) -> None:
    reporter.warning(
        tr(
            "29-битный режим D-PDU RawMode для чтения Data Flash / WFS5 блока 2B ELV не проверен на реальном "
            "оборудовании; рекомендуется нативный CAN-адаптер (CANable / gs_usb / PCAN / SocketCAN).",
            "29-bit D-PDU RawMode for 2B ELV Data Flash / WFS5 operations is unverified on hardware; "
            "a native CAN adapter (CANable / gs_usb / PCAN / SocketCAN) is recommended.",
        )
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
                    tr(
                        "Для прямого подключения к 2B ELV на столе (кадр 0x3DC Gateway_71 / 29-битное чтение Data Flash / "
                        "WFS5 0x01A/0x01B) требуется адаптер с raw CAN — текущий адаптер D-PDU работает только в режиме "
                        "UDS ISO-TP / фиксированных ID.",
                        "Direct bench operations on 2B ELV (raw 0x3DC Gateway_71 / 29-bit Data Flash read / "
                        "WFS5 0x01A/0x01B) require a raw-CAN adapter — the current D-PDU adapter only supports "
                        "UDS ISO-TP / fixed-ID mode.",
                    )
                )
            if not needs_raw_komfort and link._should_use_hw_uds():
                with link.uds_session() as active:
                    if not active:
                        refusal = str(getattr(link.bus, "uds_refusal", "") or "").strip()
                        detail = f" ({refusal})" if refusal else ""
                        raise RuntimeError(
                            tr(
                                f"Адаптер D-PDU не смог открыть аппаратный канал UDS ISO-TP для 2B ELV "
                                f"(0x{link.UDS_TX_ID:03X} → 0x{link.UDS_RX_ID:03X}){detail}. "
                                "Проверьте питание ELV и шлюза или используйте адаптер с raw CAN.",
                                f"D-PDU adapter could not open a hardware UDS ISO-TP link for 2B ELV "
                                f"(0x{link.UDS_TX_ID:03X} → 0x{link.UDS_RX_ID:03X}){detail}. "
                                "Check ELV and gateway power or use a raw-CAN adapter.",
                            )
                        )
                    yield link, False
                return
            if not via_gateway:
                link.send_elv_wake_burst()
            yield link, False
        return

    if not gateway_bridge:
        raise RuntimeError(
            bridge_error_msg
            or tr(
                "Чтение 32 КБ Data Flash ELV (29-бит 0x1BFD8A0B → 0x1BFD8A0A) через шлюз требует шлюз "
                "Continental 3Q0 907 530 и адаптер с raw CAN для прозрачного RAM-моста ch3 ↔ ch0 — "
                "либо прямое подключение к шине CAN Komfort ELV (T4: Pin 1 CAN-H / Pin 2 CAN-L).",
                "Reading 32 KB ELV Data Flash (29-bit 0x1BFD8A0B → 0x1BFD8A0A) behind a gateway requires a "
                "Continental 3Q0 907 530 gateway and a raw-CAN adapter for the transparent ch3 ↔ ch0 bridge — "
                "or direct connection to ELV Komfort CAN (T4: Pin 1 CAN-H / Pin 2 CAN-L).",
            )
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
                tr(
                    "Блокиратор руля ELV (2B, 0x731 → 0x79B) не отвечает по CAN. Проверьте питание +12 В (Pin 3), "
                    "массу (Pin 4), CAN-H / CAN-L (Pin 1 / Pin 2) и терминатор 120 Ом.",
                    "Steering column lock ELV (2B, 0x731 → 0x79B) did not answer on CAN. Check +12 V (Pin 3), "
                    "GND (Pin 4), CAN-H / CAN-L (Pin 1 / Pin 2), and 120 Ω termination.",
                )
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


def _read_elv_dtcs_in_session(link: ElvCanLink) -> list[dict[str, Any]]:
    raw_resp: bytes | None = None
    used_mask: int | None = None
    for mask in (0x09, 0xFF):
        try:
            raw_resp = link.request_uds(bytes([0x19, 0x02, mask]), 0x59, timeout=1.5)
            used_mask = mask
            break
        except (*TRANSPORT_ERRORS, UdsNegativeResponse, UnexpectedUdsResponse):
            continue
    if raw_resp is None or len(raw_resp) < 3:
        return []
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
            "reason": tr(
                "Отсутствуют данные FAZIT / 02ED / 02EE для проверки 02F9",
                "Missing FAZIT / 02ED / 02EE for 02F9 check",
            ),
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
                f"Короткий ответ 02E0 ({len(c_diag)} Б) или 02F9 ({len(resp_02f9)} Б)",
                f"Short 02E0 ({len(c_diag)}B) or 02F9 ({len(resp_02f9)}B) response",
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
    check["verified"] = True
    check["c_diag_hex"] = c_diag[:4].hex().upper()
    return check


def _extract_block33_bytes(parsed: dict[str, Any] | None) -> bytes | None:
    """Return the unencrypted Block 33 (`vaddr=0x0789`) payload from `parsed` if CRC-valid."""
    if not isinstance(parsed, dict):
        return None
    for rec in parsed.get("records") or ():
        if rec.get("vaddr") == 0x0789 and rec.get("crc_ok") and rec.get("data_hex"):
            try:
                raw = bytes.fromhex(str(rec["data_hex"]))
            except ValueError:
                return None
            if len(raw) >= 48:
                return raw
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
            tr(
                f"Некорректный челлендж DID 0x02E0: {c_diag.hex().upper()}",
                f"Invalid DID 0x02E0 challenge: {c_diag.hex().upper()}",
            )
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
            "message": tr(
                "Чтение IDp (MAC ELV) по 0x01B/0x01A требует прямого подключения к Komfort CAN или RAM-моста J533.",
                "Reading IDp (ELV MAC) via 0x01B/0x01A requires direct Komfort CAN or a J533 RAM bridge.",
            ),
        }

    if mode != 2:
        return {
            "ok": False,
            "reason": "not_adapted_mode",
            "message": tr(
                f"Протокол WFS5 0x01B/0x01A активен только в режиме Adapted (Mode 2), текущий режим: {elv_mode_label(mode)}.",
                f"WFS5 0x01B/0x01A handshake requires Adapted mode (Mode 2); current mode: {elv_mode_label(mode)}.",
            ),
        }

    if bolt_state == 0xC3:
        return {
            "ok": False,
            "reason": "bolt_unlocked",
            "message": tr(
                "Ригель ELV открыт (0xC3): в ПО 0032 обмен 0x01B 'casc' → 0x01A Type 3 (возврат IDp) работает только при закрытом ригеле (0x5A).",
                "ELV steering bolt is unlocked (0xC3): in SW 0032, 0x01B 'casc' → 0x01A Type 3 (IDp reply) only runs when the bolt is locked (0x5A).",
            ),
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
                    "message": tr(
                        "ELV не ответила кадром 0x01A Type 3 на запрос 0x01B (проверьте Komfort CAN / RAM-мост и состояние ригеля 0x5A).",
                        "ELV did not reply with 0x01A Type 3 to 0x01B probe (check Komfort CAN / RAM bridge and locked bolt 0x5A).",
                    ),
                }
            if p1["state_byte"] == 0x00:
                return {
                    "ok": False,
                    "reason": "bolt_unlocked_or_key_rejected",
                    "state_byte": p1["state_byte"],
                    "message": tr(
                        "ELV вернула 0x01A Type 3 со статусом 0x00 — вероятно, ригель открыт (0xC3) либо не совпали K_5 / PowerClass.",
                        "ELV replied 0x01A Type 3 with status 0x00 — steering bolt is likely unlocked (0xC3) or K_5 / PowerClass did not match.",
                    ),
                }
            return {
                "ok": False,
                "reason": "idac_mismatch",
                "state_byte": p1["state_byte"],
                "message": tr(
                    f"Указанный IDac ({cand_idac_b.hex().upper()}) не совпал с привязанной к этой ELV приборной панелью (статус 0x01A: 0x{p1['state_byte']:02X}).",
                    f"Supplied IDac ({cand_idac_b.hex().upper()}) did not match the cluster paired to this ELV (0x01A status: 0x{p1['state_byte']:02X}).",
                ),
            }

    # ── Path B: Unlearned (0x00) or explicitly approved 2E 02E1 reset -> 2-step learn probe -> restore 0x00 ──
    if idac_locked is not False and not allow_reset_idac:
        return {
            "ok": False,
            "reason": "idac_locked_need_idac_or_reset",
            "message": tr(
                "ELV привязана к приборной панели (IDac = 0xAA). Укажите известный IDac (4 HEX) для read-only чтения IDp либо разрешите сброс IDac (2E 02E1).",
                "ELV is locked to a cluster (IDac = 0xAA). Supply the known cluster IDac (4 hex) for read-only IDp read, or allow IDac reset (2E 02E1).",
            ),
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
                "message": tr(
                    "ELV не ответила кадром 0x01A Type 3 на предварительный запрос 0x01B — сброс IDac (2E 02E1) отменён.",
                    "ELV did not reply with 0x01A Type 3 to preflight 0x01B probe — IDac reset (2E 02E1) aborted.",
                ),
            }
        if preflight["state_byte"] == 0x00:
            return {
                "ok": False,
                "reason": "bolt_unlocked_or_key_rejected",
                "state_byte": preflight["state_byte"],
                "mutated": False,
                "message": tr(
                    "ELV вернула 0x01A Type 3 со статусом 0x00 (ригель открыт 0xC3 либо неверный K_5/PowerClass) — сброс IDac (2E 02E1) отменён.",
                    "ELV replied 0x01A Type 3 with status 0x00 (steering bolt unlocked 0xC3 or wrong K_5/PowerClass) — IDac reset (2E 02E1) aborted.",
                ),
            }

    did_reset_before = False
    if idac_locked is not False:
        reporter.info(
            tr(
                "Сброс старой привязки приборки (2E 02E1: 0xAA → 0x00) перед чтением IDp…",
                "Resetting old cluster pairing (2E 02E1: 0xAA → 0x00) before reading IDp…",
            )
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
                    tr(
                        f"Не удалось вернуть IDac в состояние автообучения (0x00) после чтения IDp: {exc}",
                        f"Failed to restore IDac back to auto-learn (0x00) after reading IDp: {exc}",
                    )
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
        msg = tr(
            "ELV не ответила кадром 0x01A Type 3 при чтении IDp (проверьте Komfort CAN / RAM-мост и состояние ригеля 0x5A).",
            "ELV did not reply with 0x01A Type 3 during IDp read (check Komfort CAN / RAM bridge and locked bolt 0x5A).",
        )
        reason = "no_01a_reply"
    elif st_b == 0x00:
        msg = tr(
            "ELV вернула 0x01A Type 3 со статусом 0x00 — чтение IDp по 0x01B/0x01A работает только при закрытом ригеле (0x5A).",
            "ELV replied 0x01A Type 3 with status 0x00 — IDp readout via 0x01B/0x01A requires a locked steering bolt (0x5A).",
        )
        reason = "bolt_unlocked_or_key_rejected"
    else:
        msg = tr(
            f"Не удалось подтвердить IDp по обмену 0x01B/0x01A (статус 0x01A: {f'0x{st_b:02X}' if st_b is not None else 'нет'}).",
            f"Could not verify IDp via 0x01B/0x01A handshake (0x01A status: {f'0x{st_b:02X}' if st_b is not None else 'none'}).",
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
    reporter: OperationReporter = NULL_REPORTER,
    allow_reset: bool = True,
) -> tuple[dict[str, Any] | None, dict[str, Any] | None, dict[str, Any]]:
    """Read SW 0032 EEH Block 34 RAM service buffers (passive + post-`11 02` init window) and verify via `22 02F9`."""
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
    if (
        str(passport.get("sw_version") or "").strip() != "0032"
        or bool(passport.get("in_bootloader"))
        or bool(getattr(link, "_hw_uds", False))
        or bool(getattr(link.bus, "uds_only", False))
        or elv_spc_detect_variant(passport)["variant"] == ELV_VARIANT_SPC560D
    ):
        return None, None, diag

    diag["eligible"] = True
    diag["stage1_tried"] = True

    # ── Stage 1: Passive read of triple-copy EEH RAM scratch buffers ──
    buf0_raw: bytes | None = None
    for buf_idx, base_addr in enumerate(ELV_RAM_BLOCK34_ADDRS):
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
        if buf_idx == 0:
            buf0_raw = buf
        flags = buf[48]
        if (flags & 0x0B) != 0x0B:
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

    # ── Stage 2: UDS 11 02 (KeyOffOnReset) post-init EEH buffer read ──
    # After startup completes, SW 0032 overwrites the Copy 0 scratch buffer (0xFFFFD4D5) with Block 33.
    # During the ~50..90 ms EEL_CMD_REFRESH / EEL_CMD_CLEANUP initialization phase after UDS 11 02,
    # CAN diagnostics are active while Copy 0 still holds freshly loaded Block 34.
    if not allow_reset or not diag["stage1_responded"]:
        return None, None, diag

    diag["stage2_tried"] = True
    in_mem = _is_in_memory_bus(link)
    reporter.info(
        tr(
            "Пассивный буфер EEH в RAM уже перезаписан Блоком 33 — выполняем штатный сброс UDS 11 02 "
            "для чтения Block 34 в окне инициализации (с проверкой 22 02F9)…",
            "Resting EEH RAM scratch buffer was overwritten by Block 33 — performing standard UDS 11 02 "
            "KeyOffOnReset to read Block 34 during startup initialization (verified via 22 02F9)…",
        )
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

    # Resting stale chunks (from Stage 1 Copy 0 or fresh read) + Block 33 reference chunks
    stale_chunks: list[bytes | None] = [None, None, None]
    if buf0_raw is not None and len(buf0_raw) >= 38:
        stale_chunks = [buf0_raw[16:24], buf0_raw[23:31], buf0_raw[30:38]]
    else:
        for i, addr in enumerate(ELV_RAM_BOOT_CHUNK_ADDRS):
            with contextlib.suppress(*TRANSPORT_ERRORS, ValueError):
                stale_chunks[i] = link.dev_read_memory(addr, 8, timeout=0.25, retries=2)

    b33_raw = _extract_block33_bytes(parsed)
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

    max_resets = 5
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
                    tr(
                        f"Сброс UDS 11 02 отклонён блоком ELV (NRC 0x{exc.nrc:02X}) — "
                        "чтение Block 34 в окне инициализации пропущено (проверьте: двигатель заглушен, скорость = 0).",
                        f"ELV rejected UDS 11 02 KeyOffOnReset (NRC 0x{exc.nrc:02X}) — "
                        "post-reset Block 34 read skipped (check: engine stopped, vehicle speed = 0).",
                    )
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

        # Wait 40 ms so the 10 ms ECU reset task completes before polling begins
        if not in_mem:
            time.sleep(0.040)
        link.drain_rx(quick=True)

        with link.no_link_recycle():
            matched_first: bytes | None = None
            recorded_first_hex: str | None = None
            req_target = elv_build_dev_mem_read_frame(ELV_RAM_BOOT_CHUNK_ADDRS[target_idx], 8)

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
                poll_deadline = time.monotonic() + 2.5
                while time.monotonic() < poll_deadline:
                    try:
                        link.send_raw_frame(ELV_DEV_MEM_TX_ID, req_target)
                    except TRANSPORT_ERRORS:
                        time.sleep(0.015)
                        continue
                    got = _recv_mem_reply(0.012)
                    if got is None:
                        continue
                    if recorded_first_hex is None:
                        recorded_first_hex = got.hex().upper()
                    if _validate_chunk(target_idx, got):
                        matched_first = got
                        break
                    # Ignore any late pre-reset reply within <120 ms; after that ECU already passed boot window
                    if (time.monotonic() - reset_t0) >= 0.120:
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
                    req_next = elv_build_dev_mem_read_frame(ELV_RAM_BOOT_CHUNK_ADDRS[next_idx], 8)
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
                    "addr_hex": f"0x{ELV_RAM_BLOCK34_ADDRS[0]:08X}",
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

        if no_progress_streak >= 3:
            break

    return None, None, diag


def _dflash_integrity_error(parsed: dict[str, Any], *, action_ru: str, action_en: str) -> RuntimeError:
    """Build a fail-closed DFLASH CRC error with a bilingual `seed10` hint if encrypted blocks failed."""
    msg = tr(
        f"Ошибка целостности считанного Data Flash ({parsed['crc_valid_count']}/{parsed['crc_total_count']} CRC) — {action_ru}",
        f"DFLASH integrity check failed ({parsed['crc_valid_count']}/{parsed['crc_total_count']} CRCs) — {action_en}",
    )
    if not parsed.get("encrypted_crc_ok", True):
        sep = "" if msg.endswith(".") else "."
        msg += tr(
            f"{sep} AES-блоки не расшифрованы из-за нестандартного seed10 — укажите известный ключ K_5 из приборной панели (или --current-k5).",
            f"{sep} AES-encrypted blocks could not be decrypted due to a custom seed10 — supply the known cluster K_5 (or --current-k5).",
        )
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
    reporter.step(1, 1, tr("Чтение паспорта и статуса ELV (2B)", "Reading ELV (2B) passport & status"))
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
        "dtcs": dtcs if dtcs is not None else [],
        "profile": prof,
        "officially_supported": bool(prof["verified"]),
        "support_warning": prof["warning"],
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
    reporter.step(1, 2, tr("Очистка ошибок ELV (14 FF FF FF)", "Clearing ELV fault codes (14 FF FF FF)"))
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
            raise RuntimeError(tr("ELV (2B) не отвечает по UDS", "ELV (2B) is not responding to UDS"))
        link.request_uds(b"\x14\xff\xff\xff", 0x54, timeout=2.0)
        reporter.step(2, 2, tr("Проверка оставшихся ошибок", "Checking remaining DTCs"))
        remaining = _read_elv_dtcs_in_session(link)
    return {
        "cleared": True,
        "remaining_count": len(remaining),
        "dtcs": remaining,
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
        reporter.step(1, 3, tr("Чтение паспорта и статуса ELV", "Reading ELV passport & status"))
        passport, status, raw_dids, dtcs = _read_elv_passport_and_status(link, read_dtcs=read_dtcs)
        prof = elv_detect_profile(passport)
        if prof["warning"]:
            reporter.warning(prof["warning"])

        reporter.step(2, 3, tr("Чтение Data Flash ELV (32 КБ по CAN)", "Reading ELV Data Flash (32 KB over CAN)"))
        dflash_bytes = link.read_dflash_32k(reporter=reporter, passport=passport)
        parsed = elv_parse_dflash(dflash_bytes, seed10=eff_seed10)
        if parsed.get("seed10_detected"):
            seed10_hex = str(parsed.get("seed10_hex") or "")
            if eff_seed10 is not None:
                reporter.info(
                    tr(
                        f"Применён ключ seed10 ({seed10_hex}) — расшифровка и CRC проверены ({parsed['crc_valid_count']}/{parsed['crc_total_count']})",
                        f"Applied PFLASH/explicit seed10 ({seed10_hex}) — decryption and CRCs verified ({parsed['crc_valid_count']}/{parsed['crc_total_count']})",
                    )
                )
            else:
                reporter.info(
                    tr(
                        f"Автоматически определён нестандартный seed10 ({seed10_hex}) — расшифровка и CRC проверены ({parsed['crc_valid_count']}/{parsed['crc_total_count']})",
                        f"Non-default uniform seed10 ({seed10_hex}) auto-detected and verified ({parsed['crc_valid_count']}/{parsed['crc_total_count']} CRCs)",
                    )
                )

        reporter.step(3, 3, tr("Проверка CRC-32 (47/47) и криптоподписи 02F9", "Verifying CRC-32 (47/47) and live 02F9 MAC"))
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
                            f"Криптоподпись 22 02F9 подтверждена ({check_02f9['actual_mac_hex']}) — ключ Slot A / K_5 верен",
                            f"Live 22 02F9 MAC verified ({check_02f9['actual_mac_hex']}) — Slot A / K_5 key confirmed",
                        )
                    )
                elif check_02f9.get("verified"):
                    reporter.warning(
                        tr(
                            f"Несовпадение 22 02F9 MAC: ожидалось {check_02f9['expected_mac_hex']}, получено {check_02f9['actual_mac_hex']}",
                            f"22 02F9 MAC mismatch: expected {check_02f9['expected_mac_hex']}, got {check_02f9['actual_mac_hex']}",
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
                        f"Зашифрованные блоки Data Flash не прошли CRC-32 ({parsed['crc_valid_count']}/{parsed['crc_total_count']} CRC) "
                        "из-за нестандартного ключа seed10 в PFLASH.",
                        f"Encrypted Data Flash blocks failed CRC-32 ({parsed['crc_valid_count']}/{parsed['crc_total_count']} CRCs) "
                        "due to a custom PFLASH seed10 key.",
                    )
                )
                if ram_rec.get("source") == "ram_boot_window_1102":
                    n_rst = int(ram_rec.get("resets_used") or 1)
                    reporter.info(
                        tr(
                            f"Ключ K_5 (Block 34) считан из RAM в окне инициализации после UDS 11 02 "
                            f"(сбросов: {n_rst}, адрес {ram_rec['addr_hex']}) и подтверждён криптоподписью 22 02F9 ({check_02f9['actual_mac_hex']}).",
                            f"K_5 (Block 34) recovered from RAM during post-UDS 11 02 startup window "
                            f"(resets: {n_rst}, {ram_rec['addr_hex']}) and confirmed via 22 02F9 MAC ({check_02f9['actual_mac_hex']}).",
                        )
                    )
                else:
                    reporter.info(
                        tr(
                            f"Ключ K_5 (Block 34) восстановлен из рабочего буфера EEH в RAM ({ram_rec['addr_hex']}) "
                            f"и подтверждён криптоподписью 22 02F9 ({check_02f9['actual_mac_hex']}).",
                            f"K_5 (Block 34) recovered from live EEH RAM buffer ({ram_rec['addr_hex']}) "
                            f"and confirmed via 22 02F9 MAC ({check_02f9['actual_mac_hex']}).",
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
                                    f"IDp (MAC ELV) = {idp_rec['idp_hex']} и IDac = {idp_rec['idac_hex']} считаны read-only "
                                    "по WFS5 0x01B/0x01A (подтверждено двумя независимыми челленджами).",
                                    f"IDp (ELV MAC) = {idp_rec['idp_hex']} and IDac = {idp_rec['idac_hex']} recovered read-only "
                                    "via WFS5 0x01B/0x01A (confirmed across two independent challenges).",
                                )
                            )
                        else:
                            parsed["wfs5_idp_recovery_diag"] = idp_rec
                            if idp_rec.get("message"):
                                reporter.info(str(idp_rec["message"]))
                    elif status.get("idac_locked") is True and eff_cluster_idac is None:
                        reporter.info(
                            tr(
                                "Для read-only чтения IDp (MAC ELV) откройте дамп приборной панели 17 FPK_E (или передайте --cluster-idac), "
                                "либо воспользуйтесь кнопкой «Считать IDp…».",
                                "To read IDp (ELV MAC) read-only, open a 17 FPK_E cluster dump (or pass --cluster-idac), "
                                "or use the 'Read IDp…' action.",
                            )
                        )
                    elif status.get("idac_locked") is False:
                        reporter.info(
                            tr(
                                "Привязка IDac сброшена (0x00) — используйте «Считать IDp…» (или elv read-idp) для чтения IDp "
                                "с автоматическим возвратом IDac в автообучение (0x00).",
                                "Cluster IDac is unlearned (0x00) — use 'Read IDp…' (or elv read-idp) to recover IDp "
                                "and automatically restore IDac back to auto-learn (0x00).",
                            )
                        )
            else:
                check_02f9 = {"verified": False, "match": False, "skipped_reason": "block34_crc_failed"}
                reporter.warning(
                    tr(
                        f"Чтение 32 КБ Data Flash выполнено ({parsed['crc_valid_count']}/{parsed['crc_total_count']} CRC): "
                        "незашифрованные блоки целостны, но AES-блоки (2, 4, 5, 34) не расшифрованы — в PFLASH "
                        "0x0003FC00..0x0003FFFF этого ELV используется нестандартный неоднородный seed10 "
                        "(ключи K_5, IDp, IDac и счётчики блока 2 скрыты, проверка 22 02F9 пропущена).",
                        f"32 KB Data Flash read succeeded ({parsed['crc_valid_count']}/{parsed['crc_total_count']} CRCs): "
                        "unencrypted blocks are valid, while AES-encrypted blocks (2, 4, 5, 34) could not be decrypted "
                        "because PFLASH 0x0003FC00..0x0003FFFF on this ELV uses a custom non-uniform seed10 "
                        "(K_5, IDp, IDac, and Block 2 counters are withheld and 22 02F9 verification was skipped).",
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
            "dtcs": dtcs if dtcs is not None else [],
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
        "dtcs": dtcs if dtcs is not None else [],
        "saved_files": saved_files,
    }


def can_elv_read_dflash_spc(
    port: str,
    *,
    out_dir: Path | str | None = None,
    variant: str = ELV_VARIANT_AUTO,
    interface: str = "slcan",
    via_gateway: bool = False,
    gateway_bridge: bool = False,
    gateway_channel: int = 0,
    read_dtcs: bool = False,
    log_path: Path | None = None,
    bus: Any | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Read the full 64 KiB Data Flash (`0x00800000..0x0080FFFF`) of an ST SPC560D 2B ELV over CAN.

    The record format of this variant is not decoded yet, so the dump is saved raw together with a
    structural report. `variant` may be `auto` (require identification to confirm SPC560D) or an
    explicit `spc560d` override for units whose passport is unreadable or ambiguous.
    """
    if variant not in ELV_VARIANTS:
        allowed = ", ".join(ELV_VARIANTS)
        raise ValueError(
            tr(
                f"Неизвестный вариант ELV: {variant!r} (допустимо: {allowed}).",
                f"Unknown ELV variant: {variant!r} (allowed: {allowed}).",
            )
        )
    explicit = None if variant == ELV_VARIANT_AUTO else variant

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
        reporter.step(1, 3, tr("Чтение паспорта ELV и определение варианта", "Reading ELV passport & detecting variant"))
        passport, status, _raw_dids, dtcs = _read_elv_passport_and_status(link, read_dtcs=read_dtcs)
        verdict = elv_spc_require_variant(passport, expected=ELV_VARIANT_SPC560D, explicit=explicit)
        if verdict.get("explicit"):
            reporter.warning(
                tr(
                    "Вариант SPC560D выбран принудительно, идентификация блока его не подтверждает. "
                    "При ошибке чтение памяти может привести к сбросу блока.",
                    "The SPC560D variant was forced; the unit identification does not confirm it. "
                    "On a mismatch the memory readout may reset the unit.",
                )
            )
        else:
            reporter.info(
                tr(
                    f"Вариант ELV подтверждён: ST SPC560D (Marquardt {ELV_SPC_SYSTEM_NAME}; "
                    f"{', '.join(verdict['evidence'])}). Data Flash 64 КБ по адресу "
                    f"0x{ELV_SPC_DFLASH_BASE_ADDR:08X}..0x{ELV_SPC_DFLASH_END_ADDR:08X}.",
                    f"ELV variant confirmed: ST SPC560D (Marquardt {ELV_SPC_SYSTEM_NAME}; "
                    f"{', '.join(verdict['evidence'])}). 64 KB Data Flash at "
                    f"0x{ELV_SPC_DFLASH_BASE_ADDR:08X}..0x{ELV_SPC_DFLASH_END_ADDR:08X}.",
                )
            )

        reporter.step(2, 3, tr("Чтение Data Flash ELV SPC560D (64 КБ по CAN)", "Reading SPC560D ELV Data Flash (64 KB over CAN)"))
        dflash_bytes = link.read_dflash_spc64k(reporter=reporter)
        analysis = elv_spc_analyze_dflash(dflash_bytes)
        reporter.warning(str(analysis.get("note") or ""))
        if analysis["all_erased"]:
            reporter.warning(
                tr(
                    "Все четыре блока Data Flash стёрты (0xFF) — блок, вероятно, не адаптирован.",
                    "All four Data Flash blocks read back erased (0xFF) — the unit is probably not adapted.",
                )
            )

        reporter.step(3, 3, tr("Сохранение дампа и отчёта", "Saving dump and report"))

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
            "dtcs": dtcs if dtcs is not None else [],
        }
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
        "dflash_parsed": None,
        "dtcs": dtcs if dtcs is not None else [],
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
        bridge_error_msg=tr(
            "Чтение IDp (MAC ELV) по WFS5 0x01B/0x01A через шлюз требует RAM-мост Continental 3Q0 907 530 "
            "или прямое подключение к шине Komfort CAN.",
            "Reading IDp (ELV MAC) via WFS5 0x01B/0x01A behind a gateway requires a Continental 3Q0 907 530 "
            "RAM bridge or direct Komfort CAN connection.",
        ),
        reporter=reporter,
    ) as (link, used_bridge):
        reporter.step(1, 2, tr("Чтение статуса и проверка ключа K_5 (22 02F9)", "Reading status & verifying K_5 (22 02F9)"))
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
                    tr(
                        "Текущий ключ K_5 не прошёл проверку 22 02F9 — чтение IDp отменено.",
                        "Current K_5 failed live 22 02F9 verification — IDp read aborted.",
                    )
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
            )
            if pre_parsed is not None:
                bolt_state = pre_parsed["block31"].get("bolt_state")
                if pre_parsed["block04"].get("crc_ok") and pre_parsed["block04"].get("idp_hex"):
                    return {
                        "ok": True,
                        "verified": True,
                        "source": "dflash_block04",
                        "idp_hex": pre_parsed["block04"]["idp_hex"],
                        "idac_hex": pre_parsed["block04"].get("idac_hex", ""),
                        "idac_state": pre_parsed["block04"].get("idac_state"),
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
                tr("Не удалось определить PowerClass (DID 0x02ED) для обмена WFS5.", "Could not determine PowerClass (DID 0x02ED) for WFS5 handshake.")
            )

        reporter.step(2, 2, tr("Чтение IDp (MAC ELV) по WFS5 0x01B → 0x01A", "Reading IDp (ELV MAC) via WFS5 0x01B → 0x01A"))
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
            raise RuntimeError(str(rec.get("message") or tr("Не удалось считать IDp по WFS5.", "Failed to read IDp via WFS5.")))

        post_passport, post_status, _, _ = _read_elv_passport_and_status(link, read_dtcs=False)
        reporter.info(
            tr(
                f"IDp (MAC ELV) = {rec['idp_hex']} подтверждён по двум независимым челленджам WFS5 0x01B/0x01A.",
                f"IDp (ELV MAC) = {rec['idp_hex']} confirmed across two independent WFS5 0x01B/0x01A challenges.",
            )
        )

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
) -> tuple[bytes, dict[str, Any] | None, dict[str, str]]:
    """Resolve current `K_5` (reading DFLASH + optional SW 0032 RAM recovery if omitted) and save a pre-write backup."""
    saved_files: dict[str, str] = {}
    parsed: dict[str, Any] | None = None
    dflash_bytes: bytes | None = None

    det_variant = elv_spc_detect_variant(passport)
    if det_variant["variant"] == ELV_VARIANT_SPC560D:
        if current_k5 is None:
            evidence = ", ".join(det_variant["evidence"]) or ELV_SPC_SYSTEM_NAME
            raise RuntimeError(
                tr(
                    f"Подключён блок ELV на ST SPC560D (Marquardt {ELV_SPC_SYSTEM_NAME}, {evidence}): "
                    "автоматическое извлечение текущего ключа K_5 из его 64 КБ Data Flash пока не декодировано. "
                    "Укажите известный текущий ключ K_5 явно (--current-k5) — перед записью ключ будет проверен через UDS 22 02F9.",
                    f"Connected ELV is an ST SPC560D unit (Marquardt {ELV_SPC_SYSTEM_NAME}, {evidence}): "
                    "automatic extraction of current K_5 from its 64 KB Data Flash is not decoded yet. "
                    "Supply the known current K_5 explicitly (--current-k5) — it will be verified live via UDS 22 02F9 before writing.",
                )
            )
        if backup_dir is not None and not link.via_gateway and not link._hw_uds:
            try:
                spc_bytes = link.read_dflash_spc64k(reporter=reporter)
            except (*TRANSPORT_ERRORS, RuntimeError) as exc:
                reporter.warning(
                    tr(
                        f"Не удалось выполнить 64 КБ бэкап Data Flash SPC560D перед записью ({exc}) — "
                        "продолжаем с явно указанным ключом K_5 (подтверждается через 22 02F9).",
                        f"Could not complete 64 KB SPC560D Data Flash backup before write ({exc}) — "
                        "continuing with explicitly supplied K_5 (verified live via 22 02F9).",
                    )
                )
            else:
                spc_an = elv_spc_analyze_dflash(spc_bytes)
                bdir = Path(backup_dir)
                bdir.mkdir(parents=True, exist_ok=True)
                bin_p = bdir / "elv_dflash_spc64k_backup.bin"
                bin_p.write_bytes(spc_bytes)
                rep_p = bdir / "elv_spc_backup_report.json"
                rep_p.write_text(
                    json.dumps(
                        {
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
                        },
                        indent=2,
                        ensure_ascii=False,
                    ),
                    encoding="utf-8",
                )
                saved_files["backup_dflash"] = str(bin_p)
                saved_files["backup_report"] = str(rep_p)
                reporter.info(
                    tr(
                        f"Резервная копия Data Flash SPC560D (64 КБ) сохранена: {bin_p}",
                        f"SPC560D Data Flash backup (64 KB) saved: {bin_p}",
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
                action_ru="автоматическое чтение ключа K_5 по адресу 0xFCFF8000 отменено — укажите текущий ключ K_5 явно (--current-k5).",
                action_en="automatic K_5 readout at 0xFCFF8000 was cancelled — supply the known current K_5 explicitly (--current-k5).",
            )
        elif backup_dir is not None and not link.via_gateway and not link._hw_uds:
            reporter.warning(
                tr(
                    "Резервное чтение Data Flash перед записью пропущено: вариант блока ELV (V850 / SPC560D) "
                    "не подтверждён по F19E — продолжаем с явно указанным ключом K_5 (подтверждается через 22 02F9).",
                    "Pre-write Data Flash backup skipped because the ELV variant (V850 vs SPC560D) is not "
                    "confirmed via F19E — continuing with explicitly supplied K_5 (verified live via 22 02F9).",
                )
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
                tr(
                    "Не удалось выполнить 29-битный бэкап Data Flash перед записью — продолжаем с явно указанным ключом K_5.",
                    "Could not complete 29-bit Data Flash backup before write — continuing with explicitly supplied K_5.",
                )
            )
            dflash_bytes = None
        if dflash_bytes is not None:
            parsed = elv_parse_dflash(dflash_bytes, seed10=seed10)
            if not parsed["all_crc_ok"]:
                if _only_encrypted_eeh_failed(parsed):
                    if current_k5 is not None:
                        reporter.warning(
                            tr(
                                f"Резервная копия Data Flash считана ({parsed['crc_valid_count']}/{parsed['crc_total_count']} CRC): "
                                "незашифрованные блоки целостны, AES-блоки используют нестандартный seed10 — "
                                "продолжаем с явно указанным ключом K_5 (подтверждается через 22 02F9).",
                                f"Data Flash backup read ({parsed['crc_valid_count']}/{parsed['crc_total_count']} CRCs): "
                                "unencrypted blocks are valid while AES blocks use a custom seed10 — "
                                "continuing with explicitly supplied K_5 (verified live via 22 02F9).",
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
                                tr(
                                    f"Текущий ключ K_5 восстановлен из RAM ({ram_rec['source']}) и подтверждён через 22 02F9.",
                                    f"Current K_5 recovered from ECU RAM ({ram_rec['source']}) and verified via 22 02F9.",
                                )
                            )
                        else:
                            raise _dflash_integrity_error(
                                parsed,
                                action_ru="запись отменена",
                                action_en="write aborted",
                            )
                else:
                    raise _dflash_integrity_error(
                        parsed,
                        action_ru="запись отменена",
                        action_en="write aborted",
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
        reporter.info(tr(f"Резервная копия Data Flash сохранена: {bin_p}", f"Data Flash backup saved: {bin_p}"))

    if current_k5 is not None:
        cur_k5 = _norm_key_16b(current_k5, "current_k5")
    else:
        assert parsed is not None
        slot_a_hex = parsed["block34"]["slot_a_hex"]
        if len(slot_a_hex) != 32:
            raise RuntimeError(tr("Не удалось извлечь текущий ключ K_5 из Data Flash", "Failed to extract current K_5 from Data Flash"))
        cur_k5 = bytes.fromhex(slot_a_hex)

    # Confirm key matches live ECU before sending a mutating 02E2/02E1 write (fail-closed to avoid 02EF lockouts)
    pre_check = _verify_live_02f9(link, cur_k5, passport, raw_dids)
    if not (pre_check.get("verified") is True and pre_check.get("match") is True):
        if pre_check.get("verified") is True:
            raise RuntimeError(
                tr(
                    f"Текущий ключ K_5 не прошёл проверку 22 02F9 (ожидалось {pre_check['expected_mac_hex']}, "
                    f"блок вернул {pre_check['actual_mac_hex']}) — запись отменена во избежание блокировки.",
                    f"Current K_5 failed live 22 02F9 check (expected {pre_check['expected_mac_hex']}, "
                    f"ECU returned {pre_check['actual_mac_hex']}) — write aborted to prevent lockout.",
                )
            )
        reason = pre_check.get("reason") or tr("неизвестная причина", "unknown reason")
        raise RuntimeError(
            tr(
                f"Не удалось проверить текущий ключ K_5 через 22 02F9 ({reason}) — "
                "запись отменена во избежание запуска таймера блокировки 02EF.",
                f"Could not verify current K_5 via live 22 02F9 ({reason}) — "
                "write aborted to prevent triggering 02EF lockout timers.",
            )
        )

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
        bridge_error_msg=tr(
            "Адаптация ELV через шлюз без указания текущего ключа K_5 требует чтения 32 КБ Data Flash "
            "(29-бит 0x1BFD8A0B → 0x1BFD8A0A) через RAM-мост Continental 3Q0 907 530 — укажите известный "
            "текущий ключ K_5 (--current-k5) либо подключитесь к шине CAN Komfort напрямую.",
            "Adapting ELV behind a gateway without current K_5 requires reading 32 KB Data Flash "
            "(29-bit 0x1BFD8A0B → 0x1BFD8A0A) via a Continental 3Q0 907 530 RAM bridge — supply known "
            "current K_5 (--current-k5) or connect directly to ELV Komfort CAN.",
        ),
        reporter=reporter,
    ) as (link, used_bridge):
        reporter.step(1, 4, tr("Чтение паспорта, бэкап и проверка текущего ключа K_5", "Reading passport, backup & verifying current K_5"))
        passport, status, raw_dids, _ = _read_elv_passport_and_status(link, read_dtcs=False)
        prof = elv_detect_profile(passport)
        if prof["warning"]:
            reporter.warning(prof["warning"])
        if status.get("mode") == 0xFF:
            raise RuntimeError(
                tr(
                    "ELV находится в заводском режиме Plant (0xFF); сначала переведите в Virgin (2E 1105 01).",
                    "ELV is in Plant mode (0xFF); switch to Virgin (2E 1105 01) before 2E 02E2 adaptation.",
                )
            )
        if status.get("lockout_02e2_timer", 0):
            raise RuntimeError(
                tr(
                    f"Активен таймер блокировки WFS5 02E2 ({status['lockout_02e2_timer']}) — подождите истечения таймера.",
                    f"WFS5 02E2 lockout timer is active ({status['lockout_02e2_timer']}) — wait for it to expire.",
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

        reporter.step(2, 4, tr("Отправка условия ДВС заглушен (0x3DC Gateway_71)", "Sending engine-stopped precondition (0x3DC Gateway_71)"))
        if not link.via_gateway:
            link.send_02e2_preconditions()

        reporter.step(3, 4, tr("Запись адаптации WFS5 (UDS 2E 02E2, 52 Б)", "Writing WFS5 adaptation (UDS 2E 02E2, 52 B)"))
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

        reporter.step(4, 4, tr("Проверка результата адаптации и криптоподписи 02F9", "Verifying post-adaptation state & 02F9 MAC"))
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
                    tr(
                        f"IDp (MAC ELV) = {idp_hex} автоматически считан по WFS5 0x01B/0x01A (IDac возвращён в автообучение 0x00).",
                        f"IDp (ELV MAC) = {idp_hex} auto-recovered via WFS5 0x01B/0x01A (IDac restored to auto-learn 0x00).",
                    )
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
            tr(
                "Контрольная сумма CRC-32 ключа Slot A (K_5) в дампе приборной панели FPK_E не совпадает с EEL 0x68 — "
                "адаптация ELV отменена во избежание записи повреждённого ключа.",
                "Slot A (K_5) key in the FPK_E cluster dump failed CRC-32 verification against EEL 0x68 — "
                "ELV adaptation aborted to avoid writing a corrupted key.",
            )
        )
    if not mat["vin"] or len(mat["vin"]) != 17:
        raise ValueError(tr("В дампе приборной панели FPK_E отсутствует корректный 17-значный VIN", "FPK_E dump has no valid 17-char VIN"))
    if not mat["slot_a_hex"] or len(mat["slot_a_hex"]) != 32:
        raise ValueError(tr("В дампе приборной панели FPK_E отсутствует ключ Slot A (K_5)", "FPK_E dump has no Slot A (K_5) key"))
    if mat["power_class"] is None:
        raise ValueError(tr("В дампе приборной панели FPK_E отсутствует PowerClass", "FPK_E dump has no PowerClass"))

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
        bridge_error_msg=tr(
            "Сброс ELV в Virgin через шлюз без указания текущего ключа K_5 требует чтения 32 КБ Data Flash "
            "(29-бит 0x1BFD8A0B → 0x1BFD8A0A) через RAM-мост Continental 3Q0 907 530 — укажите известный "
            "текущий ключ K_5 (--current-k5) либо подключитесь к шине CAN Komfort напрямую.",
            "Resetting ELV to Virgin behind a gateway without current K_5 requires reading 32 KB Data Flash "
            "(29-bit 0x1BFD8A0B → 0x1BFD8A0A) via a Continental 3Q0 907 530 RAM bridge — supply known "
            "current K_5 (--current-k5) or connect directly to ELV Komfort CAN.",
        ),
        reporter=reporter,
    ) as (link, used_bridge):
        reporter.step(1, 4, tr("Чтение паспорта, бэкап и проверка текущего ключа K_5", "Reading passport, backup & verifying current K_5"))
        passport, status, raw_dids, _ = _read_elv_passport_and_status(link, read_dtcs=False)
        prof = elv_detect_profile(passport)
        if prof["warning"]:
            reporter.warning(prof["warning"])
        if status.get("mode") == 0xFF:
            raise RuntimeError(
                tr(
                    "ELV уже в заводском режиме Plant (0xFF) — для перевода в Virgin используйте 2E 1105 01.",
                    "ELV is in Plant mode (0xFF) — use 2E 1105 01 to switch to Virgin.",
                )
            )
        if status.get("lockout_02e2_timer", 0):
            raise RuntimeError(
                tr(
                    f"Активен таймер блокировки WFS5 02E2 ({status['lockout_02e2_timer']}).",
                    f"WFS5 02E2 lockout timer is active ({status['lockout_02e2_timer']}).",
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

        reporter.step(2, 4, tr("Отправка условия ДВС заглушен (0x3DC Gateway_71)", "Sending engine-stopped precondition (0x3DC Gateway_71)"))
        if not link.via_gateway:
            link.send_02e2_preconditions()

        reporter.step(3, 4, tr("Сброс ELV в Virgin Mode 1 (UDS 2E 02E2)", "Resetting ELV to Virgin Mode 1 (UDS 2E 02E2)"))
        payload_52 = elv_build_02e2_virgin_payload(cur_k5, virgin_k5=vk5)
        with link.keep_engine_stopped_alive(send_initial_burst=False):
            link.request_uds(b"\x2e\x02\xe2" + payload_52, 0x6E, timeout=5.0)
        if not _is_in_memory_bus(link):
            time.sleep(0.15)

        reporter.step(4, 4, tr("Проверка Virgin-состояния (Mode 1, VIN = '---')", "Verifying Virgin state (Mode 1, VIN = '---')"))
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
        bridge_error_msg=tr(
            "Сброс IDac через шлюз без указания текущего ключа K_5 требует чтения 32 КБ Data Flash "
            "(29-бит 0x1BFD8A0B → 0x1BFD8A0A) через RAM-мост Continental 3Q0 907 530 — укажите известный "
            "текущий ключ K_5 (--current-k5) либо подключитесь к шине CAN Komfort напрямую.",
            "Resetting IDac behind a gateway without current K_5 requires reading 32 KB Data Flash "
            "(29-bit 0x1BFD8A0B → 0x1BFD8A0A) via a Continental 3Q0 907 530 RAM bridge — supply known "
            "current K_5 (--current-k5) or connect directly to ELV Komfort CAN.",
        ),
        reporter=reporter,
    ) as (link, used_bridge):
        reporter.step(1, 3, tr("Чтение статуса и проверка текущего ключа K_5", "Reading status & verifying current K_5"))
        passport, status, raw_dids, _ = _read_elv_passport_and_status(link, read_dtcs=False)
        prof = elv_detect_profile(passport)
        if prof["warning"]:
            reporter.warning(prof["warning"])
        if status.get("mode") != 0x02:
            raise RuntimeError(
                tr(
                    f"Команда сброса IDac (2E 02E1 cmd=04 arg=80) работает только в режиме Adapted (Mode 2), текущий режим: {status.get('mode_label')}.",
                    f"Reset IDac (2E 02E1 cmd=04 arg=80) requires Adapted mode (Mode 2); current mode: {status.get('mode_label')}.",
                )
            )
        if status.get("lockout_02e1_timer", 0):
            raise RuntimeError(
                tr(
                    f"Активен таймер блокировки WFS5 02E1 ({status['lockout_02e1_timer']}).",
                    f"WFS5 02E1 lockout timer is active ({status['lockout_02e1_timer']}).",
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

        reporter.step(2, 3, tr("Запрос челленджа 22 02E0 и сброс IDac (2E 02E1)", "Requesting 22 02E0 challenge & sending 2E 02E1 reset IDac"))
        c_diag = link.request_uds(b"\x22\x02\xe0", 0x62, timeout=1.5)[3:7]
        cmd, arg = ELV_CMD_RESET_IDAC
        payload_4 = elv_build_02e1_payload(cur_k5, c_diag, cmd=cmd, arg=arg)
        link.request_uds(b"\x2e\x02\xe1" + payload_4, 0x6E, timeout=4.0)
        if not _is_in_memory_bus(link):
            time.sleep(0.1)

        reporter.step(3, 3, tr("Проверка статуса IDac (DID 0x02EE)", "Verifying cleared IDac status (DID 0x02EE)"))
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
                    tr(
                        f"IDp (MAC ELV) = {idp_hex} автоматически считан по WFS5 0x01B/0x01A (IDac возвращён в автообучение 0x00).",
                        f"IDp (ELV MAC) = {idp_hex} auto-recovered via WFS5 0x01B/0x01A (IDac restored to auto-learn 0x00).",
                    )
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
    0x01: ("двигатель запущен (RPM > 0)", "engine running (RPM > 0)"),
    0x02: ("нет авторизации WFS5 / KL15 (0x3C0 + 0x01A/0x01B)", "WFS5 / KL15 authorization not active (0x3C0 + 0x01A/0x01B)"),
    0x03: ("обороты первичного вала КП не равны 0", "transmission input speed not zero"),
    0x05: ("автомобиль движется (скорость > 0)", "vehicle moving (speed > 0)"),
    0x81: ("активна 10-минутная блокировка загрузчика (0xA7)", "10-minute bootloader security lockout active (0xA7)"),
}


def _decode_precondition_codes(body: bytes) -> list[str]:
    out: list[str] = []
    for code in body:
        if code == 0x00:
            continue
        pair = _ELV_PRECONDITION_LABELS.get(code)
        if pair is not None:
            out.append(f"0x{code:02X}: {tr(pair[0], pair[1])}")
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
            tr(
                "Таймаут ответа ELV на 31 01 02 03 (проверка условий программирования)",
                "Timed out waiting for ELV response to 31 01 02 03 (programming preconditions)",
            )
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
        bridge_error_msg=tr(
            "Авторизация WFS5 на шине CAN (0x3C0 + 0x01A/0x01B) через шлюз требует шлюз Continental 3Q0 907 530 "
            "и адаптер с raw CAN для прозрачного RAM-моста ch3 ↔ ch0 — либо прямое подключение к шине CAN Komfort "
            "ELV (T4: Pin 1 CAN-H / Pin 2 CAN-L), либо запуск check-bootloader без WFS5-данных.",
            "WFS5 CAN authorization (0x3C0 + 0x01A/0x01B) behind a gateway requires a Continental 3Q0 907 530 "
            "gateway and a raw-CAN adapter for the transparent ch3 ↔ ch0 bridge — or direct connection to ELV "
            "Komfort CAN (T4: Pin 1 CAN-H / Pin 2 CAN-L), or omitting WFS5 credentials to test UDS 10 02 / 27 11-12 only.",
        ),
        reporter=reporter,
    ) as (link, used_bridge):
        result["used_bridge"] = used_bridge
        total_steps = 3 if enter_programming else 1
        reporter.step(1, total_steps, tr("Проверка связи с ELV и определение режима WFS5", "Connecting to ELV & checking WFS5 mode"))
        ok, in_bl = link.probe_uds_channel(timeout=0.9)
        if not ok and not link.via_gateway and not link._hw_uds:
            link.send_elv_wake_burst(count=4)
            ok, in_bl = link.probe_uds_channel(timeout=1.1)
        if not ok:
            raise RuntimeError(tr("ELV (2B) не отвечает по UDS", "ELV (2B) is not responding to UDS"))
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
                    tr(
                        "Вход в бутлодер адаптированного ELV (Mode 2) требует авторизации WFS5 (0x3C0 + 0x01A/0x01B) "
                        "по прямому Komfort CAN или через мост J533 (ch0).",
                        "Entering bootloader on an adapted ELV (Mode 2) requires WFS5 authorization (0x3C0 + 0x01A/0x01B) "
                        "over direct Komfort CAN or J533 Komfort bridge (ch0).",
                    )
                )
            reporter.info(
                tr(
                    "Адаптированный ELV (Mode 2): автоматическое чтение K_5 / PowerClass / IDac из Data Flash…",
                    "Adapted ELV (Mode 2): auto-reading K_5 / PowerClass / IDac from Data Flash…",
                )
            )
            dflash_bytes = link.read_dflash_32k(reporter=reporter, passport=bl_passport or None)
            parsed = elv_parse_dflash(dflash_bytes)
            if not parsed["all_crc_ok"]:
                raise _dflash_integrity_error(
                    parsed,
                    action_ru="авторизация WFS5 отменена.",
                    action_en="WFS5 authorization aborted.",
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
                    tr(
                        "Состояние IDac автоматически сброшено обратно в 0x00 (автообучение) после проверки загрузчика.",
                        "Automatically restored IDac state back to 0x00 (auto-learn) after bootloader check.",
                    )
                )
                return True
            except Exception as exc:  # noqa: BLE001
                reporter.warning(
                    tr(
                        f"Не удалось автоматически сбросить состояние IDac обратно в 0x00 после проверки загрузчика: {exc}",
                        f"Could not automatically restore IDac state back to 0x00 after bootloader check: {exc}",
                    )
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
                        tr(
                            "Авторизация WFS5 (0x3C0 KL15=1 + 31 01 02 03 + 0x01A/0x01B)",
                            "WFS5 authorization (0x3C0 KL15=1 + 31 01 02 03 + 0x01A/0x01B)",
                        ),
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
                    tr(
                        f"Условия программирования (31 01 02 03) не выполнены: {reasons}",
                        f"Programming preconditions (31 01 02 03) not met: {reasons}",
                    )
                )

            reporter.step(
                3,
                total_steps,
                tr("Вход в загрузчик (10 02), проверка SecurityAccess (27 11/12) и возврат (11 01)", "Entering bootloader (10 02), testing SecurityAccess (27 11/12) & resetting (11 01)"),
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
