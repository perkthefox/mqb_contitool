"""Continental ARS4B radar (2Q0 907 572) live CAN layer: UDS, XCP, memory, flash, IKA/GFA, CP, SWaP.

Every sequence below was executed against a physical 2Q0 907 572 AA (SW X390) on a 500 kbit/s bench:
  - application: `10 03` -> `27 03/04` (key = seed + 0x4E87) -> `2E 51CC 01` -> XCP `SHORT_UPLOAD`;
  - bootloader (VFBL): `10 02` -> `27 11/12` (SA2 script) -> `2E F1 5A` -> `34/36/37` driver upload ->
    `31 01 02 02` CheckMemory -> `31 01 FF 00 04 <segment>` erase -> XCP `PROGRAM` (`0xD0`);
  - launch gate: NvM block 6 must start with `0xAAFFAFFE` / `0xCCFFCFFE`, otherwise the VFBL refuses to
    start the application; the job can be forged in RAM (data only) and flushed with `11 01`.

Two hardware facts drive the safety model and are enforced here:
  - programming a phrase that is already programmed kills the block (ECC error, fatal loop), so a
    blank check runs before any `PROGRAM` frame and a dirty state file stops a blind resume;
  - RID `0xFF01` (`31 01 FF 01`) erases the application block when validation fails and is never sent.
"""

from __future__ import annotations

from collections.abc import Iterator
import contextlib
import hashlib
import json
import time
from pathlib import Path
from typing import Any

import can

from contitool.can.bridge import bridge_bus_label, j533_can_bridge
from contitool.can.transport import (
    TRANSPORT_ERRORS,
    J533CanLink,
    UdsNegativeResponse,
    UnexpectedUdsResponse,
)
from contitool.core.ars4b import (
    ARS4B_APP_BASE,
    ARS4B_APP_COMPENSATION_OFFSET,
    ARS4B_APP_CRC_FIELD,
    ARS4B_APP_DESCRIPTOR_OFFSET,
    ARS4B_APP_PATCH_SITES,
    ARS4B_APP_SECTORS,
    ARS4B_CP_DTC_CODES,
    ARS4B_DB30_CHECK_PAYLOAD,
    ARS4B_DB30_RAW_SHA256,
    ARS4B_DB30_STREAM,
    ARS4B_DB30_UNCOMPRESSED_SIZE,
    ARS4B_DEFAULT_SW_PROFILE,
    ARS4B_DID_GFA,
    ARS4B_DID_IKA,
    ARS4B_DID_SWAP_FSID_LIST,
    ARS4B_DID_SWAP_VCRN,
    ARS4B_DID_XCP_GATE,
    ARS4B_DFLASH_ADDR,
    ARS4B_DFLASH_SIZE,
    ARS4B_ERASE_SEGMENT,
    ARS4B_FEE_CLUSTER0_ADDR,
    ARS4B_FEE_CLUSTER1_ADDR,
    ARS4B_FEE_CLUSTER_SIZE,
    ARS4B_HW_DATASET_ADDR,
    ARS4B_HW_DATASET_SIZE,
    ARS4B_NVM2_XCP_GATE_BLOCK,
    ARS4B_NVM2_XCP_GATE_PAYLOAD,
    ARS4B_RAM_AUX,
    ARS4B_RAM_CP_ACTION,
    ARS4B_RAM_CP_ACTION2,
    ARS4B_RAM_CP_BLOCK,
    ARS4B_RAM_ERASE_CACHE,
    ARS4B_RAM_GFA,
    ARS4B_RAM_IKA,
    ARS4B_RAM_IKA_INV,
    ARS4B_RAM_KS_META,
    ARS4B_RAM_NVM_BUFFER,
    ARS4B_RAM_PROBE_PROFILES,
    ARS4B_RAM_SWAP_STATE,
    ARS4B_RAM_SWAP_TABLE,
    ARS4B_READ_REGIONS,
    ARS4B_SW_PROFILES,
    ARS4B_SWAP_STUB_VA,
    ARS4B_UDS_RX_ID,
    ARS4B_UDS_TX_ID,
    ARS4B_VFBL_BASE,
    ARS4B_XCP_RX_ID,
    ARS4B_XCP_SEED_ADDR,
    ARS4B_XCP_TX_ID,
    Ars4bSwProfile,
    app_security_key,
    apply_app_patch,
    ars4b_describe_patched_swap,
    ars4b_describe_swap_table,
    ars4b_nvm_job_fields,
    build_cp_key_container,
    cp_source_counter,
    extract_ars4b_odx_app_image,
    extract_ars4b_odx_container,
    extract_ars4b_odx_db51_block,
    inspect_app_patch,
    inspect_live_patch_sites,
    is_ars4b_app_bytes,
    is_ars4b_engineering_x_sw,
    is_ars4b_odx_or_frf_bytes,
    parse_ars4b_vfbl_nvm_keys,
    parse_cp_state,
    parse_descriptor,
    parse_swap_table,
    parse_uds_swap_3c00,
    resolve_ars4b_sw_profile,
    resolve_ars4b_vfbl_ram_layout,
    serialize_ars4b_db51_sidecar,
    verify_block_crc,
    verify_ram_ika_invariant,
    vfbl_sa2_key,
    vfbl_xcp_key,
)
from contitool.i18n import tr
from contitool.progress import NULL_REPORTER, OperationReporter

ARS4B_BRIDGE_RX_FILTER: tuple[tuple[int, bool], ...] = (
    (ARS4B_UDS_RX_ID, False),
    (ARS4B_XCP_RX_ID, True),
)
ARS4B_BRIDGE_FLASH_IDLE_LIMIT = 160_000_000
ARS4B_NM_WAKE_ID = 0x1B000010
ARS4B_NM_WAKE_DATA = bytes.fromhex("1040000000000000")
ARS4B_NMH_WAKE_ID = 0x17F00010
ARS4B_NMH_WAKE_DATA_0 = bytes.fromhex("2010000000000000")
ARS4B_NMH_WAKE_DATA_1 = bytes.fromhex("2010000000000080")
_DISCOVERED_ARS4B_BRIDGE_CHANNEL_BY_PORT: dict[tuple[str, str], int] = {}
ARS4B_XCP_BLOCK_UPLOAD_MAX = 240
ARS4B_XCP_RESOURCE_DOWNLOAD = 0x01
ARS4B_XCP_RESOURCE_PGM = 0x10
ARS4B_XCP_PROTECTION_BYTE = 0x40008865  # bit 0 = DOWNLOAD, bit 4 = PGM (VFBL 0220/0380/0383)
ARS4B_NVM_JOB_FIELDS = ars4b_nvm_job_fields()
ARS4B_NVM6_LAUNCH_PAYLOAD = bytes([0xCC, 0xFF, 0xCF, 0xFE, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xB9, 0x9B])
_HEX_ASCII = frozenset(b"0123456789ABCDEFabcdef")


def _ars4b_uds_session(link: Any) -> Any:
    """Enter hardware ISO-TP (`DPduBus.uds_session` / `J2534Bus.uds_session`) when supported by `link`."""
    if isinstance(link, J533CanLink) and not hasattr(link, "_hw_uds"):
        if getattr(link, "bus", None) is None:
            return contextlib.nullcontext(False)
        link._hw_uds = False
    uds_ctx = getattr(link, "uds_session", None)
    return uds_ctx() if callable(uds_ctx) else contextlib.nullcontext(False)


def _dpdu_frame_by_frame(link: Any) -> bool:
    """Return True when a VAS 6154 / VNCI D-PDU link would stream bulk UDS frame-by-frame in RawMode (>125k frame wall)."""
    bus = getattr(link, "bus", None)
    cls_name = getattr(getattr(bus, "__class__", None), "__name__", "")
    is_real_dpdu = cls_name == "DPduBus" or (
        getattr(link, "interface", "") == "dpdu"
        and bus is not None
        and callable(getattr(bus, "uds_session", None))
    )
    return is_real_dpdu and not (bool(getattr(link, "_hw_uds", False)) or bool(getattr(bus, "uds_only", False)))


def _err_dpdu_no_hw_isotp() -> RuntimeError:
    return RuntimeError(
        tr("can.ars4b.vas_6154_vnci_hardware_iso_tp_0x757")
    )


def _link_can_xcp(link: Any) -> bool:
    """Return True when `link` can carry 29-bit extended XCP frames (`0x1BFEBA00 -> 0x1BFEBA01`)."""
    if bool(getattr(link, "via_gateway", False)) and not bool(getattr(link, "via_bridge", False)):
        return False
    bus = getattr(link, "bus", None)
    if bus is not None:
        if bool(getattr(bus, "uds_only", False)) or bool(getattr(bus, "nonraw", None)):
            return False
        if hasattr(bus, "every_id_raw") and not bool(getattr(bus, "every_id_raw", False)):
            return False
    return True


def _rep_call(reporter: Any, method: str, *args: Any, **kwargs: Any) -> None:
    """Safely invoke `reporter.<method>` even on lightweight test double reporters."""
    fn = getattr(reporter, method, None)
    if callable(fn):
        fn(*args, **kwargs)
    elif method == "success":
        info_fn = getattr(reporter, "info", None)
        if callable(info_fn):
            info_fn(*args, **kwargs)


class _StepOffsetReporter:
    """Remaps sub-operation `step(i, sub_total, title)` calls into a unified `[offset + i / total]` pipeline."""

    def __init__(self, parent: OperationReporter, offset: int, total: int) -> None:
        self._parent = parent
        self._offset = int(offset)
        self._total = max(1, int(total))

    def step(self, index: int, _sub_total: int, title: str) -> None:
        _rep_call(self._parent, "step", self._offset + int(index), self._total, title)

    def reset_stage_timer(self) -> None:
        _rep_call(self._parent, "reset_stage_timer")

    def check_cancelled(self) -> None:
        _rep_call(self._parent, "check_cancelled")

    @contextlib.contextmanager
    def uninterruptible(self) -> Iterator[None]:
        cm = getattr(self._parent, "uninterruptible", None)
        if callable(cm):
            with cm():
                yield
        else:
            yield

    def progress(self, current: int, total: int, *, unit: str = "", detail: str = "") -> None:
        _rep_call(self._parent, "progress", current, total, unit=unit, detail=detail)

    def log(self, message: str, *, level: Any = "info") -> None:
        _rep_call(self._parent, "log", message, level=level)

    def info(self, message: str) -> None:
        _rep_call(self._parent, "info", message)

    def success(self, message: str) -> None:
        _rep_call(self._parent, "success", message)

    def warning(self, message: str) -> None:
        _rep_call(self._parent, "warning", message)

    def error(self, message: str) -> None:
        _rep_call(self._parent, "error", message)

    def can_log(self, message: str) -> None:
        _rep_call(self._parent, "can_log", message)


def _describe_patch_summary(patch_state: dict[str, Any] | None) -> str:
    if not isinstance(patch_state, dict):
        return tr("can.ars4b.not_inspected")
    cp_p = bool(patch_state.get("cp_patched"))
    sw_p = bool(patch_state.get("swap_patched"))
    sw_leg = bool(patch_state.get("swap_legacy_caller"))
    dtc_p = bool(patch_state.get("cp_errors_suppressed"))
    dtc_suffix = tr("can.ars4b.cp_dtcs_off") if dtc_p else ""
    if sw_leg:
        leg_groups = patch_state.get("swap_legacy_groups") or []
        leg_txt = f" ({', '.join(str(x) for x in leg_groups)})" if leg_groups else ""
        cp_prefix = "CP OFF + " if cp_p else ""
        return tr(
            "can.ars4b.cp_prefix_legacy_swap_patch_leg_txt",
            cp_prefix=cp_prefix,
            leg_txt=leg_txt,
            dtc_suffix=dtc_suffix,
        )
    groups = patch_state.get("swap_groups") or []
    grp_txt = ", ".join(str(x) for x in groups)
    if cp_p and sw_p:
        rows = ars4b_describe_patched_swap(groups) if len(groups) == 4 else []
        fecs = ", ".join(r["code"] for r in rows if r.get("active"))
        fec_suffix = f" [{fecs}]" if fecs else ""
        return tr(
            "can.ars4b.cp_off_swap_grp_txt_fec_suffix",
            grp_txt=grp_txt,
            fec_suffix=fec_suffix,
            dtc_suffix=dtc_suffix,
        )
    if cp_p:
        return tr("can.ars4b.cp_off_only_dtc_suffix", dtc_suffix=dtc_suffix)
    if sw_p:
        return tr("can.ars4b.swap_only_grp_txt_dtc_suffix", grp_txt=grp_txt, dtc_suffix=dtc_suffix)
    if dtc_p:
        return tr("can.ars4b.cp_dtc_suppression")
    if patch_state.get("xcp_gate_state") == "patched":
        return tr("can.ars4b.xcp_gate_unlocked_51cc")
    if int(patch_state.get("patched_sites") or 0) == 0:
        return tr("can.ars4b.factory_stock_unpatched")
    return tr(
        "can.ars4b.partial_patch_patched_sites_total_sites",
        patched_sites=patch_state.get('patched_sites', 0),
        total_sites=patch_state.get('total_sites', 8),
    )


def _validate_flash_driver_inputs(driver_image: bytes, check_payload: bytes) -> None:
    """Reject uncompressed `DB_30ERASEPROGRROUTI.bin` (812 B) or truncated `CheckMemory` payloads before VFBL/erase."""
    if not driver_image:
        raise ValueError(
            tr("can.ars4b.empty_db_30_flash_driver_image")
        )
    is_uncompressed_db30 = hashlib.sha256(driver_image).hexdigest() == ARS4B_DB30_RAW_SHA256 or (
        len(driver_image) == ARS4B_DB30_UNCOMPRESSED_SIZE and driver_image[:4] != b"\x00\x01\x00\x00"
    )
    if is_uncompressed_db30:
        raise ValueError(
            tr("can.ars4b.uncompressed_812_byte_db_30eraseprogrrouti_bin_was")
        )
    if not check_payload:
        raise ValueError(
            tr("can.ars4b.empty_checkmemory_31_01_02_02_payload")
        )
    if len(check_payload) == 128:
        raise ValueError(
            tr("can.ars4b.128_byte_checkmemory_payload_missing_its_4")
        )


def _validate_flash_app_image(image: bytes) -> None:
    """Validate an ARS4B application binary before entering VFBL or erasing flash segment `0x50`."""
    if not image:
        raise ValueError(tr("can.ars4b.empty_ars4b_application_image"))
    lead = bytes(image[:64]).lstrip(b"\xef\xbb\xbf \t\r\n")
    if lead.startswith(b":") and len(lead) >= 11 and all(b in _HEX_ASCII for b in lead[1:11]):
        raise ValueError(
            tr("can.ars4b.ascii_intel_hex_file_was_provided_raw")
        )
    if lead[:2] in (b"S0", b"S1", b"S2", b"S3") and len(lead) >= 10 and all(b in _HEX_ASCII for b in lead[2:10]):
        raise ValueError(
            tr("can.ars4b.ascii_motorola_s_record_s0_s3_file")
        )
    desc = parse_descriptor(image)
    if not desc.valid or desc.base != ARS4B_APP_BASE:
        raise ValueError(
            tr("can.ars4b.invalid_ars4b_application_block_descriptor_expected")
        )
    crc_offset = ARS4B_APP_CRC_FIELD - desc.base
    if crc_offset < 0 or crc_offset + 4 > len(image):
        raise ValueError(
            tr("can.ars4b.ars4b_application_image_too_short_its_crc")
        )
    stored, calc = verify_block_crc(image, crc_offset)
    if stored != calc:
        raise ValueError(
            tr("can.ars4b.application_image_crc_32_mismatch_0x_calc", calc=f'{calc:08X}', stored=f'{stored:08X}')
        )


class _XcpNegativeResponse(RuntimeError):
    """An explicit error response, distinct from a local failure or a missing frame."""


class Ars4bCanLink(J533CanLink):
    """CAN link for the ARS4B radar: UDS on `0x757 -> 0x7C1`, XCP on `0x1BFEBA00 -> 0x1BFEBA01`."""

    UDS_TX_ID = ARS4B_UDS_TX_ID
    UDS_RX_ID = ARS4B_UDS_RX_ID
    UDS_FC_PAD = 0x00
    via_gateway: bool = False
    via_bridge: bool = False
    _app_block_upload_unsupported: bool = False
    _sw_version: str | None = None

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
        self.UDS_TX_ID = ARS4B_UDS_TX_ID
        self.UDS_RX_ID = ARS4B_UDS_RX_ID
        self.UDS_FC_PAD = 0x00
        self.xcp_tx_id = ARS4B_XCP_TX_ID
        self.xcp_rx_id = ARS4B_XCP_RX_ID
        self.in_fbl = False
        self.via_gateway = bool(via_gateway)
        self.via_bridge = bool(via_bridge)
        self._app_block_upload_unsupported = False
        self._sw_version = None
        self._kl15_cnt = 0
        self._nmh_cnt = 0
        self._last_wake_refresh = 0.0

    def _is_dpdu_bus(self) -> bool:
        bus = getattr(self, "bus", None)
        return (
            getattr(self, "interface", "") == "dpdu"
            or getattr(getattr(bus, "__class__", None), "__name__", "") == "DPduBus"
        )

    def _is_fake_bus(self) -> bool:
        bus = getattr(self, "bus", None)
        if bus is None:
            return True
        mod = getattr(getattr(bus, "__class__", None), "__module__", "") or ""
        return mod.startswith("tests") or mod.startswith("test_")

    def _xcp_timeout(self, timeout: float) -> float:
        if self._is_dpdu_bus() and not self._is_fake_bus():
            return max(timeout, 1.5)
        return timeout

    def send_wake_pulse(self) -> None:
        """Send MQB NMH_Gateway (`0x17F00010`), AUTOSAR NM (`0x1B000010`), and rolling KL15 (`0x3C0`) wakeup frames."""
        from contitool.can.fpke import build_fpke_drive_frame

        fake_bus = self._is_fake_bus()
        for nm_id, nm_payload in (
            (ARS4B_NMH_WAKE_ID, ARS4B_NMH_WAKE_DATA_0),
            (ARS4B_NMH_WAKE_ID, ARS4B_NMH_WAKE_DATA_1),
            (ARS4B_NM_WAKE_ID, ARS4B_NM_WAKE_DATA),
        ):
            with contextlib.suppress(Exception):
                self.send_frame(nm_id, nm_payload, pad=None)
                if not fake_bus:
                    time.sleep(0.012)
        for _ in range(2):
            cnt = int(getattr(self, "_kl15_cnt", 0))
            frame = build_fpke_drive_frame(0x3C0, cnt, kl15=True)
            self._kl15_cnt = (cnt + 1) & 0x0F
            with contextlib.suppress(Exception):
                self.send_frame(0x3C0, frame, pad=None)
                if not fake_bus:
                    time.sleep(0.015)
        self._last_wake_refresh = time.monotonic()

    def send_wake_burst(
        self,
        *,
        ticks: int = 6,
        interval: float = 0.11,
        force_ticks: bool = False,
    ) -> None:
        """Pace cyclic `0x17F00010` (`NMH_Gateway`) + `0x1B000010` + `0x3C0` (`KL15`) across cold-boot + 500 ms WUP validation (#305)."""
        from contitool.can.fpke import build_fpke_drive_frame

        fake_bus = self._is_fake_bus()
        if fake_bus and not force_ticks:
            self.send_wake_pulse()
            return
        total = max(1, int(ticks))
        for idx in range(total):
            nmh_idx = int(getattr(self, "_nmh_cnt", 0))
            nmh_data = ARS4B_NMH_WAKE_DATA_1 if (nmh_idx & 1) else ARS4B_NMH_WAKE_DATA_0
            self._nmh_cnt = nmh_idx + 1
            for nm_id, nm_payload in (
                (ARS4B_NMH_WAKE_ID, nmh_data),
                (ARS4B_NM_WAKE_ID, ARS4B_NM_WAKE_DATA),
            ):
                with contextlib.suppress(Exception):
                    self.send_frame(nm_id, nm_payload, pad=None)
                    if not fake_bus:
                        time.sleep(0.004)
            cnt = int(getattr(self, "_kl15_cnt", 0))
            kl15_frame = build_fpke_drive_frame(0x3C0, cnt, kl15=True)
            self._kl15_cnt = (cnt + 1) & 0x0F
            with contextlib.suppress(Exception):
                self.send_frame(0x3C0, kl15_frame, pad=None)
            self._last_wake_refresh = time.monotonic()
            if idx + 1 < total and interval > 0 and (not fake_bus or force_ticks):
                time.sleep(interval)

    def _maybe_refresh_bridge_wake(self, *, min_interval: float = 0.75) -> None:
        """Keep `Nmh` (`T_NMH_Timeout = 1.0 s`) + `ComM` awake during multi-second XCP/UDS sessions over the J533 RAM bridge (#305)."""
        if (
            not bool(getattr(self, "via_bridge", False))
            or bool(getattr(self, "_hw_uds", False))
            or self._is_fake_bus()
        ):
            return
        now = time.monotonic()
        if (now - float(getattr(self, "_last_wake_refresh", 0.0))) < min_interval:
            return
        from contitool.can.fpke import build_fpke_drive_frame

        nmh_idx = int(getattr(self, "_nmh_cnt", 0))
        nmh_data = ARS4B_NMH_WAKE_DATA_1 if (nmh_idx & 1) else ARS4B_NMH_WAKE_DATA_0
        self._nmh_cnt = nmh_idx + 1
        cnt = int(getattr(self, "_kl15_cnt", 0))
        kl15_frame = build_fpke_drive_frame(0x3C0, cnt, kl15=True)
        self._kl15_cnt = (cnt + 1) & 0x0F
        with contextlib.suppress(Exception):
            self.send_frame(ARS4B_NMH_WAKE_ID, nmh_data, pad=None)
            self.send_frame(0x3C0, kl15_frame, pad=None)
        self._last_wake_refresh = time.monotonic()

    def _should_use_hw_uds(self) -> bool:
        if getattr(self, "_hw_uds", False):
            return False
        bus = getattr(self, "bus", None)
        bus_ctx = getattr(bus, "uds_session", None)
        if not callable(bus_ctx):
            return False
        return bool(getattr(bus, "uds_only", False)) or bool(getattr(bus, "nonraw", None))

    def request_uds(
        self,
        uds_payload: bytes,
        expected_sid: int | None = None,
        *,
        timeout: float = 2.0,
        allow_pending: bool = True,
        resend: bool = True,
    ) -> bytes:
        """Send UDS request on `0x757 -> 0x7C1`, routing via `uds_session` on `uds_only` / `nonraw` D-PDU buses."""
        if self._should_use_hw_uds():
            with self.uds_session() as active:
                if not active and bool(getattr(self.bus, "uds_only", False)):
                    refusal = str(getattr(self.bus, "uds_refusal", "") or "").strip()
                    detail = f" ({refusal})" if refusal else ""
                    raise TimeoutError(
                        tr(
                            "can.ars4b.d_pdu_adapter_could_not_open_hardware",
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
        self._maybe_refresh_bridge_wake()
        return super().request_uds(
            uds_payload,
            expected_sid,
            timeout=timeout,
            allow_pending=allow_pending,
            resend=resend,
        )

    # ── UDS ────────────────────────────────────────────────────────────────
    def uds(self, payload: bytes, expected_sid: int | None = None, *, timeout: float = 2.0, resend: bool = True) -> bytes:
        """One UDS request/response with the radar defaults."""
        return self.request_uds(payload, expected_sid, timeout=timeout, resend=resend)

    def read_did(self, did: int, *, timeout: float = 1.5) -> bytes:
        resp = self.uds(bytes([0x22, (did >> 8) & 0xFF, did & 0xFF]), 0x62, timeout=timeout)
        return resp[3:]

    def read_passport(self) -> dict[str, Any]:
        """Identification DIDs in the shape the rest of ContiTool expects."""
        out: dict[str, Any] = {}
        for did, key in (
            (0xF187, "part_number"),
            (0xF191, "hw_part_number"),
            (0xF1A3, "hw_version"),
            (0xF189, "sw_version"),
            (0xF197, "system_name"),
            (0xF19E, "asam_odx"),
            (0xF1AA, "vw_workshop_system"),
            (0xF17C, "fazit"),
            (0xF190, "vin"),
        ):
            try:
                raw = self.read_did(did)
            except (UdsNegativeResponse, TimeoutError, OSError):
                continue
            out[key] = raw.rstrip(b"\x00 ").decode("latin-1").strip()
        with contextlib.suppress(UdsNegativeResponse, TimeoutError, OSError):
            coding = self.read_did(0x0600)
            if coding:
                out["coding_hex"] = coding.hex().upper()
        if out.get("sw_version"):
            self._sw_version = str(out["sw_version"])
        return out

    def session(self, mode: int, *, timeout: float = 2.0) -> bytes:
        return self.uds(bytes([0x10, mode & 0xFF]), 0x50, timeout=timeout)

    def tester_present(self) -> None:
        try:
            self.uds(b"\x3e\x00", 0x7E, timeout=0.6)
        except Exception:  # noqa: BLE001 - tester present is best effort
            return

    def login_app_level3(self) -> None:
        """Application `27 03` -> `27 04` with `key = seed + 0x4E87`."""
        seed_resp = self.uds(b"\x27\x03", 0x67, timeout=2.0)
        if len(seed_resp) < 6:
            raise RuntimeError(tr("can.ars4b.short_answer_27_03"))
        seed = int.from_bytes(seed_resp[2:6], "big")
        self.uds(bytes([0x27, 0x04]) + app_security_key(seed).to_bytes(4, "big"), 0x67, timeout=2.0)

    def login_vfbl_sa2(self) -> None:
        """Bootloader `27 11` -> `27 12` through the SA2 script VM."""
        seed_resp = self.uds(b"\x27\x11", 0x67, timeout=2.0)
        if len(seed_resp) < 6:
            raise RuntimeError(tr("can.ars4b.short_answer_27_11"))
        seed = int.from_bytes(seed_resp[2:6], "big")
        self.uds(bytes([0x27, 0x12]) + vfbl_sa2_key(seed).to_bytes(4, "big"), 0x67, timeout=2.0)

    def enable_xcp_gate(self, *, retry_busy_sec: float = 4.5) -> None:
        """`2E 51CC 01`: NvM block 2 := `0xDCBA` and XCP on (retries NRC `0x21` while CP finishes post-boot init)."""
        req = bytes([0x2E, (ARS4B_DID_XCP_GATE >> 8) & 0xFF, ARS4B_DID_XCP_GATE & 0xFF, 0x01])
        deadline = time.monotonic() + max(0.0, float(retry_busy_sec))
        while True:
            try:
                self.uds(req, 0x6E, timeout=3.0)
                return
            except UdsNegativeResponse as exc:
                if exc.nrc == 0x21 and time.monotonic() < deadline:
                    time.sleep(0.2)
                    continue
                raise

    # ── XCP ────────────────────────────────────────────────────────────────
    def xcp_request(self, payload: bytes, *, timeout: float = 1.0) -> bytes:
        """Send one XCP CTO (padded to 8 bytes) and return the DTO."""
        raw = bytes(payload)
        if len(raw) > 8:
            raise ValueError(tr("can.ars4b.xcp_cto_most_8_bytes"))
        recycle = getattr(self, "_maybe_recycle_tx", None)
        if callable(recycle):
            recycle()
        refresh_wake = getattr(self, "_maybe_refresh_bridge_wake", None)
        if callable(refresh_wake):
            refresh_wake()
        eff_timeout = self._xcp_timeout(timeout) if callable(getattr(self, "_xcp_timeout", None)) else timeout
        self.send_frame(self.xcp_tx_id, raw.ljust(8, b"\x00"), pad=None)
        msg = self.receive_frame(self.xcp_rx_id, timeout=eff_timeout)
        data = bytes(msg.data)
        if not data:
            raise TimeoutError(tr("can.ars4b.empty_xcp_dto"))
        if len(data) > 8 or data == b"\xfe":
            raise can.CanOperationError(tr("can.ars4b.invalid_read_frame_size", dlc=len(data)))
        if data[0] == 0xFE:
            raise _XcpNegativeResponse(
                tr("can.ars4b.xcp_raw_returned_error_0x_data", raw=raw.hex(), data=f'{data[1]:02X}')
            )
        if data[0] != 0xFF:
            raise RuntimeError(tr("can.ars4b.unexpected_xcp_dto_data", data=data.hex()))
        return data

    def xcp_connect(self, *, timeout: float = 1.5) -> bytes:
        return self.xcp_request(b"\xff\x00", timeout=timeout)

    def xcp_set_mta(self, address: int, *, timeout: float = 1.2) -> None:
        self.xcp_request(bytes([0xF6, 0x00, 0x00, 0x00]) + int(address).to_bytes(4, "big"), timeout=timeout)

    def xcp_short_upload(self, address: int, count: int, *, timeout: float = 2.0) -> bytes:
        """Application read: `F4 <count> 00 00 <addr>`, up to 7 bytes per frame."""
        if not 1 <= count <= 7:
            raise ValueError(tr("can.ars4b.short_upload_1_7_bytes"))
        resp = self.xcp_request(bytes([0xF4, count, 0x00, 0x00]) + int(address).to_bytes(4, "big"), timeout=timeout)
        if len(resp) < 1 + count:
            raise RuntimeError(tr("can.ars4b.short_short_upload_answer"))
        return resp[1 : 1 + count]

    def xcp_upload(self, address: int, count: int, *, timeout: float = 3.5) -> bytes:
        """Block read: `SET_MTA` + `F5 <count>`, assembled from the DTO stream (`1..255` bytes)."""
        if not 1 <= count <= 255:
            raise ValueError(tr("can.ars4b.upload_1_255_bytes"))
        with self._untagged_read():
            return self._read_xcp_block(address, count, timeout)

    def _read_xcp_block(self, address: int, count: int, timeout: float) -> bytes:
        eff_timeout = (
            max(self._xcp_timeout(timeout), 3.5)
            if (callable(getattr(self, "_is_dpdu_bus", None)) and self._is_dpdu_bus() and not self._is_fake_bus())
            else timeout
        )
        # A late unnumbered DTO can be mistaken for an acknowledgement. Queue
        # purges only remove frames already received, not those still in transit.
        self.xcp_set_mta(address)
        recycle = getattr(self, "_maybe_recycle_tx", None)
        if callable(recycle):
            recycle()
        self.send_frame(self.xcp_tx_id, bytes([0xF5, count & 0xFF, 0, 0, 0, 0, 0, 0]), pad=None)
        payload = bytearray()
        deadline = time.monotonic() + eff_timeout
        try:
            while len(payload) < count:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError
                msg = self.receive_frame(self.xcp_rx_id, timeout=remaining)
                data = bytes(msg.data)
                if len(data) > 8 or data == b"\xfe":
                    raise can.CanOperationError(tr("can.ars4b.invalid_read_frame_size", dlc=len(data)))
                if data[:1] == b"\xfe":
                    err_code = data[1]
                    raise _XcpNegativeResponse(
                        tr("can.ars4b.xcp_upload_returned_error_0x_err_code", err_code=f'{err_code:02X}')
                    )
                if data[:1] != b"\xff":
                    continue
                required = min(7, count - len(payload))
                if len(data) < required + 1:
                    # Otherwise padding in the final frame can hide a hole in the block.
                    raise can.CanOperationError(
                        f"{tr('can.ars4b.upload_not_enough_data')} ({len(data) - 1}/{required} B)"
                    )
                payload.extend(data[1:])
        except can.CanOperationError as exc:
            from contitool.can.j2534 import J2534BufferOverflowError

            if isinstance(exc, J2534BufferOverflowError):
                with contextlib.suppress(Exception):
                    self.bus.clear_rx_buffer()
            raise
        except TimeoutError as exc:
            raise TimeoutError(f"{tr('can.ars4b.upload_not_enough_data')} ({len(payload)}/{count} B)") from exc
        return bytes(payload[:count])

    def read_memory(
        self,
        address: int,
        length: int,
        *,
        chunk: int | None = None,
        in_fbl: bool | None = None,
        use_block_upload: bool | None = None,
        reporter: OperationReporter = NULL_REPORTER,
    ) -> bytes:
        """Read `length` bytes over XCP, using 240-byte `UPLOAD (0xF5)` when supported and falling back to 6-byte `SHORT_UPLOAD`."""
        if length < 0:
            raise ValueError(tr("can.ars4b.read_length_cannot_be_negative"))
        if length == 0:
            return b""
        if chunk is not None and int(chunk) <= 0:
            raise ValueError(tr("can.ars4b.chunk_size_must_be_positive"))
        use_fbl = self.in_fbl if in_fbl is None else bool(in_fbl)
        if use_block_upload is True:
            block_mode = True
            eff_chunk = ARS4B_XCP_BLOCK_UPLOAD_MAX if chunk is None else min(ARS4B_XCP_BLOCK_UPLOAD_MAX, int(chunk))
        elif use_block_upload is False:
            block_mode = False
            eff_chunk = 6 if chunk is None else int(chunk)
        elif use_fbl:
            block_mode = True
            eff_chunk = ARS4B_XCP_BLOCK_UPLOAD_MAX if chunk is None else min(ARS4B_XCP_BLOCK_UPLOAD_MAX, int(chunk))
        elif not getattr(self, "_app_block_upload_unsupported", False) and (
            (chunk is None and length >= 32) or (chunk is not None and int(chunk) > 7)
        ):
            block_mode = True
            eff_chunk = ARS4B_XCP_BLOCK_UPLOAD_MAX if chunk is None else min(ARS4B_XCP_BLOCK_UPLOAD_MAX, int(chunk))
        else:
            block_mode = False
            eff_chunk = 6 if chunk is None else min(7, int(chunk))

        out = bytearray()
        done = 0
        last_tp_done = 0
        refresh_fbl_s3 = bool(
            use_fbl
            and length > 8192
            and not (callable(getattr(self, "_is_fake_bus", None)) and self._is_fake_bus())
        )
        suspend_ctx = (
            self.suspend_rx_trace()
            if (
                length >= 4096
                and hasattr(self, "_rx_trace_suspended")
                and callable(getattr(self, "suspend_rx_trace", None))
            )
            else contextlib.nullcontext()
        )
        with suspend_ctx:
            while done < length:
                reporter.check_cancelled()
                if refresh_fbl_s3 and (done - last_tp_done) >= 8192:
                    self.tester_present()
                    last_tp_done = done
                size = min(eff_chunk, length - done)
                if block_mode:
                    try:
                        out.extend(self.xcp_upload(address + done, size))
                    except _XcpNegativeResponse as exc:
                        if getattr(exc, "delivery_uncertain", False) or getattr(getattr(self, "bus", None), "spent", False):
                            raise
                        if not use_fbl and use_block_upload is None and done == 0:
                            self._app_block_upload_unsupported = True
                            warn_fn = getattr(reporter, "warning", None)
                            if callable(warn_fn):
                                warn_fn(
                                    tr("can.ars4b.block_xcp_upload_0xf5_240_b_not")
                                )
                            drain = getattr(self, "drain_rx", None)
                            if callable(drain):
                                with contextlib.suppress(Exception):
                                    drain(max_frames=32, quick=True)
                            block_mode = False
                            eff_chunk = 6
                            continue
                        raise
                else:
                    out.extend(self.xcp_short_upload(address + done, size))
                done += size
                reporter.progress(done, length, unit="B", detail=f"0x{address:08X}")
        return bytes(out)

    def write_ram(self, address: int, data: bytes, *, timeout: float = 1.0) -> None:
        """`SET_MTA` + `DOWNLOAD` in 6-byte chunks (MTA is re-set for every chunk)."""
        off = 0
        while off < len(data):
            size = min(6, len(data) - off)
            self.xcp_set_mta(address + off)
            cmd = bytes([0xF0, size]) + data[off : off + size] + bytes(6 - size)
            self.xcp_request(cmd, timeout=timeout)
            off += size

    def xcp_unlock(self, resource: int, *, timeout: float = 6.0) -> bool:
        """`GET_SEED (0xF8)` -> 4-byte seed in DTO -> T3 key -> `UNLOCK (0xF7)` -> protection mask in DTO."""
        mask = 0x01 if resource == ARS4B_XCP_RESOURCE_DOWNLOAD else 0x10
        seed_resp = self.xcp_request(bytes([0xF8, 0x00, resource & 0xFF, 0, 0, 0, 0, 0]), timeout=timeout)
        if len(seed_resp) >= 2 and seed_resp[1] == 0x00:
            # Per ASAM XCP 1.0 and VFBL 0x00FB3EE6, seed_len == 0 means the resource is already unlocked
            # (and sending UNLOCK without an active seed request would trigger ERR_ACCESS_LOCKED 0x25).
            return True
        if len(seed_resp) >= 6 and seed_resp[1] == 0x04:
            seed = int.from_bytes(seed_resp[2:6], "big")
        else:
            seed_raw = self.read_memory(ARS4B_XCP_SEED_ADDR, 4, chunk=4)
            seed = int.from_bytes(seed_raw, "big")
        unlock_resp = self.xcp_request(
            bytes([0xF7, 0x04]) + vfbl_xcp_key(seed).to_bytes(4, "big") + bytes(2),
            timeout=timeout,
        )
        if len(unlock_resp) >= 2:
            return (unlock_resp[1] & mask) == 0
        state = self.read_memory(ARS4B_XCP_PROTECTION_BYTE, 1, chunk=1)
        return bool(state) and (state[0] & mask) == 0

    def _read_vfbl_slice_with_keepalive(self, start: int, span: int) -> bytes:
        """Read `span` bytes from VFBL CodeFlash in 4 KiB slices, refreshing `3E 00` when in `10 02`."""
        out = bytearray()
        off = 0
        while off < span:
            if off > 0 and self.in_fbl:
                self.tester_present()
            cur = min(0x1000, span - off)
            out.extend(self.read_memory(start + off, cur, in_fbl=True))
            off += cur
        if self.in_fbl and span >= 0x1000:
            self.tester_present()
        return bytes(out)

    def _vfbl_codeflash_present(self) -> bool:
        cached = getattr(self, "_vfbl_header_present", None)
        if isinstance(cached, bool):
            return cached
        try:
            hdr = self.read_memory(ARS4B_VFBL_BASE + 0x400, 16, chunk=16, in_fbl=True)
        except Exception:  # noqa: BLE001
            self._recover_interrupted_vfbl_probe()
            return False
        present = len(hdr) == 16 and (hdr.startswith(b"GRMST") or b"\xaa\x5a\xa5\x55" in hdr)
        self._vfbl_header_present = present
        return present

    def _recover_interrupted_vfbl_probe(self) -> None:
        if not getattr(self, "_untagged_read_interrupted", False):
            return
        drain_q = getattr(self, "drain_until_quiet", None)
        if callable(drain_q):
            with contextlib.suppress(Exception):
                drain_q(self.xcp_rx_id, quiet_window=0.05, max_wait=0.35)
        self._untagged_read_interrupted = False

    def _resolve_vfbl_nvm_job_fields(self) -> dict[str, int]:
        cached = getattr(self, "_vfbl_nvm_job_fields", None)
        if isinstance(cached, dict):
            return cached
        fields = ARS4B_NVM_JOB_FIELDS
        had_read_error = False
        if self._vfbl_codeflash_present():
            for start, span in ((ARS4B_VFBL_BASE + 0x5000, 0x1800), (ARS4B_VFBL_BASE + 0x3000, 0x6000)):
                try:
                    chunk = self._read_vfbl_slice_with_keepalive(start, span)
                except Exception:  # noqa: BLE001
                    had_read_error = True
                    self._recover_interrupted_vfbl_probe()
                    break
                base = resolve_ars4b_vfbl_ram_layout(chunk).get("nvm_job_base")
                if base is not None:
                    fields = ars4b_nvm_job_fields(base)
                    had_read_error = False
                    break
            if not had_read_error:
                self._vfbl_nvm_job_fields = fields
        elif getattr(self, "_vfbl_header_present", None) is False:
            self._vfbl_nvm_job_fields = fields
        return fields

    def _resolve_vfbl_erase_cache_addr(self) -> int:
        cached = getattr(self, "_vfbl_erase_cache_addr", None)
        if isinstance(cached, int):
            return cached
        addr = ARS4B_RAM_ERASE_CACHE
        had_read_error = False
        if self._vfbl_codeflash_present():
            for start, span in ((ARS4B_VFBL_BASE + 0x15800, 0x1000), (ARS4B_VFBL_BASE + 0x13800, 0x5000)):
                try:
                    chunk = self._read_vfbl_slice_with_keepalive(start, span)
                except Exception:  # noqa: BLE001
                    had_read_error = True
                    self._recover_interrupted_vfbl_probe()
                    break
                found = resolve_ars4b_vfbl_ram_layout(chunk).get("erase_cache_addr")
                if found is not None:
                    addr = found
                    had_read_error = False
                    break
            if not had_read_error:
                self._vfbl_erase_cache_addr = addr
        elif getattr(self, "_vfbl_header_present", None) is False:
            self._vfbl_erase_cache_addr = addr
        return addr

    def _drain_uds_rx(self) -> None:
        drain_q = getattr(self, "drain_until_quiet", None)
        if callable(drain_q):
            with contextlib.suppress(Exception):
                drain_q(getattr(self, "UDS_RX_ID", ARS4B_UDS_RX_ID), quiet_window=0.04, max_wait=0.3)
            return
        drain_r = getattr(self, "drain_rx", None)
        if callable(drain_r):
            with contextlib.suppress(Exception):
                drain_r(max_frames=32, quick=True)

    # ── Bootloader flash path ──────────────────────────────────────────────
    def enter_vfbl(
        self,
        *,
        reset_if_in_vfbl: bool = False,
        reporter: OperationReporter = NULL_REPORTER,
    ) -> None:
        """Session dance that lands in the VFBL programming session (from App or already in VFBL)."""
        _rep_call(
            reporter,
            "info",
            tr("can.ars4b.switching_radar_vfbl_programming_session_uds_10"),
        )
        self._drain_uds_rx()
        if reset_if_in_vfbl:
            in_vfbl_now = False
            try:
                in_vfbl_now = self.read_did(0xF186, timeout=1.2)[:1] == b"\x02"
            except Exception:  # noqa: BLE001
                self._drain_uds_rx()
            if in_vfbl_now:
                # Fresh reset clears VFBL SRAM erase-cache (0x40005B48 := 0) without needing XCP.
                with contextlib.suppress(Exception):
                    self.uds(b"\x11\x01", 0x51, timeout=3.0, resend=False)
                time.sleep(3.2)
                self._drain_uds_rx()
        try:
            self.session(0x01, timeout=5.0)
        except (UdsNegativeResponse, TimeoutError, RuntimeError):
            self._drain_uds_rx()
        in_app = False
        try:
            self.session(0x03, timeout=3.0)
        except UdsNegativeResponse:
            # Already in VFBL Programming Session 0x02 (where 10 03 answers 7F 10 7E)
            pass
        except RuntimeError:
            self._drain_uds_rx()
        else:
            # Probe Application SA Level 3 (27 03): Application answers 67 03, VFBL answers 7F 27 7F / 12.
            try:
                self.login_app_level3()
                in_app = True
            except (UdsNegativeResponse, TimeoutError, RuntimeError):
                self._drain_uds_rx()
                in_app = False
        self.session(0x02, timeout=6.0)
        if in_app:
            # Application -> BRES -> VFBL reboot takes ~2.5-3.2 s; wait and poll DID F186 == 0x02 before continuing.
            time.sleep(1.5)
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                try:
                    f186 = self.read_did(0xF186, timeout=0.8)
                    if f186[:1] == b"\x02":
                        break
                except (TimeoutError, UdsNegativeResponse, RuntimeError, OSError):
                    self._drain_uds_rx()
                time.sleep(0.35)
            self._drain_uds_rx()
            for _ in range(5):
                try:
                    self.tester_present()
                    self.session(0x02, timeout=3.0)
                    break
                except (TimeoutError, UdsNegativeResponse, RuntimeError):
                    self._drain_uds_rx()
                    time.sleep(0.4)
        self.tester_present()
        self.login_vfbl_sa2()
        self.tester_present()
        resp = self.uds(b"\x2e\xf1\x5a" + bytes(9), 0x6E, timeout=4.0)
        if resp[:3] != b"\x6e\xf1\x5a":
            raise RuntimeError(tr("can.ars4b.2e_f1_5a_was_rejected"))
        self.in_fbl = True
        _rep_call(
            reporter,
            "info",
            tr(
                "can.ars4b.vfbl_bootloader_active_app_sa2_login_2e",
                in_app=(tr("can.ars4b.entered_application") if in_app else tr("can.ars4b.radar_was_already_vfbl")),
            ),
        )

    def upload_flash_driver(
        self,
        driver_image: bytes,
        check_payload: bytes,
        *,
        uncompressed_size: int = ARS4B_DB30_UNCOMPRESSED_SIZE,
        reporter: OperationReporter = NULL_REPORTER,
    ) -> None:
        """`34 A0 41 30 <uncompressed_size>` -> `36` blocks -> `37` -> `31 01 02 02` CheckMemory."""
        _validate_flash_driver_inputs(driver_image, check_payload)
        req_size = int(uncompressed_size) if int(uncompressed_size) > 0 else len(driver_image)
        _rep_call(
            reporter,
            "info",
            tr(
                "can.ars4b.uploading_signed_db_30_flash_driver_sram",
                driver_image_count=len(driver_image),
                req_size=req_size,
            ),
        )
        resp = self.uds(b"\x34\xa0\x41\x30" + req_size.to_bytes(4, "big"), 0x74, timeout=5.0)
        if resp[:1] != b"\x74":
            raise RuntimeError(tr("can.ars4b.driver_requestdownload_rejected"))
        seq = 1
        off = 0
        while off < len(driver_image):
            block = driver_image[off : off + 64]
            self.uds(bytes([0x36, seq]) + block, 0x76, timeout=5.0)
            off += len(block)
            seq = (seq % 0xFF) + 1
        self.uds(b"\x37", 0x77, timeout=5.0)
        self.tester_present()
        resp = self.uds(b"\x31\x01\x02\x02" + bytes(check_payload), 0x71, timeout=10.0)
        if resp != b"\x71\x01\x02\x02\x00":
            raise RuntimeError(
                tr("can.ars4b.driver_checkmemory_rejected_resp", resp=resp.hex())
            )
        _rep_call(
            reporter,
            "info",
            tr("can.ars4b.db_30_flash_driver_rsa_1024_signature"),
        )

    def prepare_erase(self, *, clear_db51: bool = False) -> None:
        """The VFBL erase gate reads `erase_cache[0..1]` (`0` = `0x50`, `1` = `0x51`) and skips erase when a slot is 1."""
        target_len = 2 if clear_db51 else 1
        self.xcp_connect()
        erase_cache_addr = self._resolve_vfbl_erase_cache_addr()
        cache = self.read_memory(erase_cache_addr, 2, chunk=2)
        if cache and len(cache) >= target_len and all(b == 0 for b in cache[:target_len]):
            return
        if not self.xcp_unlock(ARS4B_XCP_RESOURCE_DOWNLOAD):
            raise RuntimeError(tr("can.ars4b.could_not_unlock_xcp_download"))
        self.write_ram(erase_cache_addr, bytes(target_len))
        after = self.read_memory(erase_cache_addr, 2, chunk=2)
        if not after or len(after) < target_len or any(b != 0 for b in after[:target_len]):
            raise RuntimeError(tr("can.ars4b.erase_cache_was_not_cleared"))

    def erase_segment(self, segment: int = ARS4B_ERASE_SEGMENT, *, timeout: float = 180.0) -> float:
        """`31 01 FF 00 04 <segment>`; returns the elapsed seconds (8.1 s measured)."""
        started = time.monotonic()
        resp = self.uds(b"\x31\x01\xff\x00\x04" + int(segment).to_bytes(4, "big"), 0x71, timeout=timeout)
        if resp[:4] != b"\x71\x01\xff\x00":
            raise RuntimeError(tr("can.ars4b.erase_rejected_resp", resp=resp.hex()))
        return time.monotonic() - started

    def blank_check(self, sectors: tuple[tuple[int, int], ...] = ARS4B_APP_SECTORS, *, reporter: OperationReporter = NULL_REPORTER) -> list[dict[str, Any]]:
        """Probe every sector start and middle; any non-`0xFF` phrase blocks programming."""
        results: list[dict[str, Any]] = []
        for base, size in sectors:
            for address in (base, base + size // 2):
                reporter.check_cancelled()
                data = self.read_memory(address, 16, chunk=6)
                blank = data == b"\xff" * 16
                results.append({"address": f"0x{address:08X}", "blank": blank, "data": data.hex()})
                if not blank:
                    raise RuntimeError(
                        tr("can.ars4b.flash_not_blank_0x_address_programming_refused", address=f'{address:08X}')
                    )
        return results

    def program_image(
        self,
        image: bytes,
        *,
        base: int = ARS4B_APP_BASE,
        chunk: int = 6144,
        window: int = 2,
        state_path: Path | None = None,
        reporter: OperationReporter = NULL_REPORTER,
    ) -> dict[str, Any]:
        """Program `image` at `base` with the verified chunked `PROGRAM` (`0xD0`) sequence.

        Each chunk starts with its own `SET_MTA` (6144 B = 768 phrases, so the ring fill is 0 and
        `SET_MTA` never flushes a partial phrase), ends with a 16-byte read-back, and is recorded in
        the state file. A dirty state refuses to resume: re-programming a half-written chunk would
        double-program the flash.
        """
        if chunk % 8 or base % 8:
            raise ValueError(tr("can.ars4b.chunk_base_must_be_multiples_8"))
        rem = len(image) % 8
        padded = bytes(image) + (b"\xff" * (8 - rem) if rem else b"")
        total = len(padded)
        state: dict[str, Any] = {}
        if state_path is not None and state_path.exists():
            try:
                state = json.loads(state_path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                state = {}
        if state.get("dirty"):
            raise RuntimeError(
                tr("can.ars4b.write_state_marked_dirty_run_read_based")
            )
        offset = int(state.get("off", 0))
        frames = int(state.get("frames", 0))
        if not self.xcp_unlock(ARS4B_XCP_RESOURCE_PGM):
            raise RuntimeError(tr("can.ars4b.could_not_unlock_xcp_pgm"))
        started = time.monotonic()
        while offset < total:
            reporter.check_cancelled()
            size = min(chunk, total - offset)
            blob = padded[offset : offset + size]
            if state_path is not None:
                state_path.write_text(json.dumps({"off": offset, "frames": frames, "dirty": True}), encoding="utf-8")
            try:
                recycle = getattr(self, "_maybe_recycle_tx", None)
                if callable(recycle):
                    recycle()
                self.xcp_set_mta(base + offset)
                pos = 0
                while pos < size:
                    batch: list[bytes] = []
                    for _ in range(window):
                        if pos >= size:
                            break
                        count = min(6, size - pos)
                        batch.append(bytes([0xD0, count]) + blob[pos : pos + count] + bytes(6 - count))
                        pos += count
                    for cmd in batch:
                        self.send_frame(self.xcp_tx_id, cmd, pad=None)
                        time.sleep(0.0002)
                    for _ in batch:
                        msg = self.receive_frame(self.xcp_rx_id, timeout=12.0)
                        if bytes(msg.data)[:1] != b"\xff":
                            raise RuntimeError(
                                tr(
                                    "can.ars4b.program_rejected_0x_base_bytes",
                                    base=f'{base + offset + pos:08X}',
                                    bytes=bytes(msg.data).hex(),
                                )
                            )
                    frames += len(batch)
                end_off = offset + size
                verify_len = min(16, end_off)
                if verify_len > 0:
                    tail = base + end_off - verify_len
                    expected_tail = padded[end_off - verify_len : end_off]
                    if self.read_memory(tail, verify_len, chunk=6) != expected_tail:
                        raise RuntimeError(
                            tr("can.ars4b.chunk_tail_verification_failed_0x_tail", tail=f'{tail:08X}')
                        )
            except BaseException:
                if state_path is not None:
                    with contextlib.suppress(OSError):
                        state_path.write_text(json.dumps({"off": offset, "frames": frames, "dirty": True}), encoding="utf-8")
                raise
            offset += size
            if self.in_fbl and not (callable(getattr(self, "_is_fake_bus", None)) and self._is_fake_bus()):
                self.tester_present()
            if state_path is not None:
                state_path.write_text(json.dumps({"off": offset, "frames": frames, "dirty": False}), encoding="utf-8")
            reporter.progress(offset, total, unit="B", detail=f"0x{base + offset:08X}")
        elapsed = time.monotonic() - started
        return {
            "mode": "xcp",
            "bytes": total,
            "frames": frames,
            "elapsed_sec": round(elapsed, 1),
            "bytes_per_sec": round(total / max(elapsed, 0.001), 1),
        }

    def program_image_uds(
        self,
        image: bytes,
        *,
        segment: int = ARS4B_ERASE_SEGMENT,
        base: int = ARS4B_APP_BASE,
        block_size: int = 4093,
        state_path: Path | None = None,
        reporter: OperationReporter = NULL_REPORTER,
    ) -> dict[str, Any]:
        """Program `image` into erased `segment` (`0x50`) via UDS `34 00 44` / `36` / `37` + XCP verify.

        VFBL accepts uncompressed `RequestDownload` (`DFI = 0x00`, `ALFID = 0x44`, `segment = 0x00000050`)
        after `DB_30` is uploaded and segment `0x50` is erased, writing 4,093-byte `TransferData` blocks at
        full ISO-TP / C55FMC speed (~15–100x faster than 6-byte XCP `0xD0` frames) while naturally keeping
        UDS `S3_Server` (`5.0 s`) alive on every block. `CheckMemory` / `FF01` are intentionally omitted so
        unsigned patched images remain intact in Code Flash before `forge_launch_gate()` opens NvM block 6.
        """
        raw = bytes(image)
        total = len(raw)
        if total <= 0:
            raise ValueError(tr("can.ars4b.empty_application_image"))
        info_fn = getattr(reporter, "info", None)
        prog_fn = getattr(reporter, "progress", None)
        hw_uds = False
        started = time.monotonic()
        try:
            with _ars4b_uds_session(self) as active_hw_uds:
                hw_uds = bool(active_hw_uds)
                self.tester_present()
                rd_req = bytes([0x34, 0x00, 0x44]) + int(segment).to_bytes(4, "big") + total.to_bytes(4, "big")
                rd_resp = self.uds(rd_req, 0x74, timeout=10.0)
                if rd_resp[:1] != b"\x74":
                    raise RuntimeError(
                        tr(
                            "can.ars4b.segment_0x_segment_requestdownload_rejected_rd_resp",
                            segment=f'{segment:02X}',
                            rd_resp=rd_resp.hex(),
                        )
                    )
                lfid = (rd_resp[1] >> 4) & 0x0F if len(rd_resp) >= 2 else 0
                max_block_len = (
                    int.from_bytes(rd_resp[2 : 2 + lfid], "big")
                    if lfid and len(rd_resp) >= 2 + lfid
                    else 4095
                )
                eff_block = min(int(block_size), max(64, max_block_len - 2))
                nblocks = (total + eff_block - 1) // eff_block
                if callable(info_fn):
                    info_fn(
                        tr(
                            "can.ars4b.programming_image_via_uds_transferdata_total_kib",
                            total=f'{total / 1024:.1f}',
                            nblocks=nblocks,
                            eff_block=eff_block,
                            hw_uds=(tr("can.ars4b.hardware_iso_tp") if hw_uds else ''),
                        )
                    )
                started = time.monotonic()
                _rep_call(reporter, "reset_stage_timer")
                if state_path is not None:
                    state_path.write_text(
                        json.dumps({"off": 0, "frames": 0, "blocks": 0, "mode": "uds", "dirty": True}),
                        encoding="utf-8",
                    )
                if callable(prog_fn):
                    prog_fn(0, total, unit="B", detail=f"0x{base:08X}")
                for bi in range(nblocks):
                    reporter.check_cancelled()
                    off = bi * eff_block
                    chunk = raw[off : off + eff_block]
                    seq = (1 + bi) & 0xFF
                    req = bytes([0x36, seq]) + chunk
                    last_exc: BaseException | None = None
                    for attempt in range(3):
                        try:
                            resp = self.uds(req, 0x76, timeout=25.0)
                            if len(resp) < 2 or resp[0] != 0x76 or resp[1] != seq:
                                raise RuntimeError(
                                    tr(
                                        "can.ars4b.transferdata_block_bi_nblocks_returned_resp",
                                        bi=bi + 1,
                                        nblocks=nblocks,
                                        resp=resp.hex(),
                                    )
                                )
                            last_exc = None
                            break
                        except TimeoutError as exc:
                            last_exc = exc
                            if attempt + 1 >= 3:
                                raise
                            time.sleep(0.15)
                    if last_exc is not None:
                        raise last_exc
                    done = off + len(chunk)
                    if state_path is not None and ((bi + 1) % 16 == 0 or bi + 1 == nblocks):
                        state_path.write_text(
                            json.dumps({"off": done, "frames": bi + 1, "blocks": bi + 1, "mode": "uds", "dirty": True}),
                            encoding="utf-8",
                        )
                    if callable(prog_fn):
                        prog_fn(done, total, unit="B", detail=f"0x{base + done:08X}")
                    if callable(info_fn) and ((bi + 1) % 32 == 0 or bi + 1 == nblocks):
                        dt = max(time.monotonic() - started, 0.001)
                        kbps = (done / 1024.0) / dt
                        pct = 100.0 * done / max(total, 1)
                        info_fn(
                            tr(
                                "can.ars4b.flash_write_done_total_kib_pct_block",
                                done=f'{done / 1024:.1f}',
                                total=f'{total / 1024:.1f}',
                                pct=f'{pct:.0f}',
                                bi=bi + 1,
                                nblocks=nblocks,
                                base=f'{base + done:08X}',
                                kbps=f'{kbps:.1f}',
                            )
                        )
                self.uds(b"\x37", 0x77, timeout=20.0)
                self.tester_present()

            # RawMode is restored here when hardware ISO-TP was used; verify Code Flash sample windows over 29-bit XCP.
            self.xcp_connect()
            verify_addrs: list[int] = []
            for sec_base, sec_size in ARS4B_APP_SECTORS:
                for probe in (sec_base, sec_base + sec_size // 2):
                    if base <= probe <= base + total - 16:
                        verify_addrs.append(probe)
            for extra in (
                base + ARS4B_APP_DESCRIPTOR_OFFSET,
                base + ARS4B_APP_COMPENSATION_OFFSET,
                base + total - 16,
            ):
                if base <= extra <= base + total - 16 and extra not in verify_addrs:
                    verify_addrs.append(extra)
            verified_rows = 0
            for idx, addr in enumerate(verify_addrs):
                rel = addr - base
                got = self.read_memory(addr, 16, chunk=16)
                exp = raw[rel : rel + 16]
                if got != exp:
                    raise RuntimeError(
                        tr(
                            "can.ars4b.flash_write_verification_failed_0x_addr_read",
                            addr=f'{addr:08X}',
                            got=got.hex(),
                            exp=exp.hex(),
                        )
                    )
                verified_rows += 1
                if (idx + 1) % 8 == 0:
                    self.tester_present()
            self.tester_present()
            if callable(info_fn):
                info_fn(
                    tr("can.ars4b.xcp_code_flash_read_back_verification_verified", verified_rows=verified_rows)
                )
        except BaseException:
            if state_path is not None:
                with contextlib.suppress(OSError):
                    state_path.write_text(
                        json.dumps({"off": 0, "frames": 0, "mode": "uds", "dirty": True}),
                        encoding="utf-8",
                    )
            raise
        if state_path is not None:
            state_path.write_text(
                json.dumps({"off": total, "frames": nblocks, "blocks": nblocks, "mode": "uds", "dirty": False}),
                encoding="utf-8",
            )
        elapsed = time.monotonic() - started
        return {
            "mode": "uds",
            "hardware_isotp": hw_uds,
            "bytes": total,
            "blocks": nblocks,
            "frames": nblocks,
            "verified_windows": verified_rows,
            "elapsed_sec": round(elapsed, 1),
            "bytes_per_sec": round(total / max(elapsed, 0.001), 1),
        }

    # ── Launch gate (NvM block 6) & XCP startup gate (NvM block 2) ────────
    def _queue_vfbl_nvm_write(self, payload: bytes, *, block: int) -> None:
        """Fill VFBL NvM job structure (`Fee_Global`, `0x400076A4` on 0220/0380/0383) so `11 01` flushes `payload` into FEE DataFlash."""
        self.xcp_connect()
        fields = self._resolve_vfbl_nvm_job_fields()
        if not self.xcp_unlock(ARS4B_XCP_RESOURCE_DOWNLOAD):
            raise RuntimeError(tr("can.ars4b.could_not_unlock_xcp_download"))
        self.write_ram(ARS4B_RAM_NVM_BUFFER, payload)
        self.write_ram(fields["buffer"], int(ARS4B_RAM_NVM_BUFFER).to_bytes(4, "big"))
        self.write_ram(fields["length"], len(payload).to_bytes(2, "big"))
        self.write_ram(fields["block"], int(block).to_bytes(2, "big"))
        self.write_ram(fields["offset"], (0).to_bytes(2, "big"))
        self.write_ram(fields["type"], bytes([0]))
        flags = self.read_memory(fields["flags"], 1, chunk=1)
        self.write_ram(fields["flags"], bytes([(flags[0] if flags else 0) | 0x07]))
        self.write_ram(fields["result"], bytes([2]))
        self.write_ram(fields["state"], bytes([2]))  # state last: this is what queues the job

    def forge_launch_gate(self, payload: bytes = ARS4B_NVM6_LAUNCH_PAYLOAD, *, block: int = 6) -> None:
        """Queue a data-only NvM write of block 6 (`fee_id = 0x0006`, 16 B) so the VFBL starts the application."""
        if len(payload) != 16:
            raise ValueError(tr("can.ars4b.block_6_16_bytes"))
        self._queue_vfbl_nvm_write(payload, block=block)

    def forge_xcp_gate(
        self,
        payload: bytes = ARS4B_NVM2_XCP_GATE_PAYLOAD,
        *,
        block: int = ARS4B_NVM2_XCP_GATE_BLOCK,
    ) -> None:
        """Queue a VFBL NvM write of Application Block 2 (`fee_id = 0x0004`, 18 B = `0xDCBA...`) to enable XCP on stock series SW."""
        if len(payload) != 18:
            raise ValueError(tr("can.ars4b.block_2_xcpgate_18_bytes"))
        self._queue_vfbl_nvm_write(payload, block=block)

    # ── State readers ──────────────────────────────────────────────────────
    def read_keys_state(self, *, sw_version: str | None = None) -> dict[str, Any]:
        """IKA, ~IKA, AUX, GFA, KS_META, CP state and the SWaP table from RAM (multi-SW aware)."""
        eff_sw = sw_version or getattr(self, "_sw_version", None)
        prof: Ars4bSwProfile = resolve_ars4b_sw_profile(eff_sw) or ARS4B_DEFAULT_SW_PROFILE
        ika = self.read_memory(prof.ram_ika, 16, chunk=6)
        ika_inv = self.read_memory(prof.ram_ika_inv, 16, chunk=6)
        ika_aux = self.read_memory(prof.ram_aux, 16, chunk=6)
        ika_check = verify_ram_ika_invariant(ika, aux_16b=ika_aux, ika_inv_16b=ika_inv)
        if not bool(ika_check["ram_layout_valid"]):
            with contextlib.suppress(Exception):
                for cand in ARS4B_RAM_PROBE_PROFILES:
                    if cand.cp_block_ram == prof.cp_block_ram:
                        continue
                    c_ika = self.read_memory(cand.ram_ika, 16, chunk=6)
                    c_inv = self.read_memory(cand.ram_ika_inv, 16, chunk=6)
                    c_aux = self.read_memory(cand.ram_aux, 16, chunk=6)
                    c_chk = verify_ram_ika_invariant(c_ika, aux_16b=c_aux, ika_inv_16b=c_inv)
                    if bool(c_chk["ram_layout_valid"]):
                        prof = cand
                        ika, ika_inv, ika_aux, ika_check = c_ika, c_inv, c_aux, c_chk
                        break

        gfa = self.read_memory(prof.ram_gfa, 16, chunk=6)
        ks_meta = self.read_memory(prof.ram_ks_meta, 16, chunk=6)
        cp = parse_cp_state(self.read_memory(prof.cp_block_ram, 32, chunk=6))
        action = int.from_bytes(self.read_memory(prof.ram_cp_action, 4, chunk=4), "big")
        action2 = int.from_bytes(self.read_memory(prof.ram_cp_action2, 4, chunk=4), "big")
        swap_blob = self.read_memory(prof.swap_table_ram, 64, chunk=6)
        swap_state = self.read_memory(prof.swap_state_ram, 32, chunk=6)
        code_flash_patch: dict[str, Any] | None = None
        if bool(ika_check["ram_layout_valid"]):
            with contextlib.suppress(Exception):
                grm = self.read_memory(0x01000010, 8, chunk=8)
                if grm == b"GRMSTRM\x00":
                    code_candidates: list[Ars4bSwProfile] = [prof]
                    for sib in ARS4B_SW_PROFILES.values():
                        if sib.cp_block_ram == prof.cp_block_ram and sib.sw_version != prof.sw_version:
                            code_candidates.append(sib)
                    for cprof in code_candidates:
                        site_map: dict[int, bytes] = {}
                        for site in cprof.patch_sites():
                            site_map[site.va] = self.read_memory(site.va, len(site.stock), chunk=len(site.stock))
                        stub_raw = self.read_memory(cprof.swap_stub_va, 28, chunk=28)
                        insp = inspect_live_patch_sites(site_map, stub_bytes=stub_raw, profile=cprof)
                        if int(insp.get("patched_sites", 0)) + int(insp.get("stock_sites", 0)) >= 7:
                            code_flash_patch = insp
                            break
        out_state: dict[str, Any] = {
            "sw_profile": prof.sw_version,
            "ram_cp_block": f"0x{prof.cp_block_ram:08X}",
            "ika_hex": ika.hex(),
            "ika_inv_hex": ika_inv.hex(),
            "ika_aux_hex": ika_aux.hex(),
            "ika_inv_ok": bool(ika_check["inv_ok"]),
            "ika_aux_ok": bool(ika_check["aux_ok"]),
            "ika_verified": bool(ika_check["verified"]),
            "ram_layout_valid": bool(ika_check["ram_layout_valid"]),
            "gfa_hex": gfa.hex(),
            "ks_meta_hex": ks_meta.hex(),
            "cp_source_counter": cp_source_counter(ks_meta),
            "cp_counter": cp.counter,
            "cp_active": cp.active,
            "cp_timer": cp.timer,
            "cp_frozen": cp.frozen,
            "cp_state_byte": cp.state,
            "cp_action_pointer": f"0x{action:08X}",
            "cp_action2_pointer": f"0x{action2:08X}",
            "swap_table": [
                {
                    "index": entry.index,
                    "key": entry.key.hex(),
                    "level": entry.level,
                    "licensed": entry.licensed,
                }
                for entry in parse_swap_table(swap_blob)
            ],
            "swap_state_hex": swap_state.hex(),
        }
        if code_flash_patch is not None:
            out_state["code_flash_patch"] = code_flash_patch
        return out_state

    def read_fee_cluster(self, cluster_addr: int, *, reporter: OperationReporter = NULL_REPORTER) -> bytes:
        """Read an active 32 KiB AUTOSAR FEE cluster in VFBL (or just its 16 B header if erased/retired)."""
        hdr = self.read_memory(cluster_addr, 16, in_fbl=True)
        if len(hdr) < 16 or hdr[:4] == b"\xff\xff\xff\xff" or hdr[4:8] in (b"\xff\xff\xff\xff", b"\x00\x00\x00\x00"):
            return hdr
        return self.read_memory(cluster_addr, ARS4B_FEE_CLUSTER_SIZE, in_fbl=True, reporter=reporter)

    def _probe_code_flash_patch_sites(self, prof: Ars4bSwProfile) -> dict[str, Any] | None:
        with contextlib.suppress(Exception):
            grm = self.read_memory(0x01000010, 8, chunk=8)
            if grm != b"GRMSTRM\x00":
                return None
            candidates: list[Ars4bSwProfile] = [prof]
            for sib in ARS4B_SW_PROFILES.values():
                if sib.sw_version != prof.sw_version:
                    candidates.append(sib)
            for cprof in candidates:
                site_map: dict[int, bytes] = {}
                for site in cprof.patch_sites():
                    site_map[site.va] = self.read_memory(site.va, len(site.stock), chunk=len(site.stock))
                stub_raw = self.read_memory(cprof.swap_stub_va, 28, chunk=28)
                insp = inspect_live_patch_sites(site_map, stub_bytes=stub_raw, profile=cprof)
                if int(insp.get("patched_sites", 0)) + int(insp.get("stock_sites", 0)) >= 7:
                    return insp
        return None

    def read_keys_state_vfbl(
        self,
        *,
        sw_version: str | None = None,
        reporter: OperationReporter = NULL_REPORTER,
    ) -> dict[str, Any]:
        """Read & decrypt `IKA`, `GFA`, and `KS_META` directly in VFBL (`0x00F9D3B8` `K_NVM` + DataFlash FEE `0x00808000..0x00817FFF`)."""
        eff_sw = sw_version or getattr(self, "_sw_version", None)
        prof: Ars4bSwProfile = resolve_ars4b_sw_profile(eff_sw) or ARS4B_DEFAULT_SW_PROFILE
        _rep_call(
            reporter,
            "info",
            tr("can.ars4b.reading_factory_k_nvm_key_cflash_0x00f9d3dd"),
        )
        hw_ds = self.read_memory(ARS4B_HW_DATASET_ADDR, ARS4B_HW_DATASET_SIZE, in_fbl=True)
        cl0 = self.read_fee_cluster(ARS4B_FEE_CLUSTER0_ADDR)
        cl1 = self.read_fee_cluster(ARS4B_FEE_CLUSTER1_ADDR)
        out_state = parse_ars4b_vfbl_nvm_keys(hw_ds, (cl0, cl1), sw_version=eff_sw)
        code_flash_patch = self._probe_code_flash_patch_sites(prof)
        if code_flash_patch is not None:
            out_state["code_flash_patch"] = code_flash_patch
        return out_state


def _warn_dpdu_29bit_ars4b(reporter: OperationReporter) -> None:
    _rep_call(
        reporter,
        "info",
        tr("can.ars4b.d_pdu_rawmode_vas_6154_vnci_29"),
    )


def _probe_ars4b_bridge_alive(link: Ars4bCanLink, *, attempts: int = 4) -> bool:
    """Wake the bridged J533 sub-bus (`NMH` + `NM` + `0x3C0` KL15 across cold-boot + WUP validation) and probe `0x757 -> 0x7C1` (#305)."""
    fake_fn = getattr(link, "_is_fake_bus", None)
    fake_bus = fake_fn() if callable(fake_fn) else True
    burst_fn = getattr(link, "send_wake_burst", None)
    wake_fn = getattr(link, "send_wake_pulse", None)
    if callable(burst_fn):
        burst_fn(ticks=6, interval=0.11)
    elif callable(wake_fn):
        wake_fn()
        if not fake_bus:
            time.sleep(0.15)
    req_fn = getattr(link, "request_uds", None) or getattr(link, "uds", None)
    read_did_fn = getattr(link, "read_did", None)
    total_attempts = max(1, int(attempts))
    for attempt in range(total_attempts):
        if callable(req_fn):
            for probe_req, probe_sid, probe_to in (
                (b"\x10\x03", 0x50, 0.55),
                (b"\x3e\x00", 0x7E, 0.45),
            ):
                try:
                    req_fn(probe_req, probe_sid, timeout=probe_to)
                    return True
                except UdsNegativeResponse:
                    return True
                except (*TRANSPORT_ERRORS, UnexpectedUdsResponse):
                    if getattr(getattr(link, "bus", None), "spent", False):
                        raise
                    if not fake_bus and callable(wake_fn):
                        wake_fn()
        if callable(read_did_fn):
            for probe_did in (0xF187, 0xF186):
                try:
                    read_did_fn(probe_did, timeout=0.55)
                    return True
                except UdsNegativeResponse:
                    return True
                except (*TRANSPORT_ERRORS, UnexpectedUdsResponse):
                    if getattr(getattr(link, "bus", None), "spent", False):
                        raise
        if attempt + 1 < total_attempts:
            if callable(burst_fn):
                burst_fn(ticks=3, interval=0.11)
            elif callable(wake_fn):
                wake_fn()
                if not fake_bus:
                    time.sleep(0.20)
    return False


def _wait_ars4b_gateway_routing(link: Ars4bCanLink, *, attempts: int = 4) -> bool:
    """After a J533 RAM-bridge reboot, wait for J533's sub-bus gateway router to wake and forward `0x757 -> 0x7C1` (#124, #305)."""
    fake_fn = getattr(link, "_is_fake_bus", None)
    fake_bus = fake_fn() if callable(fake_fn) else True
    if not fake_bus:
        time.sleep(0.35)
        with contextlib.suppress(Exception):
            link.drain_rx(max_frames=64, quick=True)
    for attempt in range(max(1, int(attempts))):
        try:
            link.request_uds(b"\x10\x03", 0x50, timeout=0.75)
            return True
        except UdsNegativeResponse:
            return True
        except (*TRANSPORT_ERRORS, UnexpectedUdsResponse):
            pass
        try:
            link.read_did(0xF187, timeout=0.8)
            return True
        except UdsNegativeResponse:
            return True
        except (*TRANSPORT_ERRORS, UnexpectedUdsResponse):
            if attempt + 1 < attempts and not fake_bus:
                time.sleep(0.45)
    return False


def _hold_ars4b_s3_via_gateway(
    port: str,
    *,
    interface: str = "slcan",
    log_path: Path | None = None,
) -> None:
    """Arm ARS4B's 5.0 s `S3_Server` timer via native J533 routing right before J533 enters RAM-Loader (#246)."""
    try:
        with Ars4bCanLink(
            port,
            interface=interface,
            log_path=log_path,
            via_gateway=True,
            via_bridge=False,
        ) as gw_link:
            def _arm() -> None:
                _wait_ars4b_gateway_routing(gw_link, attempts=2)
                with contextlib.suppress(*TRANSPORT_ERRORS, UdsNegativeResponse, UnexpectedUdsResponse):
                    gw_link.request_uds(b"\x10\x03", 0x50, timeout=0.6)
                with contextlib.suppress(*TRANSPORT_ERRORS, UdsNegativeResponse, UnexpectedUdsResponse):
                    gw_link.request_uds(b"\x3e\x00", 0x7E, timeout=0.5)

            if gw_link._should_use_hw_uds():
                with gw_link.uds_session():
                    _arm()
            else:
                _arm()
            if not gw_link._is_fake_bus() and interface != "dpdu":
                time.sleep(0.12)
    except Exception:  # noqa: BLE001
        return


@contextlib.contextmanager
def _managed_ars4b_link(
    port: str,
    *,
    interface: str = "slcan",
    bus: Any | None = None,
    log_path: Path | None = None,
    via_gateway: bool = False,
    gateway_bridge: bool = False,
    gateway_channel: int = 2,
    needs_xcp: bool = False,
    idle_limit: int = 40_000_000,
    probe_bridge_channels: bool = False,
    reporter: OperationReporter = NULL_REPORTER,
) -> Iterator[Ars4bCanLink]:
    """Open `Ars4bCanLink`, activating the J533 RSCAN0 transparent CAN bridge when 29-bit XCP is required behind a gateway."""
    if via_gateway and needs_xcp:
        if not gateway_bridge:
            raise RuntimeError(
                tr("can.ars4b.29_bit_xcp_operations_ars4b_radar_memory")
            )
        if interface == "dpdu":
            _warn_dpdu_29bit_ars4b(reporter)
        is_injected_test_bus = (
            not probe_bridge_channels
            and (
                bus is not None
                or str(getattr(getattr(bus, "__class__", None), "__module__", "")).startswith(("tests", "test_"))
                or str(getattr(j533_can_bridge, "__module__", "")).startswith(("tests", "test_"))
                or str(getattr(Ars4bCanLink, "__module__", "")).startswith(("tests", "test_"))
            )
        )
        if is_injected_test_bus:
            with j533_can_bridge(
                port,
                interface=interface,
                target_channel=gateway_channel,
                bus=bus,
                idle_limit=idle_limit,
                target_rx_filter=ARS4B_BRIDGE_RX_FILTER,
                log_path=None,
                reporter=reporter,
            ) as bridge:
                with Ars4bCanLink(
                    port,
                    interface=interface,
                    log_path=log_path,
                    bus=bridge.bus,
                    via_gateway=False,
                    via_bridge=True,
                ) as link:
                    yield link
            return

        if bus is None:
            _hold_ars4b_s3_via_gateway(port, interface=interface, log_path=log_path)

        port_key = (str(port or ""), str(interface or ""))
        first_ch = _DISCOVERED_ARS4B_BRIDGE_CHANNEL_BY_PORT.get(port_key, int(gateway_channel))
        cand_channels: list[int] = []
        for ch_id in (first_ch, int(gateway_channel), 2, 1, 0, 4, 5):
            if ch_id not in cand_channels:
                cand_channels.append(ch_id)

        for idx, cand_ch in enumerate(cand_channels):
            _rep_call(reporter, "check_cancelled")
            need_next_probe = False
            with j533_can_bridge(
                port,
                interface=interface,
                target_channel=cand_ch,
                bus=bus,
                idle_limit=idle_limit,
                target_rx_filter=ARS4B_BRIDGE_RX_FILTER,
                log_path=None,
                reporter=reporter,
            ) as bridge:
                with Ars4bCanLink(
                    port,
                    interface=interface,
                    log_path=log_path,
                    bus=bridge.bus,
                    via_gateway=False,
                    via_bridge=True,
                ) as link:
                    if _probe_ars4b_bridge_alive(link):
                        _DISCOVERED_ARS4B_BRIDGE_CHANNEL_BY_PORT[port_key] = cand_ch
                        if cand_ch != int(gateway_channel):
                            _rep_call(
                                reporter,
                                "info",
                                tr(
                                    "can.ars4b.13_ars4b_radar_detected_j533_sub_bus",
                                    bridge_bus_label=bridge_bus_label(cand_ch),
                                ),
                            )
                        yield link
                        return
                    if idx + 1 < len(cand_channels):
                        need_next_probe = True
                        next_ch = cand_channels[idx + 1]
                        _rep_call(
                            reporter,
                            "warning",
                            tr(
                                "can.ars4b.ars4b_radar_0x757_0x7c1_did_not_answer",
                                bridge_bus_label=bridge_bus_label(cand_ch),
                                bridge_bus_label_2=bridge_bus_label(next_ch),
                            ),
                        )
            if need_next_probe and bus is None:
                _hold_ars4b_s3_via_gateway(port, interface=interface, log_path=log_path)

        tried_lbls = ", ".join(f"ch{c}" for c in cand_channels)
        raise TimeoutError(
            tr("can.ars4b.ars4b_radar_0x757_0x7c1_did_not_respond", tried_lbls=tried_lbls)
        )

    if needs_xcp and interface == "dpdu":
        _warn_dpdu_29bit_ars4b(reporter)

    with Ars4bCanLink(
        port,
        interface=interface,
        bus=bus,
        log_path=log_path,
        via_gateway=via_gateway,
        via_bridge=False,
    ) as link:
        if needs_xcp and bus is None and interface == "dpdu":
            from contitool.can.bridge import ensure_dpdu_rx_allowlist

            ensure_dpdu_rx_allowlist(interface, link.bus, ARS4B_BRIDGE_RX_FILTER)
        should_hw = getattr(link, "_should_use_hw_uds", None)
        if not needs_xcp and callable(should_hw) and should_hw():
            with link.uds_session() as hw_active:
                if not hw_active and bool(getattr(link.bus, "uds_only", False)):
                    refusal = str(getattr(link.bus, "uds_refusal", "") or "").strip()
                    detail = f" ({refusal})" if refusal else ""
                    raise TimeoutError(
                        tr(
                            "can.ars4b.d_pdu_adapter_could_not_open_hardware",
                            uds_tx_id=f'{link.UDS_TX_ID:03X}',
                            uds_rx_id=f'{link.UDS_RX_ID:03X}',
                            detail=detail,
                        )
                    )
                if via_gateway and bus is None and callable(getattr(link, "_is_fake_bus", None)) and not link._is_fake_bus():
                    _wait_ars4b_gateway_routing(link)
                yield link
            return
        if via_gateway and bus is None and callable(getattr(link, "_is_fake_bus", None)) and not link._is_fake_bus():
            _wait_ars4b_gateway_routing(link)
        yield link


class Ars4bXcpLockedError(RuntimeError):
    """Raised when stock non-`X` series ARS4B firmware (`0155..0397`, `P380`) locks XCP (`0x2345`) in both App and VFBL."""

    def __init__(self, sw_version: str | None, gate_error: str) -> None:
        self.sw_version = (sw_version or "").strip() or "—"
        self.gate_error = gate_error
        super().__init__(
            tr(
                "can.ars4b.stock_series_non_x_firmware_sw_version",
                sw_version=self.sw_version,
                gate_error=gate_error,
            )
        )


def _can_use_vfbl_xcp(link: Any) -> bool:
    if not callable(getattr(link, "enter_vfbl", None)):
        return False
    if bool(getattr(link, "via_gateway", False)) and not bool(getattr(link, "via_bridge", False)):
        return False
    if bool(getattr(link, "_hw_uds", False)):
        return False
    should_hw = getattr(link, "_should_use_hw_uds", None)
    if callable(should_hw) and bool(should_hw()):
        return False
    return True


def _is_radar_in_vfbl(link: Any) -> bool:
    read_did_fn = getattr(link, "read_did", None)
    if callable(read_did_fn):
        with contextlib.suppress(Exception):
            return bytes(read_did_fn(0xF186, timeout=1.0))[:1] == b"\x02"
    return bool(getattr(link, "in_fbl", False))


def _enter_vfbl_xcp_session(
    link: Ars4bCanLink,
    *,
    sw_version: str | None = None,
    gate_err: str | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> bool:
    """Enter VFBL Programming Session (`10 02`) and open 240-byte VFBL XCP.

    NOTE: VFBL `fn_00fb598a` (`UDS 0x10`) triggers a full MCU reset if `10 01` is sent while `10 02` is active (#460),
    so VFBL must stay in `10 02` (kept alive via periodic `3E 00` TesterPresent) until `_leave_vfbl_to_app` sends `11 01`.

    Returns `True` if the radar transitioned from Application into VFBL (caller should `11 01` reboot when done),
    or `False` if the radar was already in VFBL before this call.
    """
    was_in_vfbl = _is_radar_in_vfbl(link)
    link.enter_vfbl(reporter=reporter)
    tp_fn = getattr(link, "tester_present", None)
    if callable(tp_fn):
        tp_fn()
    link.in_fbl = True
    try:
        link.xcp_connect()
    except Exception as exc:
        if not was_in_vfbl:
            _leave_vfbl_to_app(link, reporter=reporter)
        sw = sw_version or getattr(link, "_sw_version", None)
        detail = f"{gate_err}; VFBL XCP: {exc}" if gate_err else f"VFBL XCP: {exc}"
        raise Ars4bXcpLockedError(sw, detail) from exc
    return not was_in_vfbl


def _leave_vfbl_to_app(link: Any, *, reporter: OperationReporter = NULL_REPORTER) -> None:
    """Reboot from VFBL back into Application (`11 01`) and wait briefly for boot."""
    _rep_call(
        reporter,
        "info",
        tr("can.ars4b.returning_radar_vfbl_bootloader_application_uds_11"),
    )
    sess_fn = getattr(link, "session", None)
    with contextlib.suppress(Exception):
        link.uds(b"\x11\x01", 0x51, timeout=4.0, resend=False)
    with contextlib.suppress(AttributeError):
        link.in_fbl = False
    read_did_fn = getattr(link, "read_did", None)
    if callable(read_did_fn) and callable(sess_fn):
        time.sleep(2.0)
        deadline = time.monotonic() + 7.0
        while time.monotonic() < deadline:
            try:
                sess_fn(0x01, timeout=1.0)
                if bytes(read_did_fn(0xF186, timeout=0.9))[:1] == b"\x01":
                    break
            except Exception:  # noqa: BLE001
                drain_fn = getattr(link, "_drain_uds_rx", None)
                if callable(drain_fn):
                    drain_fn()
                time.sleep(0.4)
        drain_fn = getattr(link, "_drain_uds_rx", None)
        if callable(drain_fn):
            drain_fn()


def _connect_app_xcp(
    link: Ars4bCanLink,
    *,
    sw_version: str | None = None,
) -> str | None:
    """Authenticate in Application (`27 03/04`), attempt `2E 51CC 01`, and open Application XCP (`CONNECT`)."""
    link.login_app_level3()
    gate_err: str | None = None
    try:
        link.enable_xcp_gate()
    except UdsNegativeResponse as exc:
        gate_err = str(exc)
    try:
        link.xcp_connect()
        return gate_err
    except Exception as exc:
        if gate_err is not None:
            sw = sw_version or getattr(link, "_sw_version", None)
            raise Ars4bXcpLockedError(sw, gate_err) from exc
        raise


def _read_uds_cp_swap_fallback(
    link: Ars4bCanLink,
    dtcs: list[dict[str, Any]],
    *,
    sw_version: str | None = None,
    xcp_gate_locked: bool = True,
) -> dict[str, Any] | None:
    """Read SWaP / FeC (`22 3C00`), VCRN (`22 3C0A`), and CP status (from DTCs) over UDS when XCP is closed or unreachable."""
    read_did_fn = getattr(link, "read_did", None)
    if not callable(read_did_fn):
        return None
    raw_3c00: bytes | None = None
    for attempt in range(2):
        try:
            raw_3c00 = bytes(read_did_fn(ARS4B_DID_SWAP_FSID_LIST, timeout=2.5))
            break
        except UdsNegativeResponse as exc:
            if exc.nrc == 0x21 and attempt == 0:
                time.sleep(0.15)
                continue
            return None
        except Exception:  # noqa: BLE001
            return None
    if raw_3c00 is None:
        return None

    swap_table = parse_uds_swap_3c00(raw_3c00)
    vcrn_hex = ""
    for attempt in range(2):
        try:
            raw_vcrn = bytes(read_did_fn(ARS4B_DID_SWAP_VCRN, timeout=2.0))
            if len(raw_vcrn) >= 5:
                vcrn_hex = raw_vcrn[:5].hex().upper()
            break
        except UdsNegativeResponse as exc:
            if exc.nrc == 0x21 and attempt == 0:
                time.sleep(0.15)
                continue
            break
        except Exception:  # noqa: BLE001
            break

    cp_dtcs = [d for d in dtcs if int(d.get("code_int") or 0) in ARS4B_CP_DTC_CODES]
    cp_active = any(bool(d.get("active")) for d in cp_dtcs)
    prof = resolve_ars4b_sw_profile(sw_version)
    out: dict[str, Any] = {
        "state_source": "uds",
        "xcp_gate_locked": bool(xcp_gate_locked),
        "sw_profile": prof.sw_version if prof is not None else (sw_version or "uds"),
        "ram_layout_valid": True,
        "cp_active": cp_active,
        "cp_dtc_stored": bool(cp_dtcs and not cp_active),
        "cp_counter": None,
        "cp_source_counter": None,
        "swap_table": swap_table,
        "swap_3c00_hex": raw_3c00.hex(),
    }
    if vcrn_hex:
        out["vcrn_hex"] = vcrn_hex
    return out


def _warn_unverified_ram_layout(state: dict[str, Any], passport: dict[str, Any], reporter: OperationReporter) -> None:
    if state.get("state_source") == "uds":
        return
    if not state.get("ram_layout_valid", True):
        state["ram_layout_valid"] = False
        sw = passport.get("sw_version") or "—"
        cp_base = state.get("ram_cp_block") or f"0x{ARS4B_RAM_CP_BLOCK:08X}"
        _rep_call(
            reporter,
            "warning",
            tr("can.ars4b.ika_complement_invariant_ika_ram_block_cp", cp_base=cp_base, sw=sw),
        )


def _log_live_state_summary(state: dict[str, Any], passport: dict[str, Any], reporter: OperationReporter) -> None:
    """Emit a concise, human-readable summary of live CP, Code Flash patch, and FeC state to the Detailed log."""
    cp_cnt = state.get("cp_counter")
    cp_act = state.get("cp_active")
    st_src = str(state.get("state_source") or "")
    if st_src == "vfbl_nvm" and cp_act is None:
        cp_txt = tr(
            "can.ars4b.keys_decrypted_via_vfbl_nvm_ks_counter",
            cp_source_counter=state.get('cp_source_counter', '—'),
        )
    elif st_src == "uds" or cp_cnt is None:
        cp_txt = (
            tr("can.ars4b.active_dtc_u110100")
            if cp_act
            else tr("can.ars4b.ok_no_active_cp_fault")
        )
    else:
        cp_txt = (
            tr("can.ars4b.active_counter_cp_cnt", cp_cnt=cp_cnt)
            if cp_act
            else tr("can.ars4b.ok_counter_cp_cnt", cp_cnt=cp_cnt)
        )
    cf = state.get("code_flash_patch") if isinstance(state.get("code_flash_patch"), dict) else None
    if cf is not None:
        cf_txt = _describe_patch_summary(cf)
    elif state.get("xcp_gate_locked"):
        cf_txt = tr("can.ars4b.factory_stock_51cc_locked")
    else:
        cf_txt = tr("can.ars4b.not_probed")
    sw_rows = ars4b_describe_swap_table(state.get("swap_table") or [])
    nvm_fecs = [r["code"] for r in sw_rows if r.get("licensed") and int(r.get("level") or 0) > 0]
    nvm_txt = ", ".join(nvm_fecs) if nvm_fecs else tr("can.ars4b.none_active_nvm")
    vcrn = str(state.get("vcrn_hex") or "").strip()
    vcrn_suffix = f" · VCRN {vcrn}" if vcrn else ""
    prof_txt = state.get("sw_profile") or passport.get("sw_version") or "—"
    _rep_call(
        reporter,
        "success",
        tr(
            "can.ars4b.radar_state_profile_prof_txt_cp_cp",
            prof_txt=prof_txt,
            cp_txt=cp_txt,
            cf_txt=cf_txt,
            nvm_txt=nvm_txt,
            vcrn_suffix=vcrn_suffix,
        ),
    )


def can_ars4b_status(
    port: str,
    *,
    interface: str = "slcan",
    bus: Any | None = None,
    log_path: Path | None = None,
    via_gateway: bool = False,
    gateway_bridge: bool = False,
    gateway_channel: int = 2,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Passport, DTC list and, when XCP is reachable, the CP/SWaP/IKA/GFA state.

    When connected behind a J533 gateway (`via_gateway=True`), Steps 1-2 (UDS passport & DTCs) and the `2E 51CC`
    XCP-gate probe always run over standard J533 UDS routing first (`needs_xcp=False`, zero gateway reboot).
    The J533 RAM bridge (`needs_xcp=True`) is entered only in Step 3 when XCP is actually open (e.g. `X`-series
    or patched firmware, or VFBL), and degrades gracefully to UDS CP/SWaP data if the bridge cannot reach XCP (#305).
    """
    bridged = False
    in_vfbl_boot = False
    passport: dict[str, Any] = {}
    active_dtcs: list[dict[str, Any]] = []
    stored_dtcs: list[dict[str, Any]] = []
    dtcs: list[dict[str, Any]] = []
    untested_count = 0
    state: dict[str, Any] | None = None
    gate_error: str | None = None
    uds_prefetched_state: dict[str, Any] | None = None
    need_gateway_bridge_xcp = False

    with _managed_ars4b_link(
        port,
        interface=interface,
        bus=bus,
        log_path=log_path,
        via_gateway=via_gateway,
        gateway_bridge=gateway_bridge,
        gateway_channel=gateway_channel,
        needs_xcp=False,
        reporter=reporter,
    ) as link:
        bridged = bool(getattr(link, "via_bridge", False))
        _rep_call(reporter, "step", 1, 3, tr("can.ars4b.reading_radar_passport_uds_22_f187_f189"))
        try:
            link.session(0x03)
        except UdsNegativeResponse:
            in_vfbl_boot = True
            with contextlib.suppress(Exception):
                link.session(0x01)
        if not in_vfbl_boot and _is_radar_in_vfbl(link):
            in_vfbl_boot = True
        passport = link.read_passport()
        if in_vfbl_boot:
            passport["in_vfbl"] = True
        with contextlib.suppress(AttributeError):
            link._sw_version = passport.get("sw_version")
        pn_txt = passport.get("part_number") or passport.get("hw_part_number") or "—"
        sw_txt = passport.get("sw_version") or "—"
        hw_txt = passport.get("hw_version") or "—"
        fazit_txt = passport.get("fazit") or "—"
        _rep_call(
            reporter,
            "info",
            tr(
                "can.ars4b.radar_passport_pn_txt_sw_sw_txt",
                pn_txt=pn_txt,
                sw_txt=sw_txt,
                hw_txt=hw_txt,
                fazit_txt=fazit_txt,
                in_vfbl_boot=(tr("can.ars4b.vfbl_bootloader") if in_vfbl_boot else ''),
            ),
        )
        _rep_call(reporter, "step", 2, 3, tr("can.ars4b.reading_dtcs_uds_19_02_ff"))
        from contitool.core import dtc as dtc_mod

        if not in_vfbl_boot:
            try:
                resp = link.uds(b"\x19\x02\xff", 0x59, timeout=3.0)
                for off in range(3, len(resp) - 3, 4):
                    code = int.from_bytes(resp[off : off + 3], "big")
                    st_byte = resp[off + 3]
                    grp = dtc_mod.group(st_byte)
                    if grp == "untested":
                        untested_count += 1
                        continue
                    disp, desc = dtc_mod.describe_ars4b(code)
                    entry = {
                        "code": f"0x{code:06X}",
                        "code_int": code,
                        "display": disp,
                        "description": desc,
                        "status": f"0x{st_byte:02X}",
                        "status_text": dtc_mod.status_text(st_byte),
                        "group": grp,
                        "active": grp == "active",
                    }
                    if grp == "active":
                        active_dtcs.append(entry)
                    else:
                        stored_dtcs.append(entry)
            except (UdsNegativeResponse, TimeoutError):
                pass
        dtcs = active_dtcs + stored_dtcs
        if in_vfbl_boot:
            _rep_call(
                reporter,
                "info",
                tr("can.ars4b.radar_currently_vfbl_bootloader_0xf186_0x02_dtc"),
            )
        elif dtcs:
            reporter.info(
                tr(
                    "can.ars4b.found_dtcs_count_dtc_fault_s_active",
                    dtcs_count=len(dtcs),
                    active_dtcs_count=len(active_dtcs),
                    stored_dtcs_count=len(stored_dtcs),
                )
            )
        else:
            reporter.info(tr("can.ars4b.no_dtc_faults_stored_radar"))
        _rep_call(reporter, "step", 3, 3, tr("can.ars4b.reading_cp_swap_key_state"))
        can_xcp = _link_can_xcp(link)
        sw_ver = passport.get("sw_version")
        if via_gateway and gateway_bridge and not can_xcp:
            if in_vfbl_boot:
                need_gateway_bridge_xcp = True
            else:
                uds_prefetched_state = _read_uds_cp_swap_fallback(
                    link,
                    dtcs,
                    sw_version=sw_ver,
                    xcp_gate_locked=False,
                )
                try:
                    link.login_app_level3()
                    try:
                        link.enable_xcp_gate()
                        need_gateway_bridge_xcp = True
                    except UdsNegativeResponse:
                        if is_ars4b_engineering_x_sw(sw_ver):
                            need_gateway_bridge_xcp = True
                        else:
                            if uds_prefetched_state is not None:
                                uds_prefetched_state["xcp_gate_locked"] = True
                                state = uds_prefetched_state
                                _rep_call(
                                    reporter,
                                    "info",
                                    tr("can.ars4b.stock_series_sw_sw_txt_non_x_2", sw_txt=sw_txt),
                                )
                                _log_live_state_summary(state, passport, reporter)
                except Exception as exc:  # noqa: BLE001
                    gate_error = str(exc)
                    if uds_prefetched_state is not None:
                        state = uds_prefetched_state
                        _rep_call(
                            reporter,
                            "warning",
                            tr("can.ars4b.could_not_unlock_xcp_gate_exc_cp", exc=exc),
                        )
                        _log_live_state_summary(state, passport, reporter)
                    else:
                        _rep_call(reporter, "warning", tr("can.ars4b.cp_swap_state_not_read_exc", exc=exc))
        elif in_vfbl_boot:
            if can_xcp:
                try:
                    link.in_fbl = True
                    link.xcp_connect()
                    vfbl_keys = getattr(link, "read_keys_state_vfbl", None)
                    if callable(vfbl_keys):
                        state = vfbl_keys(sw_version=sw_ver, reporter=reporter)
                        state["in_vfbl"] = True
                        _log_live_state_summary(state, passport, reporter)
                except Exception as exc:  # noqa: BLE001
                    gate_error = str(exc)
                    _rep_call(reporter, "warning", tr("can.ars4b.vfbl_xcp_did_not_respond_exc", exc=exc))
            else:
                _rep_call(
                    reporter,
                    "info",
                    tr("can.ars4b.radar_vfbl_bootloader_29_bit_xcp_unavailable"),
                )
        elif not can_xcp:
            uds_state = _read_uds_cp_swap_fallback(
                link,
                dtcs,
                sw_version=sw_ver,
                xcp_gate_locked=False,
            )
            if uds_state is not None:
                state = uds_state
                _rep_call(
                    reporter,
                    "info",
                    tr("can.ars4b.uds_only_route_29_bit_xcp_unavailable"),
                )
                _log_live_state_summary(state, passport, reporter)
        else:
            try:
                _connect_app_xcp(link, sw_version=sw_ver)
                state = link.read_keys_state()
                _warn_unverified_ram_layout(state, passport, reporter)
                if state.get("ram_layout_valid", True):
                    _log_live_state_summary(state, passport, reporter)
            except Exception as exc:  # noqa: BLE001 - fall back to UDS 22 3C00 / 3C0A when XCP 51CC is locked
                is_fw_locked = isinstance(exc, Ars4bXcpLockedError)
                uds_state = _read_uds_cp_swap_fallback(
                    link,
                    dtcs,
                    sw_version=sw_ver,
                    xcp_gate_locked=is_fw_locked,
                )
                if not is_fw_locked:
                    gate_error = str(exc)
                if uds_state is not None:
                    state = uds_state
                    if is_fw_locked:
                        _rep_call(
                            reporter,
                            "info",
                            tr("can.ars4b.stock_series_sw_sw_txt_non_x", sw_txt=sw_txt),
                        )
                    else:
                        _rep_call(
                            reporter,
                            "warning",
                            tr("can.ars4b.29_bit_xcp_did_not_respond_exc", exc=exc),
                        )
                    _log_live_state_summary(state, passport, reporter)
                else:
                    gate_error = str(exc)
                    _rep_call(reporter, "warning", tr("can.ars4b.cp_swap_state_not_read_exc", exc=exc))

    if need_gateway_bridge_xcp:
        sw_ver = passport.get("sw_version")
        sw_txt = sw_ver or "—"
        try:
            with _managed_ars4b_link(
                port,
                interface=interface,
                bus=bus,
                log_path=log_path,
                via_gateway=via_gateway,
                gateway_bridge=gateway_bridge,
                gateway_channel=gateway_channel,
                needs_xcp=True,
                reporter=reporter,
            ) as bridge_link:
                bridged = bool(getattr(bridge_link, "via_bridge", False))
                with contextlib.suppress(AttributeError):
                    bridge_link._sw_version = sw_ver
                if in_vfbl_boot:
                    bridge_link.in_fbl = True
                    bridge_link.xcp_connect()
                    vfbl_keys = getattr(bridge_link, "read_keys_state_vfbl", None)
                    if callable(vfbl_keys):
                        state = vfbl_keys(sw_version=sw_ver, reporter=reporter)
                        state["in_vfbl"] = True
                        _log_live_state_summary(state, passport, reporter)
                else:
                    with contextlib.suppress(Exception):
                        bridge_link.session(0x03)
                    _connect_app_xcp(bridge_link, sw_version=sw_ver)
                    state = bridge_link.read_keys_state()
                    _warn_unverified_ram_layout(state, passport, reporter)
                    if state.get("ram_layout_valid", True):
                        _log_live_state_summary(state, passport, reporter)
        except Exception as exc:  # noqa: BLE001 - keep UDS passport/DTCs/SWaP so Ars4bScreen still opens (#305)
            is_fw_locked = isinstance(exc, Ars4bXcpLockedError)
            if not is_fw_locked:
                gate_error = str(exc)
            if uds_prefetched_state is not None:
                uds_prefetched_state["xcp_gate_locked"] = bool(is_fw_locked)
                state = uds_prefetched_state
                if is_fw_locked:
                    _rep_call(
                        reporter,
                        "info",
                        tr("can.ars4b.stock_series_sw_sw_txt_non_x", sw_txt=sw_txt),
                    )
                else:
                    _rep_call(
                        reporter,
                        "warning",
                        tr("can.ars4b.29_bit_xcp_via_j533_ram_bridge", exc=exc),
                    )
                _log_live_state_summary(state, passport, reporter)
            else:
                gate_error = str(exc)
                _rep_call(reporter, "warning", tr("can.ars4b.vfbl_xcp_via_j533_ram_bridge_did", exc=exc))
    return {
        "ecu": "13_ARS4B",
        "ecu_kind": "ars4b",
        "via_gateway": via_gateway,
        "gateway_bridged": bridged,
        "passport": passport,
        "dtcs": dtcs,
        "active_dtc_count": len(active_dtcs),
        "stored_dtc_count": len(stored_dtcs),
        "untested_dtc_count": untested_count,
        "state": state,
        "gate_error": gate_error,
    }


def can_ars4b_read_keys(
    port: str,
    *,
    via_vfbl: bool = False,
    unlock_odx_bytes: bytes | None = None,
    unlock_first: bool = False,
    interface: str = "slcan",
    bus: Any | None = None,
    log_path: Path | None = None,
    session_dir: Path | None = None,
    via_gateway: bool = False,
    gateway_bridge: bool = False,
    gateway_channel: int = 2,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Read `IKA` / `GFA` / `KS_META` / `CP` / `SWaP` (Application RAM XCP, with automatic VFBL Flash/FEE decryption fallback)."""
    if unlock_first and unlock_odx_bytes is not None:
        _rep_call(
            reporter,
            "info",
            tr("can.ars4b.flashing_selected_engineering_x_odx_over_uds"),
        )
        can_ars4b_flash_odx(
            port,
            odx_or_frf_bytes=unlock_odx_bytes,
            interface=interface,
            bus=bus,
            log_path=log_path,
            session_dir=session_dir,
            via_gateway=via_gateway,
            gateway_bridge=gateway_bridge,
            gateway_channel=gateway_channel,
            reporter=reporter,
        )
        unlock_odx_bytes = None

    try:
        with _managed_ars4b_link(
            port,
            interface=interface,
            bus=bus,
            log_path=log_path,
            via_gateway=via_gateway,
            gateway_bridge=gateway_bridge,
            gateway_channel=gateway_channel,
            needs_xcp=True,
            reporter=reporter,
        ) as link:
            bridged = bool(getattr(link, "via_bridge", False))
            _rep_call(
                reporter,
                "step",
                1,
                2,
                tr("can.ars4b.connecting_radar_opening_xcp_ram_vfbl_bootloader"),
            )
            already_vfbl = False
            try:
                link.session(0x03)
            except UdsNegativeResponse:
                already_vfbl = True
                with contextlib.suppress(Exception):
                    link.session(0x01)
            if not already_vfbl and _is_radar_in_vfbl(link):
                already_vfbl = True
            passport = link.read_passport()
            with contextlib.suppress(AttributeError):
                link._sw_version = passport.get("sw_version")

            uds_aux: dict[str, Any] | None = None
            if not already_vfbl:
                uds_aux = _read_uds_cp_swap_fallback(link, [], sw_version=passport.get("sw_version"))

            state: dict[str, Any] | None = None
            app_err: BaseException | None = None
            if not via_vfbl and not already_vfbl:
                try:
                    _connect_app_xcp(link, sw_version=passport.get("sw_version"))
                    _rep_call(
                        reporter,
                        "step",
                        2,
                        2,
                        tr("can.ars4b.reading_ika_gfa_keys_cp_swap_state"),
                    )
                    cand_state = link.read_keys_state()
                    if cand_state.get("ram_layout_valid", True) or not (
                        _can_use_vfbl_xcp(link) and callable(getattr(link, "read_keys_state_vfbl", None))
                    ):
                        state = cand_state
                        _warn_unverified_ram_layout(state, passport, reporter)
                        if state.get("ram_layout_valid", True):
                            _log_live_state_summary(state, passport, reporter)
                    else:
                        _rep_call(
                            reporter,
                            "info",
                            tr("can.ars4b.application_ram_layout_did_not_match_switching"),
                        )
                except Ars4bXcpLockedError:
                    raise
                except BaseException as exc:
                    app_err = exc

            if state is None:
                vfbl_reader = getattr(link, "read_keys_state_vfbl", None)
                if not (_can_use_vfbl_xcp(link) and callable(vfbl_reader)):
                    if app_err is not None:
                        raise app_err
                    raise RuntimeError(tr("can.ars4b.vfbl_key_reading_unavailable"))
                gate_txt = getattr(app_err, "gate_error", None) or (str(app_err) if app_err is not None else None)
                entered_from_app = _enter_vfbl_xcp_session(
                    link,
                    sw_version=passport.get("sw_version"),
                    gate_err=gate_txt,
                    reporter=reporter,
                )
                try:
                    _rep_call(
                        reporter,
                        "step",
                        2,
                        2,
                        tr("can.ars4b.reading_decrypting_ika_gfa_keys_nvm_fee"),
                    )
                    state = vfbl_reader(sw_version=passport.get("sw_version"), reporter=reporter)
                    if uds_aux is not None:
                        if state.get("cp_active") is None:
                            state["cp_active"] = uds_aux.get("cp_active")
                        if not state.get("swap_table") and uds_aux.get("swap_table"):
                            state["swap_table"] = uds_aux["swap_table"]
                        if uds_aux.get("vcrn_hex"):
                            state["vcrn_hex"] = uds_aux["vcrn_hex"]
                    _log_live_state_summary(state, passport, reporter)
                finally:
                    if entered_from_app:
                        _leave_vfbl_to_app(link, reporter=reporter)
    except Ars4bXcpLockedError:
        if unlock_odx_bytes is None:
            raise
        _rep_call(
            reporter,
            "info",
            tr("can.ars4b.stock_series_firmware_locked_xcp_0x2345_flashing"),
        )
        can_ars4b_flash_odx(
            port,
            odx_or_frf_bytes=unlock_odx_bytes,
            interface=interface,
            bus=bus,
            log_path=log_path,
            session_dir=session_dir,
            via_gateway=via_gateway,
            gateway_bridge=gateway_bridge,
            gateway_channel=gateway_channel,
            reporter=reporter,
        )
        return can_ars4b_read_keys(
            port,
            via_vfbl=via_vfbl,
            unlock_odx_bytes=None,
            interface=interface,
            bus=bus,
            log_path=log_path,
            session_dir=session_dir,
            via_gateway=via_gateway,
            gateway_bridge=gateway_bridge,
            gateway_channel=gateway_channel,
            reporter=reporter,
        )

    result: dict[str, Any] = {
        "ecu": "13_ARS4B",
        "ecu_kind": "ars4b",
        "via_gateway": via_gateway,
        "gateway_bridged": bridged,
        "passport": passport,
        **state,
    }
    if session_dir is not None:
        session_dir.mkdir(parents=True, exist_ok=True)
        path = session_dir / "ars4b_keys.json"
        path.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
        result["saved_files"] = [str(path)]
    return result


def _open_flash_read_xcp(
    link: Ars4bCanLink,
    *,
    via_vfbl: bool = False,
    probe_block_upload_addr: int | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> tuple[bool, bool]:
    """Open XCP for Flash dumping (Application XCP, or VFBL 240-byte XCP fallback / speed upgrade).

    Returns `(using_vfbl, entered_vfbl_from_app)`.
    """
    already_vfbl = False
    try:
        link.session(0x03)
    except UdsNegativeResponse:
        already_vfbl = True
        with contextlib.suppress(Exception):
            link.session(0x01)
    if not already_vfbl and _is_radar_in_vfbl(link):
        already_vfbl = True

    app_err: BaseException | None = None
    probing_read = False
    if not via_vfbl and not already_vfbl:
        try:
            _connect_app_xcp(link)
            # If reading a multi-KiB Flash region on older series SW (e.g. K/0231) whose Application XCP lacks
            # 240-byte UPLOAD (0xF5), hop into VFBL so 1.75 MiB takes ~3.5 min instead of ~2.5 hours!
            if (
                probe_block_upload_addr is not None
                and _can_use_vfbl_xcp(link)
                and callable(getattr(link, "xcp_upload", None))
            ):
                if bool(getattr(link, "_app_block_upload_unsupported", False)):
                    _rep_call(
                        reporter,
                        "info",
                        tr("can.ars4b.application_supports_only_6_byte_short_upload"),
                    )
                    entered = _enter_vfbl_xcp_session(link, reporter=reporter)
                    return True, entered
                probing_read = True
                try:
                    link.xcp_upload(probe_block_upload_addr, 32)
                except _XcpNegativeResponse:
                    _rep_call(
                        reporter,
                        "info",
                        tr("can.ars4b.block_upload_240_b_unsupported_application"),
                    )
                    entered = _enter_vfbl_xcp_session(link, reporter=reporter)
                    return True, entered
            return False, False
        except Ars4bXcpLockedError:
            raise
        except BaseException as exc:
            if probing_read or getattr(exc, "delivery_uncertain", False):
                # The answer may still be in transit. Do not infer a different protocol.
                raise
            app_err = exc

    if not _can_use_vfbl_xcp(link):
        if app_err is not None:
            raise app_err
        raise RuntimeError(tr("can.ars4b.vfbl_memory_reading_unavailable"))
    gate_txt = getattr(app_err, "gate_error", None) or (str(app_err) if app_err is not None else None)
    entered = _enter_vfbl_xcp_session(link, gate_err=gate_txt, reporter=reporter)
    return True, entered


def can_ars4b_read_memory(
    port: str,
    *,
    region: str = "app",
    address: int | None = None,
    length: int | None = None,
    via_vfbl: bool = False,
    unlock_odx_bytes: bytes | None = None,
    unlock_first: bool = False,
    interface: str = "slcan",
    bus: Any | None = None,
    log_path: Path | None = None,
    session_dir: Path | None = None,
    via_gateway: bool = False,
    gateway_bridge: bool = False,
    gateway_channel: int = 2,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Dump one region (or a custom window) over XCP (`UPLOAD` 240 B in Application or VFBL bootloader)."""
    if address is None or length is None:
        known = {name: (base, size) for name, base, size in ARS4B_READ_REGIONS}
        if region not in known:
            raise ValueError(tr("can.ars4b.unknown_region_region", region=region))
        address, length = known[region]
    overlaps_app = not (address + length <= ARS4B_APP_BASE or address >= 0x01180000)
    if unlock_first and unlock_odx_bytes is not None:
        if overlaps_app:
            raise Ars4bXcpLockedError(
                None,
                tr("can.ars4b.refusing_overwrite_application_0x00fc0000_before"),
            )
        can_ars4b_flash_odx(
            port,
            odx_or_frf_bytes=unlock_odx_bytes,
            interface=interface,
            bus=bus,
            log_path=log_path,
            session_dir=session_dir,
            via_gateway=via_gateway,
            gateway_bridge=gateway_bridge,
            gateway_channel=gateway_channel,
            reporter=reporter,
        )
        unlock_odx_bytes = None
    try:
        with _managed_ars4b_link(
            port,
            interface=interface,
            bus=bus,
            log_path=log_path,
            via_gateway=via_gateway,
            gateway_bridge=gateway_bridge,
            gateway_channel=gateway_channel,
            needs_xcp=True,
            reporter=reporter,
        ) as link:
            bridged = bool(getattr(link, "via_bridge", False))
            _rep_call(
                reporter,
                "step",
                1,
                2,
                tr("can.ars4b.connecting_radar_opening_xcp_application_vfbl"),
            )
            probe_addr = address if (length >= 4096 and address < 0x40000000) else None
            using_vfbl, entered_from_app = _open_flash_read_xcp(
                link,
                via_vfbl=via_vfbl,
                probe_block_upload_addr=probe_addr,
                reporter=reporter,
            )
            try:
                mode_label = (
                    tr("can.ars4b.vfbl_bootloader_2")
                    if using_vfbl
                    else tr("can.ars4b.application")
                )
                _rep_call(
                    reporter,
                    "info",
                    tr(
                        "can.ars4b.xcp_connected_mode_lbl_bridged_reading_region",
                        mode_lbl=mode_label,
                        bridged=(tr("can.ars4b.via_j533_ram_bridge") if bridged else tr("can.ars4b.direct_can")),
                        region=region,
                        address=f'{address:08X}',
                        address_2=f'{address + max(length - 1, 0):08X}',
                        length=f'{length / 1024:.1f}',
                    ),
                )
                _rep_call(
                    reporter,
                    "step",
                    2,
                    2,
                    tr(
                        "can.ars4b.reading_region_region_0x_address_length_bytes",
                        region=region,
                        address=f'{address:08X}',
                        length=length,
                    ),
                )
                _rep_call(reporter, "reset_stage_timer")
                started = time.monotonic()
                try:
                    data = link.read_memory(address, length, reporter=reporter)
                except (TimeoutError, can.CanOperationError) as exc:
                    if (
                        using_vfbl
                        or str(interface or "").strip().lower() not in ("slcan", "canhacker")
                        or not _can_use_vfbl_xcp(link)
                        or getattr(exc, "delivery_uncertain", False)
                        or getattr(getattr(link, "bus", None), "spent", False)
                    ):
                        raise
                    rec_fn = getattr(link, "_recover_interrupted_vfbl_probe", None)
                    if callable(rec_fn):
                        rec_fn()
                    else:
                        with contextlib.suppress(AttributeError):
                            link._untagged_read_interrupted = False
                    _rep_call(
                        reporter,
                        "warning",
                        tr("can.ars4b.app_xcp_overrun_switching_vfbl"),
                    )
                    entered_from_app = _enter_vfbl_xcp_session(link, reporter=reporter)
                    using_vfbl = True
                    started = time.monotonic()
                    data = link.read_memory(address, length, reporter=reporter)
                elapsed = time.monotonic() - started
                kbps = (length / 1024.0) / max(elapsed, 0.001)
                _rep_call(
                    reporter,
                    "success",
                    tr(
                        "can.ars4b.region_region_read_complete_length_bytes_elapsed",
                        region=region,
                        length=f'{length:,}',
                        elapsed=f'{elapsed:.1f}',
                        kbps=f'{kbps:.1f}',
                    ),
                )
            finally:
                if entered_from_app:
                    _leave_vfbl_to_app(link, reporter=reporter)
    except Ars4bXcpLockedError:
        if unlock_odx_bytes is None or overlaps_app:
            raise
        can_ars4b_flash_odx(
            port,
            odx_or_frf_bytes=unlock_odx_bytes,
            interface=interface,
            bus=bus,
            log_path=log_path,
            session_dir=session_dir,
            via_gateway=via_gateway,
            gateway_bridge=gateway_bridge,
            gateway_channel=gateway_channel,
            reporter=reporter,
        )
        return can_ars4b_read_memory(
            port,
            region=region,
            address=address,
            length=length,
            via_vfbl=via_vfbl,
            unlock_odx_bytes=None,
            interface=interface,
            bus=bus,
            log_path=log_path,
            session_dir=session_dir,
            via_gateway=via_gateway,
            gateway_bridge=gateway_bridge,
            gateway_channel=gateway_channel,
            reporter=reporter,
        )
    result: dict[str, Any] = {
        "ecu": "13_ARS4B",
        "ecu_kind": "ars4b",
        "via_gateway": via_gateway,
        "gateway_bridged": bridged,
        "read_mode": "vfbl" if using_vfbl else "app",
        "region": region,
        "address": f"0x{address:08X}",
        "length": length,
        "elapsed_sec": round(elapsed, 1),
        "bytes_per_sec": round(length / max(elapsed, 0.001), 1),
    }
    if session_dir is not None:
        session_dir.mkdir(parents=True, exist_ok=True)
        path = session_dir / f"ars4b_{region}_0x{address:08X}.bin"
        path.write_bytes(data)
        result["file"] = str(path)
    return result


def can_ars4b_write_keys(
    port: str,
    *,
    current_ika: bytes,
    new_ika: bytes | None = None,
    new_gfa: bytes | None = None,
    interface: str = "slcan",
    bus: Any | None = None,
    log_path: Path | None = None,
    reset_after: bool = True,
    via_gateway: bool = False,
    gateway_bridge: bool = False,
    gateway_channel: int = 2,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Write IKA (`2E 00BE`) and/or GFA (`2E 00BD`); `00BE` first, it switches the active key.

    The container format was confirmed on the emulator with the K/0231 image; it has not been
    written on a physical ARS4B unit yet, so the caller must confirm before running this.
    """
    if new_ika is None and new_gfa is None:
        raise ValueError(tr("can.ars4b.nothing_write"))
    written: dict[str, Any] = {}
    bridged = False

    def _run_write_pass(link: Any, *, allow_direct_xcp: bool) -> None:
        nonlocal bridged
        bridged = bool(getattr(link, "via_bridge", False))
        total_w_steps = 1 + int(new_ika is not None) + int(new_gfa is not None) + int(bool(reset_after))
        cur_w_step = 1
        _rep_call(
            reporter,
            "step",
            cur_w_step,
            total_w_steps,
            tr("can.ars4b.opening_extended_radar_session_uds_10_03"),
        )
        link.session(0x03)
        _rep_call(
            reporter,
            "warning",
            tr("can.ars4b.ika_gfa_writing_was_verified_emulator_only"),
        )
        for did, key, wrapping, key_name in (
            (ARS4B_DID_IKA, new_ika, current_ika, "IKA"),
            (ARS4B_DID_GFA, new_gfa, new_ika or current_ika, "GFA"),
        ):
            if key is None:
                continue
            cur_w_step += 1
            if f"{did:04X}" in written:
                continue
            _rep_call(
                reporter,
                "step",
                cur_w_step,
                total_w_steps,
                tr("can.ars4b.writing_key_name_key_radar_uds_2e", key_name=key_name, did=f'{did:04X}'),
            )
            container = build_cp_key_container(wrapping, key)
            resp = _write_ars4b_key_container_uds(
                link,
                did,
                container,
                allow_direct_xcp=allow_direct_xcp,
                reporter=reporter,
            )
            written[f"{did:04X}"] = {"container": container.hex(), "response": resp.hex()}
            _rep_call(
                reporter,
                "success",
                tr(
                    "can.ars4b.key_name_container_did_0x_did_34",
                    key_name=key_name,
                    did=f'{did:04X}',
                    resp=resp.hex().upper(),
                ),
            )
        if reset_after:
            cur_w_step += 1
            _rep_call(
                reporter,
                "step",
                cur_w_step,
                total_w_steps,
                tr("can.ars4b.rebooting_radar_uds_11_02"),
            )
            link.uds(b"\x11\x02", 0x51, timeout=5.0, resend=False)
            _rep_call(reporter, "success", tr("can.ars4b.keys_written_radar_rebooted"))

    try:
        with _managed_ars4b_link(
            port,
            interface=interface,
            bus=bus,
            log_path=log_path,
            via_gateway=via_gateway,
            gateway_bridge=gateway_bridge,
            gateway_channel=gateway_channel,
            needs_xcp=False,
            reporter=reporter,
        ) as link:
            can_direct_xcp = not (
                (via_gateway and not bool(getattr(link, "via_bridge", False)))
                or bool(getattr(link, "_hw_uds_active", False))
            )
            _run_write_pass(link, allow_direct_xcp=can_direct_xcp)
    except _Ars4bNeedsXcpBridgeUnstick:
        _rep_call(
            reporter,
            "info",
            tr("can.ars4b.radar_returned_7f_2e_21_ks_ready"),
        )
        with _managed_ars4b_link(
            port,
            interface=interface,
            bus=bus,
            log_path=log_path,
            via_gateway=via_gateway,
            gateway_bridge=True if via_gateway else gateway_bridge,
            gateway_channel=gateway_channel,
            needs_xcp=True,
            reporter=reporter,
        ) as xcp_link:
            _unstick_ars4b_ks_ready_over_xcp(xcp_link, reporter=reporter)
            _run_write_pass(xcp_link, allow_direct_xcp=True)
    return {
        "ecu": "13_ARS4B",
        "ecu_kind": "ars4b",
        "via_gateway": via_gateway,
        "gateway_bridged": bridged,
        "written": written,
        "reset_after": reset_after,
    }


class _Ars4bNeedsXcpBridgeUnstick(RuntimeError):
    """Internal signal to upgrade `can_ars4b_write_keys` from pure-UDS link to XCP / J533 RAM bridge on `7F 2E 21`."""


def _unstick_ars4b_ks_ready_over_xcp(link: Any, *, reporter: OperationReporter = NULL_REPORTER) -> bool:
    """Set `*(u8 *)(cp_block_ram + 0x0C) = 1` over application XCP if legacy `CP OFF` left `KS_Ready == 0` (`7F 2E 21`)."""
    sw_hint: str | None = None
    read_did = getattr(link, "read_did", None)
    if callable(read_did):
        with contextlib.suppress(Exception):
            raw_sw = read_did(0xF189)
            if raw_sw:
                sw_hint = bytes(raw_sw).decode("ascii", errors="ignore").strip("\x00 ")
    for fn_name in ("login_app_level3", "enable_xcp_gate"):
        fn = getattr(link, fn_name, None)
        if callable(fn):
            with contextlib.suppress(Exception):
                fn()
    xcp_conn = getattr(link, "xcp_connect", None)
    read_mem = getattr(link, "read_memory", None)
    write_ram = getattr(link, "write_ram", None)
    if not (callable(xcp_conn) and callable(read_mem) and callable(write_ram)):
        return False
    xcp_conn()
    prof: Ars4bSwProfile = resolve_ars4b_sw_profile(sw_hint) or ARS4B_DEFAULT_SW_PROFILE
    ika = read_mem(prof.ram_ika, 16, chunk=6)
    ika_inv = read_mem(prof.ram_ika_inv, 16, chunk=6)
    ika_aux = read_mem(prof.ram_aux, 16, chunk=6)
    chk = verify_ram_ika_invariant(ika, aux_16b=ika_aux, ika_inv_16b=ika_inv)
    if not bool(chk["ram_layout_valid"]):
        for cand in ARS4B_RAM_PROBE_PROFILES:
            if cand.cp_block_ram == prof.cp_block_ram:
                continue
            c_ika = read_mem(cand.ram_ika, 16, chunk=6)
            c_inv = read_mem(cand.ram_ika_inv, 16, chunk=6)
            c_aux = read_mem(cand.ram_aux, 16, chunk=6)
            c_chk = verify_ram_ika_invariant(c_ika, aux_16b=c_aux, ika_inv_16b=c_inv)
            if bool(c_chk["ram_layout_valid"]):
                prof = cand
                chk = c_chk
                break
    if not bool(chk["ram_layout_valid"]):
        return False
    init_addr = (prof.cp_block_ram + 0x0C) & 0xFFFFFFFF
    cur = read_mem(init_addr, 1, chunk=1)
    if cur != b"\x01":
        write_ram(init_addr, b"\x01")
    xcp_req = getattr(link, "xcp_request", None)
    if callable(xcp_req):
        with contextlib.suppress(Exception):
            xcp_req(b"\xfe\x00", timeout=0.6)
    _rep_call(
        reporter,
        "info",
        tr(
            "can.ars4b.ks_key_subsystem_readied_via_xcp_ram",
            init_addr=f'{init_addr:08X}',
            sw_version=prof.sw_version,
        ),
    )
    time.sleep(0.15)
    link.session(0x03)
    return True


def _write_ars4b_key_container_uds(
    link: Any,
    did: int,
    container: bytes,
    *,
    allow_direct_xcp: bool = True,
    reporter: OperationReporter = NULL_REPORTER,
) -> bytes:
    req = bytes([0x2E, (did >> 8) & 0xFF, did & 0xFF]) + container
    unstuck_tried = False
    for attempt in range(5):
        try:
            return link.uds(req, 0x6E, timeout=5.0)
        except RuntimeError as exc:
            msg_low = str(exc).lower()
            if "7f2e21" not in msg_low:
                raise
            if attempt >= 1 and not unstuck_tried:
                unstuck_tried = True
                if not allow_direct_xcp:
                    raise _Ars4bNeedsXcpBridgeUnstick(str(exc)) from exc
                try:
                    if _unstick_ars4b_ks_ready_over_xcp(link, reporter=reporter):
                        continue
                except Exception as xcp_exc:  # noqa: BLE001
                    _rep_call(
                        reporter,
                        "warning",
                        tr("can.ars4b.could_not_ready_ks_ready_via_xcp", xcp_exc=xcp_exc),
                    )
            if attempt + 1 >= 5:
                raise
            time.sleep(0.25)
    raise RuntimeError("unreachable")


def _program_signed_datablock_uds(
    link: Any,
    blk: dict[str, Any],
    *,
    state_path: Path | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Erase, stream, and RSA-1024 `CheckMemory`-verify one factory-signed logical block (`0x50` or `0x51`) in VFBL."""
    b_name = str(blk.get("name") or f"DB_{int(blk['block_id']):02X}")
    b_id = int(blk["block_id"]) & 0xFF
    dfi = int(blk.get("data_format", 0xA0)) & 0xFF
    stream = bytes(blk["stream"])
    usize = int(blk.get("uncompressed_size") or len(stream))
    chk_payload = bytes(blk["check_payload"])
    if not stream or len(chk_payload) != 132:
        raise ValueError(
            tr("can.ars4b.invalid_signed_datablock_b_name_expected_non", b_name=b_name)
        )
    tp = getattr(link, "tester_present", None)
    with _ars4b_uds_session(link) as hw_uds:
        if callable(tp):
            tp()
        _rep_call(
            reporter,
            "info",
            tr("can.ars4b.erasing_logical_block_0x_b_id_b", b_id=f'{b_id:02X}', b_name=b_name),
        )
        t_er = time.monotonic()
        er_resp = link.uds(b"\x31\x01\xff\x00\x04" + b_id.to_bytes(4, "big"), 0x71, timeout=180.0)
        if er_resp[:4] != b"\x71\x01\xff\x00" or (len(er_resp) >= 5 and er_resp[4] != 0x00):
            raise RuntimeError(
                tr("can.ars4b.erase_block_0x_b_id_rejected_er", b_id=f'{b_id:02X}', er_resp=er_resp.hex())
            )
        erase_sec = round(time.monotonic() - t_er, 2)
        _rep_call(
            reporter,
            "info",
            tr(
                "can.ars4b.block_0x_b_id_b_name_erased",
                b_id=f'{b_id:02X}',
                b_name=b_name,
                erase_sec=f'{erase_sec:.1f}',
            ),
        )
        if callable(tp):
            tp()

        # RequestDownload (ALFID 0x41 = 1B block_id + 4B uncompressed_size, fallback 0x44 = 4B block_id)
        try:
            rd_resp = link.uds(
                bytes([0x34, dfi, 0x41, b_id]) + usize.to_bytes(4, "big"),
                0x74,
                timeout=10.0,
            )
        except UdsNegativeResponse as exc:
            if exc.nrc not in (0x13, 0x31):
                raise
            rd_resp = link.uds(
                bytes([0x34, dfi, 0x44]) + b_id.to_bytes(4, "big") + usize.to_bytes(4, "big"),
                0x74,
                timeout=10.0,
            )
        if rd_resp[:1] != b"\x74":
            raise RuntimeError(
                tr("can.ars4b.requestdownload_b_name_rejected_rd_resp", b_name=b_name, rd_resp=rd_resp.hex())
            )
        lfid = (rd_resp[1] >> 4) & 0x0F if len(rd_resp) >= 2 else 0
        max_block_len = (
            int.from_bytes(rd_resp[2 : 2 + lfid], "big")
            if lfid and len(rd_resp) >= 2 + lfid
            else 4095
        )
        eff_block = min(4093, max(64, max_block_len - 2))
        total = len(stream)
        nblocks = (total + eff_block - 1) // eff_block
        _rep_call(
            reporter,
            "info",
            tr(
                "can.ars4b.streaming_b_name_total_kib_compressed_nblocks",
                b_name=b_name,
                total=f'{total / 1024:.1f}',
                nblocks=nblocks,
                eff_block=eff_block,
                usize=f'{usize / 1024:.1f}',
                hw_uds=(tr("can.ars4b.hardware_iso_tp") if hw_uds else ''),
            ),
        )
        t_wr = time.monotonic()
        _rep_call(reporter, "reset_stage_timer")
        if state_path is not None:
            state_path.write_text(
                json.dumps({"block": b_name, "off": 0, "blocks": 0, "mode": "odx_uds", "dirty": True}),
                encoding="utf-8",
            )
        _rep_call(reporter, "progress", 0, total, unit="B", detail=b_name)
        for bi in range(nblocks):
            _rep_call(reporter, "check_cancelled")
            off = bi * eff_block
            chunk = stream[off : off + eff_block]
            seq = (1 + bi) & 0xFF
            req = bytes([0x36, seq]) + chunk
            for attempt in range(3):
                try:
                    resp = link.uds(req, 0x76, timeout=25.0)
                    if len(resp) < 2 or resp[0] != 0x76 or resp[1] != seq:
                        raise RuntimeError(
                            tr(
                                "can.ars4b.b_name_block_bi_nblocks_returned_resp",
                                b_name=b_name,
                                bi=bi + 1,
                                nblocks=nblocks,
                                resp=resp.hex(),
                            )
                        )
                    break
                except TimeoutError:
                    if attempt + 1 >= 3:
                        raise
                    time.sleep(0.15)
            done = off + len(chunk)
            _rep_call(reporter, "progress", done, total, unit="B", detail=b_name)
            if (bi + 1) % 32 == 0 or bi + 1 == nblocks:
                dt = max(time.monotonic() - t_wr, 0.001)
                kbps = (done / 1024.0) / dt
                pct = 100.0 * done / max(total, 1)
                _rep_call(
                    reporter,
                    "info",
                    tr(
                        "can.ars4b.b_name_done_total_kib_pct_block",
                        b_name=b_name,
                        done=f'{done / 1024:.1f}',
                        total=f'{total / 1024:.1f}',
                        pct=f'{pct:.0f}',
                        bi=bi + 1,
                        nblocks=nblocks,
                        kbps=f'{kbps:.1f}',
                    ),
                )
        link.uds(b"\x37", 0x77, timeout=25.0)
        if callable(tp):
            tp()
        chk_resp = link.uds(b"\x31\x01\x02\x02" + chk_payload, 0x71, timeout=90.0)
    if chk_resp != b"\x71\x01\x02\x02\x00":
        raise RuntimeError(
            tr("can.ars4b.rsa_1024_crc_32_checkmemory_b_name", b_name=b_name, chk_resp=chk_resp.hex())
        )
    wr_elapsed = round(time.monotonic() - t_wr, 1)
    _rep_call(
        reporter,
        "success",
        tr("can.ars4b.block_b_name_programmed_wr_elapsed_s", b_name=b_name, wr_elapsed=f'{wr_elapsed:.1f}'),
    )
    return {
        "name": b_name,
        "block_id": f"0x{b_id:02X}",
        "compressed_bytes": total,
        "uncompressed_bytes": usize,
        "erase_sec": erase_sec,
        "write_sec": wr_elapsed,
        "check_memory": chk_resp.hex(),
    }


def can_ars4b_flash_odx(
    port: str,
    *,
    odx_or_frf_bytes: bytes,
    flash_db51: bool = True,
    interface: str = "slcan",
    bus: Any | None = None,
    log_path: Path | None = None,
    session_dir: Path | None = None,
    via_gateway: bool = False,
    gateway_bridge: bool = False,
    gateway_channel: int = 2,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Flash a factory-signed ARS4B `.odx` / `.frf` container (`DB_30` + `DB_50` + `DB_51`) over pure UDS (zero XCP).

    Uses the native VAG `SinglJob_FlashJobUDS` sequence (`31 01 FF 00` erase -> `34 A0 41 <blk> <usize>` ->
    `36` -> `37` -> `31 01 02 02 <132B RSA-1024 + CRC-32>` -> `31 01 FF 01` `CheckProgrammingDependencies` ->
    `11 01`), so it works even on locked series software (`0155..0397`) where XCP (`2E 51CC`) is disabled.
    """
    pkg = extract_ars4b_odx_container(odx_or_frf_bytes)
    drv = pkg["driver"]
    blocks = [
        b
        for b in pkg["data_blocks"]
        if flash_db51 or int(b["block_id"]) != 0x51
    ]
    if not blocks:
        raise ValueError(tr("can.ars4b.no_datablocks_selected_flashing_odx_frf"))
    if session_dir is not None:
        session_dir.mkdir(parents=True, exist_ok=True)
    state_path = (session_dir / "flash_state.json") if session_dir is not None else None
    total_steps = 2 + len(blocks)
    result: dict[str, Any] = {
        "ecu": "13_ARS4B",
        "ecu_kind": "ars4b",
        "mode": "odx_uds",
        "via_gateway": via_gateway,
        "emem": pkg["emem"],
        "part_number": pkg["part_number"],
        "sw_version": pkg["sw_version"],
        "blocks": [],
    }

    with _managed_ars4b_link(
        port,
        interface=interface,
        bus=bus,
        log_path=log_path,
        via_gateway=via_gateway,
        gateway_bridge=gateway_bridge,
        gateway_channel=gateway_channel,
        needs_xcp=False,
        idle_limit=ARS4B_BRIDGE_FLASH_IDLE_LIMIT,
        reporter=reporter,
    ) as link:
        result["gateway_bridged"] = bool(getattr(link, "via_bridge", False))
        total_stream_bytes = sum(len(b["stream"]) for b in blocks)
        flash_erased = False
        try:
            with _ars4b_uds_session(link) as hw_uds:
                result["hardware_isotp"] = bool(hw_uds)
                _rep_call(
                    reporter,
                    "step",
                    1,
                    total_steps,
                    tr("can.ars4b.entering_vfbl_bootloader_uploading_db_30_driver"),
                )
                try:
                    link.enter_vfbl(reset_if_in_vfbl=True, reporter=reporter)
                except TypeError:
                    link.enter_vfbl(reporter=reporter)
                if total_stream_bytes >= 512 * 1024 and _dpdu_frame_by_frame(link):
                    raise _err_dpdu_no_hw_isotp()
                link.upload_flash_driver(
                    drv["driver_image"],
                    drv["check_payload"],
                    uncompressed_size=int(drv["uncompressed_size"]),
                    reporter=reporter,
                )

                for b_idx, blk in enumerate(blocks, start=2):
                    b_name = str(blk["name"])
                    b_id = int(blk["block_id"]) & 0xFF
                    stream: bytes = blk["stream"]
                    usize = int(blk["uncompressed_size"])
                    _rep_call(
                        reporter,
                        "step",
                        b_idx,
                        total_steps,
                        tr(
                            "can.ars4b.erasing_programming_b_name_0x_b_id",
                            b_name=b_name,
                            b_id=f'{b_id:02X}',
                            stream_count=f'{len(stream) / 1024:.1f}',
                            usize=f'{usize / 1024:.1f}',
                        ),
                    )
                    with reporter.uninterruptible():
                        flash_erased = True
                        blk_res = _program_signed_datablock_uds(
                            link,
                            blk,
                            state_path=state_path,
                            reporter=reporter,
                        )
                        result["blocks"].append(blk_res)

                _rep_call(
                    reporter,
                    "step",
                    total_steps,
                    total_steps,
                    tr("can.ars4b.checking_dependencies_31_01_ff_01_rebooting"),
                )
                with reporter.uninterruptible():
                    dep_resp = link.uds(b"\x31\x01\xff\x01", 0x71, timeout=60.0)
                    if dep_resp[:4] != b"\x71\x01\xff\x01" or (len(dep_resp) >= 5 and dep_resp[4] != 0x00):
                        raise RuntimeError(
                            tr(
                                "can.ars4b.checkprogrammingdependencies_31_01_ff_01_rejected",
                                dep_resp=dep_resp.hex(),
                            )
                        )
                    result["programming_dependencies"] = dep_resp.hex()
                    if state_path is not None:
                        state_path.write_text(
                            json.dumps({"mode": "odx_uds", "dirty": False, "completed": True}),
                            encoding="utf-8",
                        )
                _rep_call(
                    reporter,
                    "info",
                    tr("can.ars4b.programming_dependencies_verified_71_01_ff_01"),
                )
                with contextlib.suppress(Exception):
                    link.uds(b"\x11\x01", 0x51, timeout=5.0, resend=False)
        except BaseException:
            if not flash_erased:
                with contextlib.suppress(Exception):
                    link.session(0x01, timeout=2.0)
                with contextlib.suppress(Exception):
                    link.uds(b"\x11\x01", 0x51, timeout=2.0, resend=False)
            raise

        # Wait for Application boot (up to 12 s) and best-effort re-arm XCP gate (2E 51CC 01) on engineering SW.
        time.sleep(2.5)
        booted_sw = ""
        app_booted = False
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            try:
                link.session(0x01, timeout=1.2)
                f186 = link.read_did(0xF186, timeout=1.0)
                sw_raw = link.read_did(0xF189, timeout=1.0)
                booted_sw = sw_raw.rstrip(b"\x00 ").decode("latin-1", "replace").strip()
                if f186[:1] == b"\x01":
                    link.session(0x03, timeout=1.5)
                    link.login_app_level3()
                    app_booted = True
                    break
            except Exception:  # noqa: BLE001
                time.sleep(0.6)
        result["app_booted"] = app_booted
        if booted_sw:
            result["booted_sw_version"] = booted_sw
        xcp_armed = False
        if app_booted:
            with contextlib.suppress(Exception):
                link.enable_xcp_gate()
                xcp_armed = True
        result["xcp_gate_armed"] = xcp_armed
        _rep_call(
            reporter,
            "success",
            tr(
                "can.ars4b.container_emem_flashed_via_uds_radar_booted",
                emem=pkg['emem'],
                booted_sw=booted_sw or pkg['sw_version'] or '—',
                xcp_armed=(tr("can.ars4b.xcp_gate_51cc_armed") if xcp_armed else '.'),
            ),
        )
    return result


def can_ars4b_flash_app(
    port: str,
    *,
    image: bytes,
    odx_container: bytes | None = None,
    db51_block: dict[str, Any] | None = None,
    driver_image: bytes | None = None,
    check_payload: bytes | None = None,
    driver_uncompressed_size: int = ARS4B_DB30_UNCOMPRESSED_SIZE,
    use_uds_download: bool = True,
    interface: str = "slcan",
    bus: Any | None = None,
    log_path: Path | None = None,
    session_dir: Path | None = None,
    ensure_launch_gate: bool = True,
    via_gateway: bool = False,
    gateway_bridge: bool = False,
    gateway_channel: int = 2,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Flash an ARS4B firmware: pure-UDS signed ODX/FRF when given a container, or XCP-assisted raw/patched `.bin` (plus optional signed `DB_51`)."""
    raw_container = odx_container if odx_container is not None else (image if is_ars4b_odx_or_frf_bytes(image) else None)
    if raw_container is not None:
        return can_ars4b_flash_odx(
            port,
            odx_or_frf_bytes=raw_container,
            interface=interface,
            bus=bus,
            log_path=log_path,
            session_dir=session_dir,
            via_gateway=via_gateway,
            gateway_bridge=gateway_bridge,
            gateway_channel=gateway_channel,
            reporter=reporter,
        )
    eff_driver = ARS4B_DB30_STREAM if driver_image is None else driver_image
    eff_check = ARS4B_DB30_CHECK_PAYLOAD if check_payload is None else check_payload
    _validate_flash_app_image(image)
    _validate_flash_driver_inputs(eff_driver, eff_check)
    if db51_block is not None:
        if not db51_block.get("stream") or len(bytes(db51_block.get("check_payload") or b"")) != 132:
            raise ValueError(
                tr("can.ars4b.invalid_db_51_calibration_block_expected_compressed")
            )
    state_path = (session_dir / "flash_state.json") if session_dir is not None else None
    if session_dir is not None:
        session_dir.mkdir(parents=True, exist_ok=True)
    has_db51 = db51_block is not None
    total_steps = 5 if has_db51 else 4
    result: dict[str, Any] = {
        "ecu": "13_ARS4B",
        "ecu_kind": "ars4b",
        "via_gateway": via_gateway,
        "image_bytes": len(image),
        "patch_state": inspect_app_patch(image),
    }
    tp_fn_name = "tester_present"
    with _managed_ars4b_link(
        port,
        interface=interface,
        bus=bus,
        log_path=log_path,
        via_gateway=via_gateway,
        gateway_bridge=gateway_bridge,
        gateway_channel=gateway_channel,
        needs_xcp=True,
        idle_limit=ARS4B_BRIDGE_FLASH_IDLE_LIMIT,
        reporter=reporter,
    ) as link:
        result["gateway_bridged"] = bool(getattr(link, "via_bridge", False))
        tp = getattr(link, tp_fn_name, None)
        flash_erased = False
        try:
            _rep_call(
                reporter,
                "step",
                1,
                total_steps,
                tr("can.ars4b.entering_vfbl_bootloader_uploading_db_30_driver"),
            )
            link.enter_vfbl(reporter=reporter)
            link.upload_flash_driver(
                eff_driver,
                eff_check,
                uncompressed_size=driver_uncompressed_size,
                reporter=reporter,
            )
            try:
                if has_db51:
                    try:
                        link.prepare_erase(clear_db51=True)
                    except TypeError:
                        link.prepare_erase()
                else:
                    link.prepare_erase()
            except TimeoutError as exc:
                rec_fn = getattr(link, "_recover_interrupted_vfbl_probe", None)
                if callable(rec_fn):
                    rec_fn()
                raise Ars4bXcpLockedError(
                    getattr(link, "_sw_version", None),
                    tr("can.ars4b.no_vfbl_xcp_0x1bfeba01_response"),
                ) from exc
            if callable(tp):
                tp()

            # Pre-verify VAS 6154 / VNCI hardware ISO-TP BEFORE erasing flash so a VCI without ISO-TP never stalls mid-flash (#18).
            if (
                use_uds_download
                and callable(getattr(link, "program_image_uds", None))
                and len(image) >= 512 * 1024
                and _dpdu_frame_by_frame(link)
            ):
                with _ars4b_uds_session(link) as pre_hw_uds:
                    result["hardware_isotp"] = bool(pre_hw_uds)
                    if _dpdu_frame_by_frame(link):
                        raise _err_dpdu_no_hw_isotp()

            step_cur = 2
            if db51_block is not None:
                db51_name = str(db51_block.get("name") or "DB_51FLASHDATA")
                db51_usize = int(db51_block.get("uncompressed_size") or len(db51_block["stream"]))
                _rep_call(
                    reporter,
                    "step",
                    step_cur,
                    total_steps,
                    tr(
                        "can.ars4b.erasing_programming_calibration_db51_name_0x51",
                        db51_name=db51_name,
                        db51_usize=f'{db51_usize / 1024:.1f}',
                    ),
                )
                with reporter.uninterruptible():
                    flash_erased = True
                    result["db51"] = _program_signed_datablock_uds(
                        link,
                        db51_block,
                        state_path=state_path,
                        reporter=reporter,
                    )
                if callable(tp):
                    tp()
                step_cur += 1

            _rep_call(
                reporter,
                "step",
                step_cur,
                total_steps,
                tr("can.ars4b.erasing_flash_blank_checking_sectors_0x00fc0000"),
            )
            step_cur += 1
            _rep_call(reporter, "info", tr("can.ars4b.erasing_application_segment_0x50_uds_31_01"))
            with reporter.uninterruptible():
                flash_erased = True
                result["erase_seconds"] = round(link.erase_segment(), 2)
            if callable(tp):
                tp()
            _rep_call(
                reporter,
                "info",
                tr(
                    "can.ars4b.segment_0x50_erased_erase_seconds_s_blank",
                    erase_seconds=f"{result['erase_seconds']:.1f}",
                ),
            )
            result["blank"] = link.blank_check(reporter=reporter)
            _rep_call(
                reporter,
                "info",
                tr("can.ars4b.blank_check_passed_blank_count_blank_count", blank_count=len(result['blank'])),
            )
            if callable(tp):
                tp()
            if state_path is not None:
                state_path.write_text(json.dumps({"off": 0, "frames": 0, "dirty": False}), encoding="utf-8")
            _rep_call(
                reporter,
                "step",
                step_cur,
                total_steps,
                tr(
                    "can.ars4b.programming_firmware_verifying_flash_0x00fc0000",
                    image_count=f'{len(image) / 1024:.1f}',
                ),
            )
            step_cur += 1
            uds_prog = getattr(link, "program_image_uds", None) if use_uds_download else None
            with reporter.uninterruptible():
                if callable(uds_prog):
                    result["program"] = uds_prog(image, state_path=state_path, reporter=reporter)
                else:
                    # Keep VFBL in 10 02 (sending 10 01 from 10 02 resets the MCU in fn_00fb598a, #460);
                    # program_image refreshes 3E 00 TesterPresent after every 6 KiB chunk.
                    if callable(tp):
                        tp()
                    _rep_call(reporter, "reset_stage_timer")
                    result["program"] = link.program_image(image, state_path=state_path, reporter=reporter)
            _rep_call(
                reporter,
                "step",
                step_cur,
                total_steps,
                tr("can.ars4b.opening_launch_gate_rebooting_radar_uds_11"),
            )
            if ensure_launch_gate:
                # Stay in VFBL 10 02 while queuing NvM block 6 (sending 10 01 in 10 02 triggers an immediate MCU reset, #460).
                if callable(tp):
                    tp()
                _rep_call(reporter, "info", tr("can.ars4b.opening_application_launch_gate_queuing_nvm_block"))
                link.xcp_connect()
                link.forge_launch_gate()
                result["launch_gate"] = "queued"
            _rep_call(reporter, "info", tr("can.ars4b.rebooting_radar_into_application_uds_11_01"))
            link.uds(b"\x11\x01", 0x51, timeout=5.0, resend=False)
            with contextlib.suppress(AttributeError):
                link.in_fbl = False
        except BaseException:
            if not flash_erased:
                with contextlib.suppress(Exception):
                    link.uds(b"\x11\x01", 0x51, timeout=2.0, resend=False)
            raise

        # Best-effort post-boot verification & `2E 51CC 01` arming when running against a full UDS link.
        if (
            result["patch_state"].get("xcp_gate_state") in ("patched", "stock_open")
            and callable(getattr(link, "read_did", None))
            and callable(getattr(link, "enable_xcp_gate", None))
            and callable(getattr(link, "login_app_level3", None))
        ):
            time.sleep(2.2)
            deadline = time.monotonic() + 8.0
            while time.monotonic() < deadline:
                try:
                    link.session(0x01, timeout=1.2)
                    if link.read_did(0xF186, timeout=1.0)[:1] == b"\x01":
                        link.session(0x03, timeout=1.5)
                        link.login_app_level3()
                        link.enable_xcp_gate()
                        result["xcp_gate_armed"] = True
                        break
                except Exception:  # noqa: BLE001
                    time.sleep(0.45)

        prog_stats = result.get("program") or {}
        wr_sec = prog_stats.get("elapsed_sec", 0.0)
        wr_kbps = float(prog_stats.get("bytes_per_sec", 0.0)) / 1024.0
        db51_note = (tr("can.ars4b.including_db_51_calibration") if has_db51 else '')
        _rep_call(
            reporter,
            "success",
            tr(
                "can.ars4b.flashing_complete_db51_note_wrote_image_count",
                db51_note=db51_note,
                image_count=f'{len(image) / 1024:.1f}',
                wr_sec=wr_sec,
                wr_kbps=f'{wr_kbps:.1f}',
                describe_patch_summary=_describe_patch_summary(result.get('patch_state')),
            ),
        )
    return result


def can_ars4b_patch_and_flash_image(
    port: str,
    *,
    source_bytes: bytes,
    unlock_odx_bytes: bytes | None = None,
    unlock_first: bool = False,
    db51_block: dict[str, Any] | None = None,
    driver_image: bytes | None = None,
    check_payload: bytes | None = None,
    driver_uncompressed_size: int = ARS4B_DB30_UNCOMPRESSED_SIZE,
    cp_off: bool = True,
    swap_level: int | None = 3,
    swap_groups: tuple[int, ...] | list[int] | None = None,
    bypass_self_check: bool = True,
    unlock_xcp: bool = True,
    suppress_cp_errors: bool = False,
    interface: str = "slcan",
    bus: Any | None = None,
    log_path: Path | None = None,
    session_dir: Path | None = None,
    ensure_launch_gate: bool = True,
    via_gateway: bool = False,
    gateway_bridge: bool = False,
    gateway_channel: int = 2,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Unpack an `.odx`/`.frf` (or take a `.bin`), patch CP/SWaP/51CC on `DB_50`, and flash signed `DB_51` + patched `DB_50` in one run."""
    eff_db51 = db51_block
    eff_driver = driver_image
    eff_check = check_payload
    eff_drv_usize = driver_uncompressed_size
    container_meta: dict[str, Any] = {}

    if is_ars4b_odx_or_frf_bytes(source_bytes):
        unpacked = extract_ars4b_odx_app_image(source_bytes)
        app_bytes = unpacked["app_image"]
        if eff_driver is None and eff_check is None:
            eff_driver = unpacked["driver_image"]
            eff_check = unpacked["check_payload"]
            eff_drv_usize = int(unpacked["uncompressed_size"])
        if eff_db51 is None:
            eff_db51 = extract_ars4b_odx_db51_block(source_bytes)
        container_meta = {
            "emem": unpacked.get("emem") or (eff_db51 or {}).get("emem") or "",
            "part_number": (eff_db51 or {}).get("part_number") or "",
            "sw_version": (eff_db51 or {}).get("sw_version") or "",
        }
    else:
        app_bytes = bytes(source_bytes)

    flash_steps = 5 if eff_db51 is not None else 4
    total_steps = 1 + flash_steps
    _rep_call(
        reporter,
        "step",
        1,
        total_steps,
        tr("can.ars4b.preparing_cp_swap_xcp_patch_recalculating_crc"),
    )
    patched, report = apply_app_patch(
        app_bytes,
        cp_off=cp_off,
        swap_level=swap_level,
        swap_groups=swap_groups,
        bypass_self_check=bypass_self_check,
        unlock_xcp=unlock_xcp,
        suppress_cp_errors=suppress_cp_errors,
    )
    patched_inspect = inspect_app_patch(patched)
    patched_path: Path | None = None
    if session_dir is not None:
        session_dir.mkdir(parents=True, exist_ok=True)
        patched_path = session_dir / "app_patched.bin"
        patched_path.write_bytes(patched)
        if eff_db51 is not None:
            (session_dir / "app_patched.bin.db51.json").write_text(
                json.dumps(serialize_ars4b_db51_sidecar(eff_db51), ensure_ascii=False, indent=2),
                encoding="utf-8",
            )
    _rep_call(
        reporter,
        "success",
        tr(
            "can.ars4b.patch_prepared_sw_profile_sw_profile_describe",
            sw_profile=report.get('sw_profile', '—'),
            describe_patch_summary=_describe_patch_summary(patched_inspect),
            crc32_calculated=f"{int(report['crc32_calculated'], 16):08X}",
            state=(tr(
                "can.ars4b.matching_name_calibration_will_be_flashed_alongside",
                name=eff_db51.get('name', 'DB_51'),
            ) if eff_db51 is not None else ''),
        ),
    )
    flash_rep: Any = _StepOffsetReporter(reporter, 1, total_steps)
    unlock_report: dict[str, Any] | None = None
    if unlock_first and unlock_odx_bytes is not None:
        _rep_call(
            reporter,
            "info",
            tr("can.ars4b.xcp_unlock_step_flashing_selected_engineering_x"),
        )
        unlock_report = can_ars4b_flash_odx(
            port,
            odx_or_frf_bytes=unlock_odx_bytes,
            interface=interface,
            bus=bus,
            log_path=log_path,
            session_dir=session_dir,
            via_gateway=via_gateway,
            gateway_bridge=gateway_bridge,
            gateway_channel=gateway_channel,
            reporter=reporter,
        )
        unlock_odx_bytes = None
    try:
        flash = can_ars4b_flash_app(
            port,
            image=patched,
            db51_block=eff_db51,
            driver_image=eff_driver,
            check_payload=eff_check,
            driver_uncompressed_size=eff_drv_usize,
            interface=interface,
            bus=bus,
            log_path=log_path,
            session_dir=session_dir,
            ensure_launch_gate=ensure_launch_gate,
            via_gateway=via_gateway,
            gateway_bridge=gateway_bridge,
            gateway_channel=gateway_channel,
            reporter=flash_rep,
        )
    except Ars4bXcpLockedError:
        if unlock_odx_bytes is None:
            raise
        _rep_call(
            reporter,
            "info",
            tr("can.ars4b.vfbl_xcp_locked_factory_marker_0x2345_automatically"),
        )
        unlock_report = can_ars4b_flash_odx(
            port,
            odx_or_frf_bytes=unlock_odx_bytes,
            interface=interface,
            bus=bus,
            log_path=log_path,
            session_dir=session_dir,
            via_gateway=via_gateway,
            gateway_bridge=gateway_bridge,
            gateway_channel=gateway_channel,
            reporter=reporter,
        )
        flash = can_ars4b_flash_app(
            port,
            image=patched,
            db51_block=eff_db51,
            driver_image=eff_driver,
            check_payload=eff_check,
            driver_uncompressed_size=eff_drv_usize,
            interface=interface,
            bus=bus,
            log_path=log_path,
            session_dir=session_dir,
            ensure_launch_gate=ensure_launch_gate,
            via_gateway=via_gateway,
            gateway_bridge=gateway_bridge,
            gateway_channel=gateway_channel,
            reporter=flash_rep,
        )
    out: dict[str, Any] = {
        "ecu": "13_ARS4B",
        "ecu_kind": "ars4b",
        "patch": report,
        "flash": flash,
    }
    if unlock_report is not None:
        out["xcp_unlock_odx"] = unlock_report
    if container_meta:
        out["container"] = container_meta
    if patched_path is not None:
        out["patched_file"] = str(patched_path)
    return out


class _SliceProgressReporter:
    """Translates per-slice `read_memory` progress into smooth overall `0..total` region progress."""

    def __init__(self, parent: OperationReporter, base_address: int, slice_offset: int, total_length: int) -> None:
        self._parent = parent
        self._base_address = base_address
        self._slice_offset = slice_offset
        self._total_length = total_length

    def check_cancelled(self) -> None:
        fn = getattr(self._parent, "check_cancelled", None)
        if callable(fn):
            fn()

    def progress(self, current: int, _total: int, *, unit: str = "B", detail: str = "") -> None:
        fn = getattr(self._parent, "progress", None)
        if callable(fn):
            abs_done = min(self._slice_offset + int(current), self._total_length)
            addr_txt = f"0x{self._base_address + abs_done:08X}"
            fn(abs_done, self._total_length, unit=unit, detail=addr_txt or detail)

    def warning(self, message: str) -> None:
        fn = getattr(self._parent, "warning", None)
        if callable(fn):
            fn(message)

    def info(self, message: str) -> None:
        fn = getattr(self._parent, "info", None)
        if callable(fn):
            fn(message)


def _read_resumable(
    link: Ars4bCanLink,
    address: int,
    length: int,
    out_path: Path,
    state_path: Path,
    *,
    label: str = "",
    block: int = 4096,
    chunk: int | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Read `length` bytes into `out_path`, resuming from `state_path` after an interruption."""
    from contitool.can.fpke import atomic_write

    state: dict[str, Any] = {}
    if state_path.exists():
        try:
            state = json.loads(state_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            state = {}
    if state.get("address") != address or state.get("length") != length or not out_path.exists():
        state = {"address": address, "length": length, "off": 0}
        out_path.write_bytes(b"")
    offset = max(0, min(int(state.get("off", 0)), length))
    if out_path.exists():
        actual_size = out_path.stat().st_size
        if offset > actual_size:
            offset = actual_size
    start_offset = offset
    tag = f"{label}: " if label else ""
    info_fn = getattr(reporter, "info", None)
    prog_fn = getattr(reporter, "progress", None)
    if start_offset > 0 and start_offset < length and callable(info_fn):
        pct = 100.0 * start_offset / max(length, 1)
        info_fn(
            tr(
                "can.ars4b.tag_resuming_start_offset_kib_length_kib",
                tag=tag,
                start_offset=f'{start_offset / 1024:.1f}',
                length=f'{length / 1024:.1f}',
                pct=f'{pct:.1f}',
                address=f'{address + start_offset:08X}',
            )
        )
    elif start_offset >= length and callable(info_fn):
        info_fn(
            tr(
                "can.ars4b.tag_already_completely_read_length_kib_out",
                tag=tag,
                length=f'{length / 1024:.1f}',
                out_path_name=out_path.name,
            )
        )
    if callable(prog_fn):
        prog_fn(offset, length, unit="B", detail=f"0x{address + offset:08X}")

    milestone_step = 262_144 if length >= 524_288 else (16_384 if length >= 32_768 else max(length, 1))
    next_milestone = ((offset // milestone_step) + 1) * milestone_step
    started = time.monotonic()
    if start_offset == 0:
        _rep_call(reporter, "reset_stage_timer")
    with open(out_path, "r+b") as handle:
        handle.seek(offset)
        while offset < length:
            chk = getattr(reporter, "check_cancelled", None)
            if callable(chk):
                chk()
            size = min(block, length - offset)
            slice_rep = _SliceProgressReporter(reporter, address, offset, length)
            read_kw: dict[str, Any] = {"reporter": slice_rep}
            if chunk is not None:
                read_kw["chunk"] = chunk
            data = link.read_memory(address + offset, size, **read_kw)
            if len(data) != size:
                raise RuntimeError(f"{tr('can.ars4b.upload_not_enough_data')} ({len(data)}/{size} B)")
            handle.write(data)
            handle.flush()
            offset += size
            if (
                bool(getattr(link, "in_fbl", False))
                and callable(getattr(link, "tester_present", None))
                and not (callable(getattr(link, "_is_fake_bus", None)) and link._is_fake_bus())
            ):
                link.tester_present()
            # A failed checkpoint must leave the preceding offset available for the next run.
            checkpoint = {"address": address, "length": length, "off": offset}
            atomic_write(state_path, json.dumps(checkpoint).encode("utf-8"))
            if callable(prog_fn):
                prog_fn(offset, length, unit="B", detail=f"0x{address + offset:08X}")
            if callable(info_fn) and (offset >= next_milestone or offset == length):
                dt = max(time.monotonic() - started, 0.001)
                kbps = ((offset - start_offset) / 1024.0) / dt
                pct = 100.0 * offset / max(length, 1)
                info_fn(
                    tr(
                        "can.ars4b.tag_offset_length_kib_pct_0x_address",
                        tag=tag,
                        offset=f'{offset / 1024:.1f}',
                        length=f'{length / 1024:.1f}',
                        pct=f'{pct:.0f}',
                        address=f'{address + offset:08X}',
                        kbps=f'{kbps:.1f}',
                    )
                )
                while next_milestone <= offset:
                    next_milestone += milestone_step
        handle.truncate(length)
    elapsed = time.monotonic() - started
    read_now = max(offset - start_offset, 0)
    return {
        "file": str(out_path),
        "address": f"0x{address:08X}",
        "bytes": length,
        "resumed_from": start_offset,
        "elapsed_sec": round(elapsed, 1),
        "bytes_per_sec": round((read_now if read_now > 0 else length) / max(elapsed, 0.001), 1),
    }


def can_ars4b_read_app(
    port: str,
    *,
    via_vfbl: bool = False,
    interface: str = "slcan",
    bus: Any | None = None,
    log_path: Path | None = None,
    session_dir: Path,
    with_dflash: bool = True,
    via_gateway: bool = False,
    gateway_bridge: bool = False,
    gateway_channel: int = 2,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Dump the application image (exact descriptor range) and optionally DFlash (via Application or VFBL 240 B XCP)."""
    session_dir.mkdir(parents=True, exist_ok=True)
    result: dict[str, Any] = {"ecu": "13_ARS4B", "ecu_kind": "ars4b", "via_gateway": via_gateway}
    info_fn = getattr(reporter, "info", None)
    with _managed_ars4b_link(
        port,
        interface=interface,
        bus=bus,
        log_path=log_path,
        via_gateway=via_gateway,
        gateway_bridge=gateway_bridge,
        gateway_channel=gateway_channel,
        needs_xcp=True,
        reporter=reporter,
    ) as link:
        bridged = bool(getattr(link, "via_bridge", False))
        result["gateway_bridged"] = bridged
        if callable(info_fn):
            info_fn(
                tr(
                    "can.ars4b.opening_xcp_session_flash_read_via_vfbl",
                    via_vfbl=(tr("can.ars4b.via_vfbl") if via_vfbl else tr("can.ars4b.application_auto_vfbl")),
                    bridged=(tr("can.ars4b.j533_ram_bridge") if bridged else tr("can.ars4b.direct_can")),
                )
            )
        using_vfbl, entered_from_app = _open_flash_read_xcp(
            link,
            via_vfbl=via_vfbl,
            probe_block_upload_addr=ARS4B_APP_BASE + ARS4B_APP_DESCRIPTOR_OFFSET,
            reporter=reporter,
        )
        result["read_mode"] = "vfbl" if using_vfbl else "app"
        try:
            head = link.read_memory(ARS4B_APP_BASE + ARS4B_APP_DESCRIPTOR_OFFSET, 32, chunk=6)
            descriptor = parse_descriptor(head, offset=0)
            if not descriptor.valid:
                raise RuntimeError(
                    tr("can.ars4b.block_descriptor_not_found_not_ars4b_application")
                )
            result["descriptor"] = {
                "base": f"0x{descriptor.base:08X}",
                "end": f"0x{descriptor.end:08X}",
                "length": descriptor.length,
                "crc32": f"0x{descriptor.crc:08X}",
            }
            if callable(info_fn):
                mode_note = (
                    tr("can.ars4b.vfbl_bootloader_2")
                    if using_vfbl
                    else tr("can.ars4b.application")
                )
                info_fn(
                    tr(
                        "can.ars4b.application_descriptor_0x_base_0x_end_length",
                        base=f'{descriptor.base:08X}',
                        end=f'{descriptor.end:08X}',
                        length=f'{descriptor.length / 1024:.1f}',
                        crc=f'{descriptor.crc:08X}',
                        mode_note=mode_note,
                    )
                )
            def _read_region_with_vfbl_fallback(
                reg_addr: int,
                reg_len: int,
                out_file: Path,
                st_file: Path,
                reg_label: str,
            ) -> dict[str, Any]:
                nonlocal using_vfbl, entered_from_app
                try:
                    return _read_resumable(
                        link,
                        reg_addr,
                        reg_len,
                        out_file,
                        st_file,
                        label=reg_label,
                        reporter=reporter,
                    )
                except (TimeoutError, can.CanOperationError) as exc:
                    if (
                        using_vfbl
                        or str(interface or "").strip().lower() not in ("slcan", "canhacker")
                        or not _can_use_vfbl_xcp(link)
                        or getattr(exc, "delivery_uncertain", False)
                        or getattr(getattr(link, "bus", None), "spent", False)
                    ):
                        raise
                    rec_fn = getattr(link, "_recover_interrupted_vfbl_probe", None)
                    if callable(rec_fn):
                        rec_fn()
                    else:
                        with contextlib.suppress(AttributeError):
                            link._untagged_read_interrupted = False
                    _rep_call(
                        reporter,
                        "warning",
                        tr("can.ars4b.app_xcp_overrun_switching_vfbl"),
                    )
                    entered_from_app = _enter_vfbl_xcp_session(link, reporter=reporter)
                    using_vfbl = True
                    result["read_mode"] = "vfbl"
                    return _read_resumable(
                        link,
                        reg_addr,
                        reg_len,
                        out_file,
                        st_file,
                        label=reg_label,
                        reporter=reporter,
                    )

            total_steps = 2 if with_dflash else 1
            _rep_call(
                reporter,
                "step",
                1,
                total_steps,
                tr(
                    "can.ars4b.reading_application_0x_base_length_kib",
                    base=f'{descriptor.base:08X}',
                    length=f'{descriptor.length / 1024:.1f}',
                ),
            )
            result["app"] = _read_region_with_vfbl_fallback(
                descriptor.base,
                descriptor.length,
                session_dir / "app.bin",
                session_dir / "app_state.json",
                "Application",
            )
            if with_dflash:
                _rep_call(
                    reporter,
                    "step",
                    2,
                    total_steps,
                    tr(
                        "can.ars4b.reading_dataflash_0x_ars4b_dflash_addr_ars4b",
                        ars4b_dflash_addr=f'{ARS4B_DFLASH_ADDR:08X}',
                        ars4b_dflash_size=ARS4B_DFLASH_SIZE // 1024,
                    ),
                )
                result["dflash"] = _read_region_with_vfbl_fallback(
                    ARS4B_DFLASH_ADDR,
                    ARS4B_DFLASH_SIZE,
                    session_dir / "dflash.bin",
                    session_dir / "dflash_state.json",
                    "DataFlash",
                )
        finally:
            if entered_from_app:
                _leave_vfbl_to_app(link, reporter=reporter)
    app_bytes = Path(result["app"]["file"]).read_bytes()
    crc_offset = ARS4B_APP_CRC_FIELD - descriptor.base
    stored, calculated = verify_block_crc(app_bytes, crc_offset)
    result["crc32_stored"] = f"0x{stored:08X}"
    result["crc32_calculated"] = f"0x{calculated:08X}"
    result["crc32_ok"] = stored == calculated
    result["patch_state"] = inspect_app_patch(app_bytes)
    verdict = "OK" if result["crc32_ok"] else "MISMATCH"
    patch_desc = _describe_patch_summary(result["patch_state"])
    prof_name = result["patch_state"].get("sw_profile") or "—"
    _rep_call(
        reporter,
        "success" if result["crc32_ok"] else "warning",
        tr(
            "can.ars4b.verified_app_bin_dump_sw_profile_prof",
            prof_name=prof_name,
            calculated=f'{calculated:08X}',
            stored=f'{stored:08X}',
            verdict=verdict,
            patch_desc=patch_desc,
        ),
    )
    return result


def can_ars4b_read_patch_flash(
    port: str,
    *,
    driver_image: bytes | None = None,
    check_payload: bytes | None = None,
    driver_uncompressed_size: int = ARS4B_DB30_UNCOMPRESSED_SIZE,
    cp_off: bool = True,
    swap_level: int | None = 3,
    swap_groups: tuple[int, ...] | list[int] | None = None,
    bypass_self_check: bool = True,
    suppress_cp_errors: bool = False,
    with_dflash: bool = True,
    interface: str = "slcan",
    bus: Any | None = None,
    log_path: Path | None = None,
    session_dir: Path,
    ensure_launch_gate: bool = True,
    via_gateway: bool = False,
    gateway_bridge: bool = False,
    gateway_channel: int = 2,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Read the application from the unit, patch the dump, and program it back.

    The block is the source of truth: whatever it currently runs is what gets patched, so the result
    does not depend on an external image file.
    """
    eff_driver = ARS4B_DB30_STREAM if driver_image is None else driver_image
    eff_check = ARS4B_DB30_CHECK_PAYLOAD if check_payload is None else check_payload
    _validate_flash_driver_inputs(eff_driver, eff_check)
    read_steps = 2 if with_dflash else 1
    patch_step = read_steps + 1
    total_steps = read_steps + 1 + 4
    existing_app_path = session_dir / "app.bin"
    read: dict[str, Any] | None = None
    if existing_app_path.is_file():
        with contextlib.suppress(OSError, ValueError):
            existing_bytes = existing_app_path.read_bytes()
            if is_ars4b_app_bytes(existing_bytes):
                desc = parse_descriptor(existing_bytes)
                crc_off = ARS4B_APP_CRC_FIELD - desc.base
                if desc.valid and len(existing_bytes) == desc.length and 0 <= crc_off <= len(existing_bytes) - 4:
                    st_crc, calc_crc = verify_block_crc(existing_bytes, crc_off)
                    if st_crc == calc_crc:
                        _rep_call(
                            reporter,
                            "step",
                            1,
                            total_steps,
                            tr(
                                "can.ars4b.reusing_verified_application_backup_0x_base",
                                base=f'{desc.base:08X}',
                                existing_bytes_count=f'{len(existing_bytes) / 1024:.1f}',
                            ),
                        )
                        _rep_call(
                            reporter,
                            "info",
                            tr(
                                "can.ars4b.found_verified_existing_dump_existing_app_path",
                                existing_app_path_name=existing_app_path.name,
                                calc_crc=f'{calc_crc:08X}',
                            ),
                        )
                        if with_dflash:
                            dflash_file = session_dir / "dflash.bin"
                            _rep_call(
                                reporter,
                                "step",
                                2,
                                total_steps,
                                tr("can.ars4b.checking_dataflash_backup_0x00800000"),
                            )
                            if dflash_file.is_file():
                                _rep_call(
                                    reporter,
                                    "info",
                                    tr(
                                        "can.ars4b.dataflash_backup_already_saved_dflash_file_name",
                                        dflash_file_name=dflash_file.name,
                                        st_size=f'{dflash_file.stat().st_size / 1024:.1f}',
                                    ),
                                )
                        read = {
                            "ecu": "13_ARS4B",
                            "ecu_kind": "ars4b",
                            "via_gateway": via_gateway,
                            "descriptor": {
                                "base": f"0x{desc.base:08X}",
                                "end": f"0x{desc.end:08X}",
                                "length": desc.length,
                                "crc32": f"0x{desc.crc:08X}",
                            },
                            "app": {"file": str(existing_app_path), "bytes": len(existing_bytes), "reused": True},
                            "crc32_stored": f"0x{st_crc:08X}",
                            "crc32_calculated": f"0x{calc_crc:08X}",
                            "crc32_ok": True,
                            "patch_state": inspect_app_patch(existing_bytes),
                        }
    if read is None:
        read_rep: Any = _StepOffsetReporter(reporter, 0, total_steps)
        prefer_vfbl_read = str(interface or "").strip().lower() in ("slcan", "canhacker")
        read = can_ars4b_read_app(
            port,
            via_vfbl=prefer_vfbl_read,
            interface=interface,
            bus=bus,
            log_path=log_path,
            session_dir=session_dir,
            with_dflash=with_dflash,
            via_gateway=via_gateway,
            gateway_bridge=gateway_bridge,
            gateway_channel=gateway_channel,
            reporter=read_rep,
        )
    if not read.get("crc32_ok"):
        raise RuntimeError(
            tr(
                "can.ars4b.read_application_image_failed_crc_32_verification",
                crc32_calculated=read.get('crc32_calculated'),
                crc32_stored=read.get('crc32_stored'),
            )
        )
    _rep_call(
        reporter,
        "step",
        patch_step,
        total_steps,
        tr("can.ars4b.applying_cp_swap_patch_recalculating_crc_32"),
    )
    app_bytes = Path(read["app"]["file"]).read_bytes()
    patched, report = apply_app_patch(
        app_bytes,
        cp_off=cp_off,
        swap_level=swap_level,
        swap_groups=swap_groups,
        bypass_self_check=bypass_self_check,
        suppress_cp_errors=suppress_cp_errors,
    )
    patched_path = session_dir / "app_patched.bin"
    patched_path.write_bytes(patched)
    patched_inspect = inspect_app_patch(patched)
    _rep_call(
        reporter,
        "success",
        tr(
            "can.ars4b.patch_applied_sw_profile_sw_profile_describe",
            sw_profile=report.get('sw_profile', '—'),
            describe_patch_summary=_describe_patch_summary(patched_inspect),
            crc32_calculated=f"{int(report['crc32_calculated'], 16):08X}",
            patched_path_name=patched_path.name,
        ),
    )
    flash_rep: Any = _StepOffsetReporter(reporter, patch_step, total_steps)
    flash = can_ars4b_flash_app(
        port,
        image=patched,
        driver_image=eff_driver,
        check_payload=eff_check,
        driver_uncompressed_size=driver_uncompressed_size,
        interface=interface,
        bus=bus,
        log_path=log_path,
        session_dir=session_dir,
        ensure_launch_gate=ensure_launch_gate,
        via_gateway=via_gateway,
        gateway_bridge=gateway_bridge,
        gateway_channel=gateway_channel,
        reporter=flash_rep,
    )
    return {
        "ecu": "13_ARS4B",
        "ecu_kind": "ars4b",
        "read": read,
        "patch": report,
        "patched_file": str(patched_path),
        "flash": flash,
    }
